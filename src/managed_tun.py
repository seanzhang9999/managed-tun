#!/usr/bin/python3
"""Fixed-path, fail-open TUN supervisor. Installed root-owned; no shell execution.

The CLI is authorized through an exact-command sudoers entry. It never accepts
an executable, path, PID, network destination, or arbitrary configuration.
"""
import concurrent.futures
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path('/Library/PrivilegedHelperTools/com.sean.managed-tun')
DATA = Path('/Library/Application Support/ManagedTUN')
CORE = ROOT / 'sing-box'
CONFIG = DATA / 'config.json'
INTENT = DATA / 'intent.json'
STATUS = DATA / 'status.json'
# v2rayN 的数据目录属于登录用户，而 supervisor 以 root 运行（HOME=/var/root），
# 所以这里不能用 Path.home()。默认该用户，换机器时用环境变量覆盖即可。
USER_HOME = Path(os.environ.get('MANAGED_TUN_USER_HOME') or '/Users/sean')
NATIVE = USER_HOME / 'Library/Application Support/v2rayN'
IFACE = 'utun88'
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': '/var/root', 'LANG': 'en_US.UTF-8'}
VERBS = ('on', 'off', 'emergency-off', 'status', 'confirm', 'import-native')


def atomic(path, value):
    temp = path.with_name(path.name + '.' + uuid.uuid4().hex)
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.write('\n'); f.flush(); os.fsync(f.fileno())
    os.replace(str(temp), str(path))


def read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def run(args, timeout=10):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout, env=ENV)
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 124, ''


def interface_exists():
    return run(['/sbin/ifconfig', IFACE], 2)[0] == 0


class InventoryError(RuntimeError):
    pass


def event(kind, **fields):
    record = dict(time=time.time(), timestamp=time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                  event=kind, **fields)
    path = DATA / 'events.jsonl'
    if path.exists() and path.stat().st_size > 2_000_000:
        os.replace(str(path), str(DATA / 'events.previous.jsonl'))
    with path.open('a') as f:
        f.write(json.dumps(record, ensure_ascii=False) + '\n')


def inventory():
    errors = []
    # Numeric uid avoids account-name resolution. Never interpret failure as empty.
    for attempt in range(3):
        try:
            p = subprocess.run(['/bin/ps', '-axo', 'pid=,uid=,comm='],
                               stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=15, env=ENV)
            if p.returncode == 0 and p.stdout.strip():
                rows = []
                for row in p.stdout.splitlines():
                    bits = row.split(None, 2)
                    if len(bits) != 3 or not bits[0].isdigit() or not bits[1].isdigit():
                        raise ValueError('malformed process inventory')
                    rows.append((int(bits[0]), int(bits[1]), bits[2]))
                if errors: event('inventory_recovered', attempts=attempt + 1)
                return rows
            detail = {'rc': p.returncode, 'stderr': p.stderr.strip()[:400]}
        except subprocess.TimeoutExpired:
            detail = {'error': 'timeout', 'timeout_seconds': 15}
        except (OSError, ValueError) as e:
            detail = {'error': type(e).__name__, 'detail': str(e)[:400]}
        errors.append(detail)
        event('inventory_failed', attempt=attempt + 1, **detail)
        if attempt < 2: time.sleep(.2)
    raise InventoryError('process inventory failed after 3 attempts: ' + json.dumps(errors))


def owned_pids():
    return [pid for pid, uid, path in inventory() if uid == 0 and path == str(CORE)]


def stop_orphans():
    # Only our separately installed executable is eligible. Native v2rayN and
    # other VPN cores are never selected by name alone.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in owned_pids():
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
        end = time.monotonic() + 4
        while time.monotonic() < end and owned_pids():
            time.sleep(0.2)
    if owned_pids():
        raise RuntimeError('managed core could not be stopped')


def foreign_core():
    return any(uid == 0 and Path(path).name == 'sing-box' and path != str(CORE)
               for pid, uid, path in inventory())


def policy_update(**fields):
    with (DATA / 'policy.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        p = read(DATA / 'recovery.json')
        p.update(fields)
        atomic(DATA / 'recovery.json', p)
        return p


def recovery_claim(now, seen):
    with (DATA / 'policy.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        p = read(DATA / 'recovery.json')
        if not p.get('desired_on') or read(INTENT).get('id') != seen:
            return False
        if now < p.get('retry_at', 0): return False
        attempts = [t for t in p.get('attempts', []) if now - t < 900]
        if len(attempts) >= 3:
            p.update(desired_on=False, latched_reason='auto_recovery_exhausted')
            atomic(DATA / 'recovery.json', p)
            event('auto_recovery_exhausted', attempts=attempts)
            return False
        attempts.append(now)
        p.update(attempts=attempts, retry_at=now + (30, 60, 120)[len(attempts)-1])
        atomic(DATA / 'recovery.json', p)
        event('auto_recovery_attempt', attempt=len(attempts))
        return True


def native_enabled():
    cfg = read(NATIVE / 'guiConfigs/guiNConfig.json')
    return cfg.get('TunModeItem', {}).get('EnableTun') is not False


# Pinned anycast addresses. A pinned probe answers the question "is the tunnel
# carrying traffic", never "is the local resolver sane". They are separate
# questions and must produce separate conclusions.
PIN_OPENAI = 'api.openai.com:443:172.66.0.243'
PIN_GOOGLE = 'www.google.com:443:142.251.153.119'
ROBUST_TUN = ('tun_cf', 'tun_openai', 'tun_google')

ACTION = {'local_core_exit': 'restart_tun',
          'local_native_conflict': 'disable_native_tun',
          'local_interface_absent': 'restart_tun',
          'local_route_missing': 'restart_tun',
          'local_tun_path_broken': 'restart_tun',
          'proxy_stack_down': 'restart_proxy',
          'remote_egress_degraded': 'switch_node',
          'remote_node_unreachable': 'switch_node',
          'healthy': 'none',
          'unknown': 'restart_tun',
          'manual': 'none'}


def probe(spec):
    name, proxy, url, expected, pin = spec
    opts = ['--proxy', 'socks5h://127.0.0.1:1081'] if proxy else ['--noproxy', '*']
    if pin:
        opts = opts + ['--resolve', pin]
    rc, out = run(['/usr/bin/curl', '-4', '-sS', '-o', '/dev/null',
                   '--connect-timeout', '3', '--max-time', '7', '-w',
                   '%{http_code} %{remote_ip}', *opts, url], 9)
    bits = out.split()
    ok = rc == 0 and len(bits) == 2 and bits[0] == expected
    interface = None
    if ok and not proxy:
        try:
            ipaddress.ip_address(bits[1])
            rrc, rout = run(['/sbin/route', '-n', 'get', bits[1]], 2)
            interface = next((s.split(':', 1)[1].strip() for s in rout.splitlines()
                              if s.strip().startswith('interface:')), None)
            if name.startswith('tun_'):
                # A working probe that egressed on another interface is a leak,
                # not a success.
                ok = rrc == 0 and interface == IFACE
        except ValueError:
            ok = False
    return name, {'ok': ok, 'curl_rc': rc, 'http': bits[0] if bits else None,
                  'interface': interface, 'pinned': bool(pin)}


def socks_listening():
    """A refused port means v2rayN/Xray is gone; an open port that cannot route
    means the node is gone. Two very different repairs."""
    try:
        with socket.create_connection(('127.0.0.1', 1081), timeout=2):
            return True
    except OSError:
        return False


def health():
    # Redundant, mostly DNS-free evidence. One flaky endpoint can no longer
    # condemn the whole tunnel.
    specs = [('tun_cf', False, 'https://1.1.1.1/cdn-cgi/trace', '200', None),
             ('tun_openai', False, 'https://api.openai.com/v1/models', '401', PIN_OPENAI),
             ('tun_google', False, 'https://www.google.com/generate_204', '204', PIN_GOOGLE),
             ('tun_openai_dns', False, 'https://api.openai.com/v1/models', '401', None),
             ('socks', True, 'https://www.google.com/generate_204', '204', None),
             ('direct_cn', False, 'https://www.baidu.com/', '200', None)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(specs)) as pool:
        results = dict(pool.map(probe, specs))
    results['socks_port'] = {'ok': socks_listening(), 'local': True}
    return results


def judge(results):
    """Quorum over independent evidence, then a named conclusion."""
    def ok(name):
        return bool((results.get(name) or {}).get('ok'))
    passed = [n for n in ROBUST_TUN if ok(n)]
    tun_ok = len(passed) >= 2          # 2 of 3: one endpoint may rot, tunnel stands
    socks_ok = ok('socks')             # egress through v2rayN/Xray, bypasses sing-box
    socks_alive = ok('socks_port')     # local listener, no network involved
    direct_ok = ok('direct_cn')
    dns_ok = ok('tun_openai_dns')
    # direct_cn is reported but never fatal: split routing to CN can hiccup while
    # the tunnel itself is demonstrably carrying traffic.
    good = tun_ok and socks_ok
    if good:
        diagnosis = 'healthy'
    elif not socks_alive:
        diagnosis = 'proxy_stack_down'
    elif socks_ok and not tun_ok:
        # SOCKS works but the TUN data path does not: the fault is local.
        diagnosis = 'local_tun_path_broken'
    elif tun_ok and not socks_ok:
        diagnosis = 'remote_egress_degraded'
    else:
        diagnosis = 'remote_node_unreachable'
    return {'good': good, 'diagnosis': diagnosis,
            'tun_ok': tun_ok, 'socks_ok': socks_ok, 'socks_listening': socks_alive,
            'direct_ok': direct_ok, 'robust_passed': passed,
            'robust_required': 2, 'robust_total': len(ROBUST_TUN),
            # Only ever a warning: local DNS pollution must not tear down a
            # tunnel that is demonstrably carrying traffic.
            'dns_suspect': bool(tun_ok and not dns_ok),
            'dns_probe_ok': dns_ok}


def local_facts():
    """Facts only. No network, no DNS, no interpretation."""
    up = interface_exists()
    via = False
    address = None
    if up:
        rc, out = run(['/sbin/route', '-n', 'get', '1.1.1.1'], 2)
        via = rc == 0 and any(line.strip() == 'interface: ' + IFACE for line in out.splitlines())
        rc, out = run(['/sbin/ifconfig', IFACE], 2)
        if rc == 0:
            address = next((line.split()[1] for line in out.splitlines()
                            if line.strip().startswith('inet ')), None)
    return {'interface_up': up, 'route_via_tun': via, 'interface_address': address}


def diagnose(reason, verdict, facts):
    """Evidence -> conclusion. Never inferred from a leftover status field."""
    if reason == 'core_exited':
        return 'local_core_exit'
    if reason == 'native_tun_conflict':
        return 'local_native_conflict'
    if not facts.get('interface_up'):
        return 'local_interface_absent'
    if not facts.get('route_via_tun'):
        return 'local_route_missing'
    v = verdict or {}
    if v.get('tun_ok') and not v.get('socks_ok'):
        return 'proxy_stack_down'
    if v.get('socks_ok') and not v.get('tun_ok'):
        return 'local_tun_path_broken'
    if v.get('tun_ok') and v.get('socks_ok'):
        return 'remote_egress_degraded'
    return 'remote_node_unreachable'


MANUAL_STOPS = ('manual_off', 'manual_emergency-off',
                'supervisor_start_cleanup', 'supervisor_stopped')


def conclude(reason, verdict):
    """Return (diagnosis, facts) for a stop reason. Pure: never raises, always
    two values, so a caller can never be left with an unbound name."""
    if reason in MANUAL_STOPS:
        return 'manual', {}
    try:
        facts = local_facts()
    except Exception as e:                                          # noqa: BLE001
        event('diagnosis_failed', reason=reason, detail=str(e))
        return 'unknown', {}
    return diagnose(reason, verdict, facts), facts


def trip_reason(now, deadline, failures, child_alive=True, conflict=False):
    if not child_alive:
        return 'core_exited'
    if conflict:
        return 'native_tun_conflict'
    if deadline and now >= deadline:
        return 'trial_expired'
    if failures >= 3:
        return 'three_failed_health_rounds'
    return None


def safe_import():
    """Copy a native snapshot, constraining every file-writing/reading surface."""
    if interface_exists() or read(STATUS).get('phase') not in (None, 'off'):
        raise ValueError('TUN must be off before importing')
    source = NATIVE / 'binConfigs/configPre.json'
    raw = source.read_bytes()
    if len(raw) > 2_000_000:
        raise ValueError('native configuration too large')
    cfg = json.loads(raw)
    if set(cfg) - {'log', 'dns', 'inbounds', 'outbounds', 'route', 'experimental', 'endpoints'}:
        raise ValueError('unexpected top-level config fields')
    if cfg.pop('endpoints', None) not in (None, []):
        raise ValueError('nonempty endpoints are not supported')
    incoming = cfg.get('inbounds', [])
    if len(incoming) != 1 or incoming[0].get('type') != 'tun':
        raise ValueError('exactly one native TUN inbound required')
    tun = incoming[0]
    if not tun.get('auto_route'):
        raise ValueError('native auto_route missing')
    if any(k in tun for k in ('platform', 'netns')):
        raise ValueError('unsupported TUN platform fields')
    outs = cfg.get('outbounds', [])
    if not any(o.get('type') == 'direct' for o in outs):
        raise ValueError('direct outbound missing')
    proxies = [o for o in outs if o.get('tag') == 'proxy']
    if len(proxies) != 1 or proxies[0].get('type') != 'socks' or proxies[0].get('server') != '127.0.0.1' or proxies[0].get('server_port') != 1081:
        raise ValueError('expected native SOCKS proxy 127.0.0.1:1081')
    if any(o.get('type') not in ('socks', 'direct', 'block', 'dns') for o in outs):
        raise ValueError('unsupported outbound type')
    if len(cfg.get('dns', {}).get('servers', [])) < 2 or len(cfg.get('route', {}).get('rules', [])) < 5:
        raise ValueError('native DNS/routing configuration incomplete')
    rules = cfg.get('route', {}).get('rule_set', [])
    staged = DATA / ('rules-' + uuid.uuid4().hex)
    staged.mkdir(mode=0o700)
    for index, rule in enumerate(rules):
        if rule.get('type') != 'local' or rule.get('format') != 'binary':
            raise ValueError('only local binary rules accepted')
        p = Path(rule['path'])
        if not p.is_absolute():
            p = NATIVE / p
        p = p.resolve(strict=True)
        p.relative_to((NATIVE / 'bin/srss').resolve())
        if p.stat().st_size > 64_000_000:
            raise ValueError('rule file too large')
        dest = staged / ('rule-%d.srs' % index)
        dest.write_bytes(p.read_bytes()); dest.chmod(0o600)
        rule['path'] = str(dest)
    cfg.pop('experimental', None)
    cfg['log'] = {'level': 'warn', 'timestamp': True}
    tun['interface_name'] = IFACE
    # Keep native addresses, DNS hijack, split routing and core exclusions.
    # Never accept certificate, cache, key, or other filesystem paths from a
    # user-writable config. Process path matchers are strings, not opened files.
    permitted_paths = {r['path'] for r in rules}
    def scan(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if (key == 'path' or key.endswith('_path')) and key not in ('process_path', 'process_path_regex'):
                    dns_url_path = key == 'path' and value.get('type') == 'https' and isinstance(item, str) and item.startswith('/')
                    if not (key == 'path' and isinstance(item, str) and item in permitted_paths) and not dns_url_path:
                        raise ValueError('unsupported filesystem config field: ' + key)
                if key in ('certificate', 'key', 'client_certificate', 'client_key'):
                    raise ValueError('unsupported certificate/key field')
                scan(item)
        elif isinstance(value, list):
            for item in value:
                scan(item)
    scan(cfg)
    candidate = DATA / 'candidate.json'
    atomic(candidate, cfg)
    rc, _ = run([str(CORE), 'check', '-c', str(candidate)], 15)
    if rc:
        raise ValueError('sing-box check failed; candidate retained for local review')
    if CONFIG.exists():
        atomic(DATA / ('config.previous.' + str(int(time.time())) + '.json'), read(CONFIG))
    os.replace(str(candidate), str(CONFIG))
    atomic(DATA / 'import.json', {'source_sha256': hashlib.sha256(raw).hexdigest(),
                                'time': time.time(), 'rules': len(rules),
                                'route_rules': len(cfg['route']['rules']),
                                'dns_servers': len(cfg['dns']['servers']), 'interface': IFACE})


def openagi_networks():
    rc, answer = run(['/usr/bin/dscacheutil', '-q', 'host', '-a', 'name',
                      'openagi.duckdns.org'], 4)
    networks = set()
    for line in answer.splitlines() if rc == 0 else []:
        field, _, value = line.partition(':')
        if field.strip() in ('ip_address', 'ipv6_address'):
            addr = ipaddress.ip_address(value.strip())
            if addr.is_global and not addr.is_multicast:
                networks.add(str(addr) + '/' + str(addr.max_prefixlen))
    return sorted(networks)


def stage_endpoint_config(networks):
    cfg = read(CONFIG)
    tun = cfg['inbounds'][0]
    existing = tun.get('route_exclude_address', [])
    tun['route_exclude_address'] = list(dict.fromkeys(existing + networks))
    path = DATA / 'endpoint-candidate.json'
    atomic(path, cfg)
    if run([str(CORE), 'check', '-c', str(path)], 10)[0]:
        raise ValueError('endpoint configuration failed core validation')
    os.replace(path, DATA / 'active.json')


def serve():
    lock = open(DATA / 'daemon.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    stopping = [False]
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopping.__setitem__(0, True))
    child = None
    future = None
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    previous = read(STATUS)
    intent = read(INTENT)
    if intent.get('action') in ('off', 'emergency-off') and not intent.get('reason'):
        policy_update(desired_on=False, latched_reason='pending_manual_off')
    if not intent.get('id'):
        intent = {'action': 'off', 'id': uuid.uuid4().hex}
        atomic(INTENT, intent)
    seen = intent['id']
    state = {'phase': 'off', 'reason': 'supervisor_started', 'pid': None,
             'interface': IFACE, 'supervisor_pid': os.getpid()}
    deadline = None
    failures = 0
    next_probe = 0
    generation = None
    log = None
    auto = False
    endpoint_networks = []
    next_endpoint_check = 0
    next_inventory = 0
    inventory_failures = 0
    last_transition = None
    event('supervisor_start', previous_phase=previous.get('phase'),
          previous_reason=previous.get('reason'), pid=os.getpid())

    def publish():
        nonlocal last_transition
        state['updated'] = time.time()
        state['ack'] = seen
        state['trial_seconds_left'] = max(0, int(deadline-time.monotonic())) if deadline else None
        state['recovery'] = read(DATA / 'recovery.json')
        transition = (state.get('phase'), state.get('reason'))
        if transition != last_transition:
            event('state_change', phase=state.get('phase'), reason=state.get('reason'),
                  pid=state.get('pid'), health=state.get('health'), failures=failures)
            last_transition = transition
        atomic(STATUS, state)

    def stop(reason):
        nonlocal child, deadline, generation, log, auto
        if reason in ('manual_off', 'manual_emergency-off', 'trial_expired', 'native_tun_conflict'):
            policy_update(desired_on=False, latched_reason=reason)
        elif reason != 'supervisor_stopped':
            p = read(DATA / 'recovery.json')
            policy_update(retry_at=max(time.time()+30, p.get('retry_at', 0)))
        # Capture the conclusion while the evidence still exists: after the core
        # is gone, every probe looks alike and the old code was left guessing.
        diagnosis, facts = conclude(reason, state.get('verdict'))
        state.update(diagnosis=diagnosis, action=ACTION.get(diagnosis, 'restart_tun'),
                     local_fault=diagnosis.startswith('local_') or diagnosis == 'proxy_stack_down',
                     facts=facts)
        event('diagnosis', reason=reason, diagnosis=diagnosis,
              action=ACTION.get(diagnosis, 'restart_tun'), facts=facts,
              verdict=state.get('verdict'), failures=failures)
        state.update(phase='stopping', reason=reason)
        publish()
        if child is not None:
            if child.poll() is None:
                child.terminate()
                try: child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    child.kill(); child.wait(timeout=4)
            child = None
        if log:
            log.close(); log = None
        deadline = None; generation = None; auto = False
        try:
            stop_orphans()
            end = time.monotonic()+3
            while interface_exists() and time.monotonic() < end: time.sleep(.2)
            residue = interface_exists()
            state.update(phase='cleanup_required' if residue else 'off', reason=reason,
                         pid=None, interface_remaining=residue)
        except InventoryError as e:
            state.update(phase='cleanup_required', reason='inventory_unavailable_during_cleanup',
                         pid=None, cleanup_error=str(e))
            event('cleanup_unverified', original_reason=reason, detail=str(e))
        publish()

    def start(automatic=False):
        nonlocal child, log, generation, deadline, failures, next_probe, auto
        stop_orphans()
        if not CONFIG.exists() or native_enabled() or foreign_core() or interface_exists():
            raise RuntimeError('config_missing_or_native_tun_conflict_or_interface_residue')
        if (DATA / 'core.log').exists() and (DATA / 'core.log').stat().st_size > 8_000_000:
            os.replace(str(DATA/'core.log'), str(DATA/'core.previous.log'))
        nonlocal endpoint_networks, next_endpoint_check
        endpoint_networks = openagi_networks() or read(DATA / 'endpoint-cache.json').get('networks', [])
        stage_endpoint_config(endpoint_networks)
        atomic(DATA / 'endpoint-cache.json', {'networks': endpoint_networks})
        state['openagi_exclusions'] = endpoint_networks
        next_endpoint_check = time.monotonic() + 30
        log = open(DATA/'core.log', 'ab', buffering=0)
        child = subprocess.Popen([str(CORE), 'run', '-c', str(DATA / 'active.json')], cwd=str(DATA),
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=ENV)
        auto = automatic
        generation = uuid.uuid4().hex
        deadline = time.monotonic() + (90 if automatic else 600)
        failures = 0; next_probe = time.monotonic()+5
        state.update(phase='recovering' if automatic else 'trial',
                     reason='auto_recovery_health_pending' if automatic else 'awaiting_health_and_phone_confirmation',
                     pid=child.pid, health=None, health_time=None, failures=0)

    # Unknown inventory no longer crashes the daemon at startup.
    stop('supervisor_start_cleanup')
    try:
        while not stopping[0]:
            req = read(INTENT)
            if req.get('id') and req['id'] != seen:
                seen = req['id']; action = req.get('action')
                event('command', action=action, request_id=seen)
                if action in ('off', 'emergency-off'):
                    stop('manual_'+action)
                elif action == 'on':
                    if child is not None:
                        state['reason'] = 'already_running_trial_not_extended'
                    else:
                        policy_update(desired_on=False, attempts=[], retry_at=0, latched_reason=None)
                        try: start()
                        except Exception as e:
                            state.update(phase='cleanup_required', reason='start_failed', error=str(e))
                            event('start_failed', detail=str(e))
                elif action == 'confirm':
                    checks = state.get('verdict') or {}
                    if child is not None and child.poll() is None and checks.get('good') and time.time()-(state.get('health_time') or 0)<35:
                        deadline = None; auto = False
                        policy_update(desired_on=True, attempts=[], retry_at=0, latched_reason=None)
                        state.update(phase='on', reason='confirmed')
                    else: state['reason'] = 'confirmation_refused_health_not_ready'
                publish()
            if child is not None:
                if time.monotonic() >= next_endpoint_check:
                    next_endpoint_check = time.monotonic() + 30
                    try:
                        resolved = openagi_networks()
                        if resolved and resolved != endpoint_networks and child.poll() is None:
                            stage_endpoint_config(resolved)
                            child.send_signal(signal.SIGHUP)
                            endpoint_networks = resolved
                            atomic(DATA / 'endpoint-cache.json', {'networks': resolved})
                            state['openagi_exclusions'] = resolved
                            event('endpoint_exclusions_updated', networks=resolved)
                    except (OSError, ValueError) as exc:
                        event('endpoint_refresh_failed', detail=str(exc))
                reason = trip_reason(time.monotonic(), deadline, failures, child.poll() is None)
                if reason == 'trial_expired' and auto: reason = 'auto_recovery_health_timeout'
                if not reason and time.monotonic() >= next_inventory:
                    # A failed ps scan is unknown, not evidence of a competing
                    # core. The owned Popen handle and generation-bound HTTPS
                    # probes remain independent liveness/safety checks.
                    try:
                        if native_enabled() or foreign_core():
                            reason = 'native_tun_conflict'
                        if inventory_failures:
                            event('runtime_inventory_recovered', rounds=inventory_failures)
                        inventory_failures = 0
                        state.pop('inventory_warning', None)
                    except InventoryError:
                        inventory_failures += 1
                        state['inventory_warning'] = {'rounds': inventory_failures, 'time': time.time()}
                        event('runtime_inventory_warning', rounds=inventory_failures,
                              pid=child.pid, last_health_time=state.get('health_time'))
                        # Request a fresh health round without spawning duplicates.
                        next_probe = time.monotonic()
                        publish()
                    finally:
                        next_inventory = time.monotonic()+12
                if reason: stop(reason)
                elif future is None and time.monotonic() >= next_probe:
                    future = (generation, pool.submit(health))
            if future is not None and future[1].done():
                g, f = future; future = None
                try: results = f.result()
                except Exception as e:
                    results = {'probe_error': {'ok': False}}
                    event('health_exception', detail=str(e))
                if child is not None and generation == g:
                    verdict = judge(results)
                    good = verdict['good']
                    previous_failures, failures = failures, 0 if verdict['good'] else failures+1
                    # Facts are cheap, offline, and interpretable on their own
                    # (interface exists / default route points at it). Recording
                    # them every round means status never shows an empty `facts`
                    # and never has to be guessed after the fact.
                    try:
                        facts = local_facts()
                    except Exception as e:                          # noqa: BLE001
                        facts = state.get('facts') or {}
                        event('facts_failed', detail=str(e))
                    state.update(health=results, health_time=time.time(), failures=failures,
                                 facts=facts, facts_time=time.time(), facts_source='health_round',
                                 verdict=verdict, diagnosis=verdict['diagnosis'],
                                 action=ACTION.get(verdict['diagnosis'], 'none'),
                                 local_fault=(verdict['diagnosis'].startswith('local_')
                                              or verdict['diagnosis'] == 'proxy_stack_down'))
                    if not good:
                        event('health_failed', failures=failures,
                              diagnosis=verdict['diagnosis'], health=results)
                    elif previous_failures:
                        event('health_restored', diagnosis=verdict['diagnosis'], health=results)
                    if verdict['dns_suspect']:
                        event('dns_suspect', note='pinned probes pass, system-DNS probe fails')
                    if auto and good:
                        # Only resume a previously user-confirmed persistent intent.
                        auto = False; deadline = None
                        state.update(phase='on', reason='auto_recovered')
                    next_probe = time.monotonic()+12
                    publish()
            if child is None and recovery_claim(time.time(), seen):
                try: start(automatic=True)
                except Exception as e:
                    state.update(phase='cleanup_required', reason='auto_start_failed', error=str(e))
                    event('auto_start_failed', detail=str(e))
                publish()
            # Expose latched exhaustion even when there was no new start.
            if state.get('recovery') != read(DATA/'recovery.json'): publish()
            time.sleep(.5)
    finally:
        try:
            stop('supervisor_stopped')
        finally:
            pool.shutdown(wait=True)
            lock.close()


def cli(action):
    if action == 'status':
        state = read(STATUS)
        rc, output = run(['/bin/launchctl', 'print', 'system/com.sean.managed-tun'], 3)
        state['service_registered'] = rc == 0
        state['supervisor_running'] = rc == 0 and any(
            line.strip() == 'state = running' for line in output.splitlines())
        state['observed_at'] = time.time()
        state['supervisor_code_version'] = '2026-11-26.2'
        # Facts must always be concrete: if the stored copy is missing (fresh
        # install, stop() manual branch), measure them now. Reads only.
        if not state.get('facts'):
            try:
                state['facts'] = local_facts()
                state['facts_source'] = 'status_live'
            except Exception:                                      # noqa: BLE001
                state['facts_source'] = 'unavailable'
        state['recovery'] = read(DATA / 'recovery.json')
        try:
            lines = (DATA / 'events.jsonl').read_text().splitlines()[-15:]
            state['recent_events'] = [json.loads(line) for line in lines]
        except (OSError, ValueError): state['recent_events'] = []
        print(json.dumps(state, ensure_ascii=False, indent=2)); return 0
    lock = open(DATA / 'cli.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if action == 'import-native':
        safe_import(); print(json.dumps(read(DATA / 'import.json'), indent=2)); return 0
    request = {'id': uuid.uuid4().hex, 'action': action, 'time': time.time()}
    with (DATA / 'policy.lock').open('a') as policy_lock:
        fcntl.flock(policy_lock, fcntl.LOCK_EX)
        if action in ('off', 'emergency-off'):
            p = read(DATA / 'recovery.json')
            p.update(desired_on=False, latched_reason='manual_' + action)
            atomic(DATA / 'recovery.json', p)
        atomic(INTENT, request)
    end = time.monotonic() + 20
    while time.monotonic() < end:
        state = read(STATUS)
        if state.get('ack') == request['id'] and state.get('phase') != 'stopping':
            print(json.dumps(state, ensure_ascii=False, indent=2))
            expected = {'on': ('on', 'trial'), 'off': ('off',), 'emergency-off': ('off',), 'confirm': ('on',)}[action]
            return 0 if state.get('phase') in expected else 2
        time.sleep(0.2)
    if action in ('off', 'emergency-off'):
        stop_orphans()
        residue = interface_exists()
        print(json.dumps({'phase': 'cleanup_required' if residue else 'off',
                          'reason': 'independent_emergency_stop_supervisor_unresponsive',
                          'intent': 'off', 'interface_remaining': residue}))
        return 2 if residue else 0
    raise RuntimeError('supervisor did not acknowledge command within 20 seconds')


if __name__ == '__main__':
    os.umask(0o077)
    if os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] not in (*VERBS, 'serve'):
        sys.exit('Use the installed tunctl command; root and one fixed verb required')
    try:
        if sys.argv[1] == 'serve':
            serve()
        else:
            sys.exit(cli(sys.argv[1]))
    except Exception as e:
        print(type(e).__name__ + ': ' + str(e), file=sys.stderr)
        sys.exit(2)
