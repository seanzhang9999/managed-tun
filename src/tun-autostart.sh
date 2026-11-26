#!/bin/zsh
# TunAutostart v2026-11-26.1 — v2rayN + ManagedTUN 双重自动启动 + 五节点分诊看门狗
#
#   --daemon    常驻看门狗（LaunchAgent 用）：每 60s 探测一次，TUN 异常时先分诊再动手
#   --login     登录/手动跑一次：无条件尝试拉起 v2rayN + TUN（覆盖 manual_off，限近 10 分钟开机）
#   --triage    手动触发一次五节点分诊
#   --status    打印状态与最近日志
#   --enable / --disable   启用/禁用（DISABLED 标记）
#
# 分诊设计（2026-11-06 需求）：
#   TUN 健康失败时，绝不因「单一节点故障」就判定失败 —— 必须轮测全部 5 个自建 profile，
#   换到第一个健康节点并转正；只有 5 个全失败才判定「可能是主机被封 / 整体网络问题」并告警。
#   manual_off（你手动关的）看门狗不接管，除非是开机后 10 分钟内的首次探测（此时视为上次的残留状态）。

set -u

TUNCTL="${TUNCTL_BIN:-$HOME/.local/bin/tunctl}"
PY="/usr/bin/python3"
GUI="$HOME/Library/Application Support/v2rayN/guiConfigs/guiNConfig.json"
PROXY_URL="http://127.0.0.1:1081"
VERIFY_URL="${VERIFY_URL:-https://www.google.com/generate_204}"
LOG="$HOME/Library/Logs/tun-autostart.log"
STATEDIR="$HOME/.local/state/tun-autostart"
LOCKDIR="$STATEDIR/lock"
DISABLE_FLAG="$STATEDIR/DISABLED"
LAST_TRIAGE="$STATEDIR/last_triage"
MAXLOG=1048576
TRIAGE_COOLDOWN=600      # 两次分诊最小间隔（秒）
LOOP_INTERVAL=60
TUN_ACTION=""            # 本轮 supervisor 结论（daemon 每轮刷新）
TUN_ALLOW_PROFILE_SWITCH=0   # 唯一允许 pkill/重启 v2rayN 的开关，只有「换节点」分支会置 1

# 按优先级排列的 profile。indexId 请在 v2rayN 的 guiNConfig.json 里自取（IndexId 字段），
# alias 只用于日志与通知，不参与切换逻辑。
PROFILES=(
  "<indexId-1>|<alias-1>"
  "<indexId-2>|<alias-2>"
  "<indexId-3>|<alias-3>"
  "<indexId-4>|<alias-4>"
  "<indexId-5>|<alias-5>"
)

mkdir -p "$STATEDIR" "$HOME/Library/Logs" 2>/dev/null

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$LOG" 2>/dev/null }

notify() {
  # best-effort 通知，失败不影响主流程
  /usr/bin/osascript -e "display notification \"${1}\" with title \"TUN 看门狗\"" >/dev/null 2>&1 &
}

rotate_log() {
  [ -f "$LOG" ] || return 0
  sz=$(stat -f%z "$LOG" 2>/dev/null || echo 0)
  [ "$sz" -gt "$MAXLOG" ] && mv -f "$LOG" "$LOG.1" 2>/dev/null
  return 0
}

boot_recent() {
  # 开机是否在 10 分钟内（用于 login 时覆盖历史 manual_off）
  bt=$(sysctl -n kern.boottime 2>/dev/null | /usr/bin/sed -E 's/.*sec = ([0-9]+).*/\1/')
  [ -n "$bt" ] || return 1
  now=$(date +%s)
  [ $(( now - bt )) -lt 600 ]
}

# ---------- 子命令（锁之前处理） ----------
case "${1:-}" in
  --enable)  rm -f "$DISABLE_FLAG"; log "自动启动已启用"; echo "自动启动: 已启用"; exit 0 ;;
  --disable) : >"$DISABLE_FLAG";   log "自动启动已禁用"; echo "自动启动: 已禁用"; exit 0 ;;
  --status)
    if [ -f "$DISABLE_FLAG" ]; then echo "自动启动: 已禁用 (DISABLED 标记)"; else echo "自动启动: 已启用"; fi
    launchctl list 2>/dev/null | grep -E "com.sean.(v2rayn|tun-autostart)" || echo "(LaunchAgent 未加载)"
    echo "--- 最近日志 ---"
    tail -n 20 "$LOG" 2>/dev/null || echo "(暂无日志)"
    exit 0 ;;
esac

MODE="${1:---daemon}"

# ---------- 并发锁（陈旧 >900s 自动清理；daemon 也遵守，防止 kill 后锁死） ----------
if ! mkdir "$LOCKDIR" 2>/dev/null; then
  old=$(cat "$LOCKDIR/ts" 2>/dev/null || echo 0)
  oldpid=$(cat "$LOCKDIR/pid" 2>/dev/null || echo 0)
  now=$(date +%s)
  # 持锁进程已死（例如被 launchctl kickstart -k 用 SIGKILL 打断，trap 没机会跑）→ 立即清锁
  if [ "${oldpid:-0}" != "0" ] && ! kill -0 "$oldpid" 2>/dev/null; then
    rm -rf "$LOCKDIR" 2>/dev/null
    mkdir "$LOCKDIR" 2>/dev/null || exit 0
  elif [ $(( now - old )) -gt 900 ]; then
    rm -rf "$LOCKDIR" 2>/dev/null
    mkdir "$LOCKDIR" 2>/dev/null || exit 0
  else
    # 锁新且持锁进程仍在 → daemon 已在跑 → 新 daemon 静默退出
    exit 0
  fi
fi
echo $$ >"$LOCKDIR/pid"; date +%s >"$LOCKDIR/ts"
trap 'rm -rf "$LOCKDIR" 2>/dev/null' EXIT INT TERM

rotate_log
log "=== 开始 mode=$MODE pid=$$ ==="

[ -f "$DISABLE_FLAG" ] && { log "已禁用（DISABLED），跳过"; exit 0; }

# ---------- 工具 ----------
# 真实出口探测：不经 supervisor、不经系统代理，直接打真实目标，用于「验收」与「诊断分类」。
# 出口选择：探测经 SOCKS 1081（当前 v2rayN 节点）是否真的能到外网。
verify_egress() {
  # $1 = 期望返回的 http 码前缀（如 204 / 401 / 2xx），省略则只要返回非 000 即算通
  local url="${VERIFY_URL:-https://www.google.com/generate_204}" want="${1:-}"
  local code
  code=$(/usr/bin/curl -x "${PROXY_URL:-http://127.0.0.1:1081}" -sS -o /dev/null \
         --connect-timeout 5 --max-time 12 -w '%{http_code}' "$url" 2>/dev/null)
  [ -n "$code" ] && [ "$code" != "000" ] || return 1
  [ -z "$want" ] && return 0
  case "$code" in
    ${want}*) return 0 ;;
    *) return 1 ;;
  esac
}

# supervisor 状态 → 看门狗判定输入
#   输出 6 段：phase|healthy|latched|desired|local_fault|action
#   action 是 supervisor 依据证据算出的「结论」，不再由 error 字段反推：
#     restart_tun / restart_proxy / disable_native_tun / switch_node / none
tun_probe() {
  /bin/sh -c "/usr/bin/sudo -n /Library/PrivilegedHelperTools/com.sean.managed-tun/tunctl status" 2>/dev/null | "$PY" -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    print("NA|NA|NA|NA|NA|NA"); raise SystemExit
h = d.get("health") or {}
v = d.get("verdict") or {}
# 有 verdict 用配额结论（2/3 抗污染探针 + SOCKS 存活）；否则回退到老的四项全绿
ok = bool(v.get("good")) if v else (bool(h) and all(bool((h.get(k) or {}).get("ok")) for k in ("socks","tun_google","tun_openai","direct_cn")))
r = d.get("recovery") or {}
lf = d.get("local_fault")
if lf is None:
    f = d.get("facts") or {}
    lf = (f.get("interface_up") is False) or (f.get("route_via_tun") is False)
action = str(d.get("action") or "")
if not action and not ok: action = "restart_tun" if lf else ""
print("|".join([str(d.get("phase")), "1" if ok else "0", str(r.get("latched_reason") or ""), "1" if r.get("desired_on") else "0", "1" if lf else "0", action or "-"]))
' 2>/dev/null || echo "NA|NA|NA|NA|NA|NA"
}

current_profile() {
  "$PY" -c "import json;print(json.load(open('$GUI')).get('IndexId',''))" 2>/dev/null
}

set_profile() {
  # 控制面收敛：本机只有这一处会 pkill / 重启 v2rayN。
  # 必须有分诊换节点分支显式置位 TUN_ALLOW_PROFILE_SWITCH=1 才允许执行，
  # 本地 TUN 故障路径（triage --no-switch）永远到不了这里。
  if [ "${TUN_ALLOW_PROFILE_SWITCH:-0}" != "1" ]; then
    log "拒绝重启 v2rayN：未获换节点授权（结论=${TUN_ACTION:-unknown}）"
    return 1
  fi
  # $1=indexId。先退出 v2rayN（让它把内存配置回写完），再改 IndexId，再拉起。
  local want="$1"
  /usr/bin/pkill -TERM -x v2rayN 2>/dev/null
  i=0
  while [ $i -lt 20 ]; do
    /usr/bin/pgrep -x v2rayN >/dev/null 2>&1 || break
    sleep 1; i=$(( i + 1 ))
  done
  /usr/bin/pgrep -x v2rayN >/dev/null 2>&1 && /usr/bin/pkill -9 -x v2rayN 2>/dev/null
  # 清掉 v2rayN 自家的核心进程（注意：绝不碰 /Library/PrivilegedHelperTools 下的 managed-tun sing-box）
  /usr/bin/pkill -f "Application Support/v2rayN/bin/" 2>/dev/null
  sleep 2
  "$PY" -c "
import json
p='$GUI'
d=json.load(open(p))
d['IndexId']='$want'
json.dump(d, open(p,'w'), ensure_ascii=False, indent=2)
print('IndexId ->', d['IndexId'])
" >>"$LOG" 2>&1 || { log "写入 IndexId 失败"; return 1; }
  /usr/bin/open -n -a v2rayN >/dev/null 2>&1 || { log "open -n -a v2rayN 失败"; return 1; }
  i=0
  while [ $i -lt 45 ]; do
    port_listening 1081 && { log "已切换到 $want，SOCKS 1081 已监听"; return 0; }
    sleep 2; i=$(( i + 1 ))
  done
  log "切换到 $want 后 SOCKS 1081 未监听"
  return 1
}

port_listening() {
  /usr/bin/nc -z 127.0.0.1 "${1:-1081}" >/dev/null 2>&1 && return 0
  /usr/sbin/lsof -nP -iTCP:"${1:-1081}" -sTCP:LISTEN >/dev/null 2>&1 && return 0
  return 1
}

net_ready() {
  /sbin/route -n get default >/dev/null 2>&1 || return 1
  code=$(/usr/bin/curl -4 -s --noproxy '*' -m 5 -o /dev/null -w '%{http_code}' https://www.baidu.com 2>/dev/null)
  [ -n "$code" ] && [ "$code" -ge 200 ] && [ "$code" -lt 600 ] 2>/dev/null
}

ensure_v2rayn() {
  /usr/bin/pgrep -x v2rayN >/dev/null 2>&1 && return 0
  log "v2rayN 未运行 → open -n -a v2rayN"
  /usr/bin/open -n -a v2rayN >/dev/null 2>&1 || log "open -n -a v2rayN 返回失败"
  return 1
}

# 一次「on → 健康全绿 → confirm」尝试。成功返回 0。
try_tun_cycle() {
  local tag="$1"
  local probe phase hok
  # 确保 TUN 处于 off（trial 未结束就重复 on 会无效）
  probe=$(tun_probe); phase=${probe%%|*}
  if [ "$phase" != "off" ] && [ "$phase" != "NA" ]; then
    /bin/sh -c "/usr/bin/sudo -n /Library/PrivilegedHelperTools/com.sean.managed-tun/tunctl off" >>"$LOG" 2>&1
    sleep 3
  fi
  /bin/sh -c "/usr/bin/sudo -n /Library/PrivilegedHelperTools/com.sean.managed-tun/tunctl on" >>"$LOG" 2>&1 \
    || { log "[$tag] tunctl on 返回非 0"; return 1; }
  sleep 3
  i=0
  while [ $i -lt 10 ]; do
    probe=$(tun_probe); phase=${probe%%|*}; rest=${probe#*|}; hok=${rest%%|*}
    if [ "$phase" = "on" ]; then log "[$tag] ✅ TUN 已转正（phase=on）"; return 0; fi
    if [ "$phase" = "trial" ] && [ "$hok" = "1" ]; then
      # 闸门2：健康四项全绿之外，再做一次真实出口验收，通过才 confirm，堵住「半吊子恢复」
      if verify_egress "2"; then
        /bin/sh -c "/usr/bin/sudo -n /Library/PrivilegedHelperTools/com.sean.managed-tun/tunctl confirm" >>"$LOG" 2>&1
        sleep 3
        probe=$(tun_probe); [ "${probe%%|*}" = "on" ] && { log "[$tag] ✅ 健康四项全绿 + 出口验收通过，已 confirm 转正"; return 0; }
      else
        log "[$tag] trial 健康显示全绿，但出口验收未通过 → 不 confirm（避免半吊子恢复）"
      fi
    fi
    if [ "$phase" = "off" ]; then log "[$tag] trial 期间 phase 回到 off"; return 1; fi
    i=$(( i + 1 )); sleep 12
  done
  log "[$tag] 健康未在约 120s 内就绪"
  return 1
}

# trial 已健康时只做「出口验收 + confirm」，绝不重建 TUN
confirm_trial() {
  if verify_egress "2"; then
    /bin/sh -c "/usr/bin/sudo -n /Library/PrivilegedHelperTools/com.sean.managed-tun/tunctl confirm" >>"$LOG" 2>&1
    sleep 3
    local p; p=$(tun_probe)
    [ "${p%%|*}" = "on" ] && { log "✅ trial 经出口验收已 confirm 转正（未重建 TUN）"; return 0; }
  else
    log "trial 健康，但出口验收未通过 → 不 confirm（避免半吊子恢复）"
    return 1
  fi
  log "confirm 未生效，等下一轮"
  return 1
}

# ---------- 五节点分诊：逐个换节点试，直到有一个能转正 ----------
# 参数：--no-switch 表示「本地 TUN 故障」场景，只在当前节点上恢复 TUN，绝不换节点、绝不 pkill v2rayN。
triage() {
  local no_switch=0
  [ "${1:-}" = "--no-switch" ] && no_switch=1
  now=$(date +%s)
  last=$(cat "$LAST_TRIAGE" 2>/dev/null || echo 0)
  if [ $(( now - last )) -lt $TRIAGE_COOLDOWN ]; then
    log "分诊冷却中（上次 $(( now - last ))s 前），跳过换节点"
    return 1
  fi
  # 闸门：换节点必须由 supervisor 的结论 switch_node 授权。
  # 结论缺失（老版本/手工 --triage）时才退回原有行为，并留痕。
  if [ "$no_switch" = "0" ] && [ -n "${TUN_ACTION:-}" ] && [ "$TUN_ACTION" != "switch_node" ]; then
    log "拒绝换节点：本轮结论=${TUN_ACTION} 未指向节点故障（控制面收敛）"
    return 1
  fi
  date +%s >"$LAST_TRIAGE"
  cur=$(current_profile)
  if [ "$no_switch" = "1" ]; then
    log "🔧 本地 TUN 故障（不换节点）：仅尝试恢复 TUN，保留当前 profile=$cur"
    if try_tun_cycle "当前节点"; then
      log "✅ 当前节点 TUN 已恢复（未切换节点）"
      notify "TUN 已恢复（未切换节点）"
      return 0
    fi
    log "❗本地 TUN 故障未能自行恢复（未换节点），等下一轮"
    notify "TUN 未能恢复（已保留当前节点，未盲目切换）"
    return 1
  fi
  log "🔍 开始五节点分诊（当前 profile=$cur）"
  # 先试当前节点（若在名单里），再按优先级试其余
  order=()
  for p in "${PROFILES[@]}"; do
    [ "${p%%|*}" = "$cur" ] && order=("$p" "${order[@]}") || order+=("$p")
  done
  ok=""
  TUN_ALLOW_PROFILE_SWITCH=1
  for p in "${order[@]}"; do
    pid="${p%%|*}"; alias="${p#*|}"
    log "尝试 profile $alias ($pid)"
    if [ "$pid" != "$cur" ]; then
      set_profile "$pid" || { log "切换到 $alias 失败，试下一个"; continue; }
    fi
    if try_tun_cycle "$alias"; then
      ok="$alias"
      break
    fi
  done
  TUN_ALLOW_PROFILE_SWITCH=0
  if [ -n "$ok" ]; then
    log "✅ 分诊成功：$alias 可用，TUN 已转正"
    notify "已自动切换到 $alias，TUN 已恢复"
    return 0
  fi
  log "❗五个节点全部失败（含主机两个 oracle / oracle2 各端口）→ 疑似主机被封或整体网络问题，不再盲目切换"
  notify "5 个节点全部不可用：疑似主机被封或网络问题，请人工排查"
  return 1
}

# ---------- 公共前置：等网络 + v2rayN + SOCKS ----------
wait_stack_ready() {
  i=0
  while [ $i -lt 30 ]; do
    net_ready && break
    i=$(( i + 1 )); sleep 2
  done
  if ! net_ready; then log "物理网络未就绪（60s），本轮放弃"; return 1; fi
  ensure_v2rayn >/dev/null 2>&1
  i=0
  while [ $i -lt 60 ]; do
    port_listening 1081 && { log "SOCKS 127.0.0.1:1081 已监听"; return 0; }
    ensure_v2rayn >/dev/null 2>&1
    i=$(( i + 1 )); sleep 2
  done
  log "SOCKS 1081 始终未监听（120s 超时），本轮放弃"
  return 1
}

# ---------- daemon 主循环 ----------
if [ "$MODE" = "--daemon" ]; then
  first=1
  while true; do
    probe=$(tun_probe)
    IFS='|' read -r phase hok latched desired local_fault action <<<"$probe"
    TUN_ACTION="${action:-}"          # 本轮结论，供 set_profile 授权判据使用
    [ -n "${phase:-}" ] || phase="NA"
    ts=$(date +%s); echo "$ts" >"$LOCKDIR/ts" 2>/dev/null

    if [ "$phase" = "on" ]; then sleep "$LOOP_INTERVAL"; continue; fi
    if [ "$phase" = "NA" ]; then
      log "tunctl 不可达（sudo 白名单异常？），60s 后重试"; sleep "$LOOP_INTERVAL"; continue
    fi

    # off / trial：判断要不要接管
    if [ "$phase" = "off" ]; then
      case "$latched" in
        manual_off)
          if [ "$first" = "1" ] && boot_recent; then
            log "开机 10 分钟内的 manual_off（视为上次会话残留）→ 接管"
          else
            sleep "$LOOP_INTERVAL"; continue
          fi ;;
        emergency_off|native_tun_conflict)
          sleep "$LOOP_INTERVAL"; continue ;;
      esac
    fi

    if ! wait_stack_ready; then first=0; sleep "$LOOP_INTERVAL"; continue; fi

    # ---- 闸门1：按「结论」动作，而不是按状态值猜 ----
    # supervisor 每一轮都用同一套证据（接口事实 / 抗污染探针 / SOCKS 存活）算出一个
    # 结论，写进 status.action。看门狗只执行结论；证据冲突时以真实出口实测为准。
    if ! net_ready; then
      log "物理网络未就绪，本轮不动作"; first=0; sleep "$LOOP_INTERVAL"; continue
    fi
    case "${action:-}" in
      restart_tun)
        log "结论=本地 TUN 故障(restart_tun) → 只恢复 TUN，不换节点"
        triage --no-switch || log "本地 TUN 恢复未成功，等下一轮" ;;
      restart_proxy)
        log "结论=代理栈不可用(restart_proxy) → 先确保 v2rayN，再只恢复 TUN"
        ensure_v2rayn >/dev/null 2>&1
        triage --no-switch || log "代理栈恢复未成功，等下一轮" ;;
      disable_native_tun)
        log "结论=v2rayN 原生 TUN 冲突(disable_native_tun) → 必须人工关闭，不自动动网络"
        notify "检测到 v2rayN 原生 TUN 开启，请手动关闭后再让 ManagedTUN 接管"
        sleep "$LOOP_INTERVAL"; continue ;;
      switch_node)
        if verify_egress; then
          log "supervisor 判节点故障，但经 SOCKS 实测仍通 → 证据冲突，先只恢复 TUN"
          triage --no-switch || log "本地 TUN 恢复未成功，等下一轮"
        else
          log "结论=节点不可用(switch_node) 且出口实测不通 → 进入五节点分诊"
          triage || log "分诊未能恢复，等下一轮（冷却保护）"
        fi ;;
      none)
        if [ "$hok" = "1" ] && [ "$phase" = "trial" ]; then
          log "结论=健康(待转正) → 只验收后 confirm，不重建 TUN"
          confirm_trial || log "confirm 未成功，等下一轮"
        else
          log "结论=健康(none) → 无需动作"
        fi ;;
      *)
        # 无结论（老版本 supervisor / status 缺字段）：退回出口实测分类
        if verify_egress; then
          log "无结论，但出口实测「通」→ 只恢复 TUN，不换节点"
          triage --no-switch || log "本地 TUN 恢复未成功，等下一轮"
        else
          log "无结论且出口实测「不通」→ 进入五节点分诊"
          triage || log "分诊未能恢复，等下一轮（冷却保护）"
        fi ;;
    esac
    first=0
    sleep "$LOOP_INTERVAL"
  done
fi

# ---------- 一次性模式 ----------
case "$MODE" in
  --triage)
    if ! wait_stack_ready; then exit 1; fi
    triage; exit $? ;;
  --login|--watchdog)
    probe=$(tun_probe)
    if [ "${probe%%|*}" = "on" ]; then
      log "TUN 已 on（confirmed），无需操作"; exit 0
    fi
    if ! wait_stack_ready; then exit 1; fi
    # 一次性模式：先按现状试一次，失败再分诊
    if try_tun_cycle "当前节点"; then
      log "✅ 当前节点直接恢复，无需分诊"; exit 0
    fi
    triage; exit $? ;;
  *)
    echo "用法: $0 --daemon|--login|--triage|--status|--enable|--disable"; exit 2 ;;
esac
