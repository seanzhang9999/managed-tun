# Mac 独立 TUN 与 v2rayN 维护手册（判据版）

版本：2026-11-26.2（对应 `managed_tun.py` 2026-11-26.2 / `tun-autostart.sh` 2026-11-26.1）。
适用机器：Sean 的 iMac，用户 `sean`，macOS。
本文件是本机操作手册，也是排障时的唯一判据来源。旧版（2026-09-19）的"四项全绿 + error 字段"判据已作废，差异见第十一节。

**执行纪律**：执行任何网络变更前必须有用户指令；只要求查询时不重启、不切换节点、不改配置。不要因为读到本手册就自行执行恢复。

---

## 零、三条铁律

1. **只信新鲜证据**：`phase=on` 不代表现在能用；`health` 可能是几小时前的快照。判断联网是否正常，看 `health_time` 与 `observed_at` 的差值（健康周期 12 秒，超过 35 秒即视为过期）。
2. **不靠状态字符串猜故障**：`error` 字段只在启动失败/清理失败时写入，健康失败时永远是空的。用 `verdict` / `diagnosis` / `action` / `facts` 判断，不再用 `error` 反推。
3. **宁可明确断网，不可半吊子恢复**：出口没验收通过就不 confirm；本地故障绝不换节点；换节点必须由结论 `switch_node` 授权。

---

## 一、结构：四层，权力分开

```
应用 → 独立 sing-box TUN（utun88） → 本地 SOCKS 127.0.0.1:1081 → v2rayN/Xray → 代理服务器 → 目标
```

| 层 | 组件 | 职责 | 权限 |
|---|---|---|---|
| 节点内核 | v2rayN + Xray | 订阅、节点、协议（hy2 / xhttp / grpc） | 用户态 |
| 缝隙 | SOCKS `127.0.0.1:1081` | Xray 暴露出口，TUN 的唯一上游 | 用户态 |
| TUN 内核 | root `sing-box`，接口 `utun88`，地址 `172.18.0.1/30`，MTU 9000 | 只做系统流量接管，**不持有节点** | root |
| 判据层 | `com.sean.managed-tun`（supervisor）+ `tunctl`（客户端）+ `tun-autostart.sh`（看门狗） | 体检、防泄漏、自愈、分诊、告警 | root / 用户 |

v2rayN GUI 里的**原生 TUN 必须保持关闭**。判别方法只有一个：`ifconfig utun88` 是否存在。原生 TUN 与独立 TUN 用同样的 `172.18.0.1/30` 和 MTU 9000，**看地址和 MTU 分不出来**。

---

## 二、接手：先跑的只读命令

```sh
~/.local/bin/tunctl status
~/.local/bin/tun-recover profiles
```

`tunctl status` 走 sudoers 白名单，不需要输入密码。不要打印节点数据库、密码、订阅链接或完整代理配置。

### 状态字段

| 字段 | 含义 |
|---|---|
| `phase` | `on` 正常 / `trial` 试运行待验收 / `recovering` 自愈中 / `off` 已关闭 / `cleanup_required` 清理未确认 |
| `reason` | 进入当前 phase 的直接原因（见第八节） |
| `health` / `health_time` | 最近一轮七项探针结果与时间戳（12 秒一轮） |
| `verdict` | 结构化结论：`good` / `tun_ok` / `socks_ok` / `socks_listening` / `direct_ok` / `robust_passed` / `robust_required` / `robust_total` / `dns_suspect` / `dns_probe_ok` |
| `diagnosis` | 命名结论（见第三节） |
| `action` | 结论对应的动作：`restart_tun` / `restart_proxy` / `disable_native_tun` / `switch_node` / `none` |
| `local_fault` | 结论是否指向本机（`local_*` 与 `proxy_stack_down`） |
| `facts` | 纯本地事实：`interface_up` / `route_via_tun` / `interface_address`，每轮健康检查顺手采集 |
| `facts_source` | `health_round` 表示来自最近一轮健康检查；`status_live` 表示查询时现场补采 |
| `recovery.desired_on` | 是否有"保持开启"的持久意图 |
| `recovery.latched_reason` | 停止自动恢复的原因（如 `auto_recovery_exhausted`） |
| `recent_events` | 最近 15 条事件（完整见 `events.jsonl`） |
| `supervisor_running` | 监督进程在跑，**不单独证明 TUN 可用** |

最小体检命令：

```sh
tunctl status | /usr/bin/python3 -c 'import sys,json;d=json.load(sys.stdin);print("phase=",d.get("phase"),"| diagnosis=",d.get("diagnosis"),"| action=",d.get("action"));print(json.dumps(d.get("verdict"),ensure_ascii=False));print(json.dumps(d.get("facts"),ensure_ascii=False))'
```

---

## 三、判据：事实 → 证据 → 结论 → 动作

### 1. 事实（不联网、不受污染）

| 事实 | 采集方式 | 失败含义 |
|---|---|---|
| `interface_up` | `ifconfig utun88` 是否存在 | 接口没了 → 本地故障 |
| `route_via_tun` | `route -n get 1.1.1.1` 的 interface 是否为 `utun88` | 路由没接管 → 本地故障 |
| `socks_listening` | TCP 连 `127.0.0.1:1081` | 端口拒 → v2rayN/Xray 没了 |

### 2. 证据（七项探针）

| 探针 | 目标 | 期望 | 走 DNS？ | 是否参与判定 |
|---|---|---|---|---|
| `tun_cf` | `https://1.1.1.1/cdn-cgi/trace` | 200 | **否**（纯 IP） | 计入 2/3 配额 |
| `tun_openai` | `api.openai.com/v1/models`，固定 IP `172.66.0.243` | 401 | 否（`--resolve`） | 计入 2/3 配额 |
| `tun_google` | `www.google.com/generate_204`，固定 IP `142.251.153.119` | 204 | 否（`--resolve`） | 计入 2/3 配额 |
| `tun_openai_dns` | 同 openai，**用系统 DNS** | 401 | 是 | **仅诊断，从不否决** |
| `socks` | 经 `socks5h://127.0.0.1:1081` 访问 Google 204 | 204 | 经代理解析 | 必须通过 |
| `socks_port` | 本地端口探测 | 连上 | 否 | 必须通过 |
| `direct_cn` | `https://www.baidu.com/` | 200 | 是 | **只记录，不否决** |

三条 TUN 探针中**任意两条通过**即认为数据面可用（`robust_required=2 / total=3`）。单项失败不再拆 TUN——这是 2026-11-26 修掉的核心缺陷。

### 3. 结论 → 动作

| diagnosis | 含义 | action | 谁执行 |
|---|---|---|---|
| `healthy` | 数据面 + SOCKS 均通 | `none` | 无动作；`trial` 期只做验收后 confirm |
| `local_interface_absent` | utun88 不存在 | `restart_tun` | 看门狗，只重启 TUN |
| `local_route_missing` | 接口在，默认路由没走它 | `restart_tun` | 同上 |
| `local_tun_path_broken` | SOCKS 通但 TUN 数据面不通 | `restart_tun` | 同上，**不换节点** |
| `local_core_exit` | sing-box 核心退出 | `restart_tun` | supervisor 自愈 |
| `local_native_conflict` | v2rayN 原生 TUN 被打开 | `disable_native_tun` | **只能人工关**，看门狗只告警 |
| `proxy_stack_down` | 1081 端口拒（v2rayN/Xray 没了） | `restart_proxy` | 看门狗拉起 v2rayN 后重启 TUN |
| `remote_egress_degraded` | TUN 通但 SOCKS 出口不通 | `switch_node` | 需 `verify_egress` 复核后才允许 |
| `remote_node_unreachable` | 数据面与 SOCKS 全不通、端口仍开 | `switch_node` | 同上 |
| `manual` | 人工关闭/启动清理 | `none` | 无动作 |

动作只有**五种**，每种一个执行者。判据层只输出结论，不直接动网络。

---

## 四、DNS：最容易被误判的地方

本机历史上最隐蔽的一次故障：**Tailscale MagicDNS** 接管系统 DNS（`100.100.100.100`），把 `api.openai.com` 解析到 `31.13.75.5`、`chatgpt.com` 解析到 `159.65.107.38`。TUN 本身没问题，SOCKS 实测 401/204 全通，但旧版健康检查的 `tun_openai` 用系统 DNS → `curl rc=28` → **三轮后整条 TUN 被拆**。

### 现在怎么防

1. 三条 TUN 探针**两条不用本机 DNS**（一条纯 IP、两条 `--resolve` 固定 IP）。
2. `tun_openai_dns` 单独留着，专门量 DNS，结果只写进 `verdict.dns_probe_ok`；DNS 挂了只产生事件 `dns_suspect`，**永不否决健康**。
3. `direct_cn`（百度）只记录，不参与判定——国内分流抖一下不该拉倒整条隧道。

### 自查命令

```sh
# 1) 谁在当 nameserver（出现 100.100.100.100 就是 Tailscale 在接管）
scutil --dns | grep -E "nameserver" | head

# 2) 系统 DNS vs 公共 DNS 是否一致
dig +short api.openai.com
dig +short @223.6.6.6 api.openai.com

# 3) 关掉 Tailscale 的 DNS 接管（不需要重连、不影响已有 tailnet）
tailscale set --accept-dns=false
```

固定 IP 失效时（Cloudflare 换段），改 `managed_tun.py` 里的 `PIN_OPENAI` / `PIN_GOOGLE`，用 `dig +short` 从公共 DNS 取，**不要用被污染的系统 DNS 结果**。

---

## 五、自动自愈与看门狗

### 1. supervisor 自愈（root）

- 触发：核心退出、连续三轮健康失败、监督进程重启（且 `desired_on=true`）。
- 退避 30/60/120 秒；15 分钟内最多 3 次；`recovering` 最多等 90 秒。
- 恢复成功转 `on`，沿用此前用户确认，不需要反复 confirm。
- 耗尽后 `desired_on=false`、`latched_reason=auto_recovery_exhausted`，**不会自动解除**。
- 手动 off / emergency-off / 原生 TUN 冲突 / 试运行到期，都会取消开启意图。

恢复前必须核对进程归属（`ps` 库存）。2026-11-26 之前该步用 `timeout=3`，在本机 root 上下文里持续超时，46 天里失败 1287 次，导致"无法确认核心归属"→ 不自愈 → TUN 反复掉。现为 `timeout=15`。

### 2. 看门狗 `tun-autostart.sh`（用户态，LaunchAgent `com.sean.tun-autostart`）

每 60 秒一轮，按**结论**行动，不按状态值猜：

| 结论 | 看门狗动作 |
|---|---|
| `none` + `trial` | 出口验收通过才 confirm（不重建 TUN） |
| `none` + `on/off` | 记录，不动 |
| `restart_tun` | `triage --no-switch`：只恢复 TUN，保留当前节点 |
| `restart_proxy` | 先确保 v2rayN 进程在，再 `triage --no-switch` |
| `disable_native_tun` | 只发通知，**不自动动网络** |
| `switch_node` | 先用真实出口实测复核；复核通过 → 只恢复 TUN；复核不通 → 才进五节点分诊 |
| 无结论（老版本/手工） | 退回出口实测分类，行为同上 |

三道闸门：

1. **诊断优先**：`net_ready` 不通就本轮不动；能判定本地故障就绝不换节点。
2. **出口验收**：`verify_egress` 经 SOCKS 实测真实出口；探测说"节点坏"而出口实测通 → 判为证据冲突，只修 TUN。
3. **控制面收敛**：全机**只有 `set_profile` 一处**会 pkill / 重启 v2rayN，且必须由分诊换节点分支显式置位 `TUN_ALLOW_PROFILE_SWITCH=1`；`triage` 另有 `switch_node` 结论校验。本地故障路径（`--no-switch`）永远到不了 pkill。

其他约束：两次分诊最小间隔 `TRIAGE_COOLDOWN=600` 秒；`manual_off` 只在开机 10 分钟内被视为残留并接管；`emergency_off` / `native_tun_conflict` 不接管（每轮静默等待）。

---

## 六、部署与回滚

改 `managed_tun.py` 后，**必须用部署脚本**装，不要手工 `cp`：

```sh
sudo ~/.local/bin/deploy-managed-tun.sh
```

脚本流程（五步，任一失败自动停或回滚）：

1. 备份现网文件到 `managed_tun.py.bak-YYYYMMDD-HHMMSS`；
2. 拷贝到临时位并 `py_compile` 校验；
3. 替换为 `root:wheel 755` 并打印 sha256；
4. `launchctl kickstart -k system/com.sean.managed-tun`；
5. 等健康（最多 45 秒），打印 `phase / diagnosis / action / facts / verdict` 与逐项探针。

自愈兜底：重启后若 `pgrep` 找不到进程、或 `reason` 仍停在 `supervisor_stopped`（启动即崩），**自动回滚到备份并重新拉起**。脚本末尾直接打印回滚命令：

```sh
sudo cp -p "<备份>" "/Library/PrivilegedHelperTools/com.sean.managed-tun/managed_tun.py" \
  && sudo launchctl kickstart -k system/com.sean.managed-tun
```

正常预期：`off → recovering → on`，约 25–55 秒（自愈退避 + 清理），期间**不要去点 GUI 或切换节点**。

看门狗改完用：

```sh
launchctl kickstart -k "gui/$(id -u)/com.sean.tun-autostart"
```

`kickstart -k` 用 SIGKILL，`trap` 来不及清锁；脚本已改为按 `lock/pid` 判活，持锁进程已死会自动清锁，无需手工删锁目录。

---

## 七、人工操作（用户在自己终端执行）

WorkBuddy 的沙箱里 `tun-recover` 内部的 sudo 会被拦，job 会 failed（无副作用）；`launchctl bootstrap`、`tunctl` 也可能被会话级限制。**这类命令由用户在本机执行，助手只负责读状态和给结论。**

| 场景 | 命令 |
|---|---|
| 当前节点不变，按需恢复 | `tun-recover recover --background` |
| 当前节点不变，强制重启代理与 TUN | `tun-recover restart --background` |
| 指定节点（先预演） | `tun-recover restart --profile <别名> --dry-run` |
| 指定节点（执行） | `tun-recover restart --profile <别名> --background` |
| 查后台任务结果 | `tun-recover result --job <JOB_ID>` |
| 验收后转正 | `tunctl confirm` |
| 正常关闭 | `tunctl off` |
| 紧急关闭 | `tunctl emergency-off` |
| 手动开启（需 10 分钟内验收） | `tunctl on` |

节点别名：`oracle-hy2` / `oracle2-hy2` / `oracle-xhttp` / `oracle2-xhttp` / `oracle-grpc`。`profiles` 里 `available=true` 只说明数据库记录与审核值匹配，**不代表刚测过该节点可达**。

后台任务：`starting/running` 等；`trial_ready` 等 Remote 验收；`rolled_back_trial` 表示目标切换失败已回退；`failed` 读 `error` 与 TUN 实际状态，**不要盲目重试**。查询命令退出码为 0 不代表业务成功，必须读 `outcome`。

### 验收纪律

手动 `on` / `recover` / `restart` 以及切换失败回退后的试运行，都必须由用户从手机或 Windows 做一次真实 Remote 交互，再 `tunctl confirm`。**Google 204 / OpenAI 401 不能替代 Remote 验收。** 10 分钟未确认自动关闭并取消开启意图。

---

## 八、取证

```sh
# 最近 15 条事件（已在 status 里）
tunctl status | /usr/bin/python3 -c 'import sys,json;[print(json.dumps(e,ensure_ascii=False)) for e in json.load(sys.stdin).get("recent_events",[])]'

# 完整事件与 stderr（需用户本机执行）
sudo /usr/bin/tail -n 120 "/Library/Application Support/ManagedTUN/events.jsonl"
sudo /usr/bin/tail -n 120 "/Library/Application Support/ManagedTUN/supervisor.err.log"

# 看门狗日志
tail -n 40 ~/Library/Logs/tun-autostart.log
```

常用事件名：`health_failed` / `health_restored` / `dns_suspect` / `inventory_failed` / `runtime_inventory_warning` / `auto_start_failed` / `diagnosis_failed` / `facts_failed`。

`reason` 速查：`trial_expired`（试运行未确认，不是网络坏）、`three_failed_health_rounds`、`core_exited`、`native_tun_conflict`、`auto_recovery_exhausted`、`manual_off` / `manual_emergency-off`、`supervisor_start_cleanup` / `supervisor_stopped`。

恢复任务记录：`~/Library/Application Support/ManagedTUN/jobs/<job>/`。其中 `guiNConfig.before.json`、`guiNDB.before.db` 含凭据，**不要对外上传**。

---

## 九、故障决策树

看到现象后按顺序走，**每一步都是只读**：

1. `tunctl status` → 记 `phase` / `reason` / `diagnosis` / `action` / `facts` / `health_time`。
2. `ifconfig utun88` 存在？不存在 → 本地故障，与节点无关。
3. `route -n get 1.1.1.1` 是否 `interface: utun88`？不是 → 路由没接管，本地故障。
4. `nc -z 127.0.0.1 1081` 通？不通 → 代理栈没起（`proxy_stack_down`），先看 v2rayN 是否在跑。
5. `curl --noproxy '*' -4 --resolve api.openai.com:443:172.66.0.243 https://api.openai.com/v1/models` → 401 = 隧道能用。
6. `dig +short api.openai.com` 与 `dig +short @223.6.6.6 api.openai.com` 是否一致？不一致 → DNS 被接管，走第四节。
7. 只有上面全部排除、且 SOCKS 出口确实不通，才考虑节点问题（并且先看 `tun-autostart.log` 里是否已因冷却被挡）。

| 现象 | 最可能原因 | 处理 |
|---|---|---|
| 状态栏 TUN 断开、但浏览器能上国内站 | 本地 TUN 故障 | 等看门狗一轮，或 `tunctl on` 后验收 |
| 反复 off/on，日志有 `three_failed_health_rounds` | 探针被 DNS 污染 / 节点真死 | 先查 DNS，再 `verify_egress` 实测 |
| `dns_suspect` 出现但 phase=on | 系统 DNS 被 Tailscale 等接管 | `tailscale set --accept-dns=false` |
| `native_tun_conflict` | v2rayN 原生 TUN 被打开 | 人工在 GUI 关闭，看门狗不动网络 |
| `auto_recovery_exhausted` | 15 分钟内 3 次尝试用尽 | 人工排查后 `tunctl on` |
| 日志里 `inventory_failed` | `ps` 超时（应为 15s） | 检查是否被改回 3s |
| 分诊日志 `拒绝换节点` | 结论不是 `switch_node` | 正常防护，不是故障 |

---

## 十、历史事故存档

### 2026-09-19：进程归属检查失败 → 自愈不启动

监督服务多次停止，stderr 全是 `cannot determine core ownership`。旧程序把 `ps` 失败、超时、解析失败混成一句话，无法区分。随后手动 `on` 未确认，又因 `trial_expired` 关闭——两个独立原因，不能混成一次核心崩溃。修复：数字 UID 进程检查、有限重试、详细事件、持久意图与有限自愈。

### 2026-11-25 / 11-26：三起叠加故障

| # | 根因 | 证据 | 修复 |
|---|---|---|---|
| 1 | `inventory()` 的 `ps` 调用 `timeout=3`，在 root 上下文持续超时 | `events.jsonl` 1287 次 `inventory_failed`，跨 46 天（10-10 → 11-25），**全为 timeout，无 malformed** | `timeout=15`；健康轮次另采 facts |
| 2 | Tailscale MagicDNS 劫持系统 DNS，`tun_openai` 用系统 DNS 解析 → `curl rc=28` | `api.openai.com` → `31.13.75.5`（应为 `172.66.0.243`）；`223.6.6.6` 解析正确；SOCKS 实测 openai=401 | `tailscale set --accept-dns=false`；探针改固定 IP；DNS 只诊断不否决 |
| 3 | 健康检查单项否决（`all(4 项 ok)`） | 一条 openai 探针挂 → 整条 TUN 被拆 | 改 2/3 配额；`direct_cn` 不参与判定 |

另有两处代码缺陷（均已修）：`local_fault` 曾依赖 `error` 字符串，导致恒为 0、所有故障都被当成节点故障；`stop()` 的 manual 分支未给 `facts` 赋值，导致 `UnboundLocalError` 启动即崩（已抽出 `conclude()` 纯函数，8 个 reason 全分支测试）。

### 一并记录的操作失误

- 在 TUN 处于健康 trial 态时 `launchctl kickstart -k` 重启 supervisor，把原本健康的 TUN 拆掉（events 19:15:48 显示四项全绿时 phase→stopping）。**重启 supervisor 前先看 phase。**
- 误判 `tun-autostart.sh` 的五节点分诊是"v2rayN 频繁重启"的元凶而先禁用；实际是上面 #1 引发的自愈风暴。禁用期间 TUN 掉了两次没能自动恢复。

---

## 十一、变更记录

| 版本 | 日期 | 变更 |
|---|---|---|
| 2026-09-19 | 09-19 | 首版：结构、只读命令、自愈规则、人工操作、验收纪律、执行边界 |
| 2026-11-26.1 | 11-26 | 判据从"状态值"改为"事实→证据→结论→动作"；`ps` 超时 3s→15s；七项探针 + 2/3 配额；`judge()/local_facts()/diagnose()`；status 暴露 `verdict/diagnosis/action/local_fault` |
| 2026-11-26.2 | 11-26 | `facts` 每轮健康采集、status 缺失时现场补采；看门狗控制面收敛（`TUN_ALLOW_PROFILE_SWITCH` 唯一 pkill 入口、`switch_node` 授权校验）；本手册整篇按判据重写 |

**已作废的旧判据（不要再照着做）**：

- ❌ `good = all(四项 ok)`，单项失败即拆 TUN。
- ❌ 用 `error` 字段判断是否本地故障。
- ❌ 把 `phase=off` 前的旧 `health` 当成当前正常。
- ❌ 直接 `cp` 覆盖 `/Library/PrivilegedHelperTools/.../managed_tun.py` 而不走部署脚本。

---

## 十二、执行边界

日常正常就保持现状；先查询取证，再按用户指令恢复。优先使用固定命令，不自行修改 root 服务、sudoers、节点数据库、服务器或核心包装器。不恢复旧的无限自动重启逻辑，不把网络变更与其他任务并发执行。配置更新、升级核心或新增 profile，应单独备份和审核。

未完成全面故障注入验收的部分：真实"主机被封"场景、五个 profile 全失败后的恢复、极端断网时远程是否仍可达。因此不得宣称"任何情况下都能自愈"。

---

代码与文档目录：

```text
~/Documents/ChatGPT/v2ray疑难分析/
├── managed-tun/                 # supervisor 源码与测试
├── WorkBuddy-TUN维护教程-20260919.md   # 本文件（文件名沿用首版日期，内容随版本更新）
└── diagnostics/                 # 历次现场取证
```

安装备份：

```text
/Library/Application Support/ManagedTUN/repair-backup-20260919-123429-75388
/Library/PrivilegedHelperTools/com.sean.managed-tun/managed_tun.py.bak-*
```
