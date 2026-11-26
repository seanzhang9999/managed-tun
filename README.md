# managed-tun — macOS 独立 TUN 的「判据层」

给 v2rayN / Xray 加一个**与它解耦**的 root TUN 守护进程：TUN 只管接管流量，节点仍由 v2rayN 管。
它自己判断「现在到底坏了什么」，并在坏的时候只做与结论对应的那一个动作。

> 本项目是真实生产部署的源码快照，不是开箱即用的安装包。它假设你已经有一个在
> `127.0.0.1:1081` 暴露 SOCKS 的 v2rayN / Xray，以及一份可用的 sing-box 配置。

Windows 上同思路的对应项目：[V2RayN-TUN-Bridge](https://github.com/seanzhang9999/V2RayN-TUN-Bridge)。

---

## 为什么不是「一个客户端里塞进内核 + TUN」

Clash / Karing / Sparkle 这类一体化客户端确实更省事，但它们的判据是黑盒：
断了以后你只知道「它觉得该断」，不知道它凭什么这么判断，也没法改。

这套东西换一个思路：**把判据单独拿出来做**，让它可解释、可修改、可审计。

```
应用 → sing-box TUN(utun88) → SOCKS 127.0.0.1:1081 → v2rayN/Xray → 节点 → 目标
              ↑                      ↑
         root supervisor        用户态看门狗
      （建/拆接口、健康判定）   （读结论，执行动作）
```

代价是多一跳 SOCKS、多一个 root 守护进程；换来的是 xhttp 等特殊协议仍可用、TUN 行为完全可控。

---

## 判据模型：事实 → 证据 → 结论 → 动作

**事实**（不联网，不可能被污染）

| 事实 | 采集 |
|---|---|
| `interface_up` | `ifconfig utun88` 是否存在 |
| `route_via_tun` | `route -n get 1.1.1.1` 是否走 utun88 |
| `socks_listening` | TCP 连 127.0.0.1:1081 |

**证据**（七项探针，含冗余）

| 探针 | 目标 | 走本机 DNS | 作用 |
|---|---|---|---|
| `tun_cf` | `https://1.1.1.1/cdn-cgi/trace` | 否 | 计入 2/3 配额 |
| `tun_openai` | `api.openai.com`（`--resolve` 固定 IP） | 否 | 计入 2/3 配额 |
| `tun_google` | `www.google.com`（`--resolve` 固定 IP） | 否 | 计入 2/3 配额 |
| `tun_openai_dns` | 同 openai，用系统 DNS | 是 | **只诊断，不否决** |
| `socks` | 经 SOCKS 访问 Google 204 | 经代理 | 必须通过 |
| `socks_port` | 本地端口探测 | 否 | 必须通过 |
| `direct_cn` | `https://www.baidu.com/` | 是 | 只记录，不否决 |

**结论**（命名，而不是一堆布尔）

`healthy` / `local_interface_absent` / `local_route_missing` / `local_tun_path_broken` /
`local_core_exit` / `local_native_conflict` / `proxy_stack_down` /
`remote_egress_degraded` / `remote_node_unreachable`

**动作**（只有五种，一种一个执行者）

`none` / `restart_tun` / `restart_proxy` / `disable_native_tun` / `switch_node`

---

## 五个关键设计决策

1. **配额而非单项否决**：三条 TUN 探针**两条通过**即认为数据面可用。一条探针的 IP 被墙、
   一次 TLS 抖动，本来就不该拆掉整条隧道。
2. **探针不用本机 DNS**：一条纯 IP + 两条 `--resolve` 固定 IP。本机 DNS 被 Tailscale
   MagicDNS、运营商或系统更新劫持是常态，不能让 DNS 决定隧道的生死。
3. **DNS 单独量化**：`tun_openai_dns` 专门量 DNS，结果只写进 `verdict.dns_probe_ok`
   并产生 `dns_suspect` 事件，**永不触发拆 TUN**。
4. **不靠 `error` 字符串判断故障**：旧实现用 `error` 非空推断「本地故障」，而 `error`
   在健康失败时根本不写入，导致所有故障都被误判成节点故障。现在故障类型由
   `facts` + `verdict` 推出来，`error` 只作为附加信息。
5. **控制面收敛**：全机只有一处能 `pkill v2rayN`（`set_profile`），且必须由
   「结论 = `switch_node`」显式授权（`TUN_ALLOW_PROFILE_SWITCH=1`）。
   本地 TUN 故障路径永远到不了那里。

---

## 目录

```
src/managed_tun.py      # root supervisor：接口、核心、健康判定、有限自愈
src/tun-autostart.sh    # 用户态看门狗：按结论动作、出口验收、分诊
src/tunctl              # 固定入口（只 exec sudo 到特权目录，不接受任意参数）
install/                # LaunchDaemon、部署脚本、sudoers 模板
docs/maintenance-zh.md  # 本机维护手册（结构、判据、操作、取证、决策树）
```

## 安装（概要）

```sh
# 1) 特权目录与状态目录
sudo mkdir -p /Library/PrivilegedHelperTools/com.sean.managed-tun \
              "/Library/Application Support/ManagedTUN"
sudo cp src/managed_tun.py /Library/PrivilegedHelperTools/com.sean.managed-tun/
sudo cp src/tunctl        /Library/PrivilegedHelperTools/com.sean.managed-tun/
sudo chown -R root:wheel /Library/PrivilegedHelperTools/com.sean.managed-tun
sudo chmod 755 /Library/PrivilegedHelperTools/com.sean.managed-tun/*

# 2) LaunchDaemon + sudoers（把 sudoers.example 里的 <USER> 换成你的用户名）
sudo cp install/com.sean.managed-tun.plist /Library/LaunchDaemons/
sudo install -m 0440 -o root -g wheel install/sudoers.example \
  /etc/sudoers.d/com-sean-managed-tun
sudo visudo -c

# 3) 装入口与看门狗，启用
install -m 755 src/tunctl ~/.local/bin/tunctl
sudo launchctl bootstrap system /Library/LaunchDaemons/com.sean.managed-tun.plist
```

之后每次改 `managed_tun.py` 都用：

```sh
sudo ./install/deploy-managed-tun.sh
```

它会备份 → 编译校验 → 替换 → 重启 → **未接管则自动回滚** → 等健康结论并打印
`phase / diagnosis / action / facts / verdict`。

## 状态

```sh
tunctl status | /usr/bin/python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get("phase"),d.get("diagnosis"),d.get("action"));print(d.get("verdict"))'
```

## 已知限制

- 假设 macOS + `python3` + root sing-box + v2rayN(Xray) 的既有布局，未做通用安装器。
- supervisor 以 root 运行（`HOME=/var/root`），所以 v2rayN 数据目录不用 `Path.home()`，
  默认 `MANAGED_TUN_USER_HOME=/Users/sean`；换机器时在 plist 的 `EnvironmentVariables` 里覆盖。
- `PIN_OPENAI` / `PIN_GOOGLE` 是写死的固定 IP，Cloudflare / Google 换段后需要手动更新。
- 未做「五个节点全失败」「主机被封」场景的故障注入验收。
- `com.sean` 只是作者的反向域名标识，可以按自己的命名习惯替换（三处：源码、plist、sudoers）。

## License

MIT
