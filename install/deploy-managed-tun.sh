#!/bin/zsh
# deploy-managed-tun.sh — 把 src/managed_tun.py 装到特权目录并重启 supervisor
#
# 用法：sudo ./install/deploy-managed-tun.sh [源文件路径]
#   默认源文件为与本脚本同级的 ../src/managed_tun.py
#
# 流程：备份 → 编译校验 → 替换 → 重启 → 未接管则自动回滚 → 等健康结论
# 任一步失败都不会把现网留在半吊子状态。
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${1:-$HERE/../src/managed_tun.py}"
LABEL="com.sean.managed-tun"
ROOTDIR="/Library/PrivilegedHelperTools/$LABEL"
DST="$ROOTDIR/managed_tun.py"
STATUS="/Library/Application Support/ManagedTUN/status.json"
TUNCTL="${TUNCTL_BIN:-$HOME/.local/bin/tunctl}"
TS=$(date +%Y%m%d-%H%M%S)
BAK="$DST.bak-$TS"
NEW="$DST.new-$TS"

[ "$(id -u)" = "0" ] || { echo "❌ 需要 root：sudo $0"; exit 1; }
[ -f "$SRC" ] || { echo "❌ 源文件不存在：$SRC"; exit 1; }
[ -f "$DST" ] || { echo "❌ 现网文件不存在：$DST"; exit 1; }

echo "== 1/5 备份现网文件 =="
cp -p "$DST" "$BAK" || { echo "❌ 备份失败，终止"; exit 1; }
echo "   $BAK"

echo "== 2/5 拷贝并编译校验 =="
cp "$SRC" "$NEW" || { echo "❌ 拷贝失败"; exit 1; }
if ! /usr/bin/python3 -c 'import py_compile,sys; py_compile.compile(sys.argv[1], doraise=True)' "$NEW"; then
  echo "❌ 语法校验失败，现网未改动"; rm -f "$NEW"; exit 1
fi
rm -rf "$ROOTDIR/__pycache__"
echo "   py_compile OK"

echo "== 3/5 替换（root:wheel 755）=="
chown root:wheel "$NEW" && chmod 755 "$NEW" || { echo "❌ 权限设置失败"; rm -f "$NEW"; exit 1; }
xattr -c "$NEW" 2>/dev/null
mv -f "$NEW" "$DST" || { echo "❌ 替换失败"; exit 1; }
echo "   sha256: $(shasum -a 256 "$DST" | awk '{print $1}')"

echo "== 4/5 重启 supervisor =="
launchctl kickstart -k "system/$LABEL" || { echo "❌ 重启失败，可用备份回滚：$BAK"; exit 1; }

# 启动即崩的兜底：进程不在，或状态还停在上一次的 supervisor_stopped，都算没接管
sleep 8
REASON=$(/usr/bin/python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("reason"))' "$STATUS" 2>/dev/null)
if ! pgrep -f "managed_tun.py serve" >/dev/null 2>&1 || [ "$REASON" = "supervisor_stopped" ]; then
  echo "❌ 新进程未接管（pgrep/reason 判定，疑似启动即崩）→ 自动回滚"
  cp -p "$BAK" "$DST" && launchctl kickstart -k "system/$LABEL"
  echo "   已回滚到 $BAK"; exit 2
fi
echo "   进程已接管（reason=$REASON）"

echo "== 5/5 等待健康结论（最多 45s）=="
i=0
while [ $i -lt 9 ]; do
  sleep 5
  i=$((i+1))
  out=$("$TUNCTL" status 2>/dev/null)
  phase=$(printf '%s' "$out" | /usr/bin/python3 -c 'import sys,json
try: d=json.load(sys.stdin)
except Exception: print("NA"); raise SystemExit
print(d.get("phase"))' 2>/dev/null)
  echo "   [$((i*5))s] phase=$phase"
  [ "$phase" = "on" ] && break
done
if [ "$phase" != "on" ]; then
  echo "   未自动恢复（desired_on 可能为 false）→ 主动 tunctl on，交给看门狗验收转正"
  "$TUNCTL" on >/dev/null 2>&1
  sleep 15
fi

echo
echo "== 当前状态摘要 =="
"$TUNCTL" status 2>/dev/null | /usr/bin/python3 -c '
import sys, json
d = json.load(sys.stdin)
print("phase        :", d.get("phase"))
print("reason       :", d.get("reason"))
print("diagnosis    :", d.get("diagnosis"), "-> action:", d.get("action"))
print("local_fault  :", d.get("local_fault"))
print("facts        :", json.dumps(d.get("facts") or {}, ensure_ascii=False))
print("verdict      :", json.dumps(d.get("verdict") or {}, ensure_ascii=False))
h = d.get("health") or {}
for k in ("tun_cf","tun_openai","tun_google","tun_openai_dns","socks","socks_port","direct_cn"):
    v = h.get(k)
    if v:
        print("  %-15s ok=%s http=%s iface=%s pinned=%s" % (k, v.get("ok"), v.get("http"), v.get("interface"), v.get("pinned")))
' 2>/dev/null || echo "（读取状态失败，请手动跑 tunctl status）"

echo
echo "回滚命令（仅需时使用）："
echo "  sudo cp -p \"$BAK\" \"$DST\" && sudo launchctl kickstart -k system/$LABEL"
