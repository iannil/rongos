#!/bin/sh
# 门禁 D2-1c + D2-2b 的被测侧:在 systemd 作为 PID 1 的容器内运行。
# 用法: d2-inside.sh <version> <deb_arch> <mock 基址> <mock 控制基址>
#   两个基址都不带路径,形如 http://host.docker.internal:8390 与 http://host.docker.internal:8391。
set -eu
VERSION="$1"; DEB_ARCH="$2"; MOCK_BASE="$3"; MOCK_CTL="$4"
fail() { echo "D2 FAIL: $*" >&2; exit 1; }
ok() { echo "D2 OK: $*"; }

i=0
while [ "$i" -lt 90 ]; do
  s=$(systemctl is-system-running 2>/dev/null || true)
  if [ "$s" = running ] || [ "$s" = degraded ]; then break; fi
  i=$((i+1)); sleep 1
done
[ "$i" -lt 90 ] || fail "systemd 未就绪: $(systemctl is-system-running 2>&1 || true)"
ok "systemd $s"

# —— D2-1c ——
dpkg -i "/dist/rongos_${VERSION}_${DEB_ARCH}.deb" || fail "装 deb 失败"
[ "$(systemctl is-enabled rongos-llama 2>/dev/null || true)" = enabled ] || fail "rongos-llama 应随包 enable"
[ "$(systemctl is-active rongos-llama 2>/dev/null || true)" = active ] \
  || fail "rongos-llama 应随包启动: $(systemctl status rongos-llama 2>&1 | tail -5 || true)"
[ -x /usr/bin/rongos-model ] || fail "缺 /usr/bin/rongos-model"
[ -x /usr/lib/rongos/llama-server ] || fail "缺 /usr/lib/rongos/llama-server"
[ -d /var/lib/rongos/models ] || fail "缺模型目录 /var/lib/rongos/models"
id -u rongos-agent >/dev/null 2>&1 || fail "rongos-agent 用户不存在(postinst 没建)"
su -s /bin/sh rongos-agent -c 'touch /var/log/rongos/models/.d2-probe && rm -f /var/log/rongos/models/.d2-probe' \
  || fail "rongos-agent 写不了 /var/log/rongos/models(rongos-llama 的日志目录,裁定 P-9)"
ok "底座包装上,rongos-llama 随包启用并运行"

echo "rongos-test-key-not-a-secret" > /etc/rongos/secrets/llm_key
chmod 600 /etc/rongos/secrets/llm_key
# agent 日志采集:没有它 agent 的 stdout 进 journal,agent logs 读不到([tokens] 行在 agent 日志里)。
# 目录 /var/log/rongos/agents 由 postinst 建好;agentd.env 由 postinst 建好并带 UID/GID。
grep -q '^RONGOS_AGENT_LOG_DIR=' /etc/rongos/agentd.env 2>/dev/null \
  || printf 'RONGOS_AGENT_LOG_DIR=/var/log/rongos/agents\n' >> /etc/rongos/agentd.env
# 门禁环境的让步(不是产品行为;裁定 R-7-2):x86_64 这一格在 Rosetta 下跑,agentd 沙箱(unshare / 只读挂载)
# 与「模拟 + 特权容器」不兼容——agent ls 正常、agent spawn 返 EINVAL。按 brief 的授权只在 amd64 格关掉沙箱;
# aarch64 原生格不加,仍走真实沙箱。
if [ "$DEB_ARCH" = amd64 ]; then
  printf 'RONGOS_SANDBOX=0\n' >> /etc/rongos/agentd.env
fi
systemctl enable --now rongos-agentd rongos-gateway || fail "enable --now agentd/gateway 失败"
i=0; a=""; b=""
while [ "$i" -lt 60 ]; do
  a=$(systemctl is-active rongos-agentd 2>/dev/null || true)
  b=$(systemctl is-active rongos-gateway 2>/dev/null || true)
  if [ "$a" = active ] && [ "$b" = active ]; then break; fi
  i=$((i+1)); sleep 1
done
[ "$i" -lt 60 ] || fail "agentd/gateway 未 active: $a $b"
ok "agentd 与 gateway 已起"

out=$(/usr/bin/rongos-model install test 2>&1) || fail "rongos-model install test 失败: $out"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -Eq 'rongos-model: (already )?installed test sha256=' \
  || fail "install 没打印 installed 行: $out"
ok "test 档已下载、校验、落盘"

i=0; st=""
while [ "$i" -lt 180 ]; do
  st=$(/usr/bin/rongos-model status 2>&1 || true)
  if printf '%s\n' "$st" | grep -q '^rongos-model: task slot=ready port=8902 model=test$'; then break; fi
  i=$((i+1)); sleep 1
done
printf '%s\n' "$st"
printf '%s\n' "$st" | grep -q '^rongos-model: task slot=ready port=8902 model=test$' \
  || fail "180 秒内任务槽没就绪: $st"
ok "rongos-model status 报 task slot=ready port=8902 model=test"

out=$(/usr/bin/rongos-model route local-only 2>&1) || fail "rongos-model route local-only 失败: $out"
printf '%s\n' "$out"

out=$(/usr/bin/agsh -c "agent spawn /opt/rongos/agents/llm-demo -- hello") || fail "spawn llm-demo 失败: $out"
printf '%s\n' "$out"
aid=$(printf '%s\n' "$out" | sed -n 's/^spawned aid=\([0-9][0-9]*\)$/\1/p' | head -1)
[ -n "$aid" ] || fail "spawn 没给出 aid: $out"
w=$(/usr/bin/agsh -c "agent wait $aid") || fail "agent wait 失败: $w"
printf '%s\n' "$w"
printf '%s\n' "$w" | grep -q 'code=0' || fail "llm-demo 应 exit 0: $w"
logs=$(/usr/bin/agsh -c "agent logs $aid 200") || fail "agent logs 失败: $logs"
printf '%s\n' "$logs"
n=$(printf '%s\n' "$logs" | sed -n 's/.*\[tokens\] input=[0-9][0-9]* output=\([0-9][0-9]*\).*/\1/p' | head -1)
[ -n "$n" ] || fail "agent 日志里没有 [tokens] output=: $logs"
[ "$n" -gt 0 ] || fail "[tokens] output= 应大于 0,实际 $n"
ok "local-only 下 llm-demo 成功,output token=$n"

gwlog=$(journalctl -u rongos-gateway --no-pager 2>/dev/null || true)
printf '%s\n' "$gwlog" | grep -q 'gateway: route=local-only ' \
  || fail "网关日志里没有 gateway: route=local-only: $(printf '%s\n' "$gwlog" | tail -20)"
printf '%s\n' "$gwlog" | grep -q 'upstream=local route=local-only' \
  || fail "网关日志里没有 upstream=local route=local-only: $(printf '%s\n' "$gwlog" | tail -20)"
ok "网关按 local-only 走本地,记账 upstream=local"

# —— D2-2b ——
# 外网指向宿主上的 mock(容器经 host.docker.internal 访问);步骤库自己只切路由,不改外网。
rc=0
out=$(/usr/bin/rongos-model upstream set --provider openai --url "$MOCK_BASE/v1/chat/completions" --model mock-model 2>&1) || rc=$?
printf '%s\n' "$out"
[ "$rc" -eq 0 ] || [ "$rc" -eq 5 ] || fail "upstream set 退出码 $rc: $out"
# 步骤库与镜像门禁 D2-2a 是同一个文件;容器里的路径与镜像不同,用环境变量覆盖(不另建符号链接)。
[ -f /route_checks.sh ] || fail "容器里没有 /route_checks.sh(Task 5 的 tests/scenarios/route_checks.sh):门禁不许跳过"
RONGOS_TEST_AGSH=/usr/bin/agsh; RONGOS_TEST_LLM_AGENT=/opt/rongos/agents/llm-demo; RONGOS_TEST_MODEL_BIN=/usr/bin/rongos-model
export RONGOS_TEST_AGSH RONGOS_TEST_LLM_AGENT RONGOS_TEST_MODEL_BIN
. /route_checks.sh
rc=0
out=$(route_checks "$MOCK_BASE/v1/chat/completions" "$MOCK_CTL" 2>&1) || rc=$?
printf '%s\n' "$out"
[ "$rc" -eq 0 ] || fail "route_checks 非零退出(退出码 $rc): $out"
steps=$(printf '%s\n' "$out" | grep -c '^ROUTE-STEP ' || true)
[ "${steps:-0}" -ge 7 ] || fail "route_checks 只给了 ${steps:-0} 条 ROUTE-STEP,应为 7 条"
if printf '%s\n' "$out" | grep -q '^ROUTE-STEP .* fail'; then
  fail "有路由步骤失败: $(printf '%s\n' "$out" | grep '^ROUTE-STEP .* fail')"
fi
gwlog=$(journalctl -u rongos-gateway --no-pager 2>/dev/null || true)
# 来源与回落:镜像门禁按 ROUTE-STEP 分段核对,容器里分段不可靠,改为对整份 journal 各核一次。
for want in \
  'upstream=remote route=remote-first' 'upstream=remote route=remote-only' \
  'upstream=local route=local-first' 'upstream=local route=local-only' \
  'gateway: fallback remote->local' 'gateway: 远端鉴权失败,不回落'; do
  printf '%s\n' "$gwlog" | grep -qF "$want" \
    || fail "网关日志里没有「$want」: $(printf '%s\n' "$gwlog" | tail -20)"
done
[ "$(printf '%s\n' "$gwlog" | grep -c 'gateway: route=remote-only ' || true)" -ge 2 ] \
  || fail "热重载后网关没有再打印一行 gateway: route=remote-only"
ok "D2-2b:route_checks 七步全 ok,四条路由、回落、鉴权不回落与热重载都在网关日志里"
echo "D2 PASS $VERSION $DEB_ARCH"
