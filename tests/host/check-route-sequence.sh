#!/bin/sh
# tests/host/check-route-sequence.sh — 按 ROUTE-STEP 标记分段核对 D2-2a 的网关日志与 mock 计数。
# 用法: check-route-sequence.sh <串口日志> <mock 控制地址,如 http://127.0.0.1:8391>
# 判据(规格 §8、§9.1):四条路由各一次请求,来源以网关日志的 upstream= 为准;
# 停掉 mock 后 remote-first 出现 fallback remote->local;local-only 下 mock 不收到请求;
# 指向 401 端点时不回落并出现「远端鉴权失败,不回落」;rongos-model route 后网关打印新的 route= 行。
set -eu
LOG="${1:?用法: check-route-sequence.sh <串口日志> <mock 控制地址>}"
CTL="${2:?用法: check-route-sequence.sh <串口日志> <mock 控制地址>}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/rongos-route-seq.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
FAILED=0
bad() { echo "ROUTE-CHECK FAIL: $1" >&2; FAILED=1; }

# 切段:遇到 ROUTE-STEP 行就把上一段攒下的行吐出来,再打一个段头。
awk '
  /^ROUTE-STEP / { print "===STEP " $2 " " $3; for (i = 1; i <= n; i++) print buf[i]; n = 0; next }
  { buf[++n] = $0 }
' "$LOG" > "$TMP/segments"

status_of() { awk -v want="$1" '/^===STEP / && $2 == want { print $3 }' "$TMP/segments"; }
block() {
  awk -v want="$1" '/^===STEP / { on = ($2 == want); next } on { print }' "$TMP/segments" > "$TMP/block"
}
# 段内计数:定长串与正则各一个;命中次数不对就记一次失败。
expect_one()   { n=$(grep -cF -- "$2" "$TMP/block" || true); [ "$n" = 1 ] || bad "$1(命中 $n 次,应为 1 次)"; }
expect_one_re() { n=$(grep -cE -- "$2" "$TMP/block" || true); [ "$n" = 1 ] || bad "$1(命中 $n 次,应为 1 次)"; }
expect_none()  { n=$(grep -cF -- "$2" "$TMP/block" || true); [ "$n" = 0 ] || bad "$1(命中 $n 次,应为 0 次)"; }

for s in remote-first remote-only local-first local-only deny-no-fallback fallback-remote-to-local reload; do
  [ "$(status_of "$s")" = ok ] || bad "步骤 $s 没有 ROUTE-STEP $s ok"
done

block remote-first
expect_one_re "remote-first 应走远端" "gateway: llm done aid=[0-9]+ upstream=remote route=remote-first"
expect_none   "remote-first 不该回落" "gateway: fallback"

block remote-only
expect_one_re "remote-only 应走远端" "gateway: llm done aid=[0-9]+ upstream=remote route=remote-only"
expect_none   "remote-only 不该回落" "gateway: fallback"

block local-first
expect_one_re "local-first 应走本地" "gateway: llm done aid=[0-9]+ upstream=local route=local-first"
expect_none   "local-first 不该回落" "gateway: fallback"

block local-only
expect_one_re "local-only 应走本地" "gateway: llm done aid=[0-9]+ upstream=local route=local-only"
expect_none   "local-only 不该回落" "gateway: fallback"

block deny-no-fallback
expect_one  "401 端点应报鉴权失败不回落" "gateway: 远端鉴权失败,不回落"
expect_none "401 端点不该回落" "gateway: fallback"
expect_none "401 端点不该有成功收尾" "gateway: llm done"

block fallback-remote-to-local
expect_one    "mock 停掉后应回落本地" "gateway: fallback remote->local"
expect_one_re "回落后应走本地收尾" "gateway: llm done aid=[0-9]+ upstream=local route=remote-first"
expect_none   "回落后不该报无回落目标" "gateway: 远端失败,无本地回落目标"

block reload
expect_one "route 之后应打印新的路由行" "gateway: route=remote-only local=http://127.0.0.1:8902/v1/chat/completions local_model=test"

count=$(curl -fsS "$CTL/count" || true)
# T7-1:mock 的 /count 末尾带 pid=<n>(就绪探针靠它认自己的 mock),比较前去掉。
count=${count%% pid=*}
[ "$count" = "chat=2 deny=1" ] || bad "mock 最终计数是 ${count:-无应答},应为 chat=2 deny=1"

[ "$FAILED" = 0 ] || exit 1
echo "ROUTE-CHECK OK: 7 步(remote-first / remote-only / local-first / local-only / deny-no-fallback / fallback-remote-to-local / reload),mock $count"
