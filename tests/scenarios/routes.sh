#!/bin/sh
# 线 2 场景:D2-2a 四条路由与回落(规格 §9.1)。
# 先在镜像里装上 test 档并等任务槽就绪,再调步骤库 route_checks.sh。
# 外网由宿主上的 mock-openai-upstream 顶替,经 QEMU 用户网访问:10.0.2.2:8390(主)/8391(控制)。
# 网关日志的 upstream= / fallback 行在串口上,由宿主侧 tests/host/check-route-sequence.sh 核对。
fail() { echo "TEST-RESULT fail routes: $1"; exit 1; }
RUN="${RONGOS_MODEL_RUN_DIR:-/run/rongos/models}"
RM="${RONGOS_TEST_MODEL_BIN:-/usr/bin/rongos-model}"
CHAT_URL=http://10.0.2.2:8390/v1/chat/completions
CTL_URL=http://10.0.2.2:8391

out=$("$RM" install test 2>&1); rc=$?
echo "$out"
case $rc in 0|5) ;; *) fail "install test 退出码 $rc: $out" ;; esac
echo "$out" | grep -q "rongos-model: installed test sha256=" \
  || echo "$out" | grep -q "rongos-model: already installed test sha256=" \
  || fail "test 档没落盘: $out"
i=0
while [ ! -f "$RUN/task.ready" ]; do
  i=$((i+1))
  [ "$i" -gt 600 ] && fail "任务槽 600 秒内没就绪: $(tail -5 /var/log/rongos/llama-task.log 2>/dev/null)"
  sleep 1
done

. /opt/rongos/test/route_checks.sh
route_checks "$CHAT_URL" "$CTL_URL" || fail "route_checks 有步骤没过"
echo "TEST-RESULT pass routes"
