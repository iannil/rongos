#!/usr/bin/env bash
# tests/host/d2-routes.sh — 门禁 D2-2a:四条路由与回落(镜像形态)。
# 用法: d2-routes.sh [仓库根](缺省是脚本所在的仓库)
# 远端 = 宿主上的 mock-openai-upstream(不产生付费调用),镜像经 QEMU 用户网的 10.0.2.2 访问它;
# 本地 = 镜像里装的 test 档(19 MB)。判据取网关日志的 upstream= 与 mock 的请求计数。
set -euo pipefail
ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
cd "$ROOT"
MOCK_LISTEN=127.0.0.1:8390
MOCK_CTL=http://127.0.0.1:8391
MOCK_CHAT=http://10.0.2.2:8390/v1/chat/completions
HOST_TARGET="${HOST_TARGET:-/tmp/rongos-host-target}"
MOCK_BIN="${MOCK_BIN:-$HOST_TARGET/debug/mock-openai-upstream}"
MOCK_LOG=/tmp/rongos-d2-routes-mock.log
IMG=build-pc/rongos-d2-routes-test.img
ENVFILE=build-pc/rongos-d2-routes-gateway.env
KEYFILE=build-pc/rongos-d2-routes-key
LOG=/tmp/rongos-d2-routes.log
OVMF="${OVMF_CODE:-/opt/homebrew/share/qemu/edk2-x86_64-code.fd}"
fail() { echo "FAIL D2-2a: $*" >&2; [ -f "$LOG" ] && tail -120 "$LOG" >&2; exit 1; }

# 1. 宿主上原生编出 mock 上游(P-8);宿主没有离线缓存时去掉 --offline 重试一次。
CARGO_TARGET_DIR="$HOST_TARGET" cargo build -p gateway --bin mock-openai-upstream --offline \
  || CARGO_TARGET_DIR="$HOST_TARGET" cargo build -p gateway --bin mock-openai-upstream
[ -x "$MOCK_BIN" ] || fail "mock 没编出来: $MOCK_BIN"

# 2. 起 mock,等控制端口应答,计数清零。
"$MOCK_BIN" --listen "$MOCK_LISTEN" > "$MOCK_LOG" 2>&1 &
MOCK_PID=$!
cleanup() { kill "$MOCK_PID" 2>/dev/null || true; wait "$MOCK_PID" 2>/dev/null || true; }
trap cleanup EXIT
i=0
while [ "$i" -lt 60 ]; do
  # T7-1:应答的必须是本门禁自己起的 mock(/count 带 pid=<本进程 pid>);
  # 端口上残留的旧 mock 或并发的另一个门禁应答不算就绪。
  if curl -fsS "$MOCK_CTL/count" 2>/dev/null | grep -q "pid=$MOCK_PID"; then break; fi
  kill -0 "$MOCK_PID" 2>/dev/null || fail "mock 起来就退了: $(cat "$MOCK_LOG")"
  i=$((i+1)); sleep 1
done
[ "$i" -lt 60 ] || fail "mock 控制端口 60 秒内没应答,或应答的不是本门禁起的 mock(pid=$MOCK_PID)"
curl -fsS "$MOCK_CTL/control/reset" >/dev/null || fail "mock 计数清零失败"

# 3. 测试镜像:外网四键写进 ESP 的 gateway.env 种子;不写 RONGOS_LLM_ROUTE,路由由镜像里的 rongos-model 逐步写入。
mkdir -p build-pc
printf '%s' "rongos-test-key-not-a-secret" > "$KEYFILE"
cat > "$ENVFILE" <<EOF
# D2-2a 门禁镜像的网关配置:外网 = 宿主上的 mock-openai-upstream。
RONGOS_LLM_PROVIDER=openai
RONGOS_LLM_UPSTREAM=$MOCK_CHAT
RONGOS_LLM_MODEL=mock-model
RONGOS_LLM_KEY_FILE=/var/lib/rongos/secrets/llm_key
EOF
chmod +x board/scripts/mk-uefi-image.sh board/scripts/mk-pc-uefi-image.sh
PC_UEFI_EXTRA_CMDLINE="rongos_test=routes" \
PC_UEFI_SEED_KEY_FILE="$ROOT/$KEYFILE" \
  ./board/scripts/mk-uefi-image.sh --efi build-pc/bzImage --efi-name BOOTX64.EFI --arch x86_64 \
  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-amd64 \
  --gateway-env "$ENVFILE" --out "$IMG"

# 4. 冷启(TCG,用户网),有等待上限。
rm -f "$LOG"
qemu-system-x86_64 -M q35 -cpu max -m 3072M -smp 2 \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive file="$IMG",format=raw,if=virtio \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
  -nographic -no-reboot < /dev/null > "$LOG" 2>&1 &
QPID=$!
i=0
while [ "$i" -lt 1800 ]; do
  grep -q "TEST-RESULT" "$LOG" 2>/dev/null && break
  kill -0 "$QPID" 2>/dev/null || break
  sleep 1; i=$((i+1))
done
kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true

# 5. 核对:场景通过 + 按 ROUTE-STEP 分段的网关日志序列 + mock 的最终计数。
grep -qF "TEST-RESULT pass routes" "$LOG" || fail "场景没通过"
sh tests/host/check-route-sequence.sh "$LOG" "$MOCK_CTL" || fail "路由序列核对未通过"
echo "PASS D2-2a routes (四路由各一次请求 + 回落 + 鉴权不回落 + 热重载)"
