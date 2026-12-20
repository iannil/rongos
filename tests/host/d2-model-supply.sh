#!/usr/bin/env bash
# tests/host/d2-model-supply.sh — 门禁 D2-1b:镜像里走通「下载 → 校验 → 落盘 → 激活 → 本地推理」。
# 用法: d2-model-supply.sh [仓库根](缺省是脚本所在的仓库)
# x86_64 标准镜像(2 GiB,带小模型与 llama-server),TCG,挂 QEMU 用户网(装 test 档要下 19 MB)。
set -euo pipefail
ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
cd "$ROOT"
IMG=build-pc/rongos-d2-model-supply-test.img
KEYFILE=build-pc/rongos-d2-model-supply-key
LOG=/tmp/rongos-d2-model-supply.log
OVMF="${OVMF_CODE:-/opt/homebrew/share/qemu/edk2-x86_64-code.fd}"

# 密钥种子:ESP 上的缺省 gateway.env 写了 RONGOS_LLM_KEY_FILE,给一个测试值免得网关启动时找不到文件。
# 本门禁全程 local-only,不会真的拿它去请求外网。
mkdir -p build-pc
printf '%s' "rongos-test-key-not-a-secret" > "$KEYFILE"
chmod +x board/scripts/mk-uefi-image.sh board/scripts/mk-pc-uefi-image.sh
PC_UEFI_EXTRA_CMDLINE="rongos_test=model_supply" \
PC_UEFI_SEED_KEY_FILE="$ROOT/$KEYFILE" \
  ./board/scripts/mk-uefi-image.sh --efi build-pc/bzImage --efi-name BOOTX64.EFI --arch x86_64 \
  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-amd64 \
  --out "$IMG"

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

fail() { echo "FAIL D2-1b: $1" >&2; tail -120 "$LOG" >&2 || true; exit 1; }
grep -qF "rongos-model: installed test sha256=" "$LOG" || fail "没看到 installed test"
grep -qF "rongos: task model ready (id=test)" "$LOG" || fail "任务槽没就绪"
grep -qF "rongos-model: route=local-only" "$LOG" || fail "route local-only 没生效"
grep -qE "gateway: llm done aid=[0-9]+ upstream=local route=local-only" "$LOG" \
  || fail "网关日志没有 upstream=local route=local-only"
# llm-demo 打的是 "[tokens] input=<n> output=<m>";|| true 让取不到行时落到下面的 fail(带日志尾部),而不是 set -e 下静默退出。
tok=$(grep -o '\[tokens\] input=[0-9]* output=[0-9]*' "$LOG" | tail -1 | sed 's/.*output=//' || true)
[ -n "$tok" ] && [ "$tok" -gt 0 ] || fail "没看到 [tokens] output= 大于 0(实际 ${tok:-无})"
grep -qF "rongos-model: resume from 1048576" "$LOG" || fail "半截 .part 没有续传"
grep -qE "gateway: llm done aid=[0-9]+ upstream=local route=remote-first" "$LOG" \
  || fail "无 key + 出厂上游 + 已装模型时 remote-first 应直接走本地"
grep -qF "远端鉴权失败" "$LOG" && fail "无 key 时不应打远端(拿到 401)"
grep -qF "rongos: rongos-model serve 退出" "$LOG" || fail "没看到 init.sh 的 serve 重启行"
[ "$(grep -c 'rongos: llama-server ready' "$LOG")" -ge 2 ] || fail "serve 重启后系统槽没有再次就绪"
grep -qF "fallback remote->local" "$LOG" && fail "无 key 时不应先打远端再回落(应直接走本地)"
grep -qF "TEST-RESULT pass model_supply" "$LOG" || fail "场景没通过"
echo "PASS D2-1b model_supply (下载 → 校验 → 落盘 → 激活 → local-only 推理;三条负向)"
