#!/bin/sh
# 用法: run-qemu.sh <scenario> <log> [extra-grep-pattern] [restart-mark]
# restart-mark 非空:双阶段重启续跑——阶段一 guest 打 "<mark>"(或 QEMU 自退)后,
# 重启同场景取第二段;串口日志同文件追加,判据跨两段累积。
# M4 双架构:env 注入 QEMU_BIN/KIMG/INITRD/CONSOLE_DEV/MACHINE_ARGS/BUILDDIR;
# x86 缺省值不变,
# make test-aarch64 经 A_ 变量表传入 arm64 组合,判据与场景脚本零改动。
set -eu
cd "$(dirname "$0")/.."
SC="$1"; LOG="$2"; PATTERN="${3:-}"
RESTART_MARK="${4:-}"
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
KIMG="${KIMG:-build/bzImage}"
INITRD="${INITRD:-build/initramfs.cpio.gz}"
CONSOLE_DEV="${CONSOLE_DEV:-ttyS0}"
MACHINE_ARGS="${MACHINE_ARGS:-}"
BUILDDIR="${BUILDDIR:-build}"
# M5:health_demo 经 cmdline 门控拉起 health(rongos_health=1);缺省空 → 既有
# 场景 append 行 byte-identical 零回归。
EXTRA_APPEND="${EXTRA_APPEND:-}"
# M5:health_demo 场景 memhog 3 采样窗(~15s)吃 ~300MiB,512M 偏近 OOM 兜底线,
# 场景自身升 1024M;缺省 512M 其余场景零回归。
MEMORY_MB="${MEMORY_MB:-512M}"
# 每次测试独享空盘，避免跨场景继承 AID 水位；同一场景的两次 boot 必须共用它。
# 不擦写构建目录的持久盘。未配置磁盘的场景仍使用 tmpfs。
DRIVE_ARG=""
if [ -f "$BUILDDIR/persist-disk.img" ]; then
  TEST_DISK=$(mktemp /tmp/rongos-scenario.XXXXXXXX)
  trap 'rm -f "$TEST_DISK"' EXIT
  truncate -s "$(wc -c < "$BUILDDIR/persist-disk.img" | tr -d '[:space:]')" "$TEST_DISK"
  DRIVE_ARG="-drive file=$TEST_DISK,format=raw,if=virtio"
fi
# M5:模型盘透传(存在才挂;nl_demo/health_demo 场景需要,其余场景无盘自动走
# 无模型形态——与 persist-disk 同语义)。MODEL_DISK 缺省空,x86 零回归。
MODEL_DISK="${MODEL_DISK:-}"
MODEL_DRIVE_ARG=""
if [ -f "$MODEL_DISK" ]; then
  MODEL_DRIVE_ARG="-drive file=$MODEL_DISK,format=raw,if=virtio"
fi
rm -f "$LOG"
boot() {
  # M3b:测试镜像统一 mock 上游(确定性);make run 不带此键走 anthropic
  $QEMU_BIN -m "$MEMORY_MB" $MACHINE_ARGS $DRIVE_ARG $MODEL_DRIVE_ARG \
    -nic user,model=virtio-net-pci \
    -kernel "$KIMG" -initrd "$INITRD" \
    -append "console=$CONSOLE_DEV rongos_test=$SC rongos_llm=mock $EXTRA_APPEND panic=-1" \
    -display none -chardev "file,id=s0,path=$LOG,append=on" -serial chardev:s0 \
    -no-reboot &
  QPID=$!
}
# 等待:TEST-RESULT 出现或 QEMU 退出(180s 预算)
await() {
  i=0
  while [ "$i" -lt 180 ]; do
    if grep -qF "TEST-RESULT" "$LOG" 2>/dev/null; then return 0; fi
    kill -0 "$QPID" 2>/dev/null || return 0
    i=$((i+1)); sleep 1
  done
}
# 尾部宽限 + 收尸(两段共用)
settle() {
  if kill -0 "$QPID" 2>/dev/null; then
    sleep 3
  fi
  kill "$QPID" 2>/dev/null || true
  wait "$QPID" 2>/dev/null || true
}

boot
await
if [ -n "$RESTART_MARK" ]; then
  settle
  grep -qF "$RESTART_MARK" "$LOG" || {
    echo "FAIL $SC —— 阶段一未到 restart 标记: $RESTART_MARK"
    tail -30 "$LOG"; exit 1
  }
  boot          # 第二段:同场景、同盘(checkpoint/entry 在持久盘上)、日志追加
  # 第二段的 TEST-RESULT 在首行就能 grep 到(阶段一残留)——不能用 await;
  # 等第二段的 pass 行或 QEMU 退出
  i=0
  while [ "$i" -lt 180 ]; do
    if ! kill -0 "$QPID" 2>/dev/null; then break; fi
    if grep -qF "TEST-RESULT pass $SC" "$LOG" 2>/dev/null; then break; fi
    i=$((i+1)); sleep 1
  done
  settle
else
  settle
fi
# PATTERN 可能含 BRE 元字符(如 [aid=1 counter]),一律定长匹配
if grep -qF "TEST-RESULT pass" "$LOG" && { [ -z "$PATTERN" ] || grep -qF "$PATTERN" "$LOG"; }; then
  echo "PASS $SC"
else
  echo "FAIL $SC —— 串口日志尾部:"
  tail -40 "$LOG"
  exit 1
fi
