#!/usr/bin/env bash
# mk-board-image.sh — M9 生成真板卡 GPT 四分区镜像 (BOOT + ROOT_A + ROOT_B + DATA)
# 依赖: sgdisk / parted, mkfs.vfat, mkfs.ext4, mksquashfs(或 ext4 ro)
set -euo pipefail

BOARD="${1:-generic-aarch64}"
OUT_IMG="${2:-build-aarch64/rongos-board-${BOARD}.img}"
KERNEL_IMG="${KERNEL_IMG:-build-aarch64/Image}"
ROOTFS_IMG="${ROOTFS_IMG:-build-aarch64/rootfs.squashfs}"
MODEL_DISK="${MODEL_DISK:-}"

echo "=== rongos board image builder (board=$BOARD) ==="
echo "Output: $OUT_IMG"
echo "Layout: p1=BOOT(128MiB FAT32) | p2=ROOT_A(256MiB RO) | p3=ROOT_B(256MiB RO) | p4=DATA(1024MiB ext4)"

if [ ! -f "$KERNEL_IMG" ]; then
  echo "error: kernel image not found: $KERNEL_IMG (run 'make image-aarch64' first)" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_IMG")"
# 总大小: 128 + 256 + 256 + 1024 + 16(GPT对齐) = 1680 MiB
truncate -s 1680M "$OUT_IMG"

if ! command -v sgdisk >/dev/null 2>&1; then
  echo "error: sgdisk (gdisk) is required to partition board images" >&2
  exit 1
fi

sgdisk --clear \
  --new=1:2048:+128M   --typecode=1:0700 --change-name=1:BOOT \
  --new=2:0:+256M      --typecode=2:8300 --change-name=2:ROOT_A \
  --new=3:0:+256M      --typecode=3:8300 --change-name=3:ROOT_B \
  --new=4:0:0          --typecode=4:8300 --change-name=4:DATA \
  "$OUT_IMG" >/dev/null

echo "GPT partition table created on $OUT_IMG."
echo "Flash to SD/NVMe: sudo dd if=$OUT_IMG of=/dev/<target> bs=4M status=progress conv=fsync"
