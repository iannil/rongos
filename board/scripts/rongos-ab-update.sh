#!/usr/bin/env bash
# rongos-ab-update.sh — M9 原子 A/B 分区升级工具
# 用法: rongos-ab-update.sh <rootfs.img> [--sha256 <hex>] [--state-dir /boot/rongos] [--slot-a /dev/mmcblk0p2] [--slot-b /dev/mmcblk0p3]
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "usage: $0 <rootfs.img> [--sha256 <hex>] [--state-dir DIR] [--slot-a DEV] [--slot-b DEV]" >&2
  exit 2
fi

IMG="$1"
shift
EXPECTED_SHA=""
STATE_DIR="/boot/rongos"
SLOT_A="/dev/disk/by-partlabel/ROOT_A"
SLOT_B="/dev/disk/by-partlabel/ROOT_B"

while [ $# -gt 0 ]; do
  case "$1" in
    --sha256)    EXPECTED_SHA="$2"; shift 2 ;;
    --state-dir) STATE_DIR="$2"; shift 2 ;;
    --slot-a)    SLOT_A="$2"; shift 2 ;;
    --slot-b)    SLOT_B="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ -f "$IMG" ] || { echo "error: image not found: $IMG" >&2; exit 1; }

# 1. 强制校验镜像完整性(提供 --sha256 时)
if [ -n "$EXPECTED_SHA" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA=$(sha256sum "$IMG" | awk '{print $1}')
  else
    ACTUAL_SHA=$(shasum -a 256 "$IMG" | awk '{print $1}')
  fi
  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "error: sha256 mismatch (expected=$EXPECTED_SHA actual=$ACTUAL_SHA)" >&2
    exit 1
  fi
fi

mkdir -p "$STATE_DIR"
STATE_FILE="$STATE_DIR/ab_state.env"
ACTIVE_SLOT="A"
PENDING_SLOT=""
BOOT_ATTEMPTS=0
MAX_ATTEMPTS=3

if [ -f "$STATE_FILE" ]; then
  # shellcheck disable=SC1090
  . "$STATE_FILE"
fi

if [ "$ACTIVE_SLOT" = "A" ]; then
  TARGET_SLOT="B"
  TARGET_DEV="$SLOT_B"
else
  TARGET_SLOT="A"
  TARGET_DEV="$SLOT_A"
fi

# 2. 写入非活跃槽(支持块设备或测试常规文件)
dd if="$IMG" of="$TARGET_DEV" bs=4M conv=fsync status=none 2>/dev/null || dd if="$IMG" of="$TARGET_DEV" bs=65536 status=none
sync

# 3. 原子更新 A/B 状态文件(tmp + mv)
TMP_STATE="$STATE_FILE.tmp.$$"
cat > "$TMP_STATE" <<EOF
ACTIVE_SLOT=$ACTIVE_SLOT
PENDING_SLOT=$TARGET_SLOT
BOOT_ATTEMPTS=0
MAX_ATTEMPTS=$MAX_ATTEMPTS
EOF
mv "$TMP_STATE" "$STATE_FILE"
sync

echo "rongos-ab-update: staged slot $TARGET_SLOT ($TARGET_DEV); active remains $ACTIVE_SLOT until boot confirm"
