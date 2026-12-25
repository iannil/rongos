#!/usr/bin/env bash
# rongos-ab-update.sh — M9 原子 A/B 分区升级工具
# 用法: rongos-ab-update.sh <rootfs.img> [--sha256 <hex>] [--state-dir /boot/rongos] [--slot-a /dev/mmcblk0p2] [--slot-b /dev/mmcblk0p3]
#   [--board-serial SERIAL] [--test-boards FILE] [--expect-arch aarch64|x86_64] [--version VER] [--env qemu|hil|board]
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "usage: $0 <rootfs.img> [--sha256 <hex>] [--state-dir DIR] [--slot-a DEV] [--slot-b DEV] [--board-serial SERIAL] [--test-boards FILE] [--expect-arch aarch64|x86_64] [--version VER] [--env qemu|hil|board]" >&2
  exit 2
fi

IMG="$1"
shift
EXPECTED_SHA=""
STATE_DIR="/boot/rongos"
SLOT_A="/dev/disk/by-partlabel/ROOT_A"
SLOT_B="/dev/disk/by-partlabel/ROOT_B"
OPT_BOARD_SERIAL=""
OPT_TEST_BOARDS="/etc/rongos/test-boards.list"
OPT_EXPECT_ARCH=""
OPT_VERSION=""
OPT_ENV="qemu"

while [ $# -gt 0 ]; do
  case "$1" in
    --sha256)       [ $# -ge 2 ] || { echo "error: --sha256 requires a value" >&2; exit 2; }
                    EXPECTED_SHA="$2"; shift 2 ;;
    --state-dir)    [ $# -ge 2 ] || { echo "error: --state-dir requires a value" >&2; exit 2; }
                    STATE_DIR="$2"; shift 2 ;;
    --slot-a)       [ $# -ge 2 ] || { echo "error: --slot-a requires a value" >&2; exit 2; }
                    SLOT_A="$2"; shift 2 ;;
    --slot-b)       [ $# -ge 2 ] || { echo "error: --slot-b requires a value" >&2; exit 2; }
                    SLOT_B="$2"; shift 2 ;;
    --board-serial) [ $# -ge 2 ] || { echo "error: --board-serial requires a value" >&2; exit 2; }
                    case "$2" in
                      "") echo "error: --board-serial 必填：仅在测试板灰度升级" >&2; exit 2 ;;
                      *[!A-Za-z0-9._-]*) echo "error: invalid board serial: $2" >&2; exit 2 ;;
                    esac
                    if [ "${#2}" -gt 128 ]; then
                      echo "error: invalid board serial: too long (max 128)" >&2
                      exit 2
                    fi
                    OPT_BOARD_SERIAL="$2"; shift 2 ;;
    --test-boards)  [ $# -ge 2 ] || { echo "error: --test-boards requires a value" >&2; exit 2; }
                    [ -n "$2" ] || { echo "error: invalid --test-boards: empty path" >&2; exit 2; }
                    OPT_TEST_BOARDS="$2"; shift 2 ;;
    --expect-arch)  [ $# -ge 2 ] || { echo "error: --expect-arch requires a value" >&2; exit 2; }
                    case "$2" in
                      aarch64|x86_64) ;;
                      *) echo "error: invalid --expect-arch: $2 (expected aarch64|x86_64)" >&2; exit 2 ;;
                    esac
                    OPT_EXPECT_ARCH="$2"; shift 2 ;;
    --version)      [ $# -ge 2 ] || { echo "error: --version requires a value" >&2; exit 2; }
                    OPT_VERSION="$2"; shift 2 ;;
    --env)          [ $# -ge 2 ] || { echo "error: --env requires a value" >&2; exit 2; }
                    case "$2" in
                      qemu|hil|board) ;;
                      *) echo "error: invalid --env: $2 (expected qemu|hil|board)" >&2; exit 2 ;;
                    esac
                    OPT_ENV="$2"; shift 2 ;;
    *) echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$OPT_BOARD_SERIAL" ]; then
  echo "error: --board-serial 必填：仅在测试板灰度升级" >&2
  exit 2
fi

if [ -n "$OPT_VERSION" ]; then
  case "$OPT_VERSION" in
    *[!A-Za-z0-9._+-]*)
      echo "error: invalid version: $OPT_VERSION" >&2
      exit 2 ;;
  esac
  if [ "${#OPT_VERSION}" -gt 64 ]; then
    echo "error: invalid version: too long (max 64)" >&2
    exit 2
  fi
fi

[ -f "$IMG" ] || { echo "error: image not found: $IMG" >&2; exit 1; }

# 1. 计算镜像摘要, 提供 --sha256 时强制校验
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA=$(sha256sum "$IMG" | awk '{print $1}')
else
  ACTUAL_SHA=$(shasum -a 256 "$IMG" | awk '{print $1}')
fi
if [ -n "$EXPECTED_SHA" ]; then
  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "error: sha256 mismatch (expected=$EXPECTED_SHA actual=$ACTUAL_SHA)" >&2
    exit 1
  fi
fi

# 2. 测试板灰度授权: 名单须存在且含精确等于板号的整行
AUTHORIZED=0
if [ -f "$OPT_TEST_BOARDS" ]; then
  if LIST_CONTENT=$(tr -d '\r' 2>/dev/null < "$OPT_TEST_BOARDS") \
     && grep -Fxq -- "$OPT_BOARD_SERIAL" <<<"$LIST_CONTENT"; then
    AUTHORIZED=1
  fi
fi
if [ "$AUTHORIZED" -ne 1 ]; then
  echo "error: board-not-authorized: 板 $OPT_BOARD_SERIAL 不在测试板灰度名单（${OPT_TEST_BOARDS}），拒绝写入" >&2
  exit 1
fi

# 3. ELF 架构校验(仅当声明 --expect-arch): 失败不创建 state dir, 不写槽, 不写状态
if [ -n "$OPT_EXPECT_ARCH" ]; then
  IMG_SIZE=$(wc -c < "$IMG" | tr -d ' ')
  MAGIC=$(od -An -tx1 -N4 "$IMG" | tr -d ' \n')
  if [ "$IMG_SIZE" -lt 20 ] || [ "$MAGIC" != "7f454c46" ]; then
    echo "error: wrong-target: 镜像非 ELF，无法校验目标架构，拒绝写入" >&2
    exit 1
  fi
  EM_LINE=$(od -An -tu1 -j18 -N2 "$IMG")
  set -- $EM_LINE
  EM_LO="${1:-0}"
  EM_HI="${2:-0}"
  MACHINE=$((10#$EM_LO + 10#$EM_HI * 256))
  case "$MACHINE" in
    183) ACTUAL_ARCH="aarch64" ;;
    62)  ACTUAL_ARCH="x86_64" ;;
    *)
      echo "error: wrong-target: 不支持的 ELF 架构号 e_machine=$MACHINE" >&2
      exit 1 ;;
  esac
  if [ "$ACTUAL_ARCH" != "$OPT_EXPECT_ARCH" ]; then
    echo "error: wrong-target: ELF 架构 $ACTUAL_ARCH 与声明目标架构 $OPT_EXPECT_ARCH 不符，拒绝写入" >&2
    exit 1
  fi
fi

mkdir -p "$STATE_DIR"
STATE_FILE="$STATE_DIR/ab_state.env"
ACTIVE_SLOT="A"
PENDING_SLOT=""
BOOT_ATTEMPTS=0
MAX_ATTEMPTS=3
ACTIVE_VERSION=""
PENDING_VERSION=""
PENDING_DIGEST=""
BOARD_SERIAL=""
ENV="qemu"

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

# 4. 写入非活跃槽(支持块设备或测试常规文件)
dd if="$IMG" of="$TARGET_DEV" bs=4M conv=fsync status=none 2>/dev/null || dd if="$IMG" of="$TARGET_DEV" bs=65536 status=none
sync

# 5. 原子更新 A/B 状态文件(tmp + mv)
PENDING_DIGEST_NEW="sha256:$ACTUAL_SHA"
TMP_STATE="$STATE_FILE.tmp.$$"
cat > "$TMP_STATE" <<EOF
ACTIVE_SLOT=$ACTIVE_SLOT
PENDING_SLOT=$TARGET_SLOT
BOOT_ATTEMPTS=0
MAX_ATTEMPTS=$MAX_ATTEMPTS
ACTIVE_VERSION=$ACTIVE_VERSION
PENDING_VERSION=$OPT_VERSION
PENDING_DIGEST=$PENDING_DIGEST_NEW
BOARD_SERIAL=$OPT_BOARD_SERIAL
ENV=$OPT_ENV
EOF
mv "$TMP_STATE" "$STATE_FILE"
sync

# 6. 归档 staged 回执(按环境分文件)
printf '{"event":"staged","env":"%s","board_serial":"%s","slot":"%s","version":"%s","image_digest":"%s"}\n' \
  "$OPT_ENV" "$OPT_BOARD_SERIAL" "$TARGET_SLOT" "$OPT_VERSION" "$PENDING_DIGEST_NEW" \
  >> "$STATE_DIR/receipts-$OPT_ENV.jsonl"

echo "rongos-ab-update: staged slot $TARGET_SLOT ($TARGET_DEV); active remains $ACTIVE_SLOT until boot confirm"
