#!/usr/bin/env bash
# rongos-ab-update.sh — M9 原子 A/B 分区升级工具
# 用法: rongos-ab-update.sh <rootfs.img> [--sha256 <hex>] [--state-dir /boot/rongos] [--slot-a /dev/mmcblk0p2] [--slot-b /dev/mmcblk0p3]
#   [--board-serial SERIAL] [--test-boards FILE] [--expect-arch aarch64|x86_64] [--version VER] [--env qemu|hil|board]
#   [--plan-digest <hex|sha256:hex>] [--batch-id ID] [--device-offline]
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "usage: $0 <rootfs.img> [--sha256 <hex>] [--state-dir DIR] [--slot-a DEV] [--slot-b DEV] [--board-serial SERIAL] [--test-boards FILE] [--expect-arch aarch64|x86_64] [--version VER] [--env qemu|hil|board] [--plan-digest <hex|sha256:hex>] [--batch-id ID] [--device-offline]" >&2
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
OPT_PLAN_DIGEST=""
OPT_BATCH_ID=""
OPT_DEVICE_OFFLINE=0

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
    --plan-digest)  [ $# -ge 2 ] || { echo "error: --plan-digest requires a value" >&2; exit 2; }
                    RAW_DIGEST="$2"
                    case "$RAW_DIGEST" in
                      sha256:*) HEX_PART="${RAW_DIGEST#sha256:}" ;;
                      *)        HEX_PART="$RAW_DIGEST" ;;
                    esac
                    if [ -z "$HEX_PART" ]; then
                      echo "error: invalid --plan-digest: empty" >&2
                      exit 2
                    fi
                    case "$HEX_PART" in
                      *[!0-9a-fA-F]*) echo "error: invalid --plan-digest: $RAW_DIGEST" >&2; exit 2 ;;
                    esac
                    if [ "${#HEX_PART}" -ne 64 ]; then
                      echo "error: invalid --plan-digest: expected 64 hex characters" >&2
                      exit 2
                    fi
                    HEX_PART="$(printf '%s' "$HEX_PART" | tr 'A-F' 'a-f')"
                    OPT_PLAN_DIGEST="sha256:$HEX_PART"
                    shift 2 ;;
    --batch-id)     [ $# -ge 2 ] || { echo "error: --batch-id requires a value" >&2; exit 2; }
                    case "$2" in
                      "") echo "error: invalid --batch-id: empty" >&2; exit 2 ;;
                      *[!A-Za-z0-9._-]*) echo "error: invalid batch id: $2" >&2; exit 2 ;;
                    esac
                    if [ "${#2}" -gt 64 ]; then
                      echo "error: invalid batch id: too long (max 64)" >&2
                      exit 2
                    fi
                    OPT_BATCH_ID="$2"; shift 2 ;;
    --device-offline) OPT_DEVICE_OFFLINE=1; shift ;;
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
PLAN_DIGEST=""
BATCH_ID=""
RETRY_CURSOR=0
BATCH_FROZEN=""
DEVICE_CONFIRMED=0

if [ -f "$STATE_FILE" ]; then
  # shellcheck disable=SC1090
  . "$STATE_FILE"
fi

RETRY_CURSOR="${RETRY_CURSOR:-0}"
DEVICE_CONFIRMED="${DEVICE_CONFIRMED:-0}"
BATCH_FROZEN="${BATCH_FROZEN:-}"
BATCH_ID="${BATCH_ID:-}"
PLAN_DIGEST="${PLAN_DIGEST:-}"
if [ -n "$PLAN_DIGEST" ]; then
  DIGEST_HEX="${PLAN_DIGEST#sha256:}"
  DIGEST_HEX="$(printf '%s' "$DIGEST_HEX" | tr 'A-F' 'a-f')"
  PLAN_DIGEST="sha256:$DIGEST_HEX"
fi

# 4. 批次冻结、批准摘要一致性、重复请求幂等与离线回执
# 失败路径均不写槽、不改状态、exit 1
if [ -n "$OPT_BATCH_ID" ] && [ -n "$BATCH_FROZEN" ]; then
  if [ "$BATCH_ID" = "$OPT_BATCH_ID" ] || [ -z "$BATCH_ID" ]; then
    echo "error: batch-frozen: 批次 $OPT_BATCH_ID 已冻结（${BATCH_FROZEN}），拒绝再刷" >&2
    exit 1
  fi
fi

if [ -n "$OPT_PLAN_DIGEST" ] && [ -n "$BATCH_ID" ] && [ "$BATCH_ID" = "$OPT_BATCH_ID" ] \
   && [ -n "$PLAN_DIGEST" ] && [ "$PLAN_DIGEST" != "$OPT_PLAN_DIGEST" ]; then
  echo "error: plan-digest-mismatch: 批次 $BATCH_ID 已批准摘要 $PLAN_DIGEST 与本次 $OPT_PLAN_DIGEST 不一致，拒绝写入" >&2
  exit 1
fi

IS_DUPLICATE=0
if [ -n "$PENDING_SLOT" ] && [ "$PENDING_DIGEST" = "sha256:$ACTUAL_SHA" ] \
   && [ "$PENDING_VERSION" = "$OPT_VERSION" ]; then
  if [ -z "$OPT_BATCH_ID" ] || [ "$BATCH_ID" = "$OPT_BATCH_ID" ]; then
    if [ -z "$OPT_PLAN_DIGEST" ] || [ "$PLAN_DIGEST" = "$OPT_PLAN_DIGEST" ]; then
      IS_DUPLICATE=1
    fi
  fi
fi
if [ "$IS_DUPLICATE" -eq 1 ]; then
  echo "rongos-ab-update: already-staged slot $PENDING_SLOT; duplicate request ignored"
  exit 0
fi

EFFECTIVE_BATCH_ID="$BATCH_ID"
if [ -n "$OPT_BATCH_ID" ]; then
  EFFECTIVE_BATCH_ID="$OPT_BATCH_ID"
fi
EFFECTIVE_PLAN_DIGEST="$PLAN_DIGEST"
if [ -n "$OPT_PLAN_DIGEST" ]; then
  EFFECTIVE_PLAN_DIGEST="$OPT_PLAN_DIGEST"
fi

if [ "$OPT_DEVICE_OFFLINE" -eq 1 ]; then
  printf '{"event":"offline","env":"%s","board_serial":"%s","batch_id":"%s","plan_digest":"%s","retry_cursor":%s,"active_slot":"%s","active_version":"%s"}\n' \
    "$OPT_ENV" "$OPT_BOARD_SERIAL" "$EFFECTIVE_BATCH_ID" "$EFFECTIVE_PLAN_DIGEST" "$RETRY_CURSOR" "$ACTIVE_SLOT" "$ACTIVE_VERSION" \
    >> "$STATE_DIR/receipts-$OPT_ENV.jsonl"
  echo "rongos-ab-update: offline board $OPT_BOARD_SERIAL unreachable; no slot written; expansion halted"
  exit 0
fi

if [ "$ACTIVE_SLOT" = "A" ]; then
  TARGET_SLOT="B"
  TARGET_DEV="$SLOT_B"
else
  TARGET_SLOT="A"
  TARGET_DEV="$SLOT_A"
fi

# legacy staged 判定：无新选项且状态尚无 batch 上下文（B.5）
STAGED_LEGACY=0
if [ -z "$OPT_BATCH_ID" ] && [ -z "$OPT_PLAN_DIGEST" ] && [ -z "$BATCH_ID" ]; then
  STAGED_LEGACY=1
fi
NEW_BATCH_ID="$EFFECTIVE_BATCH_ID"
NEW_PLAN_DIGEST="$EFFECTIVE_PLAN_DIGEST"

# 5. 写入非活跃槽(支持块设备或测试常规文件)
dd if="$IMG" of="$TARGET_DEV" bs=4M conv=fsync status=none 2>/dev/null || dd if="$IMG" of="$TARGET_DEV" bs=65536 status=none
sync

# 6. 原子更新 A/B 状态文件(tmp + mv)，固定 14 字段顺序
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
PLAN_DIGEST=$NEW_PLAN_DIGEST
BATCH_ID=$NEW_BATCH_ID
RETRY_CURSOR=$RETRY_CURSOR
BATCH_FROZEN=
DEVICE_CONFIRMED=0
EOF
mv "$TMP_STATE" "$STATE_FILE"
sync

# 7. 归档 staged 回执(按环境分文件)；无 batch 上下文保持 11 册 6 字段逐字行
if [ "$STAGED_LEGACY" -eq 1 ]; then
  printf '{"event":"staged","env":"%s","board_serial":"%s","slot":"%s","version":"%s","image_digest":"%s"}\n' \
    "$OPT_ENV" "$OPT_BOARD_SERIAL" "$TARGET_SLOT" "$OPT_VERSION" "$PENDING_DIGEST_NEW" \
    >> "$STATE_DIR/receipts-$OPT_ENV.jsonl"
else
  printf '{"event":"staged","env":"%s","board_serial":"%s","slot":"%s","version":"%s","image_digest":"%s","plan_digest":"%s","batch_id":"%s","retry_cursor":%s}\n' \
    "$OPT_ENV" "$OPT_BOARD_SERIAL" "$TARGET_SLOT" "$OPT_VERSION" "$PENDING_DIGEST_NEW" \
    "$NEW_PLAN_DIGEST" "$NEW_BATCH_ID" "$RETRY_CURSOR" \
    >> "$STATE_DIR/receipts-$OPT_ENV.jsonl"
fi

echo "rongos-ab-update: staged slot $TARGET_SLOT ($TARGET_DEV); active remains $ACTIVE_SLOT until boot confirm"
