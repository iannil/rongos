#!/usr/bin/env bash
# rongos-ab-update.sh — M9 原子 A/B 分区升级工具
# 用法: rongos-ab-update.sh <rootfs.img> [--sha256 <hex>] [--state-dir /boot/rongos] [--slot-a /dev/mmcblk0p2] [--slot-b /dev/mmcblk0p3]
#   [--board-serial SERIAL] [--test-boards FILE] [--expect-arch aarch64|x86_64] [--version VER] [--env qemu|hil|board]
#   [--batch-id ID --plan-digest <hex|sha256:hex>] [--retry-cursor N] [--device-offline] [--switch-batch|--migrate-batch --authorized-by ACTOR --approval-id ID]
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "usage: $0 <rootfs.img> [--sha256 <hex>] [--state-dir DIR] [--slot-a DEV] [--slot-b DEV] [--board-serial SERIAL] [--test-boards FILE] [--expect-arch aarch64|x86_64] [--version VER] [--env qemu|hil|board] [--batch-id ID --plan-digest <hex|sha256:hex>] [--retry-cursor N] [--device-offline] [--switch-batch|--migrate-batch --authorized-by ACTOR --approval-id ID]" >&2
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
OPT_CURSOR=0
TRANSITION=""
APPROVAL_ID=""
OPT_AUTHORIZED_BY=""

while [ $# -gt 0 ]; do
  # 缺值时不能把后续选项（尤其是 --device-offline）吞作版本、板号或路径。
  case "$1" in
    --switch-batch|--migrate-batch)
      [ -z "$TRANSITION" ] || { echo 'error: conflicting transitions' >&2; exit 2; }
      TRANSITION=${1#--}; TRANSITION=${TRANSITION%-batch}; shift; continue ;;
  esac
  if [ "$1" != --device-offline ] && [[ "${2:-}" == --* ]]; then
    echo "error: $1 requires a value" >&2
    exit 2
  fi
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
    --retry-cursor) case "${2:-}" in ''|*[!0-9]*) echo 'error: invalid --retry-cursor' >&2; exit 2 ;; esac
                    OPT_CURSOR="$2"; shift 2 ;;
    --approval-id)  [ $# -ge 2 ] || exit 2; APPROVAL_ID="$2"; shift 2 ;;
    --authorized-by) [ $# -ge 2 ] || exit 2; OPT_AUTHORIZED_BY="$2"; shift 2 ;;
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
# shellcheck source=rongos-boot-confirm.sh
. "$(dirname "$0")/rongos-boot-confirm.sh"
load_ab_state

# 4. 从持久化上下文判断批次约束。拒绝不写槽、不改 ab_state.env。
reject_update() {
  local reason="$1" archive="$OPT_ENV"
  if [ -n "$TARGET_BATCH$TARGET_PLAN" ]; then archive="$TARGET_ENV"; fi
  echo "error: $reason: board $OPT_BOARD_SERIAL batch $OPT_BATCH_ID rejected" >&2
  printf '{"event":"update-rejected","reason":"%s","env":"%s","board_serial":"%s","batch_id":"%s","plan_digest":"%s","retry_cursor":%s,"requested_env":"%s","requested_board":"%s","requested_batch":"%s","requested_plan":"%s"}\n' \
    "$reason" "$archive" "$BOARD_SERIAL" "$BATCH_ID" "$PLAN_DIGEST" "$RETRY_CURSOR" \
    "$OPT_ENV" "$OPT_BOARD_SERIAL" "$OPT_BATCH_ID" "$OPT_PLAN_DIGEST" >> "$STATE_DIR/receipts-$archive.jsonl"
  exit 1
}

[ -z "$BATCH_FROZEN" ] || reject_update batch-frozen
if [ -n "$TARGET_BATCH$TARGET_PLAN$OPT_BATCH_ID$OPT_PLAN_DIGEST$TRANSITION" ]; then
  [ -n "$OPT_BATCH_ID" ] && [ -n "$OPT_PLAN_DIGEST" ] || reject_update batch-context-required
fi
if [ -n "$TARGET_BATCH$TARGET_PLAN" ]; then
  [ "$TARGET_BOARD" = "$OPT_BOARD_SERIAL" ] && [ "$TARGET_ENV" = "$OPT_ENV" ] || reject_update batch-target-mismatch
  if [ -z "$TRANSITION" ]; then
    [ "$TARGET_BATCH" = "$OPT_BATCH_ID" ] || reject_update batch-id-mismatch
    [ "$TARGET_PLAN" = "$OPT_PLAN_DIGEST" ] || reject_update plan-digest-mismatch
  fi
fi
if [ -n "$TRANSITION" ]; then
  [ "$OFFLINE" = 0 ] && [ "$OPT_DEVICE_OFFLINE" = 0 ] || reject_update reconcile-required
  [ -n "$TARGET_BATCH$TARGET_PLAN" ] || reject_update batch-context-required
  if [ "$TRANSITION" = switch ]; then
    [ -n "$BATCH_ID" ] && [ -n "$PLAN_DIGEST" ] && [ -z "$PENDING_SLOT" ] && \
      [ "$DEVICE_CONFIRMED" = 1 ] && [ -n "$ACTIVE_DIGEST" ] || reject_update batch-not-complete
    [ "$OPT_BATCH_ID" != "$BATCH_ID" ] && [ "$SEEN_BATCH" = 0 ] || reject_update stale-batch
  else
    [ -z "$TARGET_BATCH" ] || [ -z "$TARGET_PLAN" ] || reject_update already-bound
    [ -z "$TARGET_BATCH" ] || [ "$TARGET_BATCH" = "$OPT_BATCH_ID" ] || reject_update batch-id-mismatch
    [ -z "$TARGET_PLAN" ] || [ "$TARGET_PLAN" = "$OPT_PLAN_DIGEST" ] || reject_update plan-digest-mismatch
    if [ -n "$PENDING_SLOT" ]; then
      [ "$HAS_BATCH" = 1 ] || reject_update pending-conflict
      [ "$PENDING_SLOT" = "$STAGED_SLOT" ] && [ "$PENDING_VERSION" = "$STAGED_VERSION" ] && \
        [ "$PENDING_VERSION" = "$OPT_VERSION" ] && [ "$PENDING_DIGEST" = "$STAGED_DIGEST" ] && \
        [ "$PENDING_DIGEST" = "sha256:$ACTUAL_SHA" ] || reject_update pending-conflict
    fi
  fi
elif [ -n "$OPT_AUTHORIZED_BY$APPROVAL_ID" ]; then
  reject_update unexpected-approval
fi
# 首次绑定单独起轮，不继承未绑定槽的回退游标。先检查请求，再记离线或暂存。
if [ -n "$OPT_BATCH_ID" ]; then
  if [ "$HAS_BATCH" = 0 ]; then RETRY_CURSOR=0; fi
  [ "$OPT_CURSOR" = "$RETRY_CURSOR" ] || reject_update stale-request
fi

if [ "$OPT_DEVICE_OFFLINE" -eq 1 ]; then
  printf '{"event":"offline","env":"%s","board_serial":"%s","batch_id":"%s","plan_digest":"%s","retry_cursor":%s,"active_slot":"%s","active_version":"%s"}\n' \
    "$OPT_ENV" "$OPT_BOARD_SERIAL" "$OPT_BATCH_ID" "$OPT_PLAN_DIGEST" "$RETRY_CURSOR" "$ACTIVE_SLOT" "$ACTIVE_VERSION" \
    >> "$STATE_DIR/receipts-$OPT_ENV.jsonl"
  echo "rongos-ab-update: offline board $OPT_BOARD_SERIAL unreachable; no slot written; expansion halted"
  exit 0
fi
[ "$OFFLINE" = 0 ] || reject_update reconcile-required

if [ -n "$TRANSITION" ]; then
  use_approval "$TRANSITION" "$OPT_BATCH_ID" "$OPT_PLAN_DIGEST" "$OPT_VERSION" "sha256:$ACTUAL_SHA" reject_update
  if [ "$TRANSITION" = migrate ] && [ -n "$PENDING_SLOT" ]; then
    # 补齐旧待验槽的归属，不重写槽、不重置试启次数。
    BATCH_ID=$OPT_BATCH_ID PLAN_DIGEST=$OPT_PLAN_DIGEST DEVICE_CONFIRMED=0
    printf '{"event":"batch-migrated","env":"%s","board_serial":"%s","slot":"%s","version":"%s","image_digest":"%s","plan_digest":"%s","batch_id":"%s","retry_cursor":%s}\n' \
      "$ENV" "$BOARD_SERIAL" "$PENDING_SLOT" "$PENDING_VERSION" "$PENDING_DIGEST" "$PLAN_DIGEST" "$BATCH_ID" "$RETRY_CURSOR" >> "$STATE_DIR/receipts-$ENV.jsonl"
    write_state
    echo "rongos-ab-update: migrated pending slot $PENDING_SLOT"
    exit 0
  fi
  if [ "$TRANSITION" = switch ]; then RETRY_CURSOR=0; fi
elif [ -n "$PENDING_SLOT" ]; then
  if [ "$PENDING_DIGEST" = "sha256:$ACTUAL_SHA" ] && [ "$PENDING_VERSION" = "$OPT_VERSION" ] \
      && [ "$BATCH_ID" = "$OPT_BATCH_ID" ]; then
    echo "rongos-ab-update: already-staged slot $PENDING_SLOT; duplicate request ignored"
    exit 0
  fi
  if [ -n "$OPT_BATCH_ID" ]; then reject_update pending-conflict; fi
elif [ "$HAS_BATCH" = 1 ]; then
  # 解冻会清除本轮确认状态，但不能解除同一批次内已确认版本的镜像绑定。
  [ -z "$CONFIRMED_DIGEST" ] || [ "$CONFIRMED_DIGEST" = "sha256:$ACTUAL_SHA" ] || reject_update image-digest-mismatch
  if [ "$DEVICE_CONFIRMED" = 1 ]; then
    [ -n "$ACTIVE_DIGEST" ] || reject_update missing-stage
    if [ "$ACTIVE_VERSION" = "$OPT_VERSION" ]; then
      [ "$ACTIVE_DIGEST" = "sha256:$ACTUAL_SHA" ] || reject_update image-digest-mismatch
      echo "rongos-ab-update: already-confirmed slot $ACTIVE_SLOT; duplicate request ignored"
      exit 0
    fi
    [ -z "$CONFIRMED_DIGEST" ] && [ "$PREVIOUS_ROUND" = 0 ] || reject_update stale-request
  fi
fi

if [ "$ACTIVE_SLOT" = "A" ]; then
  TARGET_SLOT="B"
  TARGET_DEV="$SLOT_B"
else
  TARGET_SLOT="A"
  TARGET_DEV="$SLOT_A"
fi

# 5. 写入非活跃槽(支持块设备或测试常规文件)
dd if="$IMG" of="$TARGET_DEV" bs=4M conv=fsync status=none 2>/dev/null || dd if="$IMG" of="$TARGET_DEV" bs=65536 status=none
sync

# 6. 原子更新 A/B 状态文件(tmp + mv)，固定 14 字段顺序
PENDING_DIGEST_NEW="sha256:$ACTUAL_SHA"
PENDING_SLOT=$TARGET_SLOT PENDING_VERSION=$OPT_VERSION PENDING_DIGEST=$PENDING_DIGEST_NEW
BOOT_ATTEMPTS=0 DEVICE_CONFIRMED=0
BOARD_SERIAL=$OPT_BOARD_SERIAL ENV=$OPT_ENV PLAN_DIGEST=$OPT_PLAN_DIGEST BATCH_ID=$OPT_BATCH_ID
write_state

# 7. 归档 staged 回执(按环境分文件)；无 batch 上下文保持 11 册 6 字段逐字行
if [ -z "$OPT_BATCH_ID" ]; then
  printf '{"event":"staged","env":"%s","board_serial":"%s","slot":"%s","version":"%s","image_digest":"%s"}\n' \
    "$OPT_ENV" "$OPT_BOARD_SERIAL" "$TARGET_SLOT" "$OPT_VERSION" "$PENDING_DIGEST_NEW" \
    >> "$STATE_DIR/receipts-$OPT_ENV.jsonl"
else
  printf '{"event":"staged","env":"%s","board_serial":"%s","slot":"%s","version":"%s","image_digest":"%s","plan_digest":"%s","batch_id":"%s","retry_cursor":%s}\n' \
    "$OPT_ENV" "$OPT_BOARD_SERIAL" "$TARGET_SLOT" "$OPT_VERSION" "$PENDING_DIGEST_NEW" \
    "$OPT_PLAN_DIGEST" "$OPT_BATCH_ID" "$RETRY_CURSOR" \
    >> "$STATE_DIR/receipts-$OPT_ENV.jsonl"
fi

echo "rongos-ab-update: staged slot $TARGET_SLOT ($TARGET_DEV); active remains $ACTIVE_SLOT until boot confirm"
