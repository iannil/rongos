#!/usr/bin/env bash
# rongos-boot-confirm.sh — M9 启动阶段 A/B 试启计数、自动回滚、授权回退与健康确认
# 用法:
#   rongos-boot-confirm.sh --boot-tick [--state-dir /boot/rongos]   # 启动早期递增尝试次数,超限自动回滚
#   rongos-boot-confirm.sh --confirm   [--state-dir /boot/rongos]   # agentd+gateway 健康后锁定新槽
#   rongos-boot-confirm.sh --rollback --authorized-by <ACTOR> [--state-dir /boot/rongos]  # 授权回退并推进重试游标
#   rongos-boot-confirm.sh --reconcile [--state-dir /boot/rongos]   # 离线回连对账(只读状态,写 reconciled 回执)
set -euo pipefail

MODE=""
STATE_DIR="/boot/rongos"
OPT_AUTHORIZED_BY=""
AUTHORIZED_BY_GIVEN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --boot-tick)
      if [ -n "$MODE" ]; then
        echo "error: --boot-tick/--confirm/--rollback/--reconcile 互斥" >&2
        exit 2
      fi
      MODE="tick"; shift ;;
    --confirm)
      if [ -n "$MODE" ]; then
        echo "error: --boot-tick/--confirm/--rollback/--reconcile 互斥" >&2
        exit 2
      fi
      MODE="confirm"; shift ;;
    --rollback)
      if [ -n "$MODE" ]; then
        echo "error: --boot-tick/--confirm/--rollback/--reconcile 互斥" >&2
        exit 2
      fi
      MODE="rollback"; shift ;;
    --reconcile)
      if [ -n "$MODE" ]; then
        echo "error: --boot-tick/--confirm/--rollback/--reconcile 互斥" >&2
        exit 2
      fi
      MODE="reconcile"; shift ;;
    --authorized-by)
      [ $# -ge 2 ] || { echo "error: --authorized-by requires a value" >&2; exit 2; }
      OPT_AUTHORIZED_BY="$2"; AUTHORIZED_BY_GIVEN=1; shift 2 ;;
    --state-dir)
      [ $# -ge 2 ] || { echo "error: --state-dir requires a value" >&2; exit 2; }
      STATE_DIR="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$MODE" ]; then
  echo "usage: $0 --boot-tick|--confirm|--rollback --authorized-by ACTOR|--reconcile [--state-dir DIR]" >&2
  exit 2
fi

if [ "$MODE" = "rollback" ]; then
  if [ "$AUTHORIZED_BY_GIVEN" -ne 1 ] || [ -z "$OPT_AUTHORIZED_BY" ]; then
    echo "error: --rollback requires non-empty --authorized-by <ACTOR>" >&2
    exit 2
  fi
  case "$OPT_AUTHORIZED_BY" in
    *[!A-Za-z0-9._@-]*) echo "error: invalid --authorized-by: $OPT_AUTHORIZED_BY" >&2; exit 2 ;;
  esac
  if [ "${#OPT_AUTHORIZED_BY}" -gt 128 ]; then
    echo "error: invalid --authorized-by: too long (max 128)" >&2
    exit 2
  fi
elif [ "$AUTHORIZED_BY_GIVEN" -eq 1 ]; then
  echo "error: --authorized-by is only valid with --rollback" >&2
  exit 2
fi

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

HAS_BATCH=0
if [ -n "$BATCH_ID" ] || [ -n "$PLAN_DIGEST" ]; then
  HAS_BATCH=1
fi

write_state() {
  local tmp="$STATE_FILE.tmp.$$"
  cat > "$tmp" <<EOF
ACTIVE_SLOT=$ACTIVE_SLOT
PENDING_SLOT=$PENDING_SLOT
BOOT_ATTEMPTS=$BOOT_ATTEMPTS
MAX_ATTEMPTS=$MAX_ATTEMPTS
ACTIVE_VERSION=$ACTIVE_VERSION
PENDING_VERSION=$PENDING_VERSION
PENDING_DIGEST=$PENDING_DIGEST
BOARD_SERIAL=$BOARD_SERIAL
ENV=$ENV
PLAN_DIGEST=$PLAN_DIGEST
BATCH_ID=$BATCH_ID
RETRY_CURSOR=$RETRY_CURSOR
BATCH_FROZEN=$BATCH_FROZEN
DEVICE_CONFIRMED=$DEVICE_CONFIRMED
EOF
  mv "$tmp" "$STATE_FILE"
  sync
}

if [ "$MODE" = "tick" ]; then
  if [ -n "$PENDING_SLOT" ]; then
    BOOT_ATTEMPTS=$((BOOT_ATTEMPTS + 1))
    if [ "$BOOT_ATTEMPTS" -gt "$MAX_ATTEMPTS" ]; then
      FAILED_SLOT="$PENDING_SLOT"
      FAILED_VERSION="$PENDING_VERSION"
      echo "rongos-ab: pending slot $FAILED_SLOT exceeded max attempts ($MAX_ATTEMPTS) — rolling back to $ACTIVE_SLOT"
      PENDING_SLOT=""
      PENDING_VERSION=""
      PENDING_DIGEST=""
      BOOT_ATTEMPTS=0
      if [ "$HAS_BATCH" -eq 1 ]; then
        # 失败冻结扩批：记录冻结原因并追加 batch-frozen 回执
        BATCH_FROZEN="boot-reverted"
        write_state
        printf '{"event":"boot-reverted","env":"%s","board_serial":"%s","restored_slot":"%s","restored_version":"%s","failed_slot":"%s","failed_version":"%s","attempts":%s,"plan_digest":"%s","batch_id":"%s","retry_cursor":%s}\n' \
          "$ENV" "$BOARD_SERIAL" "$ACTIVE_SLOT" "$ACTIVE_VERSION" "$FAILED_SLOT" "$FAILED_VERSION" "$MAX_ATTEMPTS" \
          "$PLAN_DIGEST" "$BATCH_ID" "$RETRY_CURSOR" \
          >> "$STATE_DIR/receipts-$ENV.jsonl"
        printf '{"event":"batch-frozen","env":"%s","board_serial":"%s","batch_id":"%s","plan_digest":"%s","reason":"boot-reverted","attempts":%s}\n' \
          "$ENV" "$BOARD_SERIAL" "$BATCH_ID" "$PLAN_DIGEST" "$MAX_ATTEMPTS" \
          >> "$STATE_DIR/receipts-$ENV.jsonl"
      else
        write_state
        printf '{"event":"boot-reverted","env":"%s","board_serial":"%s","restored_slot":"%s","restored_version":"%s","failed_slot":"%s","failed_version":"%s","attempts":%s}\n' \
          "$ENV" "$BOARD_SERIAL" "$ACTIVE_SLOT" "$ACTIVE_VERSION" "$FAILED_SLOT" "$FAILED_VERSION" "$MAX_ATTEMPTS" \
          >> "$STATE_DIR/receipts-$ENV.jsonl"
      fi
      echo "ROLLBACK:$ACTIVE_SLOT"
      echo "boot-reverted: restored slot $ACTIVE_SLOT version $ACTIVE_VERSION; failed slot $FAILED_SLOT version $FAILED_VERSION; board $BOARD_SERIAL"
      exit 0
    fi
    write_state
    echo "BOOT:$PENDING_SLOT (attempt $BOOT_ATTEMPTS/$MAX_ATTEMPTS)"
  else
    echo "BOOT:$ACTIVE_SLOT"
  fi
elif [ "$MODE" = "confirm" ]; then
  if [ -n "$PENDING_SLOT" ]; then
    PREV_SLOT="$ACTIVE_SLOT"
    PREV_VERSION="$ACTIVE_VERSION"
    ACTIVE_SLOT="$PENDING_SLOT"
    ACTIVE_VERSION="$PENDING_VERSION"
    PENDING_SLOT=""
    PENDING_VERSION=""
    PENDING_DIGEST=""
    BOOT_ATTEMPTS=0
    DEVICE_CONFIRMED=1
    write_state
    if [ "$HAS_BATCH" -eq 1 ]; then
      printf '{"event":"boot-confirmed","env":"%s","board_serial":"%s","active_slot":"%s","active_version":"%s","previous_slot":"%s","previous_version":"%s","plan_digest":"%s","batch_id":"%s","retry_cursor":%s,"device_confirmed":true}\n' \
        "$ENV" "$BOARD_SERIAL" "$ACTIVE_SLOT" "$ACTIVE_VERSION" "$PREV_SLOT" "$PREV_VERSION" \
        "$PLAN_DIGEST" "$BATCH_ID" "$RETRY_CURSOR" \
        >> "$STATE_DIR/receipts-$ENV.jsonl"
    else
      printf '{"event":"boot-confirmed","env":"%s","board_serial":"%s","active_slot":"%s","active_version":"%s","previous_slot":"%s","previous_version":"%s"}\n' \
        "$ENV" "$BOARD_SERIAL" "$ACTIVE_SLOT" "$ACTIVE_VERSION" "$PREV_SLOT" "$PREV_VERSION" \
        >> "$STATE_DIR/receipts-$ENV.jsonl"
    fi
    echo "CONFIRMED:$ACTIVE_SLOT"
  else
    echo "UNCHANGED:$ACTIVE_SLOT"
  fi
elif [ "$MODE" = "rollback" ]; then
  if [ -n "$PENDING_SLOT" ]; then
    FAILED_SLOT="$PENDING_SLOT"
    FAILED_VERSION="$PENDING_VERSION"
    RESTORED_SLOT="$ACTIVE_SLOT"
    RESTORED_VERSION="$ACTIVE_VERSION"
    PENDING_SLOT=""
    PENDING_VERSION=""
    PENDING_DIGEST=""
    BOOT_ATTEMPTS=0
    BATCH_FROZEN=""
    RETRY_CURSOR=$((RETRY_CURSOR + 1))
    write_state
    printf '{"event":"rollback","env":"%s","board_serial":"%s","failed_slot":"%s","failed_version":"%s","restored_slot":"%s","restored_version":"%s","authorized_by":"%s","batch_id":"%s","plan_digest":"%s","retry_cursor":%s}\n' \
      "$ENV" "$BOARD_SERIAL" "$FAILED_SLOT" "$FAILED_VERSION" "$RESTORED_SLOT" "$RESTORED_VERSION" \
      "$OPT_AUTHORIZED_BY" "$BATCH_ID" "$PLAN_DIGEST" "$RETRY_CURSOR" \
      >> "$STATE_DIR/receipts-$ENV.jsonl"
    echo "ROLLBACK:$RESTORED_SLOT"
    echo "rollback-authorized: restored slot $RESTORED_SLOT version $RESTORED_VERSION by $OPT_AUTHORIZED_BY; failed slot $FAILED_SLOT version $FAILED_VERSION; board $BOARD_SERIAL"
  else
    echo "UNCHANGED:$ACTIVE_SLOT"
  fi
elif [ "$MODE" = "reconcile" ]; then
  if [ "$DEVICE_CONFIRMED" = "1" ]; then
    DC_BOOL="true"
  else
    DC_BOOL="false"
  fi
  printf '{"event":"reconciled","env":"%s","board_serial":"%s","active_slot":"%s","active_version":"%s","pending_slot":"%s","pending_version":"%s","batch_id":"%s","plan_digest":"%s","retry_cursor":%s,"device_confirmed":%s}\n' \
    "$ENV" "$BOARD_SERIAL" "$ACTIVE_SLOT" "$ACTIVE_VERSION" "$PENDING_SLOT" "$PENDING_VERSION" \
    "$BATCH_ID" "$PLAN_DIGEST" "$RETRY_CURSOR" "$DC_BOOL" \
    >> "$STATE_DIR/receipts-$ENV.jsonl"
  echo "RECONCILED:$ACTIVE_SLOT $ACTIVE_VERSION"
fi
