#!/usr/bin/env bash
# rongos-boot-confirm.sh — M9 启动阶段 A/B 试启计数、自动回滚与健康确认
# 用法:
#   rongos-boot-confirm.sh --boot-tick [--state-dir /boot/rongos]   # 启动早期递增尝试次数,超限自动回滚
#   rongos-boot-confirm.sh --confirm   [--state-dir /boot/rongos]   # agentd+gateway 健康后锁定新槽
set -euo pipefail

MODE=""
STATE_DIR="/boot/rongos"

while [ $# -gt 0 ]; do
  case "$1" in
    --boot-tick) MODE="tick"; shift ;;
    --confirm)   MODE="confirm"; shift ;;
    --state-dir) STATE_DIR="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ -n "$MODE" ] || { echo "usage: $0 --boot-tick|--confirm [--state-dir DIR]" >&2; exit 2; }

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
      write_state
      printf '{"event":"boot-reverted","env":"%s","board_serial":"%s","restored_slot":"%s","restored_version":"%s","failed_slot":"%s","failed_version":"%s","attempts":%s}\n' \
        "$ENV" "$BOARD_SERIAL" "$ACTIVE_SLOT" "$ACTIVE_VERSION" "$FAILED_SLOT" "$FAILED_VERSION" "$MAX_ATTEMPTS" \
        >> "$STATE_DIR/receipts-$ENV.jsonl"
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
    write_state
    printf '{"event":"boot-confirmed","env":"%s","board_serial":"%s","active_slot":"%s","active_version":"%s","previous_slot":"%s","previous_version":"%s"}\n' \
      "$ENV" "$BOARD_SERIAL" "$ACTIVE_SLOT" "$ACTIVE_VERSION" "$PREV_SLOT" "$PREV_VERSION" \
      >> "$STATE_DIR/receipts-$ENV.jsonl"
    echo "CONFIRMED:$ACTIVE_SLOT"
  else
    echo "UNCHANGED:$ACTIVE_SLOT"
  fi
fi
