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
EOF
  mv "$tmp" "$STATE_FILE"
  sync
}

if [ "$MODE" = "tick" ]; then
  if [ -n "$PENDING_SLOT" ]; then
    BOOT_ATTEMPTS=$((BOOT_ATTEMPTS + 1))
    if [ "$BOOT_ATTEMPTS" -gt "$MAX_ATTEMPTS" ]; then
      echo "rongos-ab: pending slot $PENDING_SLOT exceeded max attempts ($MAX_ATTEMPTS) — rolling back to $ACTIVE_SLOT"
      PENDING_SLOT=""
      BOOT_ATTEMPTS=0
      write_state
      echo "ROLLBACK:$ACTIVE_SLOT"
      exit 0
    fi
    write_state
    echo "BOOT:$PENDING_SLOT (attempt $BOOT_ATTEMPTS/$MAX_ATTEMPTS)"
  else
    echo "BOOT:$ACTIVE_SLOT"
  fi
elif [ "$MODE" = "confirm" ]; then
  if [ -n "$PENDING_SLOT" ]; then
    ACTIVE_SLOT="$PENDING_SLOT"
    PENDING_SLOT=""
    BOOT_ATTEMPTS=0
    write_state
    echo "CONFIRMED:$ACTIVE_SLOT"
  else
    echo "UNCHANGED:$ACTIVE_SLOT"
  fi
fi
