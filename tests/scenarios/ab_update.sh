#!/usr/bin/env bash
# tests/scenarios/ab_update.sh — M9 A/B 原子升级、SHA-256 防篡改与 3 次失败自动回滚自动化验证
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
UPDATE="$ROOT_DIR/board/scripts/rongos-ab-update.sh"
CONFIRM="$ROOT_DIR/board/scripts/rongos-boot-confirm.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

STATE_DIR="$TMP/boot/rongos"
SLOT_A="$TMP/slot_a.img"
SLOT_B="$TMP/slot_b.img"
NEW_IMG="$TMP/rootfs-v2.img"

printf 'slot-a-v1' > "$SLOT_A"
printf 'slot-b-empty' > "$SLOT_B"
printf 'slot-rootfs-v2-payload' > "$NEW_IMG"

if command -v sha256sum >/dev/null 2>&1; then
  GOOD_SHA=$(sha256sum "$NEW_IMG" | awk '{print $1}')
else
  GOOD_SHA=$(shasum -a 256 "$NEW_IMG" | awk '{print $1}')
fi

# 1. 错误 SHA-256 必须拒绝刷入
if "$UPDATE" "$NEW_IMG" --sha256 "0000000000000000000000000000000000000000000000000000000000000000" \
     --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>/dev/null; then
  echo "FAIL: bad sha256 should have been rejected" >&2
  exit 1
fi
[ "$(cat "$SLOT_B")" = "slot-b-empty" ] || { echo "FAIL: slot B modified on bad sha256" >&2; exit 1; }

# 2. 合法 SHA-256 刷入非活跃槽 B, 并置 PENDING_SLOT=B
"$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" >/dev/null
[ "$(cat "$SLOT_B")" = "slot-rootfs-v2-payload" ] || { echo "FAIL: slot B content mismatch" >&2; exit 1; }

# 3. 模拟连续 3 次启动失败(未 confirm) → 第 4 次 boot-tick 自动回滚至 A
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 1/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 2/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 3/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "ROLLBACK:A"

# 4. 再次升级至 B 并健康 confirm → ACTIVE_SLOT 永久切换为 B
"$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" >/dev/null
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 1/3)"
"$CONFIRM" --confirm   --state-dir "$STATE_DIR" | grep -q "CONFIRMED:B"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B"

echo "PASS: M9 A/B update, SHA-256 integrity, 3-strike rollback, and boot confirm"
