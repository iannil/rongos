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
TEST_BOARDS="$TMP/test-boards.list"

printf 'board-test-1\n# comment\n' > "$TEST_BOARDS"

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
     --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
     --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>/dev/null; then
  echo "FAIL: bad sha256 should have been rejected" >&2
  exit 1
fi
[ "$(cat "$SLOT_B")" = "slot-b-empty" ] || { echo "FAIL: slot B modified on bad sha256" >&2; exit 1; }

# 预置已确认槽 A 的版本，供回滚/确认回执核对
mkdir -p "$STATE_DIR"
printf 'ACTIVE_SLOT=A\nPENDING_SLOT=\nBOOT_ATTEMPTS=0\nMAX_ATTEMPTS=3\nACTIVE_VERSION=v1\n' > "$STATE_DIR/ab_state.env"

# 2. 合法 SHA-256 刷入非活跃槽 B, 并置 PENDING_SLOT=B
"$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v2 --env hil \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" >/dev/null
[ "$(cat "$SLOT_B")" = "slot-rootfs-v2-payload" ] || { echo "FAIL: slot B content mismatch" >&2; exit 1; }

# 3. 模拟连续 3 次启动失败(未 confirm) → 第 4 次 boot-tick 自动回滚至 A
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 1/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 2/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 3/3)"
ROLL_OUT="$("$CONFIRM" --boot-tick --state-dir "$STATE_DIR")"
printf '%s\n' "$ROLL_OUT" > "$TMP/rollback.out"
grep -q "ROLLBACK:A" "$TMP/rollback.out"

# 4. 再次升级至 B 并健康 confirm → ACTIVE_SLOT 永久切换为 B
"$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v3 --env hil \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" >/dev/null
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 1/3)"
"$CONFIRM" --confirm   --state-dir "$STATE_DIR" | grep -q "CONFIRMED:B"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B"

echo "PASS: M9 A/B update, SHA-256 integrity, 3-strike rollback, and boot confirm"

mk_elf() { # mk_elf <path> <aarch64|x86_64> <payload>
  local path="$1" arch="$2" payload="${3:-}"
  printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000' > "$path"
  case "$arch" in
    aarch64) printf '\267\000' >> "$path" ;;
    x86_64)  printf '\076\000' >> "$path" ;;
  esac
  printf '%s' "$payload" >> "$path"
}

# 5. 错架构：ELF 架构与声明不符 → wrong-target 拒绝，槽与状态文件均无写入
BADARCH="$TMP/rootfs-badarch.img"
mk_elf "$BADARCH" x86_64 "bad-arch-v9"
STATE_BEFORE="$(cat "$STATE_DIR/ab_state.env")"
SLOT_A_BEFORE="$(cat "$SLOT_A")"
set +e
OUT="$("$UPDATE" "$BADARCH" --expect-arch aarch64 --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || { echo "FAIL: wrong-arch image should have been rejected" >&2; exit 1; }
case "$OUT" in
  *wrong-target*) ;;
  *) echo "FAIL: wrong-arch rejection should mention wrong-target" >&2; exit 1 ;;
esac
[ "$(cat "$SLOT_A")" = "$SLOT_A_BEFORE" ] || { echo "FAIL: slot A modified on wrong-arch image" >&2; exit 1; }
[ "$(cat "$STATE_DIR/ab_state.env")" = "$STATE_BEFORE" ] || { echo "FAIL: state modified on wrong-arch image" >&2; exit 1; }

# 5b. 空 --expect-arch：显式空值必须在参数解析当场拒绝(exit 2)，槽与状态文件均无写入
cp "$STATE_DIR/ab_state.env" "$TMP/state-before-empty-arch"
cp "$SLOT_A" "$TMP/slot-a-before-empty-arch"
set +e
OUT="$("$UPDATE" "$NEW_IMG" --expect-arch "" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 2 ] || { echo "FAIL: empty --expect-arch should exit 2 (got rc=$RC)" >&2; exit 1; }
case "$OUT" in
  *expect-arch*) ;;
  *) echo "FAIL: empty --expect-arch rejection should mention expect-arch" >&2; exit 1 ;;
esac
cmp -s "$SLOT_A" "$TMP/slot-a-before-empty-arch" || { echo "FAIL: slot A modified on empty --expect-arch" >&2; exit 1; }
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-empty-arch" || { echo "FAIL: state modified on empty --expect-arch" >&2; exit 1; }

# 5c. 空 --env：显式空值必须在参数解析当场拒绝(exit 2)，槽与状态文件均无写入
cp "$STATE_DIR/ab_state.env" "$TMP/state-before-empty-env"
cp "$SLOT_A" "$TMP/slot-a-before-empty-env"
set +e
OUT="$("$UPDATE" "$NEW_IMG" --expect-arch aarch64 --version v7 --env "" \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 2 ] || { echo "FAIL: empty --env should exit 2 (got rc=$RC)" >&2; exit 1; }
case "$OUT" in
  *--env*) ;;
  *) echo "FAIL: empty --env rejection should mention --env" >&2; exit 1 ;;
esac
cmp -s "$SLOT_A" "$TMP/slot-a-before-empty-env" || { echo "FAIL: slot A modified on empty --env" >&2; exit 1; }
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-empty-env" || { echo "FAIL: state modified on empty --env" >&2; exit 1; }

# 6. 未授权板：不在测试板灰度名单 → board-not-authorized 拒绝，槽与状态文件均无写入
GOODARCH="$TMP/rootfs-arch.img"
mk_elf "$GOODARCH" aarch64 "arch-v4"
if command -v sha256sum >/dev/null 2>&1; then
  ARCH_SHA=$(sha256sum "$GOODARCH" | awk '{print $1}')
else
  ARCH_SHA=$(shasum -a 256 "$GOODARCH" | awk '{print $1}')
fi
STATE_BEFORE="$(cat "$STATE_DIR/ab_state.env")"
SLOT_A_BEFORE="$(cat "$SLOT_A")"
set +e
OUT="$("$UPDATE" "$GOODARCH" --sha256 "$ARCH_SHA" --expect-arch aarch64 \
  --board-serial board-other --test-boards "$TEST_BOARDS" --version v4 --env hil \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -ne 0 ] || { echo "FAIL: unauthorized board should have been rejected" >&2; exit 1; }
case "$OUT" in
  *board-not-authorized*) ;;
  *) echo "FAIL: unauthorized board rejection should mention board-not-authorized" >&2; exit 1 ;;
esac
[ "$(cat "$SLOT_A")" = "$SLOT_A_BEFORE" ] || { echo "FAIL: slot A modified on unauthorized board" >&2; exit 1; }
[ "$(cat "$STATE_DIR/ab_state.env")" = "$STATE_BEFORE" ] || { echo "FAIL: state modified on unauthorized board" >&2; exit 1; }

# 7. 测试板灰度升级 v4，3 次 tick 后自动回退并归档 boot-reverted 回执
RECEIPTS_HIL="$STATE_DIR/receipts-hil.jsonl"
OUT="$("$UPDATE" "$GOODARCH" --sha256 "$ARCH_SHA" --expect-arch aarch64 \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" --version v4 --env hil \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B")"
case "$OUT" in
  *"staged slot A"*) ;;
  *) echo "FAIL: grey-release update did not stage slot A" >&2; exit 1 ;;
esac
grep -aq "arch-v4" "$SLOT_A" || { echo "FAIL: slot A missing arch-v4 payload" >&2; exit 1; }
grep -Fqx -- "{\"event\":\"staged\",\"env\":\"hil\",\"board_serial\":\"board-test-1\",\"slot\":\"A\",\"version\":\"v4\",\"image_digest\":\"sha256:$ARCH_SHA\"}" "$RECEIPTS_HIL" \
  || { echo "FAIL: staged receipt missing expected fields" >&2; exit 1; }
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 1/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 2/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 3/3)"
ROLL_OUT="$("$CONFIRM" --boot-tick --state-dir "$STATE_DIR")"
case "$ROLL_OUT" in
  *"ROLLBACK:B"*) ;;
  *) echo "FAIL: boot-tick rollback should output ROLLBACK:B" >&2; exit 1 ;;
esac
case "$ROLL_OUT" in
  *"boot-reverted: restored slot B version v3; failed slot A version v4; board board-test-1"*) ;;
  *) echo "FAIL: boot-tick rollback should output boot-reverted line" >&2; exit 1 ;;
esac
grep -Fqx -- '{"event":"boot-reverted","env":"hil","board_serial":"board-test-1","restored_slot":"B","restored_version":"v3","failed_slot":"A","failed_version":"v4","attempts":3}' "$RECEIPTS_HIL" \
  || { echo "FAIL: boot-reverted receipt missing expected fields" >&2; exit 1; }

# 8. 复测升级 v5 并确认，归档 boot-confirmed 回执
"$UPDATE" "$GOODARCH" --sha256 "$ARCH_SHA" --expect-arch aarch64 \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" --version v5 --env hil \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" >/dev/null
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 1/3)"
"$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -q "CONFIRMED:A"
grep -Fqx -- '{"event":"boot-confirmed","env":"hil","board_serial":"board-test-1","active_slot":"A","active_version":"v5","previous_slot":"B","previous_version":"v3"}' "$RECEIPTS_HIL" \
  || { echo "FAIL: boot-confirmed receipt missing expected fields" >&2; exit 1; }
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A"

# 9. 分环境归档：qemu 环境的 staged 回执独立写入 receipts-qemu.jsonl
RECEIPTS_QEMU="$STATE_DIR/receipts-qemu.jsonl"
"$UPDATE" "$GOODARCH" --sha256 "$ARCH_SHA" --expect-arch aarch64 \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" --version v6 --env qemu \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" >/dev/null
[ -f "$RECEIPTS_QEMU" ] || { echo "FAIL: qemu receipt file was not created" >&2; exit 1; }
grep -Fq '"event":"staged"' "$RECEIPTS_QEMU" || { echo "FAIL: qemu receipt missing staged event" >&2; exit 1; }
grep -Fq '"env":"qemu"' "$RECEIPTS_QEMU" || { echo "FAIL: qemu receipt missing env qemu" >&2; exit 1; }
if grep -Fq '"env":"qemu"' "$RECEIPTS_HIL"; then
  echo "FAIL: hil receipt archive should not contain qemu records" >&2
  exit 1
fi
if [ "$RECEIPTS_HIL" -ef "$RECEIPTS_QEMU" ]; then
  echo "FAIL: hil and qemu receipts must be separate archive files" >&2
  exit 1
fi
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:B (attempt 1/3)"
"$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -q "CONFIRMED:B"

echo "PASS: embedded grey release on test boards, wrong-target no-write, boot-reverted receipts and per-env archives"
