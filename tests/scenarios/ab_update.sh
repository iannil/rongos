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

# ===== 13.2 批次、批准摘要传送、幂等、失败冻结、授权回退、复测对账与离线 =====
RECEIPTS_BOARD="$STATE_DIR/receipts-board.jsonl"

# 10. 批次与批准摘要：非法参数 exit 2；同一批准摘要按环境及设备批次传送并记录重试游标
cp "$STATE_DIR/ab_state.env" "$TMP/state-before-batch-args"
set +e
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env board \
  --plan-digest "" --batch-id b1 --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 2 ] || { echo "FAIL: empty --plan-digest should exit 2 (got rc=$RC)" >&2; exit 1; }
set +e
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env board \
  --plan-digest "$GOOD_SHA" --batch-id "bad/id" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 2 ] || { echo "FAIL: invalid --batch-id should exit 2 (got rc=$RC)" >&2; exit 1; }
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-batch-args" || { echo "FAIL: state modified on invalid batch/digest args" >&2; exit 1; }

OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env board \
  --batch-id b1 --plan-digest "$GOOD_SHA" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B")"
case "$OUT" in
  *"staged slot A"*) ;;
  *) echo "FAIL: batched update did not stage slot A" >&2; exit 1 ;;
esac
grep -Fqx -- "{\"event\":\"staged\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"slot\":\"A\",\"version\":\"v8\",\"image_digest\":\"sha256:$GOOD_SHA\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"batch_id\":\"b1\",\"retry_cursor\":0}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: extended staged receipt missing expected fields" >&2; exit 1; }
grep -Fxq "PLAN_DIGEST=sha256:$GOOD_SHA" "$STATE_DIR/ab_state.env" || { echo "FAIL: state PLAN_DIGEST missing" >&2; exit 1; }
grep -Fxq "BATCH_ID=b1" "$STATE_DIR/ab_state.env" || { echo "FAIL: state BATCH_ID missing" >&2; exit 1; }
grep -Fxq "RETRY_CURSOR=0" "$STATE_DIR/ab_state.env" || { echo "FAIL: state RETRY_CURSOR missing" >&2; exit 1; }
grep -Fxq "DEVICE_CONFIRMED=0" "$STATE_DIR/ab_state.env" || { echo "FAIL: state DEVICE_CONFIRMED should reset to 0 on flash" >&2; exit 1; }

# 同摘要另一环境（独立 state dir）同样接受，回执含同一规范化 plan_digest
STATE_HIL="$TMP/boot/hil/rongos"
HIL_SLOT_A="$TMP/hil_slot_a.img"
HIL_SLOT_B="$TMP/hil_slot_b.img"
printf 'hil-slot-a' > "$HIL_SLOT_A"
printf 'hil-slot-b' > "$HIL_SLOT_B"
"$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env hil \
  --batch-id b1 --plan-digest "sha256:$GOOD_SHA" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_HIL" --slot-a "$HIL_SLOT_A" --slot-b "$HIL_SLOT_B" >/dev/null
grep -Fqx -- "{\"event\":\"staged\",\"env\":\"hil\",\"board_serial\":\"board-test-1\",\"slot\":\"B\",\"version\":\"v8\",\"image_digest\":\"sha256:$GOOD_SHA\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"batch_id\":\"b1\",\"retry_cursor\":0}" "$STATE_HIL/receipts-hil.jsonl" \
  || { echo "FAIL: hil extended staged receipt missing same plan_digest" >&2; exit 1; }

# 11. 重复请求幂等：同请求再次到达不 dd、不改状态、不追加 staged 回执
printf 'sentinel-no-dd' > "$SLOT_A"
cp "$STATE_DIR/ab_state.env" "$TMP/state-before-duplicate"
STAGED_BEFORE="$(grep -c '"event":"staged"' "$RECEIPTS_BOARD")"
set +e
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env board \
  --batch-id b1 --plan-digest "$GOOD_SHA" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 0 ] || { echo "FAIL: duplicate request should exit 0 (got rc=$RC)" >&2; exit 1; }
case "$OUT" in
  *"already-staged"*) ;;
  *) echo "FAIL: duplicate request should report already-staged" >&2; exit 1 ;;
esac
[ "$(cat "$SLOT_A")" = "sentinel-no-dd" ] || { echo "FAIL: duplicate request rewrote pending slot" >&2; exit 1; }
STAGED_AFTER="$(grep -c '"event":"staged"' "$RECEIPTS_BOARD")"
[ "$STAGED_AFTER" -eq "$STAGED_BEFORE" ] || { echo "FAIL: duplicate request appended staged receipt" >&2; exit 1; }
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-duplicate" || { echo "FAIL: duplicate request modified state" >&2; exit 1; }

# 12. 批准摘要不一致：同批次换另一合法摘要 → plan-digest-mismatch，槽与状态未变
OTHER_PLAN="$(printf '%064d' 0 | tr '0' 'f')"
cp "$STATE_DIR/ab_state.env" "$TMP/state-before-mismatch"
set +e
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env board \
  --batch-id b1 --plan-digest "$OTHER_PLAN" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 1 ] || { echo "FAIL: plan digest mismatch should exit 1 (got rc=$RC)" >&2; exit 1; }
case "$OUT" in
  *"plan-digest-mismatch"*) ;;
  *) echo "FAIL: plan digest mismatch should mention plan-digest-mismatch" >&2; exit 1 ;;
esac
[ "$(cat "$SLOT_A")" = "sentinel-no-dd" ] || { echo "FAIL: slot modified on plan digest mismatch" >&2; exit 1; }
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-mismatch" || { echo "FAIL: state modified on plan digest mismatch" >&2; exit 1; }

# 13. 失败冻结：batch 上下文下超限自动回滚 → batch-frozen 回执 + BATCH_FROZEN；同批次拒绝再刷
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 1/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 2/3)"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 3/3)"
ROLL_OUT="$("$CONFIRM" --boot-tick --state-dir "$STATE_DIR")"
case "$ROLL_OUT" in
  *"ROLLBACK:B"*) ;;
  *) echo "FAIL: batched boot-tick rollback should output ROLLBACK:B" >&2; exit 1 ;;
esac
grep -Fqx -- "{\"event\":\"boot-reverted\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"restored_slot\":\"B\",\"restored_version\":\"v6\",\"failed_slot\":\"A\",\"failed_version\":\"v8\",\"attempts\":3,\"plan_digest\":\"sha256:$GOOD_SHA\",\"batch_id\":\"b1\",\"retry_cursor\":0}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: extended boot-reverted receipt missing expected fields" >&2; exit 1; }
grep -Fqx -- "{\"event\":\"batch-frozen\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"batch_id\":\"b1\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"reason\":\"boot-reverted\",\"attempts\":3}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: batch-frozen receipt missing expected fields" >&2; exit 1; }
grep -Fxq "BATCH_FROZEN=boot-reverted" "$STATE_DIR/ab_state.env" || { echo "FAIL: BATCH_FROZEN not set after boot-reverted" >&2; exit 1; }
grep -Fxq "PENDING_SLOT=" "$STATE_DIR/ab_state.env" || { echo "FAIL: pending slot should be cleared after boot-reverted" >&2; exit 1; }
cp "$STATE_DIR/ab_state.env" "$TMP/state-before-frozen-update"
set +e
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env board \
  --batch-id b1 --plan-digest "$GOOD_SHA" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 1 ] || { echo "FAIL: update on frozen batch should exit 1 (got rc=$RC)" >&2; exit 1; }
case "$OUT" in
  *"batch-frozen"*) ;;
  *) echo "FAIL: frozen batch rejection should mention batch-frozen" >&2; exit 1 ;;
esac
[ "$(cat "$SLOT_A")" = "sentinel-no-dd" ] || { echo "FAIL: slot modified on frozen batch" >&2; exit 1; }
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-frozen-update" || { echo "FAIL: state modified on frozen batch" >&2; exit 1; }

# 14. 授权回退：--rollback 必须带 --authorized-by；回退至最近已验证槽、解冻并推进重试游标
set +e
OUT="$("$CONFIRM" --rollback --state-dir "$STATE_DIR" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 2 ] || { echo "FAIL: --rollback without --authorized-by should exit 2 (got rc=$RC)" >&2; exit 1; }
set +e
OUT="$("$CONFIRM" --reconcile --rollback --authorized-by ops1 --state-dir "$STATE_DIR" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 2 ] || { echo "FAIL: mutually exclusive boot-confirm modes should exit 2 (got rc=$RC)" >&2; exit 1; }
set +e
OUT="$("$CONFIRM" --authorized-by ops1 --state-dir "$STATE_DIR" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 2 ] || { echo "FAIL: --authorized-by without --rollback should exit 2 (got rc=$RC)" >&2; exit 1; }

# 准备“冻结批次仍有待验槽”的现场：先在无 --batch-id 时暂存，再把冻结原因置回
"$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v8 --env board \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" >/dev/null
awk '{ if ($0 ~ /^BATCH_FROZEN=/) print "BATCH_FROZEN=boot-reverted"; else print }' \
  "$STATE_DIR/ab_state.env" > "$TMP/state-frozen-pending"
mv "$TMP/state-frozen-pending" "$STATE_DIR/ab_state.env"
grep -Fxq "PENDING_SLOT=A" "$STATE_DIR/ab_state.env" || { echo "FAIL: pending slot A not staged before authorized rollback" >&2; exit 1; }
grep -Fxq "BATCH_FROZEN=boot-reverted" "$STATE_DIR/ab_state.env" || { echo "FAIL: frozen context not prepared before authorized rollback" >&2; exit 1; }

OUT="$("$CONFIRM" --rollback --authorized-by ops1 --state-dir "$STATE_DIR")"
printf '%s\n' "$OUT" > "$TMP/rollback-auth.out"
grep -Fqx "ROLLBACK:B" "$TMP/rollback-auth.out" \
  || { echo "FAIL: authorized rollback should output ROLLBACK:B" >&2; exit 1; }
grep -Fq "rollback-authorized: restored slot B version v6 by ops1" "$TMP/rollback-auth.out" \
  || { echo "FAIL: authorized rollback should output rollback-authorized line" >&2; exit 1; }
grep -Fqx -- "{\"event\":\"rollback\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"failed_slot\":\"A\",\"failed_version\":\"v8\",\"restored_slot\":\"B\",\"restored_version\":\"v6\",\"authorized_by\":\"ops1\",\"batch_id\":\"b1\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"retry_cursor\":1}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: rollback receipt missing expected fields" >&2; exit 1; }
grep -Fxq "BATCH_FROZEN=" "$STATE_DIR/ab_state.env" || { echo "FAIL: authorized rollback should clear BATCH_FROZEN" >&2; exit 1; }
grep -Fxq "RETRY_CURSOR=1" "$STATE_DIR/ab_state.env" || { echo "FAIL: authorized rollback should advance RETRY_CURSOR to 1" >&2; exit 1; }
grep -Fxq "PENDING_SLOT=" "$STATE_DIR/ab_state.env" || { echo "FAIL: authorized rollback should clear PENDING_SLOT" >&2; exit 1; }
grep -Fxq "ACTIVE_SLOT=B" "$STATE_DIR/ab_state.env" || { echo "FAIL: authorized rollback should keep ACTIVE_SLOT=B" >&2; exit 1; }
grep -Fxq "ACTIVE_VERSION=v6" "$STATE_DIR/ab_state.env" || { echo "FAIL: authorized rollback should keep ACTIVE_VERSION=v6" >&2; exit 1; }

cp "$STATE_DIR/ab_state.env" "$TMP/state-before-unchanged-rollback"
ROLLBACK_COUNT_BEFORE="$(grep -c '"event":"rollback"' "$RECEIPTS_BOARD")"
OUT="$("$CONFIRM" --rollback --authorized-by ops1 --state-dir "$STATE_DIR")"
case "$OUT" in
  "UNCHANGED:B") ;;
  *) echo "FAIL: rollback without pending should output UNCHANGED:B" >&2; exit 1 ;;
esac
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-unchanged-rollback" || { echo "FAIL: unchanged rollback modified state" >&2; exit 1; }
[ "$(grep -c '"event":"rollback"' "$RECEIPTS_BOARD")" -eq "$ROLLBACK_COUNT_BEFORE" ] || { echo "FAIL: unchanged rollback appended receipt" >&2; exit 1; }

# 15. 复测与对账：回滚解冻后同批次重刷 → confirm → reconcile 核对真实设备版本
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v9 --env board \
  --batch-id b1 --plan-digest "$GOOD_SHA" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B")"
case "$OUT" in
  *"staged slot A"*) ;;
  *) echo "FAIL: retest update did not stage slot A" >&2; exit 1 ;;
esac
grep -Fqx -- "{\"event\":\"staged\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"slot\":\"A\",\"version\":\"v9\",\"image_digest\":\"sha256:$GOOD_SHA\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"batch_id\":\"b1\",\"retry_cursor\":1}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: retest staged receipt should carry retry_cursor 1" >&2; exit 1; }
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q "BOOT:A (attempt 1/3)"
"$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -q "CONFIRMED:A"
grep -Fqx -- "{\"event\":\"boot-confirmed\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"active_slot\":\"A\",\"active_version\":\"v9\",\"previous_slot\":\"B\",\"previous_version\":\"v6\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"batch_id\":\"b1\",\"retry_cursor\":1,\"device_confirmed\":true}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: extended boot-confirmed receipt missing expected fields" >&2; exit 1; }
grep -Fxq "DEVICE_CONFIRMED=1" "$STATE_DIR/ab_state.env" || { echo "FAIL: confirm should set DEVICE_CONFIRMED=1" >&2; exit 1; }
OUT="$("$CONFIRM" --reconcile --state-dir "$STATE_DIR")"
case "$OUT" in
  "RECONCILED:A v9") ;;
  *) echo "FAIL: reconcile should report real active slot/version (got $OUT)" >&2; exit 1 ;;
esac
grep -Fqx -- "{\"event\":\"reconciled\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"active_slot\":\"A\",\"active_version\":\"v9\",\"pending_slot\":\"\",\"pending_version\":\"\",\"batch_id\":\"b1\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"retry_cursor\":1,\"device_confirmed\":true}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: reconciled receipt missing expected fields" >&2; exit 1; }

# 16. 离线：--device-offline 只记 offline 回执、不写槽不改状态、停止扩批；回连对账核对真实版本
cp "$STATE_DIR/ab_state.env" "$TMP/state-before-offline"
cp "$SLOT_A" "$TMP/slot-a-before-offline"
cp "$SLOT_B" "$TMP/slot-b-before-offline"
set +e
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v10 --env board \
  --batch-id b1 --plan-digest "$GOOD_SHA" --device-offline \
  --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
  --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" 2>&1)"
RC=$?
set -e
[ "$RC" -eq 0 ] || { echo "FAIL: --device-offline should exit 0 (got rc=$RC)" >&2; exit 1; }
case "$OUT" in
  *"offline"*) ;;
  *) echo "FAIL: --device-offline output should mention offline" >&2; exit 1 ;;
esac
case "$OUT" in
  *"expansion halted"*) ;;
  *) echo "FAIL: --device-offline output should mention expansion halted" >&2; exit 1 ;;
esac
grep -Fqx -- "{\"event\":\"offline\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"batch_id\":\"b1\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"retry_cursor\":1,\"active_slot\":\"A\",\"active_version\":\"v9\"}" "$RECEIPTS_BOARD" \
  || { echo "FAIL: offline receipt missing expected fields" >&2; exit 1; }
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-offline" || { echo "FAIL: --device-offline modified state" >&2; exit 1; }
cmp -s "$SLOT_A" "$TMP/slot-a-before-offline" || { echo "FAIL: --device-offline modified slot A" >&2; exit 1; }
cmp -s "$SLOT_B" "$TMP/slot-b-before-offline" || { echo "FAIL: --device-offline modified slot B" >&2; exit 1; }
RECONCILED_COUNT_BEFORE="$(grep -c '"event":"reconciled"' "$RECEIPTS_BOARD")"
OUT="$("$CONFIRM" --reconcile --state-dir "$STATE_DIR")"
case "$OUT" in
  "RECONCILED:A v9") ;;
  *) echo "FAIL: reconcile after offline should report real active slot/version (got $OUT)" >&2; exit 1 ;;
esac
[ "$(grep -c '"event":"reconciled"' "$RECEIPTS_BOARD")" -eq "$((RECONCILED_COUNT_BEFORE + 1))" ] \
  || { echo "FAIL: reconcile should append one reconciled receipt" >&2; exit 1; }
tail -n 1 "$RECEIPTS_BOARD" | grep -Fqx -- "{\"event\":\"reconciled\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"active_slot\":\"A\",\"active_version\":\"v9\",\"pending_slot\":\"\",\"pending_version\":\"\",\"batch_id\":\"b1\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"retry_cursor\":1,\"device_confirmed\":true}" \
  || { echo "FAIL: reconciled receipt after offline missing batch/plan/real version" >&2; exit 1; }

echo "PASS: batched rollout plan digest freeze, duplicate idempotence, offline reconcile, authorized rollback and retest"
