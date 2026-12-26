#!/usr/bin/env bash
# tests/scenarios/ab_update.sh — M9 A/B 原子升级、SHA-256 防篡改与 3 次失败自动回滚自动化验证
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
UPDATE="$ROOT_DIR/board/scripts/rongos-ab-update.sh"
CONFIRM="$ROOT_DIR/board/scripts/rongos-boot-confirm.sh"

# 授权目录和授权行只对测试进程所属用户开放，不依赖宿主的默认 umask。
umask 077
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

# 缺少操作者时，后续选项不能被吞作授权人。
RC=0
OUT=$("$CONFIRM" --state-dir "$STATE_DIR" --rollback --authorized-by --confirm 2>&1) || RC=$?
[ "$RC" -eq 2 ] || { echo "FAIL: option accepted as rollback actor (rc=$RC, $OUT)" >&2; exit 1; }

# 保持第 13 组自动回退后的真实状态。旧调用、部分参数、换批次都不能清冻结。
board_update() {
  "$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --env board \
    --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
    --state-dir "$STATE_DIR" --slot-a "$SLOT_A" --slot-b "$SLOT_B" "$@"
}
assert_rejected() {
  local reason="$1" out rc=0
  shift
  local initialized=0
  if [ -e "$STATE_DIR/ab_state.env" ]; then
    initialized=1
    cp "$STATE_DIR/ab_state.env" "$TMP/before-rejection"
    cp "$SLOT_A" "$TMP/before-a"
    cp "$SLOT_B" "$TMP/before-b"
  fi
  out=$(board_update "$@" 2>&1) || rc=$?
  if [ "$rc" -ne 1 ] || [[ "$out" != *"$reason"* ]]; then
    echo "FAIL: expected $reason for $* (rc=$rc, $out)" >&2
    exit 1
  fi
  if [ "$initialized" = 1 ]; then
    cmp "$TMP/before-rejection" "$STATE_DIR/ab_state.env"
    cmp "$TMP/before-a" "$SLOT_A"
    cmp "$TMP/before-b" "$SLOT_B"
  else
    [ ! -e "$STATE_DIR/ab_state.env" ] && [ ! -e "$SLOT_A" ] && [ ! -e "$SLOT_B" ] || exit 1
  fi
  tail -n 1 "$STATE_DIR/receipts-board.jsonl" | grep -Fq "\"event\":\"update-rejected\",\"reason\":\"$reason\""
}
assert_rejected batch-frozen --version v8
assert_rejected batch-frozen --version v8 --batch-id b1
assert_rejected batch-frozen --version v8 --plan-digest "$GOOD_SHA"
assert_rejected batch-frozen --version v8 --batch-id b2 --plan-digest "$OTHER_PLAN"
assert_rejected batch-frozen --version v8 --batch-id b1 --plan-digest "$OTHER_PLAN"
"$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'UNCHANGED:B'
cmp "$STATE_DIR/ab_state.env" "$TMP/state-before-frozen-update"
grep -Fxq "PENDING_SLOT=" "$STATE_DIR/ab_state.env" || { echo "FAIL: auto-reverted slot should stay cleared before authorized rollback" >&2; exit 1; }
grep -Fxq "BATCH_FROZEN=boot-reverted" "$STATE_DIR/ab_state.env" || { echo "FAIL: frozen context not prepared before authorized rollback" >&2; exit 1; }

# 测试目录模拟由运维预置的一次授权。不能仅凭自报姓名、错误 UID 或其他轮次放行。
permit() {
  printf '%s|%s|ops1|%s|board|board-test-1|%s|%s|%s|%s|%s|%s|%s\n' \
    "$1" "${permit_uid:-$EUID}" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" > "$STATE_DIR/ab-approval"
}
rollback() {
  "$CONFIRM" --rollback --authorized-by ops1 --approval-id "$1" --state-dir "$STATE_DIR"
}
if "$CONFIRM" --rollback --authorized-by ops1 --state-dir "$STATE_DIR" >"$TMP/unauthorized" 2>&1; then
  echo 'FAIL: self asserted rollback actor was accepted' >&2; exit 1
fi
permit_uid=$((EUID+1)) permit r0 rollback b1 "sha256:$GOOD_SHA" 0 '' '' v8 "sha256:$GOOD_SHA"
if rollback r0 >"$TMP/unauthorized" 2>&1; then exit 1; fi
grep -q 'approval-denied' "$TMP/unauthorized"
permit r0 rollback b1 "sha256:$GOOD_SHA" 0 '' '' v8 "sha256:$GOOD_SHA"
if "$CONFIRM" --rollback --authorized-by other --approval-id r0 --state-dir "$STATE_DIR" >"$TMP/unauthorized" 2>&1; then exit 1; fi
cmp "$STATE_DIR/ab_state.env" "$TMP/state-before-frozen-update"
OUT=$(rollback r0)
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
OUT=$(rollback r0)
case "$OUT" in
  "UNCHANGED:B") ;;
  *) echo "FAIL: rollback without pending should output UNCHANGED:B" >&2; exit 1 ;;
esac
cmp -s "$STATE_DIR/ab_state.env" "$TMP/state-before-unchanged-rollback" || { echo "FAIL: unchanged rollback modified state" >&2; exit 1; }
[ "$(grep -c '"event":"rollback"' "$RECEIPTS_BOARD")" -eq "$ROLLBACK_COUNT_BEFORE" ] || { echo "FAIL: unchanged rollback appended receipt" >&2; exit 1; }

# 解冻没有解绑。保留原第 14 组的 pending A → 授权回退 B 路径，使用独立的真实暂存。
assert_rejected batch-context-required --version v9
assert_rejected batch-context-required --version v9 --batch-id b1
assert_rejected batch-context-required --version v9 --plan-digest "$GOOD_SHA"
assert_rejected batch-id-mismatch --version v9 --batch-id b2 --plan-digest "$GOOD_SHA"
assert_rejected plan-digest-mismatch --version v9 --batch-id b1 --plan-digest "$OTHER_PLAN"
assert_rejected batch-target-mismatch --version v9 --batch-id b1 --plan-digest "$GOOD_SHA" --env hil
printf 'board-test-2\n' >> "$TEST_BOARDS"
assert_rejected batch-target-mismatch --version v9 --batch-id b1 --plan-digest "$GOOD_SHA" --board-serial board-test-2
(
  STATE_DIR="$TMP/pending"
  SLOT_A="$TMP/pending-a"
  SLOT_B="$TMP/pending-b"
  board_update --version v6 >/dev/null
  "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q 'BOOT:B'
  "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:B'
  board_update --version v8 --batch-id b1 --plan-digest "$GOOD_SHA" >/dev/null
  grep -Fxq "PENDING_SLOT=A" "$STATE_DIR/ab_state.env" || { echo "FAIL: pending slot A not staged before authorized rollback" >&2; exit 1; }
  permit rp rollback b1 "sha256:$GOOD_SHA" 0 '' '' v8 "sha256:$GOOD_SHA"
  rollback rp > "$TMP/pending-rollback.out"
  grep -Fxq 'ROLLBACK:B' "$TMP/pending-rollback.out"
  grep -Fxq 'PENDING_SLOT=' "$STATE_DIR/ab_state.env"
  grep -Fxq 'RETRY_CURSOR=1' "$STATE_DIR/ab_state.env"
  grep -Fqx -- "{\"event\":\"rollback\",\"env\":\"board\",\"board_serial\":\"board-test-1\",\"failed_slot\":\"A\",\"failed_version\":\"v8\",\"restored_slot\":\"B\",\"restored_version\":\"v6\",\"authorized_by\":\"ops1\",\"batch_id\":\"b1\",\"plan_digest\":\"sha256:$GOOD_SHA\",\"retry_cursor\":1}" "$STATE_DIR/receipts-board.jsonl"
)

# 15. 复测与对账：回滚解冻后同批次重刷 → confirm → reconcile 核对真实设备版本
OUT="$("$UPDATE" "$NEW_IMG" --sha256 "$GOOD_SHA" --version v9 --env board \
  --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" --board-serial board-test-1 --test-boards "$TEST_BOARDS" \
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
  --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" --device-offline \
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
assert_rejected reconcile-required --version v10 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA"
assert_rejected reconcile-required --version v9 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA"
assert_rejected batch-context-required --version v10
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

# 17. 已确认请求也要幂等，回连对账后才允许新版本；重复暂存遇离线仍必须停批。
assert_rejected batch-context-required --version v9
assert_rejected batch-id-mismatch --version v9 --batch-id b2 --plan-digest "$GOOD_SHA"
cp "$RECEIPTS_BOARD" "$TMP/before-replay"
board_update --version v9 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'already-confirmed'
cmp "$TMP/state-before-offline" "$STATE_DIR/ab_state.env"
cmp "$TMP/slot-a-before-offline" "$SLOT_A"
cmp "$TMP/slot-b-before-offline" "$SLOT_B"
cmp "$TMP/before-replay" "$RECEIPTS_BOARD"
board_update --version v10 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'staged slot B'
assert_rejected batch-context-required --version v10
assert_rejected batch-context-required --version v10 --batch-id b1
assert_rejected batch-id-mismatch --version v10 --batch-id b2 --plan-digest "$GOOD_SHA"
board_update --version v10 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" --device-offline | grep -q 'expansion halted'
assert_rejected reconcile-required --version v10 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA"
for mode in --confirm '--rollback --authorized-by ops1'; do
  if OUT=$("$CONFIRM" $mode --state-dir "$STATE_DIR" 2>&1); then
    echo "FAIL: $mode advanced offline deployment before reconciliation" >&2
    exit 1
  fi
  [[ "$OUT" = *reconcile-required* ]]
  cmp "$TMP/before-rejection" "$STATE_DIR/ab_state.env"
done
"$CONFIRM" --reconcile --state-dir "$STATE_DIR" | grep -Fxq 'RECONCILED:A v9'
board_update --version v10 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'already-staged'
assert_rejected pending-conflict --version v11 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA"
"$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q 'BOOT:B'
"$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:B'
assert_rejected stale-request --version v9 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA"
(
  PLAN_V10="$GOOD_SHA"
  NEW_IMG="$GOODARCH"
  GOOD_SHA="$ARCH_SHA"
  assert_rejected image-digest-mismatch --version v10 --retry-cursor 1 --batch-id b1 --plan-digest "$PLAN_V10"
)

# 18. 首次接触即离线，尚无 ab_state.env。不能靠换环境或旧调用跳过离线回执。
(
  STATE_DIR="$TMP/first-offline"
  SLOT_A="$TMP/first-a"
  SLOT_B="$TMP/first-b"
  RC=0
  OUT=$(board_update --batch-id b1 --plan-digest "$GOOD_SHA" --version --device-offline 2>&1) || RC=$?
  [ "$RC" -eq 2 ] || { echo "FAIL: offline flag swallowed as version (rc=$RC, $OUT)" >&2; exit 1; }
  [ ! -e "$SLOT_A" ] && [ ! -e "$SLOT_B" ] || exit 1
  assert_rejected batch-context-required --version v1 --batch-id b1
  assert_rejected batch-context-required --version v1 --plan-digest "$GOOD_SHA"
  board_update --version v1 --batch-id b1 --plan-digest "$GOOD_SHA" --device-offline | grep -q 'expansion halted'
  assert_rejected reconcile-required --version v1 --batch-id b1 --plan-digest "$GOOD_SHA"
  assert_rejected batch-context-required --version v1 --env qemu
  assert_rejected batch-target-mismatch --version v1 --env qemu --batch-id b1 --plan-digest "$GOOD_SHA"
  "$CONFIRM" --reconcile --state-dir "$STATE_DIR" | grep -q 'RECONCILED:A'
  grep -F '"event":"reconciled","env":"board","board_serial":"board-test-1"' "$STATE_DIR/receipts-board.jsonl" | grep -Fq '"batch_id":"b1"'
  assert_rejected batch-context-required --version v1
  board_update --version v1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'staged slot B'
  cmp "$NEW_IMG" "$SLOT_B"
  # 已经对账的旧游标不能在授权推进后再次阻塞复测。
  permit retry0 rollback b1 "sha256:$GOOD_SHA" 0 '' '' v1 "sha256:$GOOD_SHA"
  OUT=$(rollback retry0)
  grep -Fxq 'ROLLBACK:A' <<< "$OUT"
  board_update --version v1 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'staged slot B'
  grep -Fxq 'RETRY_CURSOR=1' "$STATE_DIR/ab_state.env"
  cp "$STATE_DIR/ab_state.env" "$TMP/before-late-rollback"
  if rollback retry0 >"$TMP/late-rollback" 2>&1; then exit 1; fi
  grep -q 'stale-approval' "$TMP/late-rollback"
  cmp "$TMP/before-late-rollback" "$STATE_DIR/ab_state.env"
  board_update --version v1 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'already-staged'
  [ "$(grep -c '"event":"staged"' "$STATE_DIR/receipts-board.jsonl")" -eq 2 ]
)

# 19. 旧待验槽和离线目标不是同一次部署。即使版本相同，也须实际暂存第二份镜像。
(
  STATE_DIR="$TMP/unbound"; SLOT_A="$TMP/old-a"; SLOT_B="$TMP/old-b"
  printf old > "$SLOT_A"
  board_update --version v1 >/dev/null
  OLD_IMG="$NEW_IMG"; OLD_PLAN="$GOOD_SHA"; NEW_IMG="$GOODARCH"; GOOD_SHA="$ARCH_SHA"
  board_update --version v1 --batch-id b1 --plan-digest "$OLD_PLAN" --device-offline >/dev/null
  "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q 'BOOT:B'
  grep -Fxq 'BATCH_ID=' "$STATE_DIR/ab_state.env"
  "$CONFIRM" --reconcile --state-dir "$STATE_DIR" >/dev/null
  assert_rejected pending-conflict --version v1 --batch-id b1 --plan-digest "$OLD_PLAN"
  "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:B'
  if grep '"event":"boot-confirmed"' "$STATE_DIR/receipts-board.jsonl" | grep -q '"batch_id"'; then exit 1; fi
  board_update --version v1 --batch-id b1 --plan-digest "$OLD_PLAN" | grep -q 'staged slot A'
  cmp "$OLD_IMG" "$SLOT_B"; cmp "$NEW_IMG" "$SLOT_A"
)

# 20. 已失败的轮次不能在新版本确认后复活。换批须有匹配目标和镜像的本机授权。
assert_rejected stale-request --version v8 --batch-id b1 --plan-digest "$GOOD_SHA"
assert_rejected stale-request --version v8 --retry-cursor 0 --batch-id b1 --plan-digest "$GOOD_SHA"
assert_rejected stale-request --version v8 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA"
SWITCH=(--version v11 --batch-id b2 --plan-digest "$OTHER_PLAN" --switch-batch --authorized-by ops1 --approval-id next --retry-cursor 1)
assert_rejected approval-denied "${SWITCH[@]}"
permit next switch b1 "sha256:$GOOD_SHA" 1 b2 "sha256:$OTHER_PLAN" v11 "sha256:$ARCH_SHA"
assert_rejected approval-denied "${SWITCH[@]}"
permit next switch b1 "sha256:$GOOD_SHA" 1 b2 "sha256:$OTHER_PLAN" v11 "sha256:$GOOD_SHA"
board_update --version v10 --retry-cursor 1 --batch-id b1 --plan-digest "$GOOD_SHA" --device-offline >/dev/null
assert_rejected reconcile-required "${SWITCH[@]}"
"$CONFIRM" --reconcile --state-dir "$STATE_DIR" >/dev/null
board_update "${SWITCH[@]}" | grep -q 'staged slot A'
grep -Fxq 'BATCH_ID=b2' "$STATE_DIR/ab_state.env"
grep -Fxq 'RETRY_CURSOR=0' "$STATE_DIR/ab_state.env"
grep -F '"event":"approval-used"' "$RECEIPTS_BOARD" | grep -F '"approval_id":"next"' | grep -Fq '"previous_batch":"b1"'
assert_rejected batch-id-mismatch --version v10 --batch-id b1 --plan-digest "$GOOD_SHA"
assert_rejected batch-not-complete --version v10 --batch-id b1 --plan-digest "$GOOD_SHA" --switch-batch --authorized-by ops1 --approval-id next

# 21. 旧版合法的单字段状态和逐字 staged 回执。未迁移不能签发批次成功。
for partial in batch plan; do
  (
    STATE_DIR="$TMP/partial-$partial"; SLOT_A="$STATE_DIR/A"; SLOT_B="$STATE_DIR/B"
    mkdir "$STATE_DIR"; printf old > "$SLOT_A"; cp "$NEW_IMG" "$SLOT_B"
    old_batch=b1; old_plan="sha256:$GOOD_SHA"
    if [ "$partial" = batch ]; then old_plan=''; else old_batch=''; fi
    printf 'ACTIVE_SLOT=A\nPENDING_SLOT=B\nBOOT_ATTEMPTS=0\nMAX_ATTEMPTS=3\nACTIVE_VERSION=v0\nPENDING_VERSION=v1\nPENDING_DIGEST=sha256:%s\nBOARD_SERIAL=board-test-1\nENV=board\nPLAN_DIGEST=%s\nBATCH_ID=%s\nRETRY_CURSOR=0\nBATCH_FROZEN=\nDEVICE_CONFIRMED=0\n' "$GOOD_SHA" "$old_plan" "$old_batch" > "$STATE_DIR/ab_state.env"
    printf '{"event":"staged","env":"board","board_serial":"board-test-1","slot":"B","version":"v1","image_digest":"sha256:%s","plan_digest":"%s","batch_id":"%s","retry_cursor":0}\n' "$GOOD_SHA" "$old_plan" "$old_batch" > "$STATE_DIR/receipts-board.jsonl"
    "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" >/dev/null
    if "$CONFIRM" --confirm --state-dir "$STATE_DIR" >"$TMP/incomplete" 2>&1; then exit 1; fi
    grep -q 'incomplete-batch' "$TMP/incomplete"
    if grep -q 'boot-confirmed' "$STATE_DIR/receipts-board.jsonl"; then exit 1; fi
    MIGRATE=(--version v1 --batch-id b1 --plan-digest "$GOOD_SHA" --migrate-batch --authorized-by ops1 --approval-id fix)
    assert_rejected approval-denied "${MIGRATE[@]}"
    permit fix migrate "$old_batch" "$old_plan" 0 b1 "sha256:$GOOD_SHA" v1 "sha256:$GOOD_SHA"
    board_update "${MIGRATE[@]}" | grep -q 'migrated'
    grep -Fxq 'BOOT_ATTEMPTS=1' "$STATE_DIR/ab_state.env"
    "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:B'
    board_update --version v1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'already-confirmed'
    # C. 仅靠 batch-migrated 建立的 b1 也已使用。先在独立副本中执行完整换批时序。
    (
      cp -R "$STATE_DIR" "$TMP/history-$partial"
      STATE_DIR="$TMP/history-$partial"; SLOT_A="$STATE_DIR/A"; SLOT_B="$STATE_DIR/B"
      permit s1 switch b1 "sha256:$GOOD_SHA" 0 b2 "sha256:$OTHER_PLAN" v2 "sha256:$GOOD_SHA"
      board_update --version v2 --batch-id b2 --plan-digest "$OTHER_PLAN" --switch-batch --authorized-by ops1 --approval-id s1 | grep -q 'staged slot A'
      "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" >/dev/null
      "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:A'
      permit s2 switch b2 "sha256:$OTHER_PLAN" 0 b1 "sha256:$GOOD_SHA" v3 "sha256:$GOOD_SHA"
      assert_rejected stale-batch --version v3 --batch-id b1 --plan-digest "$GOOD_SHA" --switch-batch --authorized-by ops1 --approval-id s2
      if grep -Fq '"approval_id":"s2"' "$STATE_DIR/receipts-board.jsonl"; then exit 1; fi
    )
    board_update --version v2 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'staged slot A'
  )
done

# 22. 从未绑定且没有状态文件时，也要对原环境和板号完成离线对账。
(
  STATE_DIR="$TMP/offline-legacy"; SLOT_A="$TMP/legacy-a"; SLOT_B="$TMP/legacy-b"
  board_update --version v1 --device-offline >/dev/null
  assert_rejected reconcile-required --version v1
  "$CONFIRM" --reconcile --state-dir "$STATE_DIR" >/dev/null
  grep -Fq '"event":"reconciled","env":"board","board_serial":"board-test-1"' "$STATE_DIR/receipts-board.jsonl"
  board_update --version v1 | grep -q 'staged slot B'
)

# 23. A. 上一轮的 v1 确认不能代替本轮复测。新轮次实际确认后才允许换批。
(
  STATE_DIR="$TMP/retest"; SLOT_A="$STATE_DIR/A"; SLOT_B="$STATE_DIR/B"
  journal="$STATE_DIR/receipts-board.jsonl"
  batch=(--batch-id b1 --plan-digest "$GOOD_SHA")
  board_update --version v1 "${batch[@]}" >/dev/null
  "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" >/dev/null
  "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:B'
  board_update --version v2 "${batch[@]}" >/dev/null
  for tick in 1 2 3 4; do OUT=$("$CONFIRM" --boot-tick --state-dir "$STATE_DIR"); done
  grep -Fxq 'ROLLBACK:B' <<< "$OUT"
  permit back rollback b1 "sha256:$GOOD_SHA" 0 '' '' v2 "sha256:$GOOD_SHA"
  rollback back >/dev/null
  assert_rejected stale-request --version v1 "${batch[@]}"
  # v1 的已确认镜像跨轮次固定。换镜像不可刷槽，原镜像可以复测。
  (
    NEW_IMG="$GOODARCH"; GOOD_SHA="$ARCH_SHA"
    assert_rejected image-digest-mismatch --version v1 --retry-cursor 1 "${batch[@]}"
  )
  [ "$(grep -c '"event":"staged"' "$journal")" -eq 2 ]
  board_update --version v1 --retry-cursor 1 "${batch[@]}" | grep -q 'staged slot A'
  board_update --version v1 --retry-cursor 1 "${batch[@]}" | grep -q 'already-staged'
  grep -Fxq 'DEVICE_CONFIRMED=0' "$STATE_DIR/ab_state.env"
  "$CONFIRM" --reconcile --state-dir "$STATE_DIR" >/dev/null
  tail -n 1 "$journal" | grep -Fq '"retry_cursor":1,"device_confirmed":false'
  "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -q 'BOOT:A'
  "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:A'
  board_update --version v1 --retry-cursor 1 "${batch[@]}" | grep -q 'already-confirmed'
  "$CONFIRM" --reconcile --state-dir "$STATE_DIR" >/dev/null
  tail -n 1 "$journal" | grep -Fq '"retry_cursor":1,"device_confirmed":true'
  permit next switch b1 "sha256:$GOOD_SHA" 1 b2 "sha256:$OTHER_PLAN" v11 "sha256:$GOOD_SHA"
  board_update "${SWITCH[@]}" | grep -q 'staged slot B'
)

# 24. B. 旧版只有一条单字段离线回执，无状态或槽，授权必须绑定恢复出的原字段。
for partial in batch plan; do
  (
    STATE_DIR="$TMP/offline-$partial"; SLOT_A="$STATE_DIR/A"; SLOT_B="$STATE_DIR/B"
    mkdir "$STATE_DIR"
    old_batch=b1; old_plan="sha256:$GOOD_SHA"
    if [ "$partial" = batch ]; then old_plan=''; else old_batch=''; fi
    printf '{"event":"offline","env":"board","board_serial":"board-test-1","batch_id":"%s","plan_digest":"%s","retry_cursor":0,"active_slot":"A","active_version":""}\n' "$old_batch" "$old_plan" > "$STATE_DIR/receipts-board.jsonl"
    MIGRATE=(--version v1 --batch-id b1 --plan-digest "$GOOD_SHA" --migrate-batch --authorized-by ops1 --approval-id fix)
    assert_rejected reconcile-required "${MIGRATE[@]}"
    "$CONFIRM" --reconcile --state-dir "$STATE_DIR" >/dev/null
    assert_rejected batch-context-required --version v1
    permit fix migrate '' '' 0 b1 "sha256:$GOOD_SHA" v1 "sha256:$GOOD_SHA"
    assert_rejected approval-denied "${MIGRATE[@]}"
    permit fix migrate "$old_batch" "$old_plan" 0 b1 "sha256:$GOOD_SHA" v1 "sha256:$GOOD_SHA"
    board_update "${MIGRATE[@]}" | grep -q 'staged slot B'
    grep -Fq "\"previous_batch\":\"$old_batch\",\"previous_plan\":\"$old_plan\"" "$STATE_DIR/receipts-board.jsonl"
    cmp "$NEW_IMG" "$SLOT_B"
    "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" >/dev/null
    "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq 'CONFIRMED:B'
    board_update --version v1 --batch-id b1 --plan-digest "$GOOD_SHA" | grep -q 'already-confirmed'
  )
done

# 25. D. 旧槽授权撤回推进旧游标，首次绑定 b1 从 0 开始，原样重试只暂存一次。
(
  STATE_DIR="$TMP/legacy-back"; SLOT_A="$TMP/back-a"; SLOT_B="$TMP/back-b"
  printf old > "$SLOT_A"
  board_update --version legacy >/dev/null
  first=(--version v1 --batch-id b1 --plan-digest "$GOOD_SHA")
  board_update "${first[@]}" --device-offline >/dev/null
  "$CONFIRM" --reconcile --state-dir "$STATE_DIR" >/dev/null
  permit old rollback '' '' 0 '' '' legacy "sha256:$GOOD_SHA"
  rollback old >/dev/null
  grep -Fxq 'RETRY_CURSOR=1' "$STATE_DIR/ab_state.env"
  assert_rejected stale-request "${first[@]}" --retry-cursor 1
  board_update "${first[@]}" | grep -q 'staged slot B'
  grep -Fxq 'RETRY_CURSOR=0' "$STATE_DIR/ab_state.env"
  cp "$STATE_DIR/ab_state.env" "$TMP/first-state"
  cp "$STATE_DIR/receipts-board.jsonl" "$TMP/first-log"
  board_update "${first[@]}" | grep -q 'already-staged'
  cmp "$TMP/first-state" "$STATE_DIR/ab_state.env"
  cmp "$TMP/first-log" "$STATE_DIR/receipts-board.jsonl"
)

# 26. 首次暂存和换批暂存都必须独立试启，上一槽的成功不能代替本次试启。
(
  STATE_DIR="$TMP/before-tick"; SLOT_A="$STATE_DIR/A"; SLOT_B="$STATE_DIR/B"
  journal="$STATE_DIR/receipts-board.jsonl"
  assert_before_tick() {
    local rc=0 out count
    grep -Fxq 'BOOT_ATTEMPTS=0' "$STATE_DIR/ab_state.env"
    grep -Fxq "PENDING_SLOT=$1" "$STATE_DIR/ab_state.env"
    cp "$STATE_DIR/ab_state.env" "$TMP/before-tick-state"
    count=$(awk '/"event":"boot-confirmed"/ { n++ } END { print n+0 }' "$journal")
    out=$("$CONFIRM" --confirm --state-dir "$STATE_DIR" 2>&1) || rc=$?
    if [ "$rc" -ne 1 ] || [[ "$out" != *boot-attempt-required* ]]; then
      echo "FAIL: expected rejection before first boot of $1 (rc=$rc, $out)" >&2; exit 1
    fi
    cmp "$TMP/before-tick-state" "$STATE_DIR/ab_state.env"
    [ "$(awk '/"event":"boot-confirmed"/ { n++ } END { print n+0 }' "$journal")" -eq "$count" ]
    tail -n 1 "$journal" | grep -Fq '"event":"boot-rejected","reason":"boot-attempt-required"'
    "$CONFIRM" --boot-tick --state-dir "$STATE_DIR" | grep -Fxq "BOOT:$1 (attempt 1/3)"
    "$CONFIRM" --confirm --state-dir "$STATE_DIR" | grep -Fxq "CONFIRMED:$1"
    grep -Fxq "ACTIVE_SLOT=$1" "$STATE_DIR/ab_state.env"
  }
  board_update --version v1 --batch-id b1 --plan-digest "$GOOD_SHA" >/dev/null
  assert_before_tick B
  permit change switch b1 "sha256:$GOOD_SHA" 0 b2 "sha256:$OTHER_PLAN" v2 "sha256:$GOOD_SHA"
  board_update --version v2 --batch-id b2 --plan-digest "$OTHER_PLAN" --switch-batch --authorized-by ops1 --approval-id change >/dev/null
  assert_before_tick A
)

echo "PASS: batched rollout plan digest freeze, duplicate idempotence, offline reconcile, authorized rollback and retest"
