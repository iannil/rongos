#!/usr/bin/env bash
# rongos-boot-confirm.sh — M9 启动阶段 A/B 试启计数、自动回滚、授权回退与健康确认
# 用法:
#   rongos-boot-confirm.sh --boot-tick [--state-dir /boot/rongos]   # 启动早期递增尝试次数,超限自动回滚
#   rongos-boot-confirm.sh --confirm   [--state-dir /boot/rongos]   # agentd+gateway 健康后锁定新槽
#   rongos-boot-confirm.sh --rollback --authorized-by <ACTOR> --approval-id ID [--state-dir /boot/rongos]  # 授权回退并推进重试游标
#   rongos-boot-confirm.sh --reconcile [--state-dir /boot/rongos]   # 离线回连对账(只读状态,写 reconciled 回执)
set -euo pipefail

# 两个入口共用状态锁和回执恢复规则。调用方持锁至退出。
load_ab_state() {
  if [ -d "$STATE_DIR" ]; then
    mkdir "$STATE_DIR/.ab-lock" 2>/dev/null || { echo 'error: ab-state-busy' >&2; exit 1; }
    trap 'rmdir "$STATE_DIR/.ab-lock"' EXIT
  fi
  STATE_FILE="$STATE_DIR/ab_state.env"
  ACTIVE_SLOT=A
  PENDING_SLOT=""
  BOOT_ATTEMPTS=0
  MAX_ATTEMPTS=3
  ACTIVE_VERSION=""
  PENDING_VERSION=""
  PENDING_DIGEST=""
  BOARD_SERIAL=""
  ENV=qemu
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
  if [ -n "$PLAN_DIGEST" ]; then
    PLAN_DIGEST="sha256:$(printf '%s' "${PLAN_DIGEST#sha256:}" | tr 'A-F' 'a-f')"
  fi
  HAS_BATCH=0
  if [ -n "$BATCH_ID$PLAN_DIGEST$BATCH_FROZEN" ]; then HAS_BATCH=1; fi
  # TARGET_* 只用于接收请求和离线对账，绝不代替槽的实际归属。
  TARGET_ENV=$ENV TARGET_BOARD=$BOARD_SERIAL TARGET_BATCH=$BATCH_ID TARGET_PLAN=$PLAN_DIGEST
  TARGET_CURSOR=$RETRY_CURSOR
  OFFLINE=0 REVERTED_SLOT='' REVERTED_VERSION='' CONFIRMED_DIGEST=''
  STAGED_DIGEST='' STAGED_SLOT='' STAGED_VERSION='' ACTIVE_DIGEST='' PREVIOUS_ROUND=0 SEEN_BATCH=0

  # 首次离线可能没有 ab_state.env，不能按本次命令行选归档。只读本工具的
  # 扁平 JSONL，字段值均不含逗号、引号和竖线，不把回执当 shell 代码执行。
  local archive history offline serial batch plan reverted version confirmed
  for archive in qemu hil board; do
    if [ "$HAS_BATCH" = 1 ] && [ "$archive" != "$ENV" ]; then continue; fi
    [ -f "$STATE_DIR/receipts-$archive.jsonl" ] || continue
    history=$(awk -F, -v env="$archive" -v bound="$HAS_BATCH" -v board="$BOARD_SERIAL" -v batch="$BATCH_ID" \
        -v plan="$PLAN_DIGEST" -v cursor="$RETRY_CURSOR" -v requested="${OPT_VERSION:-}" \
        -v target="${OPT_BATCH_ID:-}" -v active="$ACTIVE_SLOT" -v current="$ACTIVE_VERSION" '
      function field(key, i, value) {
        for (i=1; i<=NF; i++) {
          if (index($i, "\"" key "\":") != 1) continue
          value=substr($i, length(key)+4)
          gsub(/["}]/, "", value)
          return value
        }
        return ""
      }
      BEGIN { offline=old=seen=0; OFS="|" }
      {
        sub(/^[{]/, "", $1)
        event=field("event")
        if (event !~ /^(offline|reconciled|boot-reverted|staged|batch-migrated|boot-confirmed)$/ || field("env") != env) next
        if (event == "offline" && !bound) {
          board=field("board_serial"); batch=field("batch_id"); plan=field("plan_digest")
        }
        if (field("board_serial") != board) next
        staged=(event == "staged" || event == "batch-migrated")
        if (staged && field("batch_id") == target) seen=1
        if (field("batch_id") != batch || field("plan_digest") != plan) next
        round=field("retry_cursor")
        if (event == "offline") { offline=1; offline_cursor=round }
        if (event == "reconciled" && round == offline_cursor) offline=0
        if (!bound) next
        if (event == "boot-reverted" && round == cursor) {
          failed=field("failed_slot"); version=field("failed_version")
        }
        if (staged) {
          image=field("image_digest"); slot=field("slot"); ver=field("version"); staged_round=round
          if (ver == requested && round != cursor) old=1
        }
        if (event == "boot-confirmed" && round == staged_round &&
            field("active_slot") == slot && field("active_version") == ver) {
          # 同批版本首次确认的摘要跨轮保留，活跃槽的成功证明只认当前轮。
          if (ver == requested && confirmed == "") confirmed=image
          if (round == cursor && ver == current && slot == active) verified=image
        }
      }
      END {
        if (staged_round != cursor) image=slot=ver=""
        print offline,board,batch,plan,failed,version,confirmed,image,slot,ver,verified,old,seen,(bound ? cursor : offline_cursor)
      }
    ' "$STATE_DIR/receipts-$archive.jsonl")
    IFS='|' read -r offline serial batch plan reverted version confirmed STAGED_DIGEST STAGED_SLOT \
      STAGED_VERSION ACTIVE_DIGEST PREVIOUS_ROUND SEEN_BATCH TARGET_CURSOR <<< "$history"
    if [ "$HAS_BATCH" = 0 ] && [ -z "$batch$plan" ] && [ "$offline" = 0 ]; then continue; fi
    OFFLINE="$offline"
    TARGET_BOARD="$serial" TARGET_ENV="$archive" TARGET_BATCH="$batch" TARGET_PLAN="$plan"
    REVERTED_SLOT="$reverted"
    REVERTED_VERSION="$version"
    CONFIRMED_DIGEST="$confirmed"
    break
  done
}

# 固定目录中的运维授权绑定系统 UID、操作和前后上下文。命令行只选择已有授权。
use_approval() {
  local action="$1" next="$2" digest="$3" version="$4" image="$5" deny="$6"
  # 旧版首次离线可能只有回执。迁移审批针对原目标，回退审批始终针对实际槽。
  if [ "$action" = migrate ]; then
    local ENV=$TARGET_ENV BOARD_SERIAL=$TARGET_BOARD BATCH_ID=$TARGET_BATCH PLAN_DIGEST=$TARGET_PLAN RETRY_CURSOR=$TARGET_CURSOR
  fi
  local file="$STATE_DIR/ab-approval" log="$STATE_DIR/receipts-$ENV.jsonl" expected mode path
  case "$APPROVAL_ID" in ''|*[!A-Za-z0-9._-]*) "$deny" approval-denied ;; esac
  case "$OPT_AUTHORIZED_BY" in ''|--*|*[!A-Za-z0-9._@-]*) "$deny" approval-denied ;; esac
  if [ -f "$log" ] && grep -Fq "\"event\":\"approval-used\",\"approval_id\":\"$APPROVAL_ID\"" "$log"; then
    "$deny" stale-approval
  fi
  [ -f "$file" ] || "$deny" approval-denied
  for path in "$STATE_DIR" "$file"; do
    [ ! -L "$path" ] && [ -O "$path" ] || "$deny" approval-denied
    mode=$(LC_ALL=C command -p ls -ldn "$path") || "$deny" approval-denied
    case "$mode" in ?????w*|????????w*) "$deny" approval-denied ;; esac
  done
  expected="$APPROVAL_ID|$EUID|$OPT_AUTHORIZED_BY|$action|$ENV|$BOARD_SERIAL|$BATCH_ID|$PLAN_DIGEST|$RETRY_CURSOR|$next|$digest|$version|$image"
  command -p grep -Fxq -- "$expected" "$file" || "$deny" approval-denied
  printf '{"event":"approval-used","approval_id":"%s","uid":%s,"authorized_by":"%s","action":"%s","env":"%s","board_serial":"%s","previous_batch":"%s","previous_plan":"%s","retry_cursor":%s,"batch_id":"%s","plan_digest":"%s","version":"%s","image_digest":"%s"}\n' \
    "$APPROVAL_ID" "$EUID" "$OPT_AUTHORIZED_BY" "$action" "$ENV" "$BOARD_SERIAL" "$BATCH_ID" "$PLAN_DIGEST" "$RETRY_CURSOR" \
    "$next" "$digest" "$version" "$image" >> "$log"
}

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

# rongos-ab-update.sh 只加载共享函数。
if [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi

MODE=""
STATE_DIR="/boot/rongos"
OPT_AUTHORIZED_BY=""
AUTHORIZED_BY_GIVEN=0
APPROVAL_ID=""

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
    --approval-id)
      [ $# -ge 2 ] || { echo 'error: --approval-id requires a value' >&2; exit 2; }
      APPROVAL_ID="$2"; shift 2 ;;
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
  echo "usage: $0 --boot-tick|--confirm|--rollback --authorized-by ACTOR --approval-id ID|--reconcile [--state-dir DIR]" >&2
  exit 2
fi

if [ "$MODE" = "rollback" ]; then
  if [ "$AUTHORIZED_BY_GIVEN" -ne 1 ] || [ -z "$OPT_AUTHORIZED_BY" ]; then
    echo "error: --rollback requires non-empty --authorized-by <ACTOR>" >&2
    exit 2
  fi
  case "$OPT_AUTHORIZED_BY" in
    --*|*[!A-Za-z0-9._@-]*) echo "error: invalid --authorized-by: $OPT_AUTHORIZED_BY" >&2; exit 2 ;;
  esac
  if [ "${#OPT_AUTHORIZED_BY}" -gt 128 ]; then
    echo "error: invalid --authorized-by: too long (max 128)" >&2
    exit 2
  fi
elif [ "$AUTHORIZED_BY_GIVEN" -eq 1 ] || [ -n "$APPROVAL_ID" ]; then
  echo "error: --authorized-by is only valid with --rollback" >&2
  exit 2
fi

load_ab_state

reject_boot_action() {
  echo "error: $1" >&2
  printf '{"event":"boot-rejected","reason":"%s","mode":"%s","env":"%s","board_serial":"%s","batch_id":"%s","plan_digest":"%s","retry_cursor":%s}\n' \
    "$1" "$MODE" "$ENV" "$BOARD_SERIAL" "$BATCH_ID" "$PLAN_DIGEST" "$RETRY_CURSOR" >> "$STATE_DIR/receipts-$ENV.jsonl"
  exit 1
}

# 失联不能确认成功或授权推进。保留本地试启计数与自动回退能力。
if [ "$OFFLINE" = 1 ] && { [ "$MODE" = confirm ] || [ "$MODE" = rollback ]; }; then
  reject_boot_action reconcile-required
fi
# 旧快照可能同时留有冻结原因与待验槽，不能靠确认或试启推进它。
if [ -n "$BATCH_FROZEN" ] && [ -n "$PENDING_SLOT" ] && { [ "$MODE" = tick ] || [ "$MODE" = confirm ]; }; then
  reject_boot_action batch-frozen
fi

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
    if [ "$HAS_BATCH" = 1 ]; then
      [ -n "$BATCH_ID" ] && [ -n "$PLAN_DIGEST" ] || reject_boot_action incomplete-batch
      # 新暂存会重置计数，只有本轮待验槽实际经过 boot-tick 才可确认。
      [ "$BOOT_ATTEMPTS" -gt 0 ] && [ "$BOOT_ATTEMPTS" -le "$MAX_ATTEMPTS" ] || reject_boot_action boot-attempt-required
      case "$ACTIVE_SLOT:$PENDING_SLOT" in A:B|B:A) ;; *) reject_boot_action invalid-pending-slot ;; esac
      [ -n "$STAGED_DIGEST" ] && [ "$PENDING_DIGEST" = "$STAGED_DIGEST" ] && \
        [ "$PENDING_SLOT" = "$STAGED_SLOT" ] && [ "$PENDING_VERSION" = "$STAGED_VERSION" ] || reject_boot_action missing-stage
    fi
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
  if [ -n "$PENDING_SLOT" ] || [ "$BATCH_FROZEN" = boot-reverted ]; then
    if [ -n "$PENDING_SLOT" ]; then
      FAILED_SLOT="$PENDING_SLOT"
      FAILED_VERSION="$PENDING_VERSION"
    else
      # 自动回退已经清空 pending，沿用本轮 boot-reverted 的失败槽和版本。
      case "$ACTIVE_SLOT:$REVERTED_SLOT" in
        A:B|B:A) ;;
        *) reject_boot_action missing-boot-reverted-receipt ;;
      esac
      FAILED_SLOT="$REVERTED_SLOT"
      FAILED_VERSION="$REVERTED_VERSION"
    fi
    FAILED_DIGEST="$PENDING_DIGEST"
    if [ -z "$PENDING_SLOT" ]; then
      [ "$STAGED_SLOT" = "$FAILED_SLOT" ] && [ "$STAGED_VERSION" = "$FAILED_VERSION" ] || reject_boot_action missing-stage
      FAILED_DIGEST="$STAGED_DIGEST"
    fi
    use_approval rollback '' '' "$FAILED_VERSION" "$FAILED_DIGEST" reject_boot_action
    RESTORED_SLOT="$ACTIVE_SLOT"
    RESTORED_VERSION="$ACTIVE_VERSION"
    PENDING_SLOT=""
    PENDING_VERSION=""
    PENDING_DIGEST=""
    BOOT_ATTEMPTS=0
    BATCH_FROZEN=""
    RETRY_CURSOR=$((RETRY_CURSOR + 1))
    # 先写授权审计，回执写失败时保持冻结和原游标。
    printf '{"event":"rollback","env":"%s","board_serial":"%s","failed_slot":"%s","failed_version":"%s","restored_slot":"%s","restored_version":"%s","authorized_by":"%s","batch_id":"%s","plan_digest":"%s","retry_cursor":%s}\n' \
      "$ENV" "$BOARD_SERIAL" "$FAILED_SLOT" "$FAILED_VERSION" "$RESTORED_SLOT" "$RESTORED_VERSION" \
      "$OPT_AUTHORIZED_BY" "$BATCH_ID" "$PLAN_DIGEST" "$RETRY_CURSOR" \
      >> "$STATE_DIR/receipts-$ENV.jsonl"
    write_state
    echo "ROLLBACK:$RESTORED_SLOT"
    echo "rollback-authorized: restored slot $RESTORED_SLOT version $RESTORED_VERSION by $OPT_AUTHORIZED_BY; failed slot $FAILED_SLOT version $FAILED_VERSION; board $BOARD_SERIAL"
  else
    echo "UNCHANGED:$ACTIVE_SLOT"
  fi
elif [ "$MODE" = "reconcile" ]; then
  if [ "$HAS_BATCH" = 0 ] && { [ "$OFFLINE" = 1 ] || [ -n "$TARGET_BATCH$TARGET_PLAN" ]; }; then
    # 新目标离线时看到的旧槽只描述现状，不能代表新批次确认。
    BOARD_SERIAL=$TARGET_BOARD ENV=$TARGET_ENV BATCH_ID=$TARGET_BATCH PLAN_DIGEST=$TARGET_PLAN
    RETRY_CURSOR=$TARGET_CURSOR DEVICE_CONFIRMED=0
  elif [ "$HAS_BATCH" = 1 ] && { [ -z "$ACTIVE_DIGEST" ] || [ -z "$BATCH_ID" ] || [ -z "$PLAN_DIGEST" ]; }; then
    DEVICE_CONFIRMED=0
  fi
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
