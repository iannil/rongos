#!/bin/sh
# 线 2:路由检查步骤库——镜像门禁 D2-2a 与用户态容器门禁 D2-2b 共用(规格 §9.1)。
# 用法(在调用方脚本里 source,再调 route_checks):
#   . /opt/rongos/test/route_checks.sh
#   route_checks <mock 的 /v1/chat/completions 地址> <mock 的控制地址>
# 每一步打一行机器可判的标记:ROUTE-STEP <名字> <ok|fail> chat=<n> deny=<n>
#   镜像里由 tests/host/check-route-sequence.sh 按标记分段核对网关日志;
#   容器里由 D2-2b 的宿主驱动核对 journal 里的同几行。
# 本库只判「agent 的退出码」与「mock 的请求计数」——来源(remote / local)以网关日志的
# upstream= 为准,镜像里网关日志在串口上、容器里在 journal 里,这一步库都不读。
# 依赖只有 busybox(sh / sed / wget)、agsh、rongos-model 与 llm-demo agent;
# 路径可用环境变量覆盖: RONGOS_TEST_AGSH / RONGOS_TEST_LLM_AGENT / RONGOS_TEST_MODEL_BIN。
# 全部步骤通过返回 0,有一步不过返回 1。
AGSH="${RONGOS_TEST_AGSH:-/agsh}"
LLM_AGENT="${RONGOS_TEST_LLM_AGENT:-/agents/llm-demo}"
RM="${RONGOS_TEST_MODEL_BIN:-/usr/bin/rongos-model}"
# 写完 gateway.env 给网关发 SIGHUP 后,重载是异步的:等一下再发请求,免得请求还走旧配置。
RELOAD_WAIT="${RONGOS_TEST_RELOAD_WAIT:-2}"

# mock 的计数:一行 "chat=<n> deny=<n> pid=<n>"(pid = 应答的那个 mock 进程,宿主门禁靠它认自己的 mock)。
# 控制口经 QEMU 用户网单次读,偶发读空时重试(每次隔 1 秒,共 5 次);
# 始终读不到就返回空串——调用方按「读不到」判失败,不把空串当 0 算增量。
# -T 65:单次调用最多等 65 秒(略大于 mock 的 60 秒读超时),免得 mock 卡住时这里无限等下去。
rc_counts() {
  i=0
  while [ "$i" -lt 5 ]; do
    c=$(wget -q -T 65 -O- "$1/count" 2>/dev/null | tr -d '\r\n') || c=""
    case "$c" in chat=*deny=*) printf '%s' "$c"; return 0 ;; esac
    i=$((i+1)); sleep 1
  done
  printf ''
}
# 控制口的开关(down / up):与 /count 一样,经 QEMU 用户网单次调用会偶发失败,重试 5 次(每次隔 1 秒)。
# 成功返回 0;5 次都失败返回 1——调用方按失败判,判据不放宽。down / up 本身是幂等的(重复调用不出错)。
# -T 65:与 rc_counts 相同,单次调用最多等 65 秒。
rc_ctl() {
  i=0
  while [ "$i" -lt 5 ]; do
    wget -q -T 65 -O- "$1/control/$2" >/dev/null 2>&1 && return 0
    i=$((i+1)); sleep 1
  done
  return 1
}
rc_field() { printf '%s' "$1" | sed -n "s/.*$2=\([0-9][0-9]*\).*/\1/p"; }
rc_num() { [ -n "$1" ] && printf '%s' "$1" || printf '0'; }

# 发一次请求:spawn llm-demo 并等它退出。结果放进 RC_WAIT(agent wait 的整行)与 RC_CODE(退出码)。
rc_request() {
  RC_WAIT=""; RC_CODE=""
  RC_OUT=$("$AGSH" -c "agent spawn $LLM_AGENT -- $1" 2>&1) || true
  RC_AID=$(printf '%s\n' "$RC_OUT" | sed -n 's/.*spawned aid=\([0-9][0-9]*\).*/\1/p' | head -1)
  if [ -z "$RC_AID" ]; then
    RC_WAIT="spawn 失败: $RC_OUT"; RC_CODE=spawn-error; return 0
  fi
  RC_WAIT=$("$AGSH" -c "agent wait $RC_AID" 2>&1) || true
  RC_CODE=$(printf '%s\n' "$RC_WAIT" | sed -n 's/.*code=\([0-9][0-9]*\).*/\1/p' | head -1)
  [ -n "$RC_CODE" ] || RC_CODE=unknown
}

route_checks() {
  RC_CHAT_URL="$1"; RC_CTL_URL="$2"
  if [ -z "$RC_CHAT_URL" ] || [ -z "$RC_CTL_URL" ]; then
    echo "route_checks: 用法 route_checks <chat url> <control url>"; return 2
  fi
  RC_DENY_URL=$(printf '%s' "$RC_CHAT_URL" | sed 's#/v1/chat/completions$#/v1/deny/chat/completions#')
  if [ "$RC_DENY_URL" = "$RC_CHAT_URL" ]; then
    echo "route_checks: chat 地址不以 /v1/chat/completions 结尾: $RC_CHAT_URL"; return 2
  fi
  RC_FAILED=0
  c=$(rc_counts "$RC_CTL_URL")
  [ -n "$c" ] || { echo "route_checks: 控制地址没应答: $RC_CTL_URL/count"; return 1; }
  # T7-1:开头先把计数清零,不再依赖「mock 是新起的」;下面各步都按 before / after 的增量判。
  rc_ctl "$RC_CTL_URL" reset || { echo "route_checks: 控制地址 reset 没应答: $RC_CTL_URL/control/reset"; return 1; }

  # <名字> <路由> <期望 agent 成功 ok|失败 fail> <期望 chat 增量> <期望 deny 增量>
  rc_step() {
    name=$1; route=$2; want=$3; want_chat=$4; want_deny=$5
    before=$(rc_counts "$RC_CTL_URL")
    rc=0
    out=$("$RM" route "$route" 2>&1) || rc=$?
    echo "$out"
    ok=1
    case $rc in 0|5) ;; *) ok=0 ;; esac      # 5 = 配置已写但网关没在运行
    sleep "$RELOAD_WAIT"
    rc_request "route=$route"
    after=$(rc_counts "$RC_CTL_URL")
    if [ -z "$before" ] || [ -z "$after" ]; then
      echo "ROUTE-STEP $name fail chat=0 deny=0"
      echo "ROUTE-INFO $name route=$route count-unreadable before=[$before] after=[$after]"
      RC_FAILED=1
      return 0
    fi
    b_chat=$(rc_num "$(rc_field "$before" chat)"); a_chat=$(rc_num "$(rc_field "$after" chat)")
    b_deny=$(rc_num "$(rc_field "$before" deny)"); a_deny=$(rc_num "$(rc_field "$after" deny)")
    d_chat=$((a_chat - b_chat)); d_deny=$((a_deny - b_deny))
    if [ "$want" = ok ]; then [ "$RC_CODE" = 0 ] || ok=0; else [ "$RC_CODE" != 0 ] || ok=0; fi
    [ "$d_chat" = "$want_chat" ] || ok=0
    [ "$d_deny" = "$want_deny" ] || ok=0
    if [ "$ok" = 1 ]; then
      echo "ROUTE-STEP $name ok chat=$a_chat deny=$a_deny"
    else
      echo "ROUTE-STEP $name fail chat=$a_chat deny=$a_deny"
      RC_FAILED=1
    fi
    echo "ROUTE-INFO $name route=$route want=$want code=$RC_CODE dchat=$d_chat ddeny=$d_deny wait=$RC_WAIT"
  }

  # 四条路由各发一次请求(任务槽就绪 + 外网已配置:规格 §8 的「8B / 已配置」那一行)
  rc_step remote-first remote-first ok 1 0
  rc_step remote-only  remote-only  ok 1 0
  rc_step local-first  local-first  ok 0 0
  rc_step local-only   local-only   ok 0 0

  # 鉴权失败不回落(L2-8):把外网指向 401 端点,remote-first 必须直接失败
  rc=0
  out=$("$RM" upstream set --provider openai --url "$RC_DENY_URL" --model mock-model 2>&1) || rc=$?
  echo "$out"
  case $rc in 0|5) ;; *) echo "ROUTE-INFO deny-no-fallback upstream-set-failed rc=$rc"; RC_FAILED=1 ;; esac
  rc_step deny-no-fallback remote-first fail 0 1
  rc=0
  out=$("$RM" upstream set --provider openai --url "$RC_CHAT_URL" --model mock-model 2>&1) || rc=$?
  echo "$out"
  case $rc in 0|5) ;; *) echo "ROUTE-INFO restore-upstream upstream-set-failed rc=$rc"; RC_FAILED=1 ;; esac
  sleep "$RELOAD_WAIT"

  # 停掉 mock(外网不可用):remote-first 回落本地
  rc_ctl "$RC_CTL_URL" down \
    || { echo "ROUTE-INFO fallback-remote-to-local control-down-failed"; RC_FAILED=1; }
  rc_step fallback-remote-to-local remote-first ok 0 0
  rc_ctl "$RC_CTL_URL" up \
    || { echo "ROUTE-INFO reload control-up-failed"; RC_FAILED=1; }

  # 热重载:rongos-model route 之后网关要打印新的 gateway: route= 行(由宿主侧核对)。
  # SIGHUP 重载是异步的:等一下再打 ROUTE-STEP,免得网关那一行落到标记之后、被分段漏掉。
  out=$("$RM" route remote-only 2>&1) || rc=$?
  echo "$out"
  sleep "$RELOAD_WAIT"
  c=$(rc_counts "$RC_CTL_URL")
  if [ -z "$c" ]; then
    echo "ROUTE-STEP reload fail chat=0 deny=0"
    echo "ROUTE-INFO reload route=remote-only count-unreadable rc=$rc"
    RC_FAILED=1
  else
    case $rc in
      0|5) echo "ROUTE-STEP reload ok chat=$(rc_field "$c" chat) deny=$(rc_field "$c" deny)" ;;
      *)   echo "ROUTE-STEP reload fail chat=$(rc_field "$c" chat) deny=$(rc_field "$c" deny)"; RC_FAILED=1 ;;
    esac
  fi
  echo "ROUTE-INFO reload route=remote-only rc=$rc"

  [ "$RC_FAILED" = 0 ] || return 1
  return 0
}
