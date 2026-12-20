#!/bin/sh
# 线 2 场景:D2-1b 下载链路(规格 §9.1)。
# ① rongos-model install test → task.ready → route local-only → llm-demo 退出码 0
# ② 负向一:已装时用 --force 喂满长的错文件 → 退出码 4、.part 被删、目录不变
# ②b 负向二:喂一个明显短于清单的文件 → 退出码 4、.part 保留(续传用)、正式文件不动
# ③ 负向三:预置半截 .part → 续传成功并打印 resume from <N>
# ⑤ 终审 M-6:杀掉 serve → init.sh 的重启循环 5 秒后拉起新 serve → 两个槽位重新就绪 → llm-demo 再跑一次
# 「[tokens] output= 大于 0」与「网关日志有 upstream=local route=local-only」在串口上,
# 由宿主侧 tests/host/d2-model-supply.sh 核对(镜像里读不到串口)。
# test 档是 19 MB 的 stories 模型,只给门禁用;回复文本无意义,只看退出码与 token 数。
fail() { echo "TEST-RESULT fail model_supply: $1"; exit 1; }
ROOT="${RONGOS_MODEL_ROOT:-/var/lib/rongos/models}"
RUN="${RONGOS_MODEL_RUN_DIR:-/run/rongos/models}"
RM="${RONGOS_TEST_MODEL_BIN:-/usr/bin/rongos-model}"
DIR="$ROOT/test"
PART="$DIR/model.gguf.part"

# ① 装 test 档。退出码 5 = 配置已写但网关没在运行(信号发不到),模型照样装上了。
out=$("$RM" install test 2>&1); rc=$?
echo "$out"
case $rc in 0|5) ;; *) fail "install test 退出码 $rc: $out" ;; esac
echo "$out" | grep -q "rongos-model: installed test sha256=" || fail "没打印 installed: $out"
i=0
while [ ! -f "$RUN/task.ready" ]; do
  i=$((i+1))
  [ "$i" -gt 600 ] && fail "任务槽 600 秒内没就绪: $(tail -5 /var/log/rongos/llama-task.log 2>/dev/null)"
  sleep 1
done
out=$("$RM" route local-only 2>&1); rc=$?
echo "$out"
case $rc in 0|5) ;; *) fail "route local-only 退出码 $rc: $out" ;; esac
echo "$out" | grep -q "rongos-model: route=local-only" || fail "route 没生效: $out"
sleep 2   # 等网关收到 SIGHUP 重载,免得这次请求还走旧路由
out=$(agsh -c "agent spawn /agents/llm-demo -- hello" 2>&1)
echo "$out"
aid=$(printf '%s\n' "$out" | sed -n 's/.*spawned aid=\([0-9][0-9]*\).*/\1/p' | head -1)
[ -n "$aid" ] || fail "spawn 失败: $out"
w=$(agsh -c "agent wait $aid" 2>&1); echo "$w"
echo "$w" | grep -q "code=0" || fail "llm-demo 应 exit 0: $w"

# ② 负向一:已装时用 --force 喂满长的错文件 → 退出码 4,.part 被删,目录不变(正式的 model.gguf 不动)
# 错文件的长度取已装 sidecar 里的字节数,内容用 /dev/zero 填满:长度够才走到 SHA 校验。
before=$(ls -A "$DIR" | sort | tr '\n' ' ')
SZ=$(awk '{print $2}' "$DIR/model.sha256")
[ -n "$SZ" ] || fail "sidecar 里读不到字节数: $(cat "$DIR/model.sha256" 2>/dev/null)"
head -c "$SZ" /dev/zero > /tmp/wrong.gguf || fail "造不出满长的错文件"
out=$("$RM" install test --from-file /tmp/wrong.gguf --force 2>&1); rc=$?
echo "$out"
[ "$rc" = 4 ] || fail "--from-file 喂错文件应退出码 4,实际 $rc: $out"
[ ! -e "$PART" ] || fail "校验失败后 .part 应被删掉"
after=$(ls -A "$DIR" | sort | tr '\n' ' ')
[ "$before" = "$after" ] || fail "目录变了: [$before] -> [$after]"
rm -f /tmp/wrong.gguf

# ②b 负向二:喂一个明显短于清单的文件 → 退出码 4、报「没下完」,.part 保留(下次续传),正式文件不动
printf 'this is not the test model' > /tmp/short.gguf
out=$("$RM" install test --from-file /tmp/short.gguf --force 2>&1); rc=$?
echo "$out"
[ "$rc" = 4 ] || fail "--from-file 喂短文件应退出码 4,实际 $rc: $out"
echo "$out" | grep -q "没下完" || fail "短文件应报没下完: $out"
[ -e "$PART" ] || fail "没下完时 .part 应保留"
cmp -s /tmp/short.gguf "$PART" || fail ".part 的内容应等于喂进去的字节"
[ -f "$DIR/model.gguf" ] || fail "正式的 model.gguf 不该被动"
rm -f /tmp/short.gguf "$PART"

# ③ 负向三:预置半截 .part(取已装文件的前 1 MiB)→ 删掉正式文件 → 续传
dd if="$DIR/model.gguf" of="$PART" bs=1048576 count=1 2>/dev/null || fail "造不出半截 .part"
rm -f "$DIR/model.gguf" "$DIR/model.sha256"
out=$("$RM" install test 2>&1); rc=$?
echo "$out"
case $rc in 0|5) ;; *) fail "续传 install 退出码 $rc: $out" ;; esac
echo "$out" | grep -q "rongos-model: resume from 1048576" || fail "没有续传(resume from 1048576): $out"
echo "$out" | grep -q "rongos-model: installed test sha256=" || fail "续传后没落盘: $out"
[ ! -e "$PART" ] || fail "落盘后 .part 应不存在"

# ④ 终审修订 F-1:没有 key、上游是出厂缺省、已装模型 → remote-first 直接走本地(L2-9)。
# 挪走种子 key(路径取自受管 env 文件),切回 remote-first,llm-demo 应 exit 0 且网关走本地。
GW_ENV=/var/lib/rongos/gateway.env
KEY=$(sed -n 's/^RONGOS_LLM_KEY_FILE=//p' "$GW_ENV" | tail -1)
[ -n "$KEY" ] && [ -f "$KEY" ] || fail "找不到种子 key 文件: [$KEY]"
mv "$KEY" "$KEY.off" || fail "挪不走 key 文件 $KEY"
i=0
while [ ! -f "$RUN/task.ready" ]; do
  i=$((i+1))
  [ "$i" -gt 600 ] && fail "任务槽 600 秒内没就绪"
  sleep 1
done
out=$("$RM" route remote-first 2>&1); rc=$?
echo "$out"
case $rc in 0|5) ;; *) fail "route remote-first 退出码 $rc: $out" ;; esac
sleep 2   # 等网关收到 SIGHUP 重载
out=$(agsh -c "agent spawn /agents/llm-demo -- hello" 2>&1)
echo "$out"
aid=$(printf '%s\n' "$out" | sed -n 's/.*spawned aid=\([0-9][0-9]*\).*/\1/p' | head -1)
[ -n "$aid" ] || fail "spawn 失败: $out"
w=$(agsh -c "agent wait $aid" 2>&1); echo "$w"
echo "$w" | grep -q "code=0" || fail "无 key 时 remote-first 应走本地并 exit 0: $w"
mv "$KEY.off" "$KEY"

# ⑤ 终审 M-6:serve 被杀后由 init.sh 的重启循环拉起,两个槽位重新就绪
out=$("$RM" route local-only 2>&1); rc=$?
echo "$out"
case $rc in 0|5) ;; *) fail "route local-only 退出码 $rc: $out" ;; esac
sleep 2
old=$(pidof rongos-model 2>/dev/null | awk '{print $1}')
[ -n "$old" ] || fail "找不到 rongos-model serve 进程"
old_sys=$(cat "$RUN/system.pid" 2>/dev/null || true)
old_task=$(cat "$RUN/task.pid" 2>/dev/null || true)
kill "$old"
i=0; new=""
while [ "$i" -lt 60 ]; do
  new=$(pidof rongos-model 2>/dev/null | awk '{print $1}')
  [ -n "$new" ] && [ "$new" != "$old" ] && break
  i=$((i+1)); sleep 1
done
[ -n "$new" ] && [ "$new" != "$old" ] || fail "serve 被杀后 60 秒内没有重启"
echo "rongos-model: serve respawned pid=$new"
i=0
while [ "$i" -lt 600 ]; do
  cur_sys=$(cat "$RUN/system.pid" 2>/dev/null || true)
  cur_task=$(cat "$RUN/task.pid" 2>/dev/null || true)
  if [ -n "$cur_sys" ] && [ "$cur_sys" != "$old_sys" ] && [ -f "$RUN/system.ready" ] \
     && [ -n "$cur_task" ] && [ "$cur_task" != "$old_task" ] && [ -f "$RUN/task.ready" ]; then
    break
  fi
  i=$((i+1)); sleep 1
done
[ "$i" -lt 600 ] || fail "serve 重启后 600 秒内两个槽位没重新就绪(system.pid=$cur_sys task.pid=$cur_task)"
out=$(agsh -c "agent spawn /agents/llm-demo -- hello" 2>&1); echo "$out"
aid=$(printf '%s\n' "$out" | sed -n 's/.*spawned aid=\([0-9][0-9]*\).*/\1/p' | head -1)
[ -n "$aid" ] || fail "重启后 spawn 失败: $out"
w=$(agsh -c "agent wait $aid" 2>&1); echo "$w"
echo "$w" | grep -q "code=0" || fail "重启后 llm-demo 应 exit 0: $w"
echo "TEST-RESULT pass model_supply"
