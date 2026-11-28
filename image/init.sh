#!/bin/sh
# rongos init:挂载、启用 cgroup v2 控制器、拉起 agentd、进入 agsh 或测试模式
# /proc 先挂:busybox --install 依赖 /proc/self/exe 解析自身路径(消除 argv[0] 回退)。
# 此刻 mount 尚未安装为独立链接(只挂这一个,随后 --install 补齐),须经 busybox 显式调用
/bin/busybox mount -t proc none /proc
/bin/busybox --install -s /bin
mount -t sysfs none /sys
mount -t devtmpfs none /dev
mount -t tmpfs none /run
mkdir -p /sys/fs/cgroup /run/rongos /var/lib/rongos/agents
# M3a:持久盘——virtio-blk 上 minix fs 挂 /var/lib/rongos,checkpoint/entry 跨重启存活。
# persist 必须 drive 0(第一块盘;单盘形态严禁裸 vda 落模型盘)。
# 无盘(本地/降级调用)时跳过,保持 tmpfs 语义;首次挂载失败即裸盘,格式化后重挂。
if [ -b /dev/vda ]; then
  if ! mount -t minix /dev/vda /var/lib/rongos 2>/dev/null; then
    # M5 终审 I-2:格式化回退前先探 ext4(模型盘可能落 vda——单盘形态);ext4 可挂
    # 则 persist 缺席(minix 格式化会毁掉它),诚实跳过,严禁 mkfs.minix 自毁。
    # 挂载点此刻还不存在(mkdir -p /models 在下方模型盘段,scoped 复审 F-1:缺
    # mkdir 时探针恒 ENOENT 失败走 mkfs 分支,守卫成 no-op);-o ro 只读探测,
    # 不写盘不留 ext4 日志回放。
    mkdir -p /models
    if mount -o ro -t ext4 /dev/vda /models 2>/dev/null; then
      umount /models
      echo "rongos: persist 挂载失败(vda 是 ext4 模型盘,persist 缺席)"
    else
      mkfs.minix /dev/vda >/dev/null 2>&1 && mount -t minix /dev/vda /var/lib/rongos \
        || echo "rongos: persist 挂载失败,checkpoint 深挂起跨重启不可用"
    fi
  fi
  mkdir -p /var/lib/rongos/agents
else
  echo "rongos: persist 挂载失败,checkpoint 深挂起跨重启不可用"
fi

# M5:本地智能层——检测模型盘(vda/vdb 顺序无关,Task 0 探针/实测形态两可)、
# 挂载、拉起 llama-server。检测失败的诚实面:系统其余能力面零变化(不阻塞 boot,
# 不打 dead-on-arrival 标签);llama-server 就绪即 /models/.ready 记号(供 agsh/health
# 观测——文件存在即"本地智能可用",文件不存在即降级,与 llama-server 实际存活
# 解耦:记号由 watch 循环在健康检查通过后创建,失败或退出时删除)。
mkdir -p /models /tmp
MODEL_DEVID=""
for D in vdb vda; do
  if [ -b /dev/$D ] && mount -t ext4 /dev/$D /models 2>/dev/null; then
    MODEL_DEVID=$D
    break
  fi
done
if [ -n "$MODEL_DEVID" ] && [ -f /models/model.gguf ]; then
  echo "rongos: model-disk ready (dev=$MODEL_DEVID)"
  # 环回先行(实测偏离补丁):llama-server 绑 127.0.0.1 需 lo 已 up,否则 bind
  # EADDRNOTAVAIL 秒退;detection 段在 M3b 网络段(ifconfig lo up)之前,此处
  # 幂等提前拉起,后续 M3b 重复 up 无害。
  ifconfig lo up
  # watch 循环(R1 修订):server 后台起,健康探测+重建 .ready 都在循环内——
  # .ready 是持续性协议而非一次性 boot 产物:server 死 → rm .ready → 重启 →
  # 内层健康等待(j 计数,不与主流程及后文 gateway 段的 i 混用)→ 恢复即重建。
  # 首轮就绪不打串口(boot 期判 ready 行归下方主流程),重启后重建才打,防刷屏。
  (RESTARTED=0
   while :; do
     /models/bin/llama-server -m /models/model.gguf --host 127.0.0.1 --port 8901 -t 4 \
       >/llama.log 2>&1 &
     LLPID=$!
     j=0
     while [ $j -lt 240 ]; do
       wget -q -O- http://127.0.0.1:8901/health >/dev/null 2>&1 && {
         echo ready > /models/.ready
         [ "$RESTARTED" = 1 ] && echo "rongos: llama-server ready(重启重建)"
         break
       }
       kill -0 "$LLPID" 2>/dev/null || break
       j=$((j+1)); sleep 1
     done
     [ "$j" -lt 240 ] || { [ "$RESTARTED" = 1 ] \
       && echo "rongos: llama-server 重启后未就绪(继续降级,watch 续命)"; }
     RESTARTED=1
     wait "$LLPID"
     rm -f /models/.ready
     echo "rongos: llama-server died — restarting"
     sleep 1
   done) &
  # boot 期就绪判据(主流程一次性,240s 预算):/health HTTP 200(wget -q 拿到响应
  # 即 200;非 200 时 wget 非零);此后存活监控与记号重建归上面的 watch 循环。
  i=0
  while [ $i -lt 240 ]; do
    if wget -q -O- http://127.0.0.1:8901/health >/dev/null 2>&1; then
      echo ready > /models/.ready
      echo "rongos: llama-server ready"
      break
    fi
    i=$((i+1)); sleep 1
  done
  [ $i -lt 240 ] || echo "rongos: llama-server 未就绪(本地智能降级,系统其余照常)"
else
  echo "rongos: 模型盘缺席(本地智能降级,系统其余照常)"
fi
# M5:NL 三档 cmdline → env(cmdline rongos_nl → env RONGOS_NL,agsh 读 env;
# 缺省不解析也不导出——agsh 侧未读到即 mock,诚实缺省)
NL_VAL=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^rongos_nl=\([a-z]*\)$/\1/p' | head -1)
case "$NL_VAL" in on|off|mock) export RONGOS_NL=$NL_VAL ;; esac

mount -t cgroup2 none /sys/fs/cgroup
# 启用 cpu/memory/(可选)pids 控制器供子组使用(root cgroup 豁免"内部进程"约束)
echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null \
  || echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control
# v2 控制器逐级下放:agentd 在 /sys/fs/cgroup/agents/<aid> 写 cpu.max/memory.max/pids.max,
# 这些文件只在 agents 自己的 subtree_control 也启用控制器后才存在。
# agents 目录不直接住进程(agentd 子进程都进 <aid>),不触发 no-internal-process 约束。
mkdir -p /sys/fs/cgroup/agents
echo "+cpu +memory +pids" > /sys/fs/cgroup/agents/cgroup.subtree_control 2>/dev/null \
  || echo "+cpu +memory" > /sys/fs/cgroup/agents/cgroup.subtree_control
# agent 导出目录:procfs 不允许用户态 mkdir,overmount 到 procfs 自带的 /proc/fs
mount -t tmpfs none /proc/fs
mkdir -p /proc/fs/agents

# M3b 网络栈:slirp + DHCP(探针实证:eth0 须显式 admin-up,udhcpc 不代拉;
# initramfs 无 /etc,resolv.conf 落点须先建;mock 上游走 lo,lo 同样须 up)
mkdir -p /etc
ifconfig lo up
ifconfig eth0 up
cat > /run/udhcpc-hook.sh <<'EOF'
#!/bin/sh
case "$1" in
  bound|renew)
    ifconfig "$interface" "$ip" netmask "${subnet:-255.255.255.0}"
    [ -n "$router" ] && route add default gw "$router" 2>/dev/null
    echo "nameserver ${dns:-10.0.2.3}" > /etc/resolv.conf
    ;;
  deconfig) ifconfig "$interface" 0.0.0.0 ;;
esac
EOF
chmod +x /run/udhcpc-hook.sh
udhcpc -i eth0 -q -n -t 5 -s /run/udhcpc-hook.sh >/dev/null 2>&1 \
  || echo "rongos: DHCP 失败(外网 LLM 诚实降级;mock 模式走环回不受影响)"

# M3b:gateway LLM 推理网关 + mock 上游(死≠系统重启:watch 循环拉起,账本盘上恢复)
mkdir -p /var/lib/rongos/gateway
LLM_MODE=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^rongos_llm=\([a-z]*\)$/\1/p' | head -1)
GW_ENV=""
if [ "$LLM_MODE" = mock ]; then
  (while :; do /mock-upstream >/dev/null 2>&1; sleep 1; done) &
  GW_ENV="RONGOS_LLM_UPSTREAM=http://127.0.0.1:8300"
elif [ -f /run/secrets/anthropic_key ]; then
  GW_ENV="RONGOS_ANTHROPIC_KEY_FILE=/run/secrets/anthropic_key"
elif [ -f /.anthropic_key ]; then
  GW_ENV="RONGOS_ANTHROPIC_KEY_FILE=/.anthropic_key"
fi
grep -q rongos_llm_probe=1 /proc/cmdline && GW_ENV="$GW_ENV RONGOS_LLM_PROBE=1"
# M5:opt-in local 回落——RONGOS_LLM_LOCAL_UPSTREAM 是回落开关(gateway 认其存在性);
# RONGOS_LLM_FALLBACK_LOCAL=1 仅作观测面(env 可见回落已启用),gateway 不消费。
grep -q rongos_fallback_local=1 /proc/cmdline && GW_ENV="$GW_ENV RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8901/v1/chat/completions RONGOS_LLM_FALLBACK_LOCAL=1"
(while :; do env $GW_ENV /gateway || echo "rongos: gateway died — restarting"; sleep 1; done) &
i=0; while [ ! -S /run/rongos/gateway.sock ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i+1)); done
[ -S /run/rongos/gateway.sock ] && echo "rongos: gateway ready" || echo "rongos: gateway 未就绪(LLM 诚实降级)"

# agentd/agsh 打包在 initramfs 根目录(不在 /bin),PATH 里没有,必须用绝对路径
/agentd &
AGENTD=$!
while [ ! -S /run/rongos/agentd.sock ]; do sleep 0.1; done
echo "rongos: agentd ready"

# M5:health 特权 service agent(spec M5 §3.4)——OS 的智能本身是被治理的 agent。
# spawn 与用户同款(经 agentd/agsh 同一通路),零特权后门;死亡不重启系统
# (service agent 非 agentd,v0 不做 watch 循环——诚实声明,与 gateway watch 同型的后续项)。
# 缺省不拉起:八场景 aid=1 锚点不动(lifecycle 等场景 spawn 输出 spawned aid=1 是判据;
# health 演示/测试经 cmdline rongos_health=1 显式启用)
grep -q rongos_health=1 /proc/cmdline && /agsh -c "agent spawn /agents/health" >/dev/null 2>&1

# agentd 崩溃 = 系统级故障(v0 诚实单点):重启系统
(
  while kill -0 $AGENTD 2>/dev/null; do sleep 1; done
  echo "rongos: agentd died — restarting system"
  sync
  sleep 1
  reboot -f
) &

TEST=$(sed -n 's/.*rongos_test=\([a-z0-9_]*\).*/\1/p' /proc/cmdline)
if [ -n "$TEST" ]; then
  sh /opt/rongos/test/$TEST.sh
  echo "rongos: test $TEST finished"
else
  echo "rongos ready — 输入 help 查看 agent 命令"
  /agsh
fi
sync
reboot -f
