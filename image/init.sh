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
# 无盘(本地/降级调用)时跳过,保持 tmpfs 语义;首次挂载失败即裸盘,格式化后重挂。
if [ -b /dev/vda ]; then
  if ! mount -t minix /dev/vda /var/lib/rongos 2>/dev/null; then
    mkfs.minix /dev/vda >/dev/null 2>&1 && mount -t minix /dev/vda /var/lib/rongos \
      || echo "rongos: persist 挂载失败,checkpoint 深挂起跨重启不可用"
  fi
  mkdir -p /var/lib/rongos/agents
else
  echo "rongos: persist 挂载失败,checkpoint 深挂起跨重启不可用"
fi
mount -t cgroup2 none /sys/fs/cgroup
# 启用 cpu/memory 控制器供子组使用(root cgroup 豁免"内部进程"约束)
echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control
# v2 控制器逐级下放:agentd 在 /sys/fs/cgroup/agents/<aid> 写 cpu.max/memory.max,
# 这些文件只在 agents 自己的 subtree_control 也启用控制器后才存在。
# agents 目录不直接住进程(agentd 子进程都进 <aid>),不触发 no-internal-process 约束。
mkdir -p /sys/fs/cgroup/agents
echo "+cpu +memory" > /sys/fs/cgroup/agents/cgroup.subtree_control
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
elif [ -f /.anthropic_key ]; then
  GW_ENV="RONGOS_ANTHROPIC_KEY=$(cat /.anthropic_key)"
fi
grep -q rongos_llm_probe=1 /proc/cmdline && GW_ENV="$GW_ENV RONGOS_LLM_PROBE=1"
(while :; do env $GW_ENV /gateway || echo "rongos: gateway died — restarting"; sleep 1; done) &
i=0; while [ ! -S /run/rongos/gateway.sock ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i+1)); done
[ -S /run/rongos/gateway.sock ] && echo "rongos: gateway ready" || echo "rongos: gateway 未就绪(LLM 诚实降级)"

# agentd/agsh 打包在 initramfs 根目录(不在 /bin),PATH 里没有,必须用绝对路径
/agentd &
AGENTD=$!
while [ ! -S /run/rongos/agentd.sock ]; do sleep 0.1; done
echo "rongos: agentd ready"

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
