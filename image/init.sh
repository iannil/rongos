#!/bin/sh
# rongos init:挂载、启用 cgroup v2 控制器、拉起 agentd、进入 agsh 或测试模式
# /proc 先挂:busybox --install 依赖 /proc/self/exe 解析自身路径(消除 argv[0] 回退)。
# 此刻 mount 尚未安装为独立链接(只挂这一个,随后 --install 补齐),须经 busybox 显式调用
/bin/busybox mount -t proc none /proc
# 只读根(squashfs 板卡镜像)上 /bin 的符号链接已随镜像预装,重装只会刷一屏 EROFS
[ -w /bin ] && /bin/busybox --install -s /bin
mount -t sysfs none /sys
mount -t devtmpfs none /dev
mount -t tmpfs none /run
# 线 1 板卡镜像:squashfs 只读根。根不可写时把运行期要写的目录换成 tmpfs。
# initramfs 根(PC / 虚拟机 / make test)可写,整段跳过,零回归。
# /etc 整个换成 tmpfs:init 会写 /etc/resolv.conf,应用层会写 /etc/rongos/toolsvc.token。
# /models 不在这里处理:它是镜像里的真实目录,模型在 DATA 上时由下面的绑定挂载接管。
ROOT_RW=1
if ! ( : >> /.rongos-rw-probe ) 2>/dev/null; then
  ROOT_RW=0
  mkdir -p /run/rongos/etc
  cp -a /etc/. /run/rongos/etc/ 2>/dev/null || true
  RW_TMPFS_OK=1
  mount -t tmpfs none /etc 2>/dev/null || { echo "rongos: /etc 换 tmpfs 失败(只读根)"; RW_TMPFS_OK=0; }
  cp -a /run/rongos/etc/. /etc/ 2>/dev/null || true
  for d in /var/log /tmp; do
    mount -t tmpfs none "$d" 2>/dev/null || { echo "rongos: $d 换 tmpfs 失败(只读根)"; RW_TMPFS_OK=0; }
  done
  if [ "$RW_TMPFS_OK" = 1 ]; then
    echo "rongos: 只读根 — /etc /var/log /tmp 已换成 tmpfs"
  else
    echo "rongos: 只读根 — tmpfs 挂载失败,无法继续"
    exit 1
  fi
fi
rm -f /.rongos-rw-probe 2>/dev/null || true
mkdir -p /sys/fs/cgroup /run/rongos /var/lib/rongos/agents /var/lib/rongos/workspaces /var/log/rongos/agents /boot

# 按 GPT PARTLABEL 扫描块设备路径(供真机/UEFI NVMe/SATA/USB 启动盘定位 RONGOS_DATA / RONGOS_BOOT)
find_part_by_label() {
  for uev in /sys/class/block/*/uevent; do
    [ -f "$uev" ] || continue
    pn=$(sed -n 's/^PARTNAME=//p' "$uev" | head -1)
    for want in "$@"; do
      if [ "$pn" = "$want" ]; then
        dn=$(sed -n 's/^DEVNAME=//p' "$uev" | head -1)
        if [ -n "$dn" ] && [ -b "/dev/$dn" ]; then
          echo "/dev/$dn"
          return 0
        fi
      fi
    done
  done
  return 1
}

# M3a / M13:持久盘挂载
# 1) 优先兼容 QEMU virtio-blk (/dev/vda, minix fs),保证全部原有 make test 零回归
# 2) 真机/UEFI 形态(无 /dev/vda):等待 USB/NVMe 枚举并按 GPT PARTNAME=RONGOS_DATA|DATA 挂 ext4
PERSIST_MOUNTED=0
# 线 1:先按 GPT 分区名找持久盘,找不到才走旧的 vda-minix 路径。
# 旧顺序在 /dev/vda 带 GPT 分区表时(虚拟机/板卡镜像)会 mkfs.minix 抹掉整盘。
DATA_DEV=$(find_part_by_label RONGOS_DATA DATA 2>/dev/null || true)
if [ -z "$DATA_DEV" ]; then
  # 真实块设备(无 vda,或 vda 已分区)可能还在枚举,最多等 3s;裸 minix 测试盘不等
  WAIT_LABELS=0
  if [ -b /dev/vda ]; then
    [ -d /sys/class/block/vda/vda1 ] && WAIT_LABELS=1
  else
    WAIT_LABELS=1
  fi
  if [ "$WAIT_LABELS" = 1 ]; then
    w=0
    while [ $w -lt 30 ]; do
      DATA_DEV=$(find_part_by_label RONGOS_DATA DATA 2>/dev/null || true)
      [ -n "$DATA_DEV" ] && break
      sleep 0.1
      w=$((w+1))
    done
  fi
fi
if [ -n "$DATA_DEV" ]; then
  if mount -t ext4 "$DATA_DEV" /var/lib/rongos 2>/dev/null; then
    PERSIST_MOUNTED=1
    echo "rongos: persist data ready (dev=$DATA_DEV)"
  else
    echo "rongos: persist 挂载失败(dev=$DATA_DEV),checkpoint 深挂起跨重启不可用"
  fi
elif [ -b /dev/vda ] && [ ! -d /sys/class/block/vda/vda1 ]; then
  # 兼容 QEMU virtio-blk (/dev/vda, minix fs),保证全部原有 make test 零回归
  if ! mount -t minix /dev/vda /var/lib/rongos 2>/dev/null; then
    # M5 终审 I-2:格式化回退前先探 ext4(模型盘可能落 vda——单盘形态);ext4 可挂
    # 则 persist 缺席(minix 格式化会毁掉它),诚实跳过,严禁 mkfs.minix 自毁。
    mkdir -p /models
    if mount -o ro -t ext4 /dev/vda /models 2>/dev/null; then
      umount /models
      echo "rongos: persist 挂载失败(vda 是 ext4 模型盘,persist 缺席)"
    else
      if mkfs.minix /dev/vda >/dev/null 2>&1 && mount -t minix /dev/vda /var/lib/rongos; then
        PERSIST_MOUNTED=1
      else
        echo "rongos: persist 挂载失败,checkpoint 深挂起跨重启不可用"
      fi
    fi
  else
    PERSIST_MOUNTED=1
  fi
elif [ -b /dev/vda ]; then
  # vda 带分区表却找不到 RONGOS_DATA/DATA:可能是别人的盘,绝不 mkfs.minix。
  echo "rongos: persist 挂载失败(vda 已分区但没有 RONGOS_DATA/DATA 分区,不格式化)"
else
  echo "rongos: persist 挂载失败,checkpoint 深挂起跨重启不可用"
fi
mkdir -p /var/lib/rongos/agents /var/lib/rongos/gateway /var/lib/rongos/workspaces /var/lib/rongos/secrets
chmod 700 /var/lib/rongos/secrets 2>/dev/null || true

# M13:检查 UEFI FAT32 启动分区(RONGOS_BOOT/BOOT)中的首次配置种子
# 允许用户在 macOS/Windows 上直接把 gateway.env 与一次性 llm_key 放入 U 盘 rongos/ 目录;
# 开机后自动导入 /var/lib/rongos/secrets/llm_key (0600) 并清除 FAT32 明文种子文件。
BOOT_TEST_NAME=""
BOOT_DEV=$(find_part_by_label RONGOS_BOOT BOOT 2>/dev/null || true)
if [ -n "$BOOT_DEV" ]; then
  if mount -t vfat "$BOOT_DEV" /boot 2>/dev/null; then
    if [ -f /boot/rongos/gateway.env ] && [ ! -f /var/lib/rongos/gateway.env ]; then
      cp /boot/rongos/gateway.env /var/lib/rongos/gateway.env
      echo "rongos: imported gateway.env from $BOOT_DEV"
    fi
    if [ -s /boot/rongos/llm_key ]; then
      (umask 077 && cp /boot/rongos/llm_key /var/lib/rongos/secrets/llm_key)
      chmod 600 /var/lib/rongos/secrets/llm_key 2>/dev/null || true
      rm -f /boot/rongos/llm_key
      sync
      echo "rongos: imported llm_key to /var/lib/rongos/secrets/llm_key (0600) and wiped boot seed"
    fi
    if [ -f /boot/rongos/cmdline.extra ]; then
      BOOT_EXTRA=$(cat /boot/rongos/cmdline.extra)
      BOOT_TEST_NAME=$(printf '%s' "$BOOT_EXTRA" | tr ' ' '\n' | sed -n 's/^rongos_test=\([a-z0-9_]*\)$/\1/p' | head -1)
    fi
    umount /boot 2>/dev/null || true
  fi
fi

# M5:本地智能层——检测模型盘(vda/vdb 顺序无关,兼容真机 DATA 分区 /var/lib/rongos/models)
mkdir -p /models /tmp
MODEL_DEVID=""
for D in vdb vda; do
  if [ -b /dev/$D ] && mount -t ext4 /dev/$D /models 2>/dev/null; then
    MODEL_DEVID=$D
    break
  fi
done
if [ -z "$MODEL_DEVID" ] && [ -f /var/lib/rongos/models/model.gguf ] && [ -x /var/lib/rongos/models/bin/llama-server ]; then
  if [ "$ROOT_RW" = 1 ]; then
    rm -rf /models
    ln -s /var/lib/rongos/models /models
  else
    # 只读根:/models 是镜像里的真实目录,删不掉也换不成符号链接,改为绑定挂载
    mount --bind /var/lib/rongos/models /models
  fi
  MODEL_DEVID="data-partition"
fi
if [ -n "$MODEL_DEVID" ] && [ -f /models/model.gguf ]; then
  echo "rongos: model-disk ready (dev=$MODEL_DEVID)"
  ifconfig lo up
  (RESTARTED=0
   while :; do
     /models/bin/llama-server -m /models/model.gguf --host 127.0.0.1 --port 8901 -t 4 \
       >/var/log/rongos/llama.log 2>&1 &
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
# M5:NL 三档 cmdline → env
NL_VAL=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^rongos_nl=\([a-z]*\)$/\1/p' | head -1)
case "$NL_VAL" in on|off|mock) export RONGOS_NL=$NL_VAL ;; esac

mount -t cgroup2 none /sys/fs/cgroup
echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null \
  || echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control
mkdir -p /sys/fs/cgroup/agents
echo "+cpu +memory +pids" > /sys/fs/cgroup/agents/cgroup.subtree_control 2>/dev/null \
  || echo "+cpu +memory" > /sys/fs/cgroup/agents/cgroup.subtree_control
mount -t tmpfs none /proc/fs
mkdir -p /proc/fs/agents

# M3b / M13 网络栈:自动探测全部有线/USB 网卡(优先 eth0 兼容 QEMU,真机自动适配多网口)
mkdir -p /etc
ifconfig lo up
cat > /run/udhcpc-hook.sh <<'EOF'
#!/bin/sh
case "$1" in
  bound|renew)
    ifconfig "$interface" "$ip" netmask "${subnet:-255.255.255.0}"
    [ -n "$router" ] && route add default gw "$router" 2>/dev/null
    : > /etc/resolv.conf
    for d in ${dns:-10.0.2.3}; do
      echo "nameserver $d" >> /etc/resolv.conf
    done
    ;;
  deconfig) ifconfig "$interface" 0.0.0.0 ;;
esac
EOF
chmod +x /run/udhcpc-hook.sh

NET_OK=0
IFACES=""
[ -d /sys/class/net/eth0 ] && IFACES="eth0"
for d in /sys/class/net/*; do
  [ -d "$d" ] || continue
  ifc=$(basename "$d")
  [ "$ifc" = lo ] && continue
  [ "$ifc" = eth0 ] && continue
  IFACES="$IFACES $ifc"
done

for ifc in $IFACES; do
  ifconfig "$ifc" up 2>/dev/null || continue
done

# 物理网口(如 Intel e1000e)协商链路可能需要 0.5-2s,仅在非 QEMU 或链路未起时短等
if [ -n "$IFACES" ]; then
  c=0
  while [ $c -lt 15 ]; do
    for ifc in $IFACES; do
      if [ "$(cat /sys/class/net/$ifc/carrier 2>/dev/null)" = 1 ]; then
        c=99
        break
      fi
    done
    [ $c -eq 99 ] && break
    sleep 0.2
    c=$((c+1))
  done
  for ifc in $IFACES; do
    if udhcpc -i "$ifc" -q -n -t 5 -s /run/udhcpc-hook.sh >/dev/null 2>&1; then
      NET_OK=1
      IP_ADDR=$(ifconfig "$ifc" | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p' | head -1)
      echo "rongos: network ready (iface=$ifc ip=${IP_ADDR:-dhcp})"
      break
    fi
  done
fi
if [ "$NET_OK" = 0 ]; then
  echo "rongos: DHCP 失败(外网 LLM 诚实降级;mock 模式走环回不受影响)"
else
  # 若主板 CMOS 电池亏电导致时间早于 2025,尝试 NTP 快速校时保障 HTTPS TLS 证书校验通过
  YEAR=$(date +%Y 2>/dev/null || echo 1970)
  if [ "$YEAR" -lt 2025 ] 2>/dev/null; then
    (ntpd -n -q -p pool.ntp.org >/dev/null 2>&1 && echo "rongos: NTP clock synced ($(date -u))") &
  fi
fi

# M3b / M12 / M13:gateway LLM 推理网关(支持 OpenAI 兼容 DeepSeek/Qwen/Ollama + Anthropic + mock)
mkdir -p /var/lib/rongos/gateway
LLM_MODE=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^rongos_llm=\([a-z]*\)$/\1/p' | head -1)
if [ -z "$LLM_MODE" ] && [ -n "${BOOT_EXTRA:-}" ]; then
  LLM_MODE=$(printf '%s' "$BOOT_EXTRA" | tr ' ' '\n' | sed -n 's/^rongos_llm=\([a-z]*\)$/\1/p' | head -1)
fi
GW_ENV=""
if [ "$LLM_MODE" = mock ]; then
  (while :; do /mock-upstream >/dev/null 2>&1; sleep 1; done) &
  GW_ENV="RONGOS_LLM_UPSTREAM=http://127.0.0.1:8300"
else
  if [ -f /var/lib/rongos/secrets/llm_key ]; then
    GW_ENV="RONGOS_LLM_KEY_FILE=/var/lib/rongos/secrets/llm_key"
  elif [ -f /run/secrets/anthropic_key ]; then
    GW_ENV="RONGOS_ANTHROPIC_KEY_FILE=/run/secrets/anthropic_key"
  elif [ -f /.anthropic_key ]; then
    GW_ENV="RONGOS_ANTHROPIC_KEY_FILE=/.anthropic_key"
  fi
fi
grep -q rongos_llm_probe=1 /proc/cmdline && GW_ENV="$GW_ENV RONGOS_LLM_PROBE=1"
grep -q rongos_fallback_local=1 /proc/cmdline && GW_ENV="$GW_ENV RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8901/v1/chat/completions RONGOS_LLM_FALLBACK_LOCAL=1"
(while :; do
  (
    if [ "$LLM_MODE" != mock ] && [ -f /var/lib/rongos/gateway.env ]; then
      set -a
      . /var/lib/rongos/gateway.env
      set +a
    fi
    exec env $GW_ENV /gateway
  ) || echo "rongos: gateway died — restarting"
  sleep 1
done) &
i=0; while [ ! -S /run/rongos/gateway.sock ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i+1)); done
[ -S /run/rongos/gateway.sock ] && echo "rongos: gateway ready" || echo "rongos: gateway 未就绪(LLM 诚实降级)"

TEST=$(sed -n 's/.*rongos_test=\([a-z0-9_]*\).*/\1/p' /proc/cmdline)
[ -z "$TEST" ] && TEST="$BOOT_TEST_NAME"

# 独立 OS 交互模式与 pc_uefi 场景开启按 aid 日志采集与默认工作区,使 agsh do / agent logs -f 开箱可用;
# 原有串口判据型测试(lifecycle/suspend_resume 等)保持 stdout 直出串口,零回归。
export RONGOS_WORKSPACE=/var/lib/rongos/workspaces
if [ -z "$TEST" ] || [ "$TEST" = "pc_uefi" ]; then
  export RONGOS_AGENT_LOG_DIR=/var/log/rongos/agents
fi

# agentd/agsh 打包在 initramfs 根目录(不在 /bin),PATH 里没有,必须用绝对路径
/agentd &
AGENTD=$!
while [ ! -S /run/rongos/agentd.sock ]; do sleep 0.1; done
echo "rongos: agentd ready"

grep -q rongos_health=1 /proc/cmdline && /agsh -c "agent spawn /agents/health" >/dev/null 2>&1

# 线 1:应用层(factoryd + toolsvc)。只在持久盘就绪、且支持长文件名(minix v1 名字上限 14 字符)时启动;
# 没有持久盘时状态是易失的,不得报 ready。
if [ "$PERSIST_MOUNTED" != 1 ]; then
  echo "rongos: 应用层未启动(无持久盘)"
elif mkdir -p /var/lib/rongos/factory /var/lib/rongos/spaces /var/lib/rongos/shared/kb /var/lib/rongos/toolsvc 2>/dev/null \
   && : > /var/lib/rongos/factory/factory.state.json.probe 2>/dev/null; then
  rm -f /var/lib/rongos/factory/factory.state.json.probe
  if [ ! -s /etc/rongos/toolsvc.token ]; then
    ( umask 077; od -An -tx1 -N 32 /dev/urandom | tr -d ' \n' > /etc/rongos/toolsvc.token )
  fi
  chmod 600 /etc/rongos/toolsvc.token
  ( while :; do
      /rongos-toolsvc --listen 127.0.0.1:9200 --token-file /etc/rongos/toolsvc.token \
        --kb-root /var/lib/rongos/shared/kb --kb-index /var/lib/rongos/toolsvc/kb-index \
        || echo "rongos: toolsvc died — restarting"
      sleep 1
    done ) &
  ( while :; do
      RONGOS_FACTORY_SOCK_GROUP=root /factoryd || echo "rongos: factoryd died — restarting"
      sleep 1
    done ) &
  i=0
  while [ ! -S /run/rongos/factoryd.sock ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
  [ -S /run/rongos/factoryd.sock ] && echo "rongos: factoryd ready" || echo "rongos: factoryd 未就绪(应用层降级)"
else
  echo "rongos: 应用层未启动(持久盘不支持应用层状态文件)"
fi

# agentd 崩溃 = 系统级故障(v0 诚实单点):重启系统
(
  while kill -0 $AGENTD 2>/dev/null; do sleep 1; done
  echo "rongos: agentd died — restarting system"
  sync
  sleep 1
  reboot -f
) &

if [ -n "$TEST" ]; then
  sh /opt/rongos/test/$TEST.sh
  echo "rongos: test $TEST finished"
else
  echo "rongos ready — 输入 help 查看 agent 命令，或 do <任务> 启动 AI 任务"
  /agsh
fi
sync
reboot -f
