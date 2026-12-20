#!/bin/sh
# 线 1 场景:PC live 镜像 → rongos-install 装到第二块盘 → 从目标盘冷启。
# 阶段一(live,无 install-info):status、拒绝启动盘、安装、ESP 无明文密钥,打 INSTALL-PHASE-OK
# 阶段二(目标盘,有 install-info):冷启后校验布局、密钥权限与应用层,打 TEST-RESULT
fail() { echo "TEST-RESULT fail pc_install: $1"; exit 1; }

if [ ! -f /var/lib/rongos/install-info ]; then
  test -d /sys/firmware/efi || fail "非 UEFI 启动"
  st=$(/usr/bin/rongos-install status) || fail "status 失败: $st"
  echo "$st"
  echo "$st" | grep -q "^boot-disk: /dev/nvme0n1$" || fail "启动盘判定: $st"
  echo "$st" | awk '$1=="/dev/nvme1n1" && $3=="no" && $4=="yes"{ok=1} END{exit !ok}' \
    || fail "目标盘应可安装: $st"
  if /usr/bin/rongos-install install /dev/nvme0n1 --yes >/tmp/refuse.log 2>&1; then
    fail "安装到启动盘竟未被拒绝"
  fi
  grep -q "当前启动盘" /tmp/refuse.log || fail "拒绝原因不对: $(cat /tmp/refuse.log)"
  cat /tmp/refuse.log

  # 两块都带 rongos 分区名的盘:认不出启动介质,status 与 install 必须都拒绝(只造分区名,不格式化)
  PATH=/opt/rongos/tools/bin:$PATH; LD_LIBRARY_PATH=/opt/rongos/tools/lib; export PATH LD_LIBRARY_PATH
  sgdisk --zap-all /dev/nvme1n1 >/dev/null 2>&1 || fail "造第二块 rongos 盘失败"
  sgdisk --new=1:2048:+128M --change-name=1:RONGOS_BOOT --new=2:0:0 --change-name=2:RONGOS_DATA \
         /dev/nvme1n1 >/dev/null 2>&1 || fail "造第二块 rongos 盘失败"
  blockdev --rereadpt /dev/nvme1n1 >/dev/null 2>&1 || true
  st2=$(/usr/bin/rongos-install status) || fail "两块 rongos 盘时 status 失败: $st2"
  echo "$st2"
  echo "$st2" | grep -q "^boot-disk: unknown (多块 rongos 盘: /dev/nvme0n1 /dev/nvme1n1" \
    || fail "两块 rongos 盘时启动盘判定: $st2"
  echo "$st2" | grep -q "/var/lib/rongos 当前挂在 /dev/nvme0n1p[0-9]*)" \
    || fail "两块 rongos 盘时没打印 /var/lib/rongos 的挂载来源: $st2"
  echo "$st2" | grep "^/dev/nvme1n1 " | grep -q "多块 rongos 盘,无法判定启动盘" \
    || fail "两块 rongos 盘时目标盘应标为不可装: $st2"
  if /usr/bin/rongos-install install /dev/nvme1n1 --yes --force >/tmp/ambig.log 2>&1; then
    fail "两块 rongos 盘时 install 竟未被拒绝"
  fi
  grep -q "无法判定哪块是当前启动介质" /tmp/ambig.log || fail "两块 rongos 盘时拒绝原因不对: $(cat /tmp/ambig.log)"
  cat /tmp/ambig.log
  sgdisk --zap-all /dev/nvme1n1 >/dev/null 2>&1 || fail "清掉第二块 rongos 盘失败"
  blockdev --rereadpt /dev/nvme1n1 >/dev/null 2>&1 || true
  st3=$(/usr/bin/rongos-install status) || fail "清掉第二块 rongos 盘后 status 失败: $st3"
  echo "$st3" | grep -q "^boot-disk: /dev/nvme0n1$" || fail "清掉第二块 rongos 盘后启动盘判定: $st3"

  inst=$(/usr/bin/rongos-install install /dev/nvme1n1 --yes 2>&1) || fail "安装失败: $inst"
  printf '%s\n' "$inst"
  # 线 2:第 6 步「可选的大模型」在 --yes 缺省 --model skip 下应跑过,且什么都不做(规格 §5.4)
  printf '%s\n' "$inst" | grep -q '^\[6/9\] 可选的大模型$' || fail "装机日志缺第 6 步: $inst"
  [ "$(printf '%s\n' "$inst" | grep -c '^\[[1-9]/9\] ')" = 9 ] || fail "装机应是 9 步: $inst"
  printf '%s\n' "$inst" | grep -q '已选「跳过」:什么都不做' || fail "缺省应是跳过: $inst"
  # 线 2 M-5:第 6 步的门槛来自 rongos-model tiers,不是写死的数字(门槛漂移就红)。
  # 门禁虚拟机只有 1 GiB 内存,8b 一定装不下,菜单只列「跳过」,8b 的标签只在
  # 「--yes --model 8b」的「本次不下载」提示里出现;所以再装一次把它逼出来(不会下载)。
  t8=$(/usr/bin/rongos-model tiers 2>/dev/null | awk -F '\t' '$1=="8b"{print $3}')
  d8=$(/usr/bin/rongos-model tiers 2>/dev/null | awk -F '\t' '$1=="8b"{print $4}')
  t30=$(/usr/bin/rongos-model tiers 2>/dev/null | awk -F '\t' '$1=="30b"{print $3}')
  d30=$(/usr/bin/rongos-model tiers 2>/dev/null | awk -F '\t' '$1=="30b"{print $4}')
  [ -n "$t8" ] || fail "rongos-model tiers 没给出 8b 的内存门槛"
  [ -n "$d8" ] || fail "rongos-model tiers 没给出 8b 的磁盘门槛"
  mem=$(awk '/^MemTotal:/{printf "%d", $2/1024; exit}' /proc/meminfo)
  disk=$(printf '%s\n' "$inst" | sed -n 's/^  总内存 [0-9][0-9]* MiB,目标 DATA 可用 \([0-9][0-9]*\) MiB$/\1/p')
  [ -n "$disk" ] || fail "装机日志里读不到目标 DATA 的可用空间: $inst"
  # 四个门槛读不全(清单里缺了某一档)时,第 6 步必须只列「跳过」并把标签打成「无法判定」
  tiers_full=1
  for v in "$t8" "$d8" "$t30" "$d30"; do
    case "$v" in ''|*[!0-9]*) tiers_full=0 ;; esac
  done
  if [ "$tiers_full" -ne 1 ]; then
    printf '%s\n' "$inst" | grep -qF '读不到 rongos-model 的档位门槛(rongos-model tiers),本步只列「跳过」' \
      || fail "档位读不全时第 6 步应只列「跳过」并提示读不到门槛: $inst"
    want8="无法判定"
  elif [ "$mem" -lt "$t8" ]; then
    want8="内存不足（差 $((t8 - mem)) MiB）"
  elif [ "$disk" -lt "$d8" ]; then
    want8="磁盘不足（差 $((d8 - disk)) MiB）"
  else
    want8="可装"
  fi
  if [ "$want8" = "可装" ]; then
    printf '%s\n' "$inst" | grep -qF "1) 8b  $want8" || fail "第 6 步 8b 的标签与 tiers 不一致(应为 $want8): $inst"
  else
    # 目标盘刚装完,带着 rongos 分区名会被启动盘判定当成第二块 rongos 盘;先抹掉分区名再装
    sgdisk --zap-all /dev/nvme1n1 >/dev/null 2>&1 || fail "清掉已装目标盘的分区名失败"
    blockdev --rereadpt /dev/nvme1n1 >/dev/null 2>&1 || true
    inst8=$(/usr/bin/rongos-install install /dev/nvme1n1 --yes --model 8b 2>&1) || fail "带 --model 8b 的安装失败: $inst8"
    printf '%s\n' "$inst8"
    printf '%s\n' "$inst8" | grep -qF "8b $want8" || fail "第 6 步 8b 的标签与 tiers 不一致(应为 $want8): $inst8"
    printf '%s\n' "$inst8" | grep -qF '本次不下载' || fail "8b 不可装时不应下载: $inst8"
  fi
  mkdir -p /mnt
  mount -t vfat /dev/nvme0n1p1 /mnt || fail "live ESP 挂载失败"
  [ ! -e /mnt/rongos/llm_key ] || fail "live ESP 仍有明文密钥"
  umount /mnt
  mount -t vfat /dev/nvme1n1p1 /mnt || fail "目标 ESP 挂载失败"
  [ ! -e /mnt/rongos/llm_key ] || fail "目标 ESP 有明文密钥"
  [ -f /mnt/EFI/BOOT/BOOTX64.EFI ] || fail "目标 ESP 缺 BOOTX64.EFI"
  [ -d /mnt/rongos/boot ] || fail "目标 ESP 缺 \\rongos\\boot 预留目录"
  umount /mnt
  mount -t ext4 /dev/nvme1n1p2 /mnt || fail "目标 DATA 挂载失败"
  [ ! -e /mnt/gateway.env ] || fail "缺省 skip 不应在目标 DATA 写 gateway.env"
  [ ! -d /mnt/models/8b ] || fail "缺省 skip 不应下载 8b"
  [ ! -d /mnt/models/30b ] || fail "缺省 skip 不应下载 30b"
  [ ! -e /mnt/models/active-task ] || fail "缺省 skip 不应写 active-task"
  umount /mnt
  echo "INSTALL-PHASE-OK"
  poweroff -f
  exit 0
fi

grep -q " /var/lib/rongos ext4 " /proc/mounts || fail "DATA 未以 ext4 挂载: $(cat /proc/mounts)"
grep -q "^RONGOS_INSTALL_DEV=/dev/nvme1n1$" /var/lib/rongos/install-info \
  || fail "install-info: $(cat /var/lib/rongos/install-info)"
grep -q "^RONGOS_INSTALLED=1$" /var/lib/rongos/install-info \
  || fail "install-info: $(cat /var/lib/rongos/install-info)"
grep -q "^RONGOS_VERSION=1.0.0$" /var/lib/rongos/install-info \
  || fail "install-info 版本: $(cat /var/lib/rongos/install-info)"
grep -Eq "^RONGOS_INSTALL_TIME=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" /var/lib/rongos/install-info \
  || fail "install-info 时间: $(cat /var/lib/rongos/install-info)"
[ "$(grep -c . /var/lib/rongos/install-info)" = 4 ] \
  || fail "install-info 行数: $(cat /var/lib/rongos/install-info)"
[ -f /var/lib/rongos/secrets/llm_key ] || fail "密钥未导入"
[ "$(stat -c %a /var/lib/rongos/secrets/llm_key)" = 600 ] || fail "密钥权限不是 0600"
[ "$(stat -c %a /var/lib/rongos/secrets)" = 700 ] || fail "secrets 目录权限不是 0700"
test -d /var/lib/rongos/agents || fail "缺少 agents 目录"
agsh -c "agent ls" >/dev/null || fail "agsh agent ls 失败"
factoryctl space ls >/dev/null || fail "factoryctl space ls 失败"
echo "TEST-RESULT pass pc_install"
