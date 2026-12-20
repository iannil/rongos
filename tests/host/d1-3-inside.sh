#!/bin/sh
# 门禁 D1-3 被测侧:在 systemd 作为 PID 1 的容器内运行。
# 用法: d1-3-inside.sh <kind:deb|rpm|tar> <version> <arch> <deb_arch>
#       d1-3-inside.sh --reinstall <kind> <version> <arch> <deb_arch>   # 只做一次重装(供负例二在遮住 cgroup 的挂载命名空间里调用)
set -eu
UNITS="rongos-agentd rongos-gateway rongos-factoryd rongos-toolsvc"
fail() { echo "D1-3 FAIL: $*" >&2; exit 1; }
ok() { echo "D1-3 OK: $*"; }

if [ "${1:-}" = "--reinstall" ]; then
  shift
  KIND="$1"; VERSION="$2"; ARCH="$3"; DEB_ARCH="$4"
  case "$KIND" in
    deb) dpkg -i "/dist/rongos_${VERSION}_${DEB_ARCH}.deb" ;;
    rpm) rpm -Uvh --replacepkgs "/dist/rongos-${VERSION}-1.${ARCH}.rpm" ;;
    tar) ( cd "/tmp/tb/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh ./bin ) ;;
    *) fail "未知 kind: $KIND" ;;
  esac
  exit 0
fi

KIND="$1"; VERSION="$2"; ARCH="$3"; DEB_ARCH="$4"
# deb/rpm 装到 /usr/bin;tarball 的安装脚本装到 /usr/local/bin。
case "$KIND" in tar) BIN=/usr/local/bin ;; *) BIN=/usr/bin ;; esac

i=0
while [ "$i" -lt 90 ]; do
  s=$(systemctl is-system-running 2>/dev/null || true)
  if [ "$s" = running ] || [ "$s" = degraded ]; then break; fi
  i=$((i+1)); sleep 1
done
[ "$i" -lt 90 ] || fail "systemd 未就绪: $(systemctl is-system-running 2>&1 || true)"
ok "systemd $s"

install_pkgs() {
  case "$KIND" in
    deb)
      dpkg -i "/dist/rongos_${VERSION}_${DEB_ARCH}.deb" || return 1
      dpkg -i "/dist/rongos-factory_${VERSION}_${DEB_ARCH}.deb" || return 1
      ;;
    rpm)
      dnf install -y "/dist/rongos-${VERSION}-1.${ARCH}.rpm" "/dist/rongos-factory-${VERSION}-1.${ARCH}.rpm" || return 1
      ;;
    tar)
      rm -rf /tmp/tb && mkdir -p /tmp/tb
      tar -xzf "/dist/rongos-${VERSION}-linux-${ARCH}.tar.gz" -C /tmp/tb || return 1
      tar -xzf "/dist/rongos-factory-${VERSION}-linux-${ARCH}.tar.gz" -C /tmp/tb || return 1
      ( cd "/tmp/tb/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh ./bin ) || return 1
      ( cd "/tmp/tb/rongos-factory-${VERSION}-linux-${ARCH}" && ./deploy/install-factory.sh ./bin ) || return 1
      ;;
    *) return 1 ;;
  esac
}
remove_pkgs() {
  case "$KIND" in
    deb) dpkg -r rongos-factory rongos || return 1 ;;
    rpm) dnf remove -y rongos-factory rongos || return 1 ;;
    tar)
      ( cd "/tmp/tb/rongos-factory-${VERSION}-linux-${ARCH}" && ./deploy/install-factory.sh --uninstall ) || return 1
      ( cd "/tmp/tb/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh --uninstall ) || return 1
      ;;
    *) return 1 ;;
  esac
}
wait_active() {
  i=0
  while [ "$i" -lt 60 ]; do
    all=1
    for u in $UNITS; do
      [ "$(systemctl is-active "$u" 2>/dev/null || true)" = active ] || all=0
    done
    if [ "$all" = 1 ]; then return 0; fi
    i=$((i+1)); sleep 1
  done
  for u in $UNITS; do
    printf '%s=%s ' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"
  done
  echo
  return 1
}

# 稳定判据:wait_active 只是抽样 is-active,重启循环里的服务可能侥幸被抽到 active。
# 再等 6 秒,要求四个单元仍 active 且 NRestarts 为 0(自本次启动以来没重启过)。
stable() {
  sleep 6
  for u in $UNITS; do
    [ "$(systemctl is-active "$u" 2>/dev/null || true)" = active ] \
      || { echo "$u 不稳定: $(systemctl is-active "$u" 2>&1 || true)"; return 1; }
    n=$(systemctl show -p NRestarts --value "$u" 2>/dev/null || echo "?")
    [ "$n" = 0 ] || { echo "$u 重启过 NRestarts=$n"; return 1; }
  done
  return 0
}

# 1. 安装前不自动启动
install_pkgs || fail "安装失败"
for u in $UNITS; do
  [ "$(systemctl is-enabled "$u" 2>/dev/null || true)" = disabled ] || fail "$u 安装后不应已 enable"
  [ "$(systemctl is-active "$u" 2>/dev/null || true)" != active ] || fail "$u 安装后不应已 active"
done
ok "安装后未自动启动"
# 线 2:rongos-llama 随包启用并启动(没有模型时空转),与上面四个单元相反
[ "$(systemctl is-enabled rongos-llama 2>/dev/null || true)" = enabled ] || fail "rongos-llama 安装后应已 enable"
[ "$(systemctl is-active rongos-llama 2>/dev/null || true)" = active ] \
  || fail "rongos-llama 安装后应已 active: $(systemctl status rongos-llama 2>&1 | tail -5 || true)"
[ -x /usr/bin/rongos-model ] || fail "缺 /usr/bin/rongos-model"
[ -x /usr/lib/rongos/llama-server ] || fail "缺 /usr/lib/rongos/llama-server"
[ -d /var/lib/rongos/models ] || fail "缺模型目录 /var/lib/rongos/models"
ok "rongos-llama 随包启用并运行,模型供给三件已落盘"
# 线 2 T7-4:tar 格的模型供给三件是 install-host.sh 自己装的,安装时记下装过哪些文件
if [ "$KIND" = tar ]; then
  [ -f /var/lib/rongos/install-host.files ] || fail "tar 安装没写状态文件 /var/lib/rongos/install-host.files"
  grep -qxF '/usr/bin/rongos-model' /var/lib/rongos/install-host.files \
    || fail "状态文件里没有 /usr/bin/rongos-model: $(cat /var/lib/rongos/install-host.files)"
  grep -qxF '/usr/lib/rongos/llama-server' /var/lib/rongos/install-host.files \
    || fail "状态文件里没有 /usr/lib/rongos/llama-server: $(cat /var/lib/rongos/install-host.files)"
fi

# 2. 放密钥与数据标记,启动,验服务与控制面
echo "rongos-test-key-not-a-secret" > /etc/rongos/secrets/llm_key
chmod 600 /etc/rongos/secrets/llm_key
echo d1-3 > /var/lib/rongos/workspaces/d1-3-marker
systemctl enable --now $UNITS || fail "enable --now 失败"
wait_active || fail "服务未全部 active"
stable || fail "服务不稳定(见上)"
"$BIN/agsh" agent ls >/dev/null 2>&1 || fail "agsh agent ls 失败"
"$BIN/factoryctl" space ls >/dev/null 2>&1 || fail "factoryctl space ls 失败"
# 签发令牌:factoryd 以 ProtectSystem=strict 运行,/etc/rongos/factory 必须在可写路径里(否则 EROFS)
"$BIN/factoryctl" token add d1-3-probe admin >/dev/null 2>/tmp/token.log || fail "factoryctl token add 失败: $(cat /tmp/token.log)"
[ -s /etc/rongos/factory/tokens.toml ] || fail "签发令牌后没有 /etc/rongos/factory/tokens.toml"
ok "四个服务 active,agsh agent ls 与 factoryctl space ls 有响应,能签发令牌"

# 3. 负例二:遮住 cgroup v2 挂载点后重装,安装前检查必须失败,已装状态不变
if unshare -m sh -c 'mount -t tmpfs none /sys/fs/cgroup && exec sh /d1-3-inside.sh --reinstall "$@"' \
     sh "$KIND" "$VERSION" "$ARCH" "$DEB_ARCH" >/tmp/neg2.log 2>&1; then
  fail "遮住 cgroup v2 后重装竟成功"
fi
grep -q "cgroup v2" /tmp/neg2.log || fail "负例二失败原因不对: $(cat /tmp/neg2.log)"
wait_active || fail "负例二之后服务不再 active"
ok "负例二:cgroup v2 缺席时安装前检查失败,已装状态不变"

# 4. 卸载:服务停、文件删、密钥与数据保留
remove_pkgs || fail "卸载失败"
for u in $UNITS; do
  [ "$(systemctl is-active "$u" 2>/dev/null || true)" != active ] || fail "$u 卸载后仍 active"
done
[ ! -e "$BIN/rongos-agentd" ] || fail "底座二进制未删"
[ ! -e "$BIN/factoryd" ] || fail "应用层二进制未删"
[ ! -e /usr/bin/rongos-model ] || fail "rongos-model 未删"
[ ! -e /usr/lib/rongos/llama-server ] || fail "llama-server 未删"
[ "$(systemctl is-active rongos-llama 2>/dev/null || true)" != active ] || fail "rongos-llama 卸载后仍 active"
[ "$(systemctl is-enabled rongos-llama 2>/dev/null || true)" != enabled ] || fail "rongos-llama 卸载后仍 enabled"
[ -f /etc/rongos/secrets/llm_key ] || fail "密钥被删"
[ -f /var/lib/rongos/workspaces/d1-3-marker ] || fail "数据被删"
ok "卸载后服务停、文件删、密钥与数据保留"
# 线 2 T7-4:tar 格卸载消费掉状态文件;两个模型供给文件删掉后 /usr/lib/rongos 空了,应被 rmdir
if [ "$KIND" = tar ]; then
  [ ! -e /var/lib/rongos/install-host.files ] || fail "卸载后状态文件还在"
  [ ! -d /usr/lib/rongos ] || fail "卸载后 /usr/lib/rongos 应被 rmdir(已空)"
fi

# 5. 重装:数据还在,服务能再起
install_pkgs || fail "重装失败"
[ -f /var/lib/rongos/workspaces/d1-3-marker ] || fail "重装后数据丢了"
systemctl enable --now $UNITS || fail "重装后 enable --now 失败"
[ "$(systemctl is-enabled rongos-llama 2>/dev/null || true)" = enabled ] || fail "重装后 rongos-llama 应已 enable"
[ "$(systemctl is-active rongos-llama 2>/dev/null || true)" = active ] || fail "重装后 rongos-llama 应已 active"
wait_active || fail "重装后服务未全部 active"
stable || fail "重装后服务不稳定(见上)"
ok "重装后数据仍在、四个服务 active"

# 6. 负例三:错架构的包必须被安装前检查拒绝,已装状态不变
# dpkg 用 --force-architecture、rpm 用 --nodeps --ignorearch --force,都是为了让包管理器自己的架构/依赖/文件冲突
# 检查不抢在安装前检查之前拒绝(与负例一 rpm 的 --nodeps 同一理由);判据是安装前检查必须失败且原因正确。
# 底座与应用层各试一次:deb preinst ×2、rpm %pre ×2、tar 的 install-host.sh 与 install-factory.sh 都要覆盖。
case "$ARCH" in
  x86_64) OTHER_ARCH=aarch64; OTHER_DEB_ARCH=arm64 ;;
  *) OTHER_ARCH=x86_64; OTHER_DEB_ARCH=amd64 ;;
esac
for PKG in rongos rongos-factory; do
  case "$KIND" in
    deb) dpkg --force-architecture -i "/dist/${PKG}_${VERSION}_${OTHER_DEB_ARCH}.deb" >/tmp/neg3.log 2>&1 && neg3=0 || neg3=1 ;;
    rpm) rpm -i --nodeps --ignorearch --force "/dist/${PKG}-${VERSION}-1.${OTHER_ARCH}.rpm" >/tmp/neg3.log 2>&1 && neg3=0 || neg3=1 ;;
    tar)
      rm -rf /tmp/neg3 && mkdir -p /tmp/neg3
      tar -xzf "/dist/${PKG}-${VERSION}-linux-${OTHER_ARCH}.tar.gz" -C /tmp/neg3
      if [ "$PKG" = rongos ]; then
        ( cd "/tmp/neg3/${PKG}-${VERSION}-linux-${OTHER_ARCH}" && ./deploy/install-host.sh ./bin ) >/tmp/neg3.log 2>&1 && neg3=0 || neg3=1
      else
        ( cd "/tmp/neg3/${PKG}-${VERSION}-linux-${OTHER_ARCH}" && ./deploy/install-factory.sh ./bin ) >/tmp/neg3.log 2>&1 && neg3=0 || neg3=1
      fi ;;
  esac
  [ "$neg3" = 1 ] || fail "错架构的 $PKG 包竟装上了"
  grep -q "CPU 架构与包不匹配" /tmp/neg3.log || fail "负例三($PKG)失败原因不对: $(cat /tmp/neg3.log)"
done
wait_active || fail "负例三之后服务不再 active"
ok "负例三:错架构的包被安装前检查拒绝,已装状态不变"

# 负例五:混装时 install-host.sh 的卸载不拆 deb/rpm 包的文件。
# deb/rpm 格从没跑过 install-host.sh 的安装,所以没有记录 → 走「旧安装退化」规则 → 属于包就保留。
# 这是格的最后一步:会停掉单元、删 /opt/rongos/agents,之后不再断言。
if [ "$KIND" = deb ] || [ "$KIND" = rpm ]; then
  rm -rf /tmp/mixed && mkdir -p /tmp/mixed
  tar -xzf "/dist/rongos-${VERSION}-linux-${ARCH}.tar.gz" -C /tmp/mixed || fail "负例五:解包取 install-host.sh 失败"
  out=$( cd "/tmp/mixed/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh --uninstall 2>&1 ) || fail "负例五:卸载失败: $out"
  [ -x /usr/bin/rongos-model ] || fail "负例五:卸载删掉了属于包的 /usr/bin/rongos-model: $out"
  [ -x /usr/lib/rongos/llama-server ] || fail "负例五:卸载删掉了属于包的 /usr/lib/rongos/llama-server: $out"
  printf '%s\n' "$out" | grep -qF '保留 /usr/bin/rongos-model(属于 deb/rpm 包)' || fail "负例五:没有保留提示: $out"
  printf '%s\n' "$out" | grep -qF '保留 /usr/lib/rongos/llama-server(属于 deb/rpm 包)' || fail "负例五:没有保留提示: $out"
  ok "负例五:混装时卸载不拆 deb/rpm 包的文件"
fi

# 负例四:安装时跳过了模型供给三件 → 留下空记录 → 卸载一个都不删。
if [ "$KIND" = tar ]; then
  remove_pkgs || fail "负例四前的卸载失败"
  rm -rf /tmp/nomodel && mkdir -p /tmp/nomodel
  for b in agentd gateway agsh; do cp "/tmp/tb/rongos-${VERSION}-linux-${ARCH}/bin/$b" /tmp/nomodel/ || fail "负例四:拷 $b 失败"; done
  ( cd "/tmp/tb/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh /tmp/nomodel ) || fail "负例四:不含模型供给的安装失败"
  [ -f /var/lib/rongos/install-host.files ] || fail "负例四:跳过模型供给的安装没留下空记录"
  [ ! -s /var/lib/rongos/install-host.files ] || fail "负例四:空记录里不该有路径: $(cat /var/lib/rongos/install-host.files)"
  printf 'sentinel\n' > /usr/bin/rongos-model || fail "负例四:放哨兵文件失败"
  mkdir -p /usr/lib/rongos
  printf 'sentinel\n' > /usr/lib/rongos/llama-server || fail "负例四:放哨兵文件失败"
  ( cd "/tmp/tb/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh --uninstall ) || fail "负例四:卸载失败"
  [ "$(cat /usr/bin/rongos-model 2>/dev/null || true)" = sentinel ] || fail "负例四:卸载删了不是它装的 /usr/bin/rongos-model"
  [ "$(cat /usr/lib/rongos/llama-server 2>/dev/null || true)" = sentinel ] || fail "负例四:卸载删了不是它装的 /usr/lib/rongos/llama-server"
  [ ! -e /var/lib/rongos/install-host.files ] || fail "负例四:卸载后空记录应被消费掉"
  [ -d /usr/lib/rongos ] || fail "负例四:卸载删掉了非空的 /usr/lib/rongos"
  ok "负例四:跳过安装留下空记录,卸载一个都不删"
fi

# 负例六:没有任何记录(修复前的旧安装)→ 卸载按老办法删掉不属于 deb/rpm 包的。
if [ "$KIND" = tar ]; then
  [ ! -e /var/lib/rongos/install-host.files ] || fail "负例六:此时不该有记录"
  printf 'sentinel\n' > /usr/bin/rongos-model || fail "负例六:放哨兵文件失败"
  mkdir -p /usr/lib/rongos
  printf 'sentinel\n' > /usr/lib/rongos/llama-server || fail "负例六:放哨兵文件失败"
  ( cd "/tmp/tb/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh --uninstall ) || fail "负例六:卸载失败"
  [ ! -e /usr/bin/rongos-model ] || fail "负例六:没有记录时卸载应按老办法删掉 /usr/bin/rongos-model"
  [ ! -e /usr/lib/rongos/llama-server ] || fail "负例六:没有记录时卸载应按老办法删掉 /usr/lib/rongos/llama-server"
  [ ! -d /usr/lib/rongos ] || fail "负例六:两个文件都删掉后 /usr/lib/rongos 应被 rmdir"
  ok "负例六:没有记录时按老办法删掉不属于 deb/rpm 包的"
fi
echo "D1-3 PASS $KIND $ARCH"
