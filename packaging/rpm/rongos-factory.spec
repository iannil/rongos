%global debug_package %{nil}
%global __os_install_post %{nil}

Name:           rongos-factory
Version:        1.0.0
Release:        1
Summary:        rongos software factory control plane (factoryd, factoryctl, toolsvc)
License:        MIT OR Apache-2.0
URL:            https://github.com/zhurong/rongos
ExclusiveArch:  x86_64 aarch64
Requires:       rongos = @VERSION@
Requires:       systemd
Source0:        rootfs-rongos-factory

%description
Application layer of rongos: the software factory control plane, its CLI and
the local HTTP MCP tool service.

%pre
set -e
fail() { echo "rongos-factory: 安装前检查失败: $*" >&2; exit 1; }
[ "$(cat /proc/1/comm 2>/dev/null || true)" = systemd ] || fail "PID 1 不是 systemd(rongos 依赖 systemd)"
[ -f /sys/fs/cgroup/cgroup.controllers ] || fail "未挂载 cgroup v2(/sys/fs/cgroup/cgroup.controllers 不存在)"
[ "$(uname -m)" = "%{_arch}" ] || fail "CPU 架构与包不匹配"
exit 0

%post
set -e
install -d -m 0750 -o root -g root /etc/rongos
install -d -m 0700 -o root -g root /etc/rongos/tools.d /etc/rongos/factory /var/lib/rongos/shared/kb /var/lib/rongos/toolsvc
install -d -m 0755 -o root -g root /var/lib/rongos/factory /var/lib/rongos/spaces
TOKEN=/etc/rongos/toolsvc.token
if [ ! -s "$TOKEN" ]; then
  TMP="$TOKEN.tmp.$$"
  ( umask 077; od -An -tx1 -N 32 /dev/urandom | tr -d ' \n' > "$TMP" )
  if ! grep -Eq '^[0-9a-f]{64}$' "$TMP"; then
    rm -f "$TMP"
    echo "rongos-factory: 生成令牌失败" >&2
    exit 1
  fi
  mv -f "$TMP" "$TOKEN"
fi
chown root:root "$TOKEN"
chmod 0600 "$TOKEN"
systemctl daemon-reload
echo "rongos-factory 已安装(未启动)。下一步:"
echo "  systemctl enable --now rongos-toolsvc rongos-factoryd"
exit 0

%preun
if [ "$1" -eq 0 ]; then
  systemctl disable --now rongos-factoryd.service rongos-toolsvc.service >/dev/null 2>&1 || :
fi
exit 0

%postun
systemctl daemon-reload >/dev/null 2>&1 || :
exit 0

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{_sourcedir}/rootfs-rongos-factory/. %{buildroot}/

%files
%dir /etc/rongos
%config(noreplace) /etc/rongos/factoryd.env
%config(noreplace) /etc/rongos/tools.d/stage1-kb-docs.toml
/usr/bin/factoryd
/usr/bin/factoryctl
/usr/bin/rongos-toolsvc
/usr/lib/systemd/system/rongos-factoryd.service
/usr/lib/systemd/system/rongos-toolsvc.service
/opt/rongos/factory
