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
Requires:       bash
Requires:       python3
Requires:       shadow-utils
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
RONGOS_APP_BIN=/usr/bin/rongos-app RONGOS_APP_VERSION=@VERSION@ /usr/share/rongos/deploy/install-factory.sh /usr/share/rongos/bin
exit 0

%preun
set -e
if [ "$1" -eq 0 ]; then
  RONGOS_APP_BIN=/usr/bin/rongos-app /usr/share/rongos/deploy/install-factory.sh --uninstall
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
/usr/share/rongos
