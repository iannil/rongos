%global debug_package %{nil}
%global __os_install_post %{nil}

Name:           rongos
Version:        1.0.0
Release:        1
Summary:        rongos agent runtime (agentd, gateway, agsh)
License:        MIT OR Apache-2.0
URL:            https://github.com/zhurong/rongos
ExclusiveArch:  x86_64 aarch64
Requires:       systemd
Requires:       shadow-utils
Source0:        rootfs-rongos

%description
Minimal agent runtime of the rongos AI-native operating system: the agent
lifecycle supervisor, the LLM inference gateway and the agent shell.

%pre
set -e
fail() { echo "rongos: 安装前检查失败: $*" >&2; exit 1; }
[ "$(cat /proc/1/comm 2>/dev/null || true)" = systemd ] || fail "PID 1 不是 systemd(rongos 依赖 systemd)"
[ -f /sys/fs/cgroup/cgroup.controllers ] || fail "未挂载 cgroup v2(/sys/fs/cgroup/cgroup.controllers 不存在)"
[ "$(uname -m)" = "%{_arch}" ] || fail "CPU 架构与包不匹配"
exit 0

%post
set -e
getent passwd rongos-agent >/dev/null 2>&1 || \
  useradd --system --no-create-home --shell /usr/sbin/nologin rongos-agent
AGENT_UID=$(id -u rongos-agent)
AGENT_GID=$(id -g rongos-agent)
install -d -m 0750 -o root -g root /etc/rongos /etc/rongos/secrets
install -d -m 0755 -o root -g root /var/lib/rongos /var/lib/rongos/agents /var/lib/rongos/models /var/log/rongos /var/log/rongos/agents
install -d -m 0700 -o root -g root /var/lib/rongos/gateway
install -d -m 0755 -o "$AGENT_UID" -g "$AGENT_GID" /var/lib/rongos/workspaces
grep -q '^RONGOS_AGENT_UID=' /etc/rongos/agentd.env || {
  echo "RONGOS_AGENT_UID=$AGENT_UID" >> /etc/rongos/agentd.env
  echo "RONGOS_AGENT_GID=$AGENT_GID" >> /etc/rongos/agentd.env
}
systemctl daemon-reload
systemctl enable --now rongos-llama.service
echo "rongos 已安装(rongos-llama 已启用,其余服务未启动)。下一步:"
echo "  1. 把模型密钥放进 /etc/rongos/secrets/llm_key (chmod 600)"
echo "  2. systemctl enable --now rongos-agentd rongos-gateway"
echo "  3. 可选:rongos-model install 8b(或 30b)装本地大模型"
exit 0

%preun
if [ "$1" -eq 0 ]; then
  systemctl disable --now rongos-agentd.service rongos-gateway.service rongos-llama.service >/dev/null 2>&1 || :
fi
exit 0

%postun
systemctl daemon-reload >/dev/null 2>&1 || :
exit 0

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{_sourcedir}/rootfs-rongos/. %{buildroot}/

%files
%dir /etc/rongos
%config(noreplace) /etc/rongos/agentd.env
%config(noreplace) /etc/rongos/gateway.env
/usr/bin/rongos-agentd
/usr/bin/rongos-gateway
/usr/bin/agsh
/usr/bin/rongos-app
/usr/bin/rongos-model
%dir /usr/lib/rongos
/usr/lib/rongos/llama-server
/usr/lib/systemd/system/rongos-agentd.service
/usr/lib/systemd/system/rongos-gateway.service
/usr/lib/systemd/system/rongos-llama.service
/opt/rongos/agents
