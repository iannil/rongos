#!/usr/bin/env bash
# 标准 Linux 服务器/边缘节点安装脚本(形态 1:无需 QEMU/initramfs)
# 支持从解压后的发布包根目录(./bin + ./agents)或源码仓库目录执行。
set -euo pipefail

if [ -n "${1:-}" ]; then
  BIN_DIR="$1"
elif [ -x "./bin/agentd" ]; then
  BIN_DIR="./bin"
else
  BIN_DIR="target/x86_64-unknown-linux-musl/release"
fi
PREFIX="/usr/local/bin"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: 请使用 root/sudo 运行 install-host.sh" >&2
  exit 1
fi

install -Dm755 "$BIN_DIR/agentd"  "$PREFIX/rongos-agentd"
install -Dm755 "$BIN_DIR/gateway" "$PREFIX/rongos-gateway"
install -Dm755 "$BIN_DIR/agsh"    "$PREFIX/agsh"
if [ -x "$BIN_DIR/mock-upstream" ]; then
  install -Dm755 "$BIN_DIR/mock-upstream" "$PREFIX/rongos-mock-upstream"
fi

# 发布包自带预构建内置 agent bundles(./agents/<name>/agent)时一并安装到 /opt/rongos/agents
if [ -d "./agents" ]; then
  for d in ./agents/*; do
    if [ -x "$d/agent" ] && [ -f "$d/manifest.toml" ]; then
      name=$(basename "$d")
      install -Dm755 "$d/agent" "/opt/rongos/agents/$name/agent"
      install -Dm644 "$d/manifest.toml" "/opt/rongos/agents/$name/manifest.toml"
    fi
  done
fi

# M10:创建专用低权限系统用户 rongos-agent(供托管 agent 降权运行)
if ! id -u rongos-agent >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin rongos-agent 2>/dev/null \
    || adduser -S -D -H -s /sbin/nologin rongos-agent 2>/dev/null || true
fi
AGENT_UID=$(id -u rongos-agent 2>/dev/null || true)
AGENT_GID=$(id -g rongos-agent 2>/dev/null || true)

install -dm750 /etc/rongos /etc/rongos/secrets /var/lib/rongos/agents /var/lib/rongos/gateway
install -dm755 /var/log/rongos /var/log/rongos/agents /var/lib/rongos/workspaces
if [ -n "$AGENT_UID" ] && [ -n "$AGENT_GID" ]; then
  chown "$AGENT_UID:$AGENT_GID" /var/lib/rongos/workspaces
fi
if [ ! -f /etc/rongos/agentd.env ]; then
  install -Dm640 deploy/config/agentd.env.example /etc/rongos/agentd.env
  if [ -n "$AGENT_UID" ] && [ -n "$AGENT_GID" ]; then
    printf "RONGOS_AGENT_UID=%s\nRONGOS_AGENT_GID=%s\n" "$AGENT_UID" "$AGENT_GID" >> /etc/rongos/agentd.env
  fi
fi
[ -f /etc/rongos/gateway.env ] || install -Dm640 deploy/config/gateway.env.example /etc/rongos/gateway.env

install -Dm644 deploy/systemd/rongos-agentd.service  /etc/systemd/system/rongos-agentd.service
install -Dm644 deploy/systemd/rongos-gateway.service /etc/systemd/system/rongos-gateway.service

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
fi
echo "rongos host runtime installed."
echo "Next: put API key in /etc/rongos/secrets/anthropic_key (chmod 600), then:"
echo "  systemctl enable --now rongos-agentd rongos-gateway"
