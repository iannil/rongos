#!/usr/bin/env bash
# 标准 Linux 服务器/边缘节点安装脚本(形态 1:无需 QEMU/initramfs)
# 支持从解压后的发布包根目录(./bin + ./agents)或源码仓库目录执行。
set -euo pipefail

PREFIX="/usr/local/bin"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: 请使用 root/sudo 运行 install-host.sh" >&2
  exit 1
fi

# 安装前检查(与 deb/rpm 的 preinst/%pre 同一套):不满足即中止,不留半截安装。
if [ "$(cat /proc/1/comm 2>/dev/null || true)" != systemd ]; then
  echo "error: PID 1 不是 systemd(rongos 依赖 systemd)" >&2; exit 1
fi
if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
  echo "error: 未挂载 cgroup v2(/sys/fs/cgroup/cgroup.controllers 不存在)" >&2; exit 1
fi

if [ "${1:-}" = "--uninstall" ]; then
  systemctl disable --now rongos-agentd.service rongos-gateway.service rongos-llama.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/rongos-agentd.service /etc/systemd/system/rongos-gateway.service /etc/systemd/system/rongos-llama.service
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -f "$PREFIX/rongos-agentd" "$PREFIX/rongos-gateway" "$PREFIX/agsh" "$PREFIX/rongos-mock-upstream"
  rm -f /usr/bin/rongos-model /usr/lib/rongos/llama-server
  rm -rf /opt/rongos/agents
  echo "rongos 已卸载。/etc/rongos(密钥与配置)与 /var/lib/rongos(数据,含模型)保留,需要时请手工删除。"
  exit 0
fi

if [ -n "${1:-}" ]; then
  BIN_DIR="$1"
elif [ -x "./bin/agentd" ]; then
  BIN_DIR="./bin"
else
  BIN_DIR="target/$(uname -m)-unknown-linux-musl/release"
fi

# 安装前检查第三项(与 deb/rpm 的 preinst/%pre 同一套):CPU 架构匹配。
# e_machine 在 ELF 头偏移 18,小端两字节:x86_64 = 0x3e,aarch64 = 0xb7。
case "$(uname -m)" in
  x86_64)  WANT_MACHINE=3e00 ;;
  aarch64) WANT_MACHINE=b700 ;;
  *) echo "error: 不支持的 CPU 架构: $(uname -m)" >&2; exit 1 ;;
esac
if [ ! -f "$BIN_DIR/agentd" ]; then
  echo "error: 在 $BIN_DIR 下找不到 agentd" >&2; exit 1
fi
GOT_MACHINE=$(od -An -tx1 -j18 -N2 "$BIN_DIR/agentd" 2>/dev/null | tr -d ' \n' || true)
if [ "$GOT_MACHINE" != "$WANT_MACHINE" ]; then
  echo "error: CPU 架构与包不匹配(本机 $(uname -m),$BIN_DIR/agentd 的 e_machine=${GOT_MACHINE:-读不出})" >&2; exit 1
fi

install -Dm755 "$BIN_DIR/agentd"  "$PREFIX/rongos-agentd"
install -Dm755 "$BIN_DIR/gateway" "$PREFIX/rongos-gateway"
install -Dm755 "$BIN_DIR/agsh"    "$PREFIX/agsh"
if [ -x "$BIN_DIR/mock-upstream" ]; then
  install -Dm755 "$BIN_DIR/mock-upstream" "$PREFIX/rongos-mock-upstream"
fi

# 线 2:模型供给三件(rongos-model + llama-server + rongos-llama.service)
HAVE_MODEL_SUPPLY=0
if [ -x "$BIN_DIR/rongos-model" ] && [ -x "$BIN_DIR/llama-server" ]; then
  install -Dm755 "$BIN_DIR/rongos-model" /usr/bin/rongos-model
  install -Dm755 "$BIN_DIR/llama-server" /usr/lib/rongos/llama-server
  HAVE_MODEL_SUPPLY=1
else
  echo "warning: $BIN_DIR 下没有 rongos-model 或 llama-server,跳过模型供给三件(装大模型需要它们)" >&2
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
install -dm755 /var/log/rongos /var/log/rongos/agents /var/lib/rongos/workspaces /var/lib/rongos/models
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
if [ "$HAVE_MODEL_SUPPLY" -eq 1 ]; then
  install -Dm644 deploy/systemd/rongos-llama.service /etc/systemd/system/rongos-llama.service
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  if [ "$HAVE_MODEL_SUPPLY" -eq 1 ]; then
    systemctl enable --now rongos-llama.service
  fi
fi
echo "rongos host runtime installed."
echo "Next: put API key in /etc/rongos/secrets/llm_key (chmod 600), then:"
echo "  systemctl enable --now rongos-agentd rongos-gateway"
echo "  rongos-model install 8b   # 可选:装本地大模型(30b 需 32 GiB 内存)"
