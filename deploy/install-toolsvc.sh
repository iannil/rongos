#!/usr/bin/env bash
# 安装 rongos-toolsvc（HTTP MCP 工具服务）：二进制、工具清单、令牌文件与 systemd 单元。
# 用法：sudo deploy/install-toolsvc.sh [BIN_DIR]
# BIN_DIR 缺省时先看 ./bin/rongos-toolsvc，再看 target/x86_64-unknown-linux-musl/release/rongos-toolsvc。
# 可用环境变量覆盖路径（容器演练用）：
#   PREFIX=/usr/local/bin ETC=/etc/rongos VAR=/var/lib/rongos
#   SYSTEMD_DIR=/etc/systemd/system SKIP_SYSTEMD=1
# 脚本任何输出都不打印令牌内容。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -n "${1:-}" ]; then
  BIN_DIR="$1"
elif [ -x "./bin/rongos-toolsvc" ]; then
  BIN_DIR="./bin"
else
  BIN_DIR="target/x86_64-unknown-linux-musl/release"
fi

PREFIX="${PREFIX:-/usr/local/bin}"
ETC="${ETC:-/etc/rongos}"
VAR="${VAR:-/var/lib/rongos}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SKIP_SYSTEMD="${SKIP_SYSTEMD:-0}"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: 请使用 root/sudo 运行 install-toolsvc.sh" >&2
  exit 1
fi

if [ ! -x "$BIN_DIR/rongos-toolsvc" ]; then
  echo "error: 在 $BIN_DIR 下找不到 rongos-toolsvc，请先执行 cargo build -p rongos-toolsvc --release" >&2
  exit 1
fi

# 二进制与目录
install -Dm755 "$BIN_DIR/rongos-toolsvc" "$PREFIX/rongos-toolsvc"
install -dm700 "$ETC/tools.d" "$VAR/shared/kb" "$VAR/toolsvc"

# 随包工具清单（逐个安装，保持 0644）
for f in "$ROOT"/deploy/tools.d/*.toml; do
  install -Dm644 "$f" "$ETC/tools.d/$(basename "$f")"
done

# 令牌文件：只在不存在时生成 64 个十六进制字符；已存在则原样保留。
# 令牌内容不写入任何输出。
TOKEN="$ETC/toolsvc.token"
if [ ! -f "$TOKEN" ]; then
  install -m 600 /dev/null "$TOKEN"
  od -An -tx1 -N 32 /dev/urandom | tr -d ' \n' > "$TOKEN"
fi
chown root:root "$TOKEN"
chmod 0600 "$TOKEN"

# systemd 单元
install -Dm644 "$ROOT/deploy/systemd/rongos-toolsvc.service" "$SYSTEMD_DIR/rongos-toolsvc.service"
if [ "$SKIP_SYSTEMD" != "1" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
fi

echo "rongos-toolsvc installed."
echo "Next:"
echo "  systemctl enable --now rongos-toolsvc"
echo "  把知识库文档放进 $VAR/shared/kb"
echo "  在 factoryd 侧执行 factoryctl tool reload"
