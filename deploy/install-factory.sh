#!/usr/bin/env bash
# 安装 rongos 应用层(factoryd + factoryctl + toolsvc):二进制、工具清单、门户、令牌、配置与 systemd 单元。
# 用法:
#   sudo deploy/install-factory.sh [BIN_DIR]
#   sudo deploy/install-factory.sh --uninstall
# BIN_DIR 缺省时先看 ./bin,再看 target/<arch>-unknown-linux-musl/release。
# 可用环境变量覆盖路径(容器演练用):
#   PREFIX=/usr/local/bin ETC=/etc/rongos VAR=/var/lib/rongos OPT=/opt/rongos
#   SYSTEMD_DIR=/etc/systemd/system SKIP_SYSTEMD=1
# 脚本任何输出都不打印令牌内容。
set -euo pipefail

TMP=""
trap 'if [ -n "$TMP" ]; then rm -f "$TMP"; fi' EXIT

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-/usr/local/bin}"
ETC="${ETC:-/etc/rongos}"
VAR="${VAR:-/var/lib/rongos}"
OPT="${OPT:-/opt/rongos}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SKIP_SYSTEMD="${SKIP_SYSTEMD:-0}"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: 请使用 root/sudo 运行 install-factory.sh" >&2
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
  if [ "$SKIP_SYSTEMD" != "1" ]; then
    systemctl disable --now rongos-factoryd.service rongos-toolsvc.service >/dev/null 2>&1 || true
  fi
  rm -f "$SYSTEMD_DIR/rongos-factoryd.service" "$SYSTEMD_DIR/rongos-toolsvc.service"
  if [ "$SKIP_SYSTEMD" != "1" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f "$PREFIX/factoryd" "$PREFIX/factoryctl" "$PREFIX/rongos-toolsvc"
  rm -rf "$OPT/rongos/factory"
  echo "rongos-factory 已卸载。$ETC(密钥、令牌与配置)与 $VAR(数据)保留,需要时请手工删除。"
  exit 0
fi

if [ -n "${1:-}" ]; then
  BIN_DIR="$1"
elif [ -x "./bin/factoryd" ]; then
  BIN_DIR="./bin"
else
  BIN_DIR="target/$(uname -m)-unknown-linux-musl/release"
fi

for b in factoryd factoryctl rongos-toolsvc; do
  if [ ! -x "$BIN_DIR/$b" ]; then
    echo "error: 在 $BIN_DIR 下找不到 $b,请先执行 cargo build --release" >&2
    exit 1
  fi
done

# 安装前检查第三项(与 deb/rpm 的 preinst/%pre 同一套):CPU 架构匹配。
# e_machine 在 ELF 头偏移 18,小端两字节:x86_64 = 0x3e,aarch64 = 0xb7。
case "$(uname -m)" in
  x86_64)  WANT_MACHINE=3e00 ;;
  aarch64) WANT_MACHINE=b700 ;;
  *) echo "error: 不支持的 CPU 架构: $(uname -m)" >&2; exit 1 ;;
esac
if [ ! -f "$BIN_DIR/factoryd" ]; then
  echo "error: 在 $BIN_DIR 下找不到 factoryd" >&2; exit 1
fi
GOT_MACHINE=$(od -An -tx1 -j18 -N2 "$BIN_DIR/factoryd" 2>/dev/null | tr -d ' \n' || true)
if [ "$GOT_MACHINE" != "$WANT_MACHINE" ]; then
  echo "error: CPU 架构与包不匹配(本机 $(uname -m),$BIN_DIR/factoryd 的 e_machine=${GOT_MACHINE:-读不出})" >&2; exit 1
fi

install -Dm755 "$BIN_DIR/factoryd" "$PREFIX/factoryd"
install -Dm755 "$BIN_DIR/factoryctl" "$PREFIX/factoryctl"
install -Dm755 "$BIN_DIR/rongos-toolsvc" "$PREFIX/rongos-toolsvc"

for d in "$ETC" "$VAR" "$OPT/rongos"; do
  [ -d "$d" ] || install -dm755 "$d"
done
install -dm700 "$ETC/tools.d" "$ETC/factory" "$VAR/shared/kb" "$VAR/toolsvc"
install -dm755 "$VAR/factory" "$VAR/spaces"

install -dm755 "$OPT/rongos/factory/web"
install -Dm644 "$ROOT/factory/web/index.html" "$OPT/rongos/factory/web/index.html"

for f in "$ROOT"/deploy/tools.d/*.toml; do
  install -Dm644 "$f" "$ETC/tools.d/$(basename "$f")"
done
for old in stage2-arch-model.toml stage3-sec-scan.toml stage5-obs-telemetry.toml; do
  if [ -e "$ETC/tools.d/$old" ]; then
    echo "warn: $ETC/tools.d/$old 是已下线的玩具清单(指向 /usr/local/bin/rongos-mcp-tools),请删除" >&2
  fi
done

[ -f "$ETC/factoryd.env" ] || install -Dm640 "$ROOT/deploy/config/factoryd.env.example" "$ETC/factoryd.env"

# 令牌:不存在或为空时生成 64 个十六进制字符;先写同目录临时文件、校验通过后再改名就位。
TOKEN="$ETC/toolsvc.token"
if [ ! -s "$TOKEN" ]; then
  TMP="$ETC/.toolsvc.token.$$"
  if ! ( umask 077 && od -An -tx1 -N 32 /dev/urandom | tr -d ' \n' > "$TMP" ) \
     || ! grep -Eq '^[0-9a-f]{64}$' "$TMP"; then
    rm -f "$TMP"
    echo "error: 生成令牌失败" >&2
    exit 1
  fi
  chown root:root "$TMP"
  mv -f "$TMP" "$TOKEN"
fi
chown root:root "$TOKEN"
chmod 0600 "$TOKEN"

install -Dm644 "$ROOT/deploy/systemd/rongos-factoryd.service" "$SYSTEMD_DIR/rongos-factoryd.service"
install -Dm644 "$ROOT/deploy/systemd/rongos-toolsvc.service" "$SYSTEMD_DIR/rongos-toolsvc.service"
if [ "$SKIP_SYSTEMD" != "1" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload </dev/null || echo "warn: systemctl daemon-reload 失败,请手动执行" >&2
fi

echo "rongos-factory installed."
echo "Next:"
echo "  systemctl enable --now rongos-toolsvc rongos-factoryd"
echo "  把知识库文档放进 $VAR/shared/kb"
