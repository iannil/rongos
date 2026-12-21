#!/usr/bin/env bash
# Compatibility installer for the optional factory and toolsvc App Bundles.
# Usage: deploy/install-factory.sh [BIN_DIR]
#        deploy/install-factory.sh --uninstall
# The system runtime (agentd, gateway and llama) is installed by install-host.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-/usr/local/bin}"
ETC="${ETC:-/etc/rongos}"
VAR="${VAR:-/var/lib/rongos}"
OPT="${OPT:-/opt/rongos}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SKIP_SYSTEMD="${SKIP_SYSTEMD:-0}"
if [ -n "${RONGOS_APP_ROOT:-}" ]; then
  APP_ROOT="$RONGOS_APP_ROOT"
else
  case "$VAR" in
    */var/lib/rongos) APP_ROOT="${VAR%/var/lib/rongos}" ;;
    *) APP_ROOT=/ ;;
  esac
  case "$ETC" in
    */etc/rongos) ETC_ROOT="${ETC%/etc/rongos}" ;;
    *) ETC_ROOT=/ ;;
  esac
  [ -n "$APP_ROOT" ] || APP_ROOT=/
  [ "$APP_ROOT" = "$ETC_ROOT" ] || APP_ROOT=/
fi
APP_MANAGER="${RONGOS_APP_BIN:-}"
APP_USER="rongos-agent"
VERSION="${RONGOS_APP_VERSION:-1.0.0}"
BUILD_ROOT=""

cleanup() {
  if [ -n "$BUILD_ROOT" ]; then
    chmod -R u+rwX "$BUILD_ROOT" 2>/dev/null || true
    rm -rf "$BUILD_ROOT"
  fi
}
trap cleanup EXIT

migrate_legacy_data() {
  FACTORY_DATA="$APP_ROOT/var/lib/rongos/apps/org.rongos.factory"
  TOOLS_DATA="$FACTORY_DATA/tools.d"
  TOOL_DATA="$APP_ROOT/var/lib/rongos/apps/org.rongos.toolsvc"
  TOKEN="$TOOL_DATA/toolsvc.token"
  MIGRATION_ID="${RONGOS_MIGRATION_ID:-$(date +%Y%m%d%H%M%S).$$}"
  BACKUP_ROOT="$FACTORY_DATA/legacy-backups/$MIGRATION_ID"
  mkdir -p "$TOOLS_DATA" "$TOOL_DATA/knowledge"

  copy_legacy_file() {
    local source="$1" destination="$2" relative="$3" prefer_legacy="${4:-0}"
    [ -f "$source" ] || return 0
    if [ ! -e "$destination" ]; then
      mkdir -p "$(dirname "$destination")"
      cp -a "$source" "$destination"
    elif cmp -s "$source" "$destination"; then
      return 0
    elif [ "$prefer_legacy" = 1 ]; then
      mkdir -p "$BACKUP_ROOT/managed/$(dirname "$relative")"
      cp -a "$destination" "$BACKUP_ROOT/managed/$relative"
      cp -a "$source" "$destination"
    else
      mkdir -p "$BACKUP_ROOT/legacy/$(dirname "$relative")"
      cp -a "$source" "$BACKUP_ROOT/legacy/$relative"
    fi
  }

  copy_legacy_tree() {
    local source="$1" destination="$2" prefix="$3" prefer_legacy="${4:-0}" path relative
    [ -d "$source" ] || return 0
    while IFS= read -r path; do
      relative="${path#"$source"/}"
      copy_legacy_file "$path" "$destination/$relative" "$prefix/$relative" "$prefer_legacy"
    done < <(find "$source" -type f -print | LC_ALL=C sort)
  }

  # Application-owned files win on conflict. The old copy is retained under an
  # explicit legacy-backups tree so migration never silently discards data.
  copy_legacy_file "$ETC/toolsvc.token" "$TOKEN" "toolsvc.token"
  copy_legacy_file "$ETC/factory/actors.toml" "$FACTORY_DATA/actors.toml" "factory/actors.toml"
  copy_legacy_file "$ETC/factory/tokens.toml" "$FACTORY_DATA/tokens.toml" "factory/tokens.toml"
  copy_legacy_tree "$VAR/factory" "$FACTORY_DATA" "factory" 0
  copy_legacy_tree "$VAR/spaces" "$FACTORY_DATA/spaces" "spaces" 0
  copy_legacy_tree "$VAR/shared/kb" "$TOOL_DATA/knowledge" "shared/kb" 0
  copy_legacy_tree "$ETC/tools.d" "$TOOLS_DATA" "tools.d" 1

  for manifest in "$TOOLS_DATA"/*.toml; do
    [ -f "$manifest" ] || continue
    migrated="${manifest}.migration.$$"
    sed 's|/etc/rongos/toolsvc.token|/var/lib/rongos/apps/org.rongos.toolsvc/toolsvc.token|g' \
      "$manifest" > "$migrated"
    chmod 0644 "$migrated"
    mv -f "$migrated" "$manifest"
  done
  marker="$TOOL_DATA/.legacy-data-migrated"
  : > "$marker"
  chmod 0600 "$marker"
}

if [ "${1:-}" = "--migrate-legacy" ]; then
  [ "$#" -eq 1 ] || { printf 'usage: %s --migrate-legacy\n' "$0" >&2; exit 2; }
  migrate_legacy_data
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  printf 'error: please run install-factory.sh as root or with sudo\n' >&2
  exit 1
fi
if [ "$(cat /proc/1/comm 2>/dev/null || true)" != systemd ]; then
  printf 'error: PID 1 is not systemd, RongOS requires systemd\n' >&2
  exit 1
fi
if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
  printf 'error: cgroup v2 is not mounted\n' >&2
  exit 1
fi

find_manager() {
  if [ -n "$APP_MANAGER" ] && [ -x "$APP_MANAGER" ]; then
    return
  fi
  if [ -x "$PREFIX/rongos-app" ]; then
    APP_MANAGER="$PREFIX/rongos-app"
  elif command -v rongos-app >/dev/null 2>&1; then
    APP_MANAGER="$(command -v rongos-app)"
  else
    APP_MANAGER=""
  fi
}

run_uninstall() {
  find_manager
  if [ -z "$APP_MANAGER" ]; then
    printf 'error: rongos-app manager is required for factory uninstall\n' >&2
    return 1
  fi
  uninstall_one() {
    local app_id="$1"
    if "$APP_MANAGER" --root "$APP_ROOT" info "$app_id" >/dev/null 2>&1; then
      RONGOS_APP_ROOT="$APP_ROOT" RONGOS_APP_BIN="$APP_MANAGER" SYSTEMD_DIR="$SYSTEMD_DIR" \
        SKIP_SYSTEMD="$SKIP_SYSTEMD" "$ROOT/deploy/uninstall-app.sh" "$app_id" >/dev/null
    fi
  }
  uninstall_one org.rongos.toolsvc
  uninstall_one org.rongos.factory
  # Remove only legacy application binaries and compatibility units. Mutable
  # application data, legacy state, keys and configuration remain untouched.
  rm -f "$PREFIX/factoryd" "$PREFIX/factoryctl" "$PREFIX/rongos-toolsvc"
  rm -f "$SYSTEMD_DIR/rongos-factoryd.service" "$SYSTEMD_DIR/rongos-toolsvc.service"
  rm -rf "$OPT/rongos/factory"
  if [ "$SKIP_SYSTEMD" != 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload </dev/null || true
  fi
  printf 'RongOS factory App Bundles were uninstalled. %s and %s were preserved.\n' "$ETC" "$VAR"
}

if [ "${1:-}" = "--uninstall" ]; then
  [ "$#" -eq 1 ] || { printf 'usage: %s --uninstall\n' "$0" >&2; exit 2; }
  run_uninstall
  exit 0
fi

if [ -n "${1:-}" ]; then
  [ "$#" -eq 1 ] || { printf 'usage: %s [BIN_DIR]\n' "$0" >&2; exit 2; }
  BIN_DIR="$1"
elif [ -x "./bin/factoryd" ]; then
  BIN_DIR="./bin"
else
  BIN_DIR="target/$(uname -m)-unknown-linux-musl/release"
fi

for binary in factoryd factoryctl rongos-toolsvc; do
  if [ ! -x "$BIN_DIR/$binary" ]; then
    printf 'error: %s is missing from %s\n' "$binary" "$BIN_DIR" >&2
    exit 1
  fi
done
case "$(uname -m)" in
  x86_64) WANT_MACHINE=3e00 ;;
  aarch64|arm64) WANT_MACHINE=b700 ;;
  *) printf 'error: unsupported CPU architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
GOT_MACHINE="$(od -An -tx1 -j18 -N2 "$BIN_DIR/factoryd" 2>/dev/null | tr -d ' \n' || true)"
if [ "$GOT_MACHINE" != "$WANT_MACHINE" ]; then
  printf 'error: factoryd architecture does not match host (%s, e_machine=%s)\n' "$(uname -m)" "${GOT_MACHINE:-unreadable}" >&2
  exit 1
fi

find_manager
if [ -z "$APP_MANAGER" ] && [ -x "$BIN_DIR/rongos-app" ]; then
  mkdir -p "$PREFIX"
  install -m755 "$BIN_DIR/rongos-app" "$PREFIX/rongos-app"
  APP_MANAGER="$PREFIX/rongos-app"
fi
if [ -z "$APP_MANAGER" ] || [ ! -x "$APP_MANAGER" ]; then
  printf 'error: rongos-app manager is required to install application Bundles\n' >&2
  exit 1
fi
if [ ! -x "$ROOT/packaging/build-rongos-app.sh" ]; then
  printf 'error: Bundle assembler is missing\n' >&2
  exit 1
fi

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/rongos-factory-bundles.XXXXXX")"
ARCH="$(uname -m)"
[ "$ARCH" = arm64 ] && ARCH=aarch64
"$ROOT/packaging/build-rongos-app.sh" \
  --app factory --output "$BUILD_ROOT/factory.app" \
  --manifest "$ROOT/apps/factory/Contents/Info.plist" \
  --version "$VERSION" --architecture "$ARCH" \
  --binary "$BIN_DIR/factoryd" --binary "$BIN_DIR/factoryctl" \
  --resource "$ROOT/apps/factory/README.md" >/dev/null
"$ROOT/packaging/build-rongos-app.sh" \
  --app toolsvc --output "$BUILD_ROOT/toolsvc.app" \
  --manifest "$ROOT/apps/toolsvc/Contents/Info.plist" \
  --version "$VERSION" --architecture "$ARCH" \
  --binary "$BIN_DIR/rongos-toolsvc" \
  --resource "$ROOT/apps/toolsvc/README.md" >/dev/null

install_one() {
  RONGOS_APP_ROOT="$APP_ROOT" RONGOS_APP_BIN="$APP_MANAGER" SYSTEMD_DIR="$SYSTEMD_DIR" \
    SKIP_SYSTEMD="$SKIP_SYSTEMD" "$ROOT/deploy/install-app.sh" "$1" >/dev/null
}
install_one "$BUILD_ROOT/factory.app"
install_one "$BUILD_ROOT/toolsvc.app"

FACTORY_DATA="$APP_ROOT/var/lib/rongos/apps/org.rongos.factory"
FACTORY_CONFIG="$APP_ROOT/etc/rongos/apps/org.rongos.factory"
TOOLS_DATA="$FACTORY_DATA/tools.d"
TOOL_DATA="$APP_ROOT/var/lib/rongos/apps/org.rongos.toolsvc"
mkdir -p "$FACTORY_DATA" "$FACTORY_CONFIG" "$TOOLS_DATA" \
  "$FACTORY_DATA/shared" "$FACTORY_DATA/workspaces" \
  "$TOOL_DATA/knowledge"
chmod 0700 "$FACTORY_DATA" "$FACTORY_CONFIG" "$TOOLS_DATA" \
  "$FACTORY_DATA/shared" "$FACTORY_DATA/workspaces" \
  "$TOOL_DATA/knowledge"
for manifest in "$ROOT"/deploy/tools.d/*.toml; do
  mkdir -p "$TOOLS_DATA"
  install -m644 "$manifest" "$TOOLS_DATA/$(basename "$manifest")"
done
migrate_legacy_data
cat > "$FACTORY_CONFIG/service.env" <<EOF
RONGOS_FACTORY_STATE=/var/lib/rongos/apps/org.rongos.factory/factory.state.json
RONGOS_FACTORY_ACTORS=/var/lib/rongos/apps/org.rongos.factory/actors.toml
RONGOS_FACTORY_TOKENS=/var/lib/rongos/apps/org.rongos.factory/tokens.toml
RONGOS_TOOLS_DIR=/var/lib/rongos/apps/org.rongos.factory/tools.d
RONGOS_SHARED_ROOT=/var/lib/rongos/apps/org.rongos.factory/shared
RONGOS_WORKSPACES_ROOT=/var/lib/rongos/apps/org.rongos.factory/workspaces
RONGOS_FACTORY_SOCK_GROUP=$APP_USER
EOF
chmod 0600 "$FACTORY_CONFIG/service.env"

TOKEN="$TOOL_DATA/toolsvc.token"
if [ ! -s "$TOKEN" ]; then
  token_tmp="$TOOL_DATA/.toolsvc.token.$$"
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$token_tmp"
  chmod 0600 "$token_tmp"
  mv -f "$token_tmp" "$TOKEN"
fi
chmod 0600 "$TOKEN"
if id -u "$APP_USER" >/dev/null 2>&1; then
  APP_UID="$(id -u "$APP_USER")"
  APP_GID="$(id -g "$APP_USER")"
  chown -R "$APP_UID:$APP_GID" "$FACTORY_DATA" "$TOOL_DATA"
fi

mkdir -p "$SYSTEMD_DIR"
install -m644 "$ROOT/deploy/systemd/rongos-factoryd.service" "$SYSTEMD_DIR/rongos-factoryd.service"
install -m644 "$ROOT/deploy/systemd/rongos-toolsvc.service" "$SYSTEMD_DIR/rongos-toolsvc.service"
if [ "$SKIP_SYSTEMD" != 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload </dev/null || printf 'warning: systemctl daemon-reload failed, run it manually\n' >&2
fi
printf 'RongOS factory and toolsvc Bundles installed and disabled.\n'
printf 'Enable them explicitly with systemctl enable --now rongos-factoryd rongos-toolsvc.\n'
