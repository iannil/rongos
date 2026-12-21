#!/usr/bin/env bash
# Compatibility installer for the optional factory and toolsvc App Bundles.
# Usage: deploy/install-factory.sh [BIN_DIR]
#        deploy/install-factory.sh --uninstall
# The system runtime (agentd, gateway and llama) is installed by install-host.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/deploy/app-common.sh"
VERSION=${RONGOS_APP_VERSION:-}
if [[ -z $VERSION && -f $ROOT/VERSION ]]; then VERSION=$(<"$ROOT/VERSION"); fi
VERSION=${VERSION:-1.0.0}
BUILD_ROOT=""

cleanup() {
  if [ -n "$BUILD_ROOT" ]; then
    chmod -R u+rwX "$BUILD_ROOT" 2>/dev/null || true
    rm -rf "$BUILD_ROOT"
  fi
}
trap cleanup EXIT

provision_accounts() {
  local account uid
  # Only trusted, fixed system identities are provisioned. Never create a user
  # from an incoming manifest, nor modify the host account database for staging.
  if [[ $APP_ROOT == / ]]; then
    for account in rongos-factory rongos-toolsvc; do
      if ! id -u "$account" >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$account"
      fi
    done
  fi
  for account in rongos-factory rongos-toolsvc; do
    uid=$(id -u "$account") || fail "unprovisioned service account: $account"
    [[ $uid != 0 && $uid != $(id -u rongos-agent) ]] || fail 'service must not share a worker UID'
  done
  [[ $(id -u rongos-factory) != $(id -u rongos-toolsvc) ]] || fail 'service identities must be distinct'
}

# Compatibility units and temporary legacy masks have their own transaction.
migrate_legacy_data() {
  if [[ ! -e $VAR/apps/org.rongos.factory/.legacy-imported ]] &&
     [[ $APP_ROOT == / || -e $SYSTEMD_DIR/rongos-factoryd.service || -e $SYSTEMD_DIR/rongos-toolsvc.service || -d $VAR/factory || -d $VAR/toolsvc ]]; then
    publication mask .compatibility
  fi
  python3 -I "$ROOT/deploy/migrate-factory.py" "$APP_ROOT" "$ROOT/deploy/tools.d"
}

# A staging root has no PID 1. Never run live-host prerequisite checks against it.
if [[ $APP_ROOT == / ]]; then
  [[ $EUID == 0 ]] || fail 'please run install-factory.sh as root or with sudo'
  [[ $(</proc/1/comm) == systemd ]] || fail 'PID 1 is not systemd'
  [[ -f /sys/fs/cgroup/cgroup.controllers ]] || fail 'cgroup v2 is not mounted'
fi
publication replay .compatibility
if [[ ${1:-} == --migrate-legacy ]]; then
  [[ $# == 1 ]] || fail 'usage: install-factory.sh --migrate-legacy'
  if [[ $APP_ROOT == / ]]; then provision_accounts; fi
  migrate_legacy_data
  exit 0
fi
if [[ ${1:-} == --uninstall ]]; then
  [[ $# == 1 ]] || fail 'usage: install-factory.sh --uninstall'
  publication remove .compatibility
  rm -f "$SYSTEMD_DIR/rongos-factoryd.service.rongos-mask" \
    "$SYSTEMD_DIR/rongos-toolsvc.service.rongos-mask"
  for id in org.rongos.factory org.rongos.toolsvc; do
    RONGOS_APP_ROOT="$APP_ROOT" RONGOS_APP_BIN="$APP_MANAGER" SYSTEMD_DIR="$SYSTEMD_DIR" \
      RONGOS_SKIP_COMPAT_WRAPPER=1 "$ROOT/deploy/uninstall-app.sh" "$id" >/dev/null
  done
  printf 'Factory Bundles were uninstalled. Application data remains in %s/apps.\n' "$VAR"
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

if [[ -z $APP_MANAGER && -x $BIN_DIR/rongos-app ]]; then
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

provision_accounts

install_one() {
  RONGOS_APP_ROOT="$APP_ROOT" RONGOS_APP_BIN="$APP_MANAGER" SYSTEMD_DIR="$SYSTEMD_DIR" \
    SKIP_SYSTEMD="$SKIP_SYSTEMD" "$ROOT/deploy/install-app.sh" "$1" >/dev/null
}
install_one "$BUILD_ROOT/factory.app"
install_one "$BUILD_ROOT/toolsvc.app"

migrate_legacy_data

publication publish .compatibility
printf 'Factory and toolsvc configured. Use rongos-app enable after administrator approval.\n'
