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

# The second hard link pins the exact symlink inode. An administrator's
# replacement may also point to /dev/null but is not our inode.
installer_mask() {
  python3 -I - "$1" "$1.rongos-mask" <<'PY'
import os, sys
try:
    current, saved = (os.lstat(path) for path in sys.argv[1:])
except FileNotFoundError:
    sys.exit(1)
sys.exit(0 if os.path.samestat(current, saved) else 1)
PY
}
is_mask() { [[ -L $1 && $(readlink "$1") == /dev/null ]]; }

# Do not copy live state. Mask both old names until the compatibility units
# replace them. A failed import leaves the old inputs intact and quiesced.
quiesce_legacy() {
  local name file state
  [[ ! -e $VAR/apps/org.rongos.factory/.legacy-imported ]] || return 0
  if [[ $APP_ROOT != / && ! -e $SYSTEMD_DIR/rongos-factoryd.service && ! -e $SYSTEMD_DIR/rongos-toolsvc.service && ! -d $VAR/factory && ! -d $VAR/toolsvc ]]; then
    return 0 # Offline tree without legacy service units.
  fi
  [[ $SKIP_SYSTEMD == 0 && -d $SYSTEMD_RUNTIME_DIR ]] || fail 'cannot confirm legacy shutdown'
  mkdir -p "$SYSTEMD_DIR"
  for name in rongos-factoryd.service rongos-toolsvc.service; do
    file=$SYSTEMD_DIR/$name
    if [[ -L $file && $(readlink "$file") == /dev/null ]]; then continue; fi
    state=$(app_systemctl show -p LoadState -p ActiveState "$name") || fail "cannot inspect $name"
    if ! grep -Fxq LoadState=not-found <<< "$state"; then
      stop_units "$name"
    else
      if ! grep -Fxq ActiveState=inactive <<< "$state"; then
        app_systemctl stop "$name" || fail "cannot stop missing $name"
        state=$(app_systemctl show -p ActiveState "$name") || fail "cannot inspect $name"
        grep -Fxq ActiveState=inactive <<< "$state" || fail "cannot confirm $name is stopped"
      fi
    fi
    if [[ -e $file || -L $file ]]; then
      [[ ! -e $file.legacy && ! -L $file.legacy ]] || fail "legacy backup already exists for $name"
      cp -pP "$file" "$file.legacy"
    fi
    ln -s /dev/null "$file.mask.$$"
    python3 -I -c 'import os,sys; os.link(sys.argv[1],sys.argv[2],follow_symlinks=False)' "$file.mask.$$" "$file.rongos-mask"
    mv -f "$file.mask.$$" "$file"
  done
  app_systemctl daemon-reload
  for name in rongos-factoryd.service rongos-toolsvc.service; do
    state=$(app_systemctl show -p LoadState -p ActiveState "$name") || fail "cannot inspect masked $name"
    grep -Fxq LoadState=masked <<< "$state" && grep -Fxq ActiveState=inactive <<< "$state" || fail "legacy service not quiescent: $name"
  done
}

migrate_legacy_data() {
  quiesce_legacy
  python3 -I "$ROOT/deploy/migrate-factory.py" "$APP_ROOT" "$ROOT/deploy/tools.d"
}

# A staging root has no PID 1. Never run live-host prerequisite checks against it.
if [[ $APP_ROOT == / ]]; then
  [[ $EUID == 0 ]] || fail 'please run install-factory.sh as root or with sudo'
  [[ $(</proc/1/comm) == systemd ]] || fail 'PID 1 is not systemd'
  [[ -f /sys/fs/cgroup/cgroup.controllers ]] || fail 'cgroup v2 is not mounted'
fi
if [[ ${1:-} == --migrate-legacy ]]; then
  [[ $# == 1 ]] || fail 'usage: install-factory.sh --migrate-legacy'
  if [[ $APP_ROOT == / ]]; then provision_accounts; fi
  migrate_legacy_data
  exit 0
fi
if [[ ${1:-} == --uninstall ]]; then
  [[ $# == 1 ]] || fail 'usage: install-factory.sh --uninstall'
  compat=()
  compat_inventory="$VAR/apps/.compatibility-units"
  if [[ -f $compat_inventory ]]; then
    while IFS= read -r name; do [[ -n $name ]] && compat+=("$name"); done < "$compat_inventory"
  fi
  for name in rongos-factoryd.service rongos-toolsvc.service; do
    file=${SYSTEMD_DIR:?}/${name:?}
    if is_mask "$file"; then
      if ! installer_mask "$file"; then continue; fi
      [[ $SKIP_SYSTEMD == 0 && -d $SYSTEMD_RUNTIME_DIR ]] || fail 'cannot confirm mask state'
      state=$(app_systemctl show -p LoadState -p ActiveState "$name") || fail "cannot inspect $name"
      grep -Fxq LoadState=masked <<< "$state" && grep -Fxq ActiveState=inactive <<< "$state" || fail "mask is not inactive: $name"
      compat+=("$name")
    elif [[ -e $file ]]; then
      stop_units "$name"
      compat+=("$name")
    fi
  done
  for id in org.rongos.factory org.rongos.toolsvc; do
    if registered "$id" || [[ -f $VAR/apps/.published-units/$id ]]; then
      RONGOS_APP_ROOT="$APP_ROOT" RONGOS_APP_BIN="$APP_MANAGER" SYSTEMD_DIR="$SYSTEMD_DIR" \
        "$ROOT/deploy/uninstall-app.sh" "$id" >/dev/null
    fi
  done
  if (( ${#compat[@]} )); then
    for name in "${compat[@]}"; do
      file=${SYSTEMD_DIR:?}/${name:?}
      if is_mask "$file" && ! installer_mask "$file"; then continue; fi
      remove_published_unit "${file#$SYSTEMD_DIR/}"
      rm -f "$file.rongos-mask"
    done
    app_systemctl daemon-reload
    rm -f "$compat_inventory"
  fi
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

mkdir -p "$SYSTEMD_DIR" "$VAR/apps"
compat_published=()
for name in rongos-factoryd.service rongos-toolsvc.service; do
  file=${SYSTEMD_DIR:?}/${name:?}
  if is_mask "$file" && ! installer_mask "$file"; then continue; fi
  tmp=$(mktemp "$SYSTEMD_DIR/.$name.XXXXXX")
  sed "s|@RONGOS_APP_MANAGER@|$APP_MANAGER|g" "$ROOT/deploy/systemd/$name" > "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$file"
  rm -f "$file.rongos-mask"
  compat_published+=("$name")
done
printf '%s\n' "${compat_published[@]}" > "$VAR/apps/.compatibility-units"
if [[ $SKIP_SYSTEMD != 1 && -d $SYSTEMD_RUNTIME_DIR ]]; then app_systemctl daemon-reload; fi
printf 'Factory and toolsvc configured. Use rongos-app enable after administrator approval.\n'
