#!/usr/bin/env bash
# Register and install one RongOS App Bundle without enabling it.
# Usage: deploy/install-app.sh PATH.app
# Test and image roots may be supplied with RONGOS_APP_ROOT and SYSTEMD_DIR.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-/usr/local/bin}"
ETC="${ETC:-/etc/rongos}"
VAR="${VAR:-/var/lib/rongos}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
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
SKIP_SYSTEMD="${SKIP_SYSTEMD:-0}"
APP_MANAGER="${RONGOS_APP_BIN:-}"

if [ "$#" -ne 1 ]; then
  printf 'usage: %s PATH.app\n' "$0" >&2
  exit 2
fi
BUNDLE="$1"

case "$BUNDLE" in
  *.app) ;;
  *) printf 'error: application Bundle must end in .app\n' >&2; exit 2 ;;
esac
if [ ! -d "$BUNDLE" ] || [ -L "$BUNDLE" ]; then
  printf 'error: Bundle is not a regular directory: %s\n' "$BUNDLE" >&2
  exit 1
fi
if [ "$(uname -m)" = x86_64 ] || [ "$(uname -m)" = amd64 ]; then
  HOST_ARCH=x86_64
elif [ "$(uname -m)" = arm64 ] || [ "$(uname -m)" = aarch64 ]; then
  HOST_ARCH=aarch64
else
  printf 'error: unsupported host architecture: %s\n' "$(uname -m)" >&2
  exit 1
fi

if [ -z "$APP_MANAGER" ]; then
  if [ -x "$PREFIX/rongos-app" ]; then
    APP_MANAGER="$PREFIX/rongos-app"
  elif command -v rongos-app >/dev/null 2>&1; then
    APP_MANAGER="$(command -v rongos-app)"
  else
    printf 'error: rongos-app manager was not found\n' >&2
    exit 1
  fi
fi
if [ ! -x "$APP_MANAGER" ]; then
  printf 'error: rongos-app manager is not executable: %s\n' "$APP_MANAGER" >&2
  exit 1
fi

run_manager() {
  "$APP_MANAGER" --root "$APP_ROOT" "$@"
}

# The manager performs the authoritative architecture and Bundle-content checks.
# Registration copies the verified, immutable Bundle into its managed location.
register_event="$(run_manager --jsonl register "$BUNDLE")"
APP_ID="$(printf '%s\n' "$register_event" | sed -n 's/.*"app_id":"\([A-Za-z0-9._-][A-Za-z0-9._-]*\)".*/\1/p')"
if [ -z "$APP_ID" ]; then
  printf 'error: rongos-app did not return an App ID\n' >&2
  exit 1
fi
run_manager verify "$APP_ID" >/dev/null
run_manager install "$APP_ID" >/dev/null

# Lifecycle installation renders units under the manager-owned application config
# directory. Copy only those validated declarations into systemd's unit directory.
# This step never enables a unit or executes an application payload.
GENERATED="$APP_ROOT/etc/rongos/apps/$APP_ID/.generated"
if [ -d "$GENERATED" ]; then
  shopt -s nullglob
  generated_units=("$GENERATED"/*.service)
  shopt -u nullglob
  if [ "${#generated_units[@]}" -gt 0 ]; then
    for unit in "${generated_units[@]}"; do
      name="$(basename "$unit")"
      case "$name" in
        *.service) ;;
        *) printf 'error: unexpected generated service name: %s\n' "$name" >&2; exit 1 ;;
      esac
      service="${name%.service}"
      case "$service" in
        ''|*[!A-Za-z0-9._-]*)
          printf 'error: unsafe generated service name: %s\n' "$service" >&2
          exit 1
          ;;
      esac
      mkdir -p "$SYSTEMD_DIR"
      install -m644 "$unit" "$SYSTEMD_DIR/rongos-app-$APP_ID-$service.service"
    done
  fi
fi
if [ "$SKIP_SYSTEMD" != 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload </dev/null || printf 'warning: systemctl daemon-reload failed, run it manually\n' >&2
fi
printf 'installed App Bundle %s (disabled)\n' "$APP_ID"
