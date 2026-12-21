#!/usr/bin/env bash
# Disable and remove one RongOS App Bundle while preserving application data.
# Usage: deploy/uninstall-app.sh APP_ID
set -euo pipefail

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
PREFIX="${PREFIX:-/usr/local/bin}"

if [ "$#" -ne 1 ]; then
  printf 'usage: %s APP_ID\n' "$0" >&2
  exit 2
fi
APP_ID="$1"
case "$APP_ID" in
  ''|.*|*.|*[!A-Za-z0-9._-]*)
    printf 'error: unsafe application ID: %s\n' "$APP_ID" >&2
    exit 2
    ;;
esac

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

# A regular uninstall never removes the persistent data root. Only unit files
# created by install-app.sh for this App ID are considered for service cleanup.
shopt -s nullglob
units=("$SYSTEMD_DIR/rongos-app-$APP_ID-"*.service)
shopt -u nullglob
if [ "${#units[@]}" -gt 0 ]; then
  for unit in "${units[@]}"; do
    service="$(basename "$unit")"
    if [ "$SKIP_SYSTEMD" != 1 ] && command -v systemctl >/dev/null 2>&1; then
      systemctl disable --now "$service" >/dev/null 2>&1 || true
    fi
    rm -f "$unit"
  done
fi
if [ "$SKIP_SYSTEMD" != 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload </dev/null || printf 'warning: systemctl daemon-reload failed, run it manually\n' >&2
fi

# The lifecycle manager disables the App registry state before removing its
# immutable Bundle and service configuration. Its remove operation intentionally
# leaves /var/lib/rongos/apps/$APP_ID in place.
"$APP_MANAGER" --root "$APP_ROOT" disable "$APP_ID" >/dev/null 2>&1 || true
"$APP_MANAGER" --root "$APP_ROOT" remove "$APP_ID" >/dev/null
printf 'uninstalled App Bundle %s. Application data was preserved.\n' "$APP_ID"
printf 'To delete data explicitly, remove %s/var/lib/rongos/apps/%s yourself.\n' "$APP_ROOT" "$APP_ID"
