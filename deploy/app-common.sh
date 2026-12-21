# Shared by the deployment scripts. Never fall back to the host on a bad staging root.
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
APP_ROOT=${RONGOS_APP_ROOT:-}
if [[ -z $APP_ROOT && -n ${VAR:-} ]]; then APP_ROOT=${VAR%/var/lib/rongos}; fi
if [[ -z $APP_ROOT && -n ${ETC:-} ]]; then APP_ROOT=${ETC%/etc/rongos}; fi
APP_ROOT=${APP_ROOT:-/}
[[ $APP_ROOT = /* && -d $APP_ROOT && ! -L $APP_ROOT && /$APP_ROOT/ != */../* ]] || fail 'invalid application root'
ETC=${ETC:-${APP_ROOT%/}/etc/rongos}
VAR=${VAR:-${APP_ROOT%/}/var/lib/rongos}
[[ $ETC == "${APP_ROOT%/}/etc/rongos" && $VAR == "${APP_ROOT%/}/var/lib/rongos" ]] || fail 'ETC and VAR must share one application root'
PREFIX=${PREFIX:-${APP_ROOT%/}/usr/local/bin}
SYSTEMD_DIR=${SYSTEMD_DIR:-${APP_ROOT%/}/etc/systemd/system}
SYSTEMD_RUNTIME_DIR=${RONGOS_SYSTEMD_RUNTIME_DIR:-${APP_ROOT%/}/run/systemd/system}
SKIP_SYSTEMD=${SKIP_SYSTEMD:-0}
APP_MANAGER=${RONGOS_APP_BIN:-$PREFIX/rongos-app}
if [[ ! -x $APP_MANAGER && -z ${RONGOS_APP_BIN:-} ]]; then
  APP_MANAGER=$(command -v rongos-app || true)
fi
manager() {
  [[ -x $APP_MANAGER && $APP_MANAGER =~ ^/[a-zA-Z0-9_./-]+$ ]] || fail 'expected an absolute, executable rongos-app path'
  "$APP_MANAGER" --root "$APP_ROOT" "$@"
}

# Only an explicit unknown_app event authorizes first registration or skipping removal.
registered() {
  local event
  if event=$(manager --jsonl info "$1"); then
    return 0
  fi
  [[ $event == *'"error_code":"unknown_app"'* ]] || fail "cannot query registry for $1"
  return 1
}

# ':' cannot occur in an ID. Reserve '-' for the ID/service separator.
unit_name() { printf 'rongos-app-%s-%s' "$1" "${2//-/:}"; }

stop_units() {
  [[ $# -gt 0 ]] || return 0
  [[ $SKIP_SYSTEMD == 0 && -d $SYSTEMD_RUNTIME_DIR ]] && command -v systemctl >/dev/null || fail 'cannot verify service state without systemd'
  local unit state
  for unit in "$@"; do
    if ! systemctl disable --now "$unit"; then
      state=$(systemctl show -p LoadState -p ActiveState "$unit") || fail "cannot verify $unit"
      [[ ! -e $SYSTEMD_DIR/$unit && ! -L $SYSTEMD_DIR/$unit ]] &&
        grep -Fxq 'LoadState=not-found' <<< "$state" &&
        grep -Fxq 'ActiveState=inactive' <<< "$state" || fail "cannot stop $unit"
      continue
    fi
    state=$(systemctl show -p ActiveState -p UnitFileState "$unit") || fail "cannot verify $unit"
    grep -Fxq 'ActiveState=inactive' <<< "$state" && grep -Fxq 'UnitFileState=disabled' <<< "$state" || fail "cannot confirm $unit is inactive and disabled"
  done
}
