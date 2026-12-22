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
# Runtime files in a staging tree do not prove a manager is running there.
# An isolated test/guest controller must be selected explicitly, never via PATH.
if [[ $APP_ROOT != / ]]; then
  if [[ -z ${RONGOS_APP_SYSTEMCTL:-} ]]; then
    SKIP_SYSTEMD=1
  else
    [[ $RONGOS_APP_SYSTEMCTL == /* && -f $RONGOS_APP_SYSTEMCTL && -x $RONGOS_APP_SYSTEMCTL &&
       ! $RONGOS_APP_SYSTEMCTL -ef /usr/bin/systemctl && ! $RONGOS_APP_SYSTEMCTL -ef /bin/systemctl ]] || fail 'expected isolated service controller'
  fi
fi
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

# Hold the same open file description through the entire deployment, including
# nested factory calls. The lock is released by the kernel even on SIGKILL.
# macOS /dev/fd entries do not expose the underlying inode via shell -ef.
if ! python3 -I - "$APP_ROOT" <<'PYLOCK'
import os, sys
try:
    same = os.path.samestat(os.fstat(9), os.stat(sys.argv[1]))
except OSError:
    same = False
sys.exit(0 if same else 1)
PYLOCK
then
  exec 9<"$APP_ROOT"
fi
python3 -I -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX)'

publication_replay() {
  publication replay "$1"
}

publication() {
  local controller=${RONGOS_APP_SYSTEMCTL:-}
  if [[ $APP_ROOT == / ]]; then controller=systemctl; fi
  python3 -I "$(dirname "${BASH_SOURCE[0]}")/publish-units.py" \
    "$APP_ROOT" "$SYSTEMD_DIR" "$SYSTEMD_RUNTIME_DIR" "$SKIP_SYSTEMD" \
    "$controller" "$APP_MANAGER" "$@"
}
