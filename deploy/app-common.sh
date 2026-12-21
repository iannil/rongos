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
app_systemctl() {
  [[ $SKIP_SYSTEMD == 0 ]] || fail 'service control disabled'
  if [[ $APP_ROOT == / ]]; then
    command systemctl "$@"
  else
    RONGOS_APP_ROOT=$APP_ROOT "${RONGOS_APP_SYSTEMCTL:?}" "$@"
  fi
}

is_mask() { [[ -L $1 && $(readlink "$1") == /dev/null ]]; }
remove_published_unit() {
  local name=${1:?} file=${SYSTEMD_DIR:?}/$1
  [[ -L $file ]] && return 0
  [[ -f $file ]] || return 0
  [[ -f ${inventory:-} ]] && grep -Fq "$name" "$inventory" || return 0
  if ! verify_owned_unit "$name"; then
    state=$(app_systemctl show -p ActiveState -p UnitFileState "$name") || fail "cannot verify replacement: $name"
    grep -Fxq ActiveState=inactive <<< "$state" && grep -Fxq UnitFileState=disabled <<< "$state" || fail "active replacement: $name"
    return 0
  fi
  rm -f "$file"
}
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

# ':' cannot occur in an ID. Reserve '-' for the ID/service separator.
unit_name() { printf 'rongos-app-%s-%s' "$1" "${2//-/:}"; }
publication_root() { printf '%s/apps/.publication-transactions' "$VAR"; }
publication_path() { printf '%s/%s.jsonl' "$(publication_root)" "$1"; }
publication_event() {
  local app=$1 phase=$2 unit=$3 path=$4
  mkdir -p "$(publication_root)"
  python3 -I - "$app" "$phase" "$unit" "$path" "$(publication_path "$app")" <<'PY'
import hashlib, json, os, sys
app,phase,unit,path,out=sys.argv[1:]
record={'app_id':app,'phase':phase,'unit':unit,'destination':path}
if os.path.isfile(path) and not os.path.islink(path):
    st=os.stat(path); record.update(dev=st.st_dev,ino=st.st_ino,uid=st.st_uid,gid=st.st_gid,mode=st.st_mode & 0o7777,sha256=hashlib.sha256(open(path,'rb').read()).hexdigest())
line=(json.dumps(record,sort_keys=True)+'\n').encode()
fd=os.open(out,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600); os.write(fd,line); os.fsync(fd); os.close(fd)
fd=os.open(os.path.dirname(out),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW); os.fsync(fd); os.close(fd)
PY
}
publication_clear() { rm -f "$(publication_path "$1")"; }
publication_replay() {
  local app=$1 log=$(publication_path "$1") line destination
  [[ -f $log ]] || return 0
  while IFS= read -r line; do
    destination=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1]).get("destination", ""))' "$line")
    destination=${destination%%$'\t'*}
    [[ -z $destination || -e $destination || -L $destination ]] || fail "pending publication destination disappeared: $destination"
    if [[ -n $destination && -L $destination ]]; then
      publication_event "$app" replaced "$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1]).get("unit", ""))' "$line")" "$destination"
    fi
  done < "$log"
}

publication() {
  local controller=${RONGOS_APP_SYSTEMCTL:-}
  if [[ $APP_ROOT == / ]]; then controller=systemctl; fi
  python3 -I "$(dirname "${BASH_SOURCE[0]}")/publish-units.py" \
    "$APP_ROOT" "$SYSTEMD_DIR" "$SYSTEMD_RUNTIME_DIR" "$SKIP_SYSTEMD" \
    "$controller" "$APP_MANAGER" "$@"
}
