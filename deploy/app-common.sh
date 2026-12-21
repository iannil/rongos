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
  [[ -f ${inventory:-} ]] && grep -Fxq "$name" "$inventory" || return 0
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

# ':' cannot occur in an ID. Reserve '-' for the ID/service separator.
unit_name() { printf 'rongos-app-%s-%s' "$1" "${2//-/:}"; }
publication_root() { printf '%s/apps/.publication-transactions' "$VAR"; }
publication_path() { printf '%s/%s.json' "$(publication_root)" "$1"; }
publication_event() {
  local app=$1 phase=$2 unit=$3 path=$4
  mkdir -p "$(publication_root)"
  python3 -I - "$app" "$phase" "$unit" "$path" "$(publication_path "$app")" <<'PY'
import json, os, sys, tempfile
app,phase,unit,path,out=sys.argv[1:]
record={'app_id':app,'phase':phase,'unit':unit,'destination':path}
if os.path.isfile(path) and not os.path.islink(path):
    st=os.stat(path); record.update(dev=st.st_dev,ino=st.st_ino)
    import hashlib
    record['sha256']=hashlib.sha256(open(path,'rb').read()).hexdigest()
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(out)); os.write(fd,(json.dumps(record,sort_keys=True)+'\n').encode()); os.fsync(fd); os.close(fd); os.replace(tmp,out)
fd=os.open(os.path.dirname(out),os.O_RDONLY|os.O_DIRECTORY); os.fsync(fd); os.close(fd)
PY
}
publication_clear() { rm -f "$(publication_path "$1")"; }


# Stored separately from both manager-removed config and service-writable data.
collect_units() {
  local dir=$ETC/apps/$id file name source
  inventory=$VAR/apps/.published-units/$id
  [[ ! -L ${inventory%/*} ]] || fail 'invalid inventory directory'
  current=()
  previous=()
  shopt -s nullglob
  for file in "$dir/.generated"/*.service; do
    name=${file##*/}
    [[ -f $file && ! -L $file && $name =~ ^[a-zA-Z0-9._-]+\.service$ ]] || fail 'invalid service declaration'
    current+=("$(unit_name "$id" "$name")")
  done
  for source in "$inventory" "$dir/.published-units"; do
    [[ -e $source || -L $source ]] || continue
    [[ -f $source && ! -L $source && -r $source ]] || fail 'invalid service inventory'
    while IFS= read -r name || [[ -n $name ]]; do
      [[ $name == "rongos-app-$id-"* && ${name#"rongos-app-$id-"} =~ ^[a-zA-Z0-9._:]+\.service$ ]] || fail 'invalid service inventory entry'
      previous+=("${name%%$'\t'*}")
    done < "$source"
  done
  # Current declarations are not ownership proof. Only the durable inventory
  # authorizes retirement or removal of a destination unit.
}

save_inventory() {
  python3 -I - "$inventory" "$@" <<'PY'
import os, stat, sys, tempfile
from pathlib import Path
path = Path(sys.argv[1])
parent = path.parent
parent.mkdir(mode=0o700, exist_ok=True)
metadata = parent.lstat()
if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
    raise SystemExit('untrusted unit inventory directory')
if sys.argv[2:] == ['--delete']:
    path.unlink(missing_ok=True)
else:
    with tempfile.NamedTemporaryFile(dir=parent, delete=False) as tmp:
        for name in sorted(set(sys.argv[2:])):
            tmp.write((name + '\n').encode('ascii'))
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)
for directory in (parent, parent.parent):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    os.fsync(fd)
    os.close(fd)
PY
  rm -f "$ETC/apps/$id/.published-units"
}

stop_units() {
  [[ $# -gt 0 ]] || return 0
  [[ $SKIP_SYSTEMD == 0 && -d $SYSTEMD_RUNTIME_DIR ]] || fail 'cannot verify service state without systemd'
  local unit state
  for unit in "$@"; do
    if [[ -L $SYSTEMD_DIR/$unit ]]; then
      # Never disable an administrator's link or operate on its target.
      state=$(app_systemctl show -p LoadState -p ActiveState -p UnitFileState "$unit") || fail "cannot verify $unit"
      grep -Fxq ActiveState=inactive <<< "$state" || fail "linked unit is not inactive: $unit"
      if is_mask "$SYSTEMD_DIR/$unit"; then
        grep -Fxq LoadState=masked <<< "$state" || fail "unconfirmed mask: $unit"
      else
        grep -Fxq UnitFileState=disabled <<< "$state" || fail "unverified administrator link: $unit"
      fi
      continue
    fi
    if ! app_systemctl disable --now "$unit"; then
      state=$(app_systemctl show -p LoadState -p ActiveState "$unit") || fail "cannot verify $unit"
      [[ ! -e $SYSTEMD_DIR/$unit && ! -L $SYSTEMD_DIR/$unit ]] &&
        grep -Fxq 'LoadState=not-found' <<< "$state" &&
        grep -Fxq 'ActiveState=inactive' <<< "$state" || fail "cannot stop $unit"
      continue
    fi
    state=$(app_systemctl show -p LoadState -p ActiveState -p UnitFileState "$unit") || fail "cannot verify $unit"
    if [[ ! -e $SYSTEMD_DIR/$unit && ! -L $SYSTEMD_DIR/$unit ]] &&
      grep -Fxq LoadState=not-found <<< "$state" && grep -Fxq ActiveState=inactive <<< "$state"; then
      continue
    fi
    grep -Fxq 'ActiveState=inactive' <<< "$state" && grep -Fxq 'UnitFileState=disabled' <<< "$state" || fail "cannot confirm $unit is inactive and disabled"
  done
}
