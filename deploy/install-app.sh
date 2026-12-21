#!/usr/bin/env bash
# Install a verified Bundle or transactionally upgrade its registered ID.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
[[ $# == 1 && $1 == *.app && -d $1 && ! -L $1 ]] || fail 'usage: install-app.sh PATH.app'
bundle=$1
[[ $bundle == /* ]] || bundle=$PWD/$bundle
case $(uname -m) in
  x86_64|amd64|arm64|aarch64) ;;
  *) fail 'unsupported host architecture' ;;
esac
# The lifecycle manager checks the host architecture and content digests.
event=$(manager --jsonl verify "$bundle") || fail 'Bundle verification failed'
id=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["app_id"])' <<< "$event")
[[ $id =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ && $id != *. ]] || fail 'invalid App ID'
if registered "$id"; then
  manager upgrade "$bundle" >/dev/null
  result=upgraded
else
  manager register "$bundle" >/dev/null
  manager verify "$id" >/dev/null
  manager install "$id" >/dev/null
  result='installed disabled'
fi

generated=$ETC/apps/$id/.generated
[[ -d $generated && ! -L $generated ]] || fail 'missing generated declarations'
shopt -s nullglob
for unit in "$generated"/*.service; do
  name=${unit##*/}
  [[ -f $unit && ! -L $unit && $name =~ ^[a-zA-Z0-9._-]+\.service$ ]] || fail 'invalid generated declaration'
  mkdir -p "$SYSTEMD_DIR"
  tmp=$(mktemp "$SYSTEMD_DIR/.app-unit.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  # A compatibility unit's Requires starts dependencies before its own checks.
  # Gate the actual payload too. Only the trusted manager runs in the host namespace.
  {
    printf '[Service]\nExecStartPre=+%s --root / is-enabled %s\n' "$APP_MANAGER" "$id"
    printf 'RuntimeDirectory=rongos/apps/%s\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n' "$id"
    cat "$unit"
  } > "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$SYSTEMD_DIR/$(unit_name "$id" "$name")"
  trap - EXIT
done
if [[ $SKIP_SYSTEMD != 1 && -d $SYSTEMD_RUNTIME_DIR ]]; then systemctl daemon-reload; fi
printf '%s %s\n' "$id" "$result"
