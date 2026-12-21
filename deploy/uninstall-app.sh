#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
[[ $# == 1 && $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ && $1 != *. ]] || fail 'usage: uninstall-app.sh APP_ID'
id=$1
registered "$id" || fail "unknown application $id"
generated=$ETC/apps/$id/.generated
[[ -d $generated && ! -L $generated && -r $generated && -x $generated ]] || fail 'missing service declarations'
units=()
shopt -s nullglob
for file in "$generated"/*.service; do
  name=${file##*/}
  [[ -f $file && ! -L $file && $name =~ ^[a-zA-Z0-9._-]+\.service$ ]] || fail 'invalid service declaration'
  # A loaded unit can still be running after its file disappeared.
  units+=("$(unit_name "$id" "$name")")
done
if (( ${#units[@]} )); then stop_units "${units[@]}"; fi
manager disable "$id" >/dev/null
manager remove "$id" >/dev/null
if (( ${#units[@]} )); then
  for name in "${units[@]}"; do rm -f "$SYSTEMD_DIR/$name"; done
  systemctl daemon-reload
fi
printf 'Removed %s. Persistent data remains in %s/apps/%s.\n' "$id" "$VAR" "$id"
