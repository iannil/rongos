#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
[[ $# == 1 && $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ && $1 != *. ]] || fail 'usage: uninstall-app.sh APP_ID'
id=$1
registered "$id" || fail "unknown application $id"
collect_units
[[ -d $ETC/apps/$id/.generated || -f $inventory ]] || fail 'missing service inventory'
units=()
if (( ${#previous[@]} )); then
  save_inventory "${previous[@]}"
  while IFS= read -r name; do units+=("$name"); done < "$inventory"
  stop_units "${units[@]}"
fi
manager disable "$id" >/dev/null
manager remove "$id" >/dev/null
if (( ${#units[@]} )); then
  for name in "${units[@]}"; do rm -f "$SYSTEMD_DIR/$name"; done
  systemctl daemon-reload
fi
printf 'Removed %s. Persistent data remains in %s/apps/%s.\n' "$id" "$VAR" "$id"
