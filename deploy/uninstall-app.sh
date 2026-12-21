#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
[[ $# == 1 && $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ && $1 != *. ]] || fail 'usage: uninstall-app.sh APP_ID'
id=$1
publication_replay "$id"
present=0
if registered "$id"; then present=1; fi
if (( !present )) && [[ ! -e $VAR/apps/.published-units/$id ]]; then
  printf '%s already removed.\n' "$id"
  exit 0
fi
collect_units
registered_only=0
if (( present )); then
  event=$(manager --jsonl info "$id")
  if [[ $event == *'"service_state":"registered"'* ]]; then registered_only=1; fi
fi
[[ $registered_only == 1 || -d $ETC/apps/$id/.generated || -f $inventory ]] || fail 'missing service inventory'
units=()
if (( ${#previous[@]} )); then
  save_inventory "${previous[@]}"
  while IFS= read -r name; do units+=("$name"); done < "$inventory"
  stop_units "${units[@]}"
fi
if (( present )); then
  if (( !registered_only )); then manager disable "$id" >/dev/null; fi
  manager remove "$id" >/dev/null
fi
if (( ${#units[@]} )); then
  for name in "${units[@]}"; do
    publication_event "$id" retiring "$name" "$SYSTEMD_DIR/$name"
    remove_published_unit "$name"
    publication_event "$id" retired "$name" "$SYSTEMD_DIR/$name"
  done
  app_systemctl daemon-reload
fi
if [[ -f $inventory ]]; then save_inventory --delete; fi
publication_clear "$id"
printf 'Removed %s. Persistent data remains in %s/apps/%s.\n' "$id" "$VAR" "$id"
