#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
[[ $# == 1 && $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ && $1 != *. ]] || fail 'usage: uninstall-app.sh APP_ID'
id=$1
present=0
if registered "$id"; then present=1; fi
if (( !present )) && [[ ! -e $VAR/apps/.published-units/$id ]]; then
  printf '%s already removed.\n' "$id"
  exit 0
fi
collect_units
if (( present && ! ${#previous[@]} )) && [[ ! -e $inventory ]]; then
  event=$(manager --jsonl info "$id")
  if [[ $event == *'"service_state":"registered"'* ]]; then
    manager remove "$id"
    exit 0
  fi
fi
[[ -d $ETC/apps/$id/.generated || -f $inventory ]] || fail 'missing service inventory'
units=()
if (( ${#previous[@]} )); then
  save_inventory "${previous[@]}"
  while IFS= read -r name; do units+=("$name"); done < "$inventory"
  stop_units "${units[@]}"
fi
if (( present )); then
  manager disable "$id" >/dev/null
  manager remove "$id" >/dev/null
fi
if (( ${#units[@]} )); then
  for name in "${units[@]}"; do rm -f "$SYSTEMD_DIR/$name"; done
  systemctl daemon-reload
fi
if [[ -f $inventory ]]; then save_inventory --delete; fi
printf 'Removed %s. Persistent data remains in %s/apps/%s.\n' "$id" "$VAR" "$id"
