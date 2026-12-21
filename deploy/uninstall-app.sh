#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
[[ $# == 1 && $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ && $1 != *. ]] || fail 'usage: uninstall-app.sh APP_ID'
id=$1
publication replay "$id"
if registered "$id" && [[ ! -e $VAR/apps/.published-units/$id ]]; then
  if [[ -d $ETC/apps/$id/.generated ]]; then
    digest=$(manager --jsonl info "$id" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
    publication publish "$id" "$digest"
  else
    mkdir -p "$VAR/apps/.published-units"
    : > "$VAR/apps/.published-units/$id"
  fi
fi
if [[ ${RONGOS_SKIP_COMPAT_WRAPPER:-0} != 1 && ($id == org.rongos.factory || $id == org.rongos.toolsvc) ]]; then
  publication replay .compatibility
  publication remove-wrapper .compatibility "$id"
fi
if ! registered "$id" && [[ ! -e $VAR/apps/.published-units/$id ]]; then
  printf '%s already removed.\n' "$id"
  exit 0
fi
publication remove "$id"
printf 'Removed %s. Persistent data remains in %s/apps/%s.\n' "$id" "$VAR" "$id"
