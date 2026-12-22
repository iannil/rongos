#!/usr/bin/env bash
# Install a verified Bundle or transactionally upgrade its registered ID.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
if [[ $# == 1 && $1 == *.rapp ]]; then
  [[ -x $APP_MANAGER && $APP_MANAGER == /* ]] || fail 'expected an absolute executable manager'
  exec python3 -I "$(dirname "${BASH_SOURCE[0]}")/install-rapp.py" "$1" "$APP_MANAGER" "$APP_ROOT"
fi
[[ $# == 1 && $1 == *.app && -d $1 && ! -L $1 ]] || fail 'usage: install-app.sh PATH.app | PATH.rapp'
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
publication replay "$id"
if registered "$id"; then
  manager verify "$id" >/dev/null
  action=$(manager --jsonl info "$id" | python3 -I -c '
import json,sys
current=json.load(sys.stdin)
incoming=json.loads(sys.argv[1])
if current["service_state"] == "registered": print("resume")
elif current["version"] == incoming["version"]: print("identical")
else: print("upgrade")' "$event")
  if [[ $action != upgrade ]]; then
    diff -qr "$bundle" "${APP_ROOT%/}/Applications/$id.app" >/dev/null || fail 'same ID requires identical registered content or a new version'
  fi
else
  action=fresh
fi
if [[ $action == identical ]]; then
  digest=$(manager --jsonl doctor "$id" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
  publication publish "$id" "$digest"
  result=configured
else
  publication prepare "$id" "$bundle"
  if [[ $action == upgrade ]]; then
    manager upgrade "$bundle" >/dev/null
    result=upgraded
  else
    if [[ $action == fresh ]]; then manager register "$bundle" >/dev/null; fi
    manager verify "$id" >/dev/null
    manager install "$id" >/dev/null
    result='installed disabled'
  fi
  publication replay "$id"
fi
printf '%s %s\n' "$id" "$result"
