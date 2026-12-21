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
publication replay "$id"
if registered "$id"; then publication recover "$id"; fi
upgraded=0
if registered "$id"; then
  manager verify "$id" >/dev/null
  previous_version=$(manager --jsonl info "$id" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["version"])')
  action=$(manager --jsonl info "$id" | python3 -I -c '
import json,sys
current=json.load(sys.stdin)
incoming=json.loads(sys.argv[1])
if current["service_state"] == "registered": print("resume")
elif current["version"] == incoming["version"]: print("identical")
else: print("upgrade")' "$event")
  if [[ $action == upgrade ]]; then
    incoming_services_file=$(mktemp "${TMPDIR:-/tmp}/rongos-services.XXXXXX")
    if ! python3 -I - "$bundle/Contents/Info.plist" > "$incoming_services_file" <<'PY'
import plistlib, sys
manifest = plistlib.loads(open(sys.argv[1], 'rb').read())
for service in manifest.get('RongOSServices', []):
    print(service.get('Name', service.get('name')))
PY
    then
      rm -f "$incoming_services_file"
      fail 'cannot inspect incoming service declarations'
    fi
    incoming_services=()
    while IFS= read -r service; do incoming_services+=("$service"); done < "$incoming_services_file"
    rm -f "$incoming_services_file"
    if ((${#incoming_services[@]})); then
      publication preflight-incoming "$id" "${incoming_services[@]}"
    else
      publication preflight-incoming "$id"
    fi
    manager upgrade "$bundle" >/dev/null
    upgraded=1
    result=upgraded
  else
    diff -qr "$bundle" "${APP_ROOT%/}/Applications/$id.app" >/dev/null || fail 'same ID requires identical registered content or a new version'
    if [[ $action == resume ]]; then
      manager install "$id" >/dev/null
    else
      manager doctor "$id" >/dev/null
    fi
    result=configured
  fi
else
  incoming_services_file=$(mktemp "${TMPDIR:-/tmp}/rongos-services.XXXXXX")
  python3 -I - "$bundle/Contents/Info.plist" > "$incoming_services_file" <<'PY'
import plistlib, sys
manifest = plistlib.loads(open(sys.argv[1], 'rb').read())
for service in manifest.get('RongOSServices', []):
    print(service.get('Name', service.get('name')))
PY
  incoming_services=()
  while IFS= read -r service; do incoming_services+=("$service"); done < "$incoming_services_file"
  rm -f "$incoming_services_file"
  if ((${#incoming_services[@]})); then
    publication preflight-fresh "$id" "${incoming_services[@]}"
  else
    publication preflight-fresh "$id"
  fi
  manager register "$bundle" >/dev/null
  manager verify "$id" >/dev/null
  manager install "$id" >/dev/null
  result='installed disabled'
fi

digest=$(manager --jsonl info "$id" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
if ! publication publish "$id" "$digest"; then
  if [[ $upgraded == 1 && ! -e $(publication_path "$id") ]]; then
    RONGOS_ROLLBACK_VERSION="$previous_version" manager rollback "$id" >/dev/null || fail 'cannot restore application after service publication failure'
  fi
  fail 'service publication failed'
fi
printf '%s %s\n' "$id" "$result"
