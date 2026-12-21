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
  manager verify "$id" >/dev/null
  collect_units
  if (( ${#previous[@]} )); then save_inventory "${previous[@]}"; fi
  action=$(manager --jsonl info "$id" | python3 -I -c '
import json,sys
current=json.load(sys.stdin)
incoming=json.loads(sys.argv[1])
if current["service_state"] == "registered": print("resume")
elif current["version"] == incoming["version"]: print("identical")
else: print("upgrade")' "$event")
  if [[ $action == upgrade ]]; then
    manager upgrade "$bundle" >/dev/null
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
  manager register "$bundle" >/dev/null
  manager verify "$id" >/dev/null
  manager install "$id" >/dev/null
  result='installed disabled'
fi

generated=$ETC/apps/$id/.generated
[[ -d $generated && ! -L $generated ]] || fail 'missing generated declarations'
collect_units
# Keep the union until all retirements, publications and reloads succeed.
save_inventory ${previous[@]+"${previous[@]}"}
if (( ${#previous[@]} )); then
  while IFS= read -r name; do
    if ! printf '%s\n' ${current[@]+"${current[@]}"} | grep -Fxq "$name"; then
      stop_units "$name"
      rm -f "$SYSTEMD_DIR/$name"
    fi
  done < "$inventory"
fi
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
save_inventory ${current[@]+"${current[@]}"}
printf '%s %s\n' "$id" "$result"
