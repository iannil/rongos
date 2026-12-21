#!/usr/bin/env bash
# Install a verified Bundle or transactionally upgrade its registered ID.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/app-common.sh"
[[ $# == 1 && $1 == *.app && -d $1 && ! -L $1 ]] || fail 'usage: install-app.sh PATH.app'
bundle=$1
[[ $bundle == /* ]] || bundle=$PWD/$bundle
publication_replay "$(basename "$bundle" .app)" || true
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
published=()
mkdir -p "${inventory%/*}"
chmod 700 "${inventory%/*}"
pending="$(publication_path "$id")"
publication_event "$id" planned "" "$SYSTEMD_DIR"
if (( ${#previous[@]} )); then
  while IFS= read -r name; do
    name=${name%%$'\t'*}
    if ! printf '%s\n' ${current[@]+"${current[@]}"} | grep -Fxq "$name"; then
      stop_units "$name"
      remove_published_unit "$name"
    fi
  done < "$inventory"
fi
case "$id" in
  org.rongos.factory) compatibility=rongos-factoryd.service ;;
  org.rongos.toolsvc) compatibility=rongos-toolsvc.service ;;
  *) compatibility= ;;
esac
for unit in "$generated"/*.service; do
  name=${unit##*/}
  [[ -f $unit && ! -L $unit && $name =~ ^[a-zA-Z0-9._-]+\.service$ ]] || fail 'invalid generated declaration'
  target=$(unit_name "$id" "$name")
  if [[ -L $SYSTEMD_DIR/$target ]]; then
    # Preserve administrator masks and links. Compatibility units may not point
    # at a missing/blocked payload, so fail closed for those IDs.
    [[ -n $compatibility ]] || continue
    fail "administrator-owned compatibility payload collision: $target"
  fi
  if [[ -e $SYSTEMD_DIR/$target ]] && ! printf '%s\n' ${previous[@]+"${previous[@]}"} | grep -Fxq "$target"; then
    [[ -n $compatibility ]] || continue
    fail "unowned compatibility payload collision: $target"
  fi
  mkdir -p "$SYSTEMD_DIR"
  tmp=$(mktemp "$SYSTEMD_DIR/.app-unit.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  # A compatibility unit's Requires starts dependencies before its own checks.
  # Gate the actual payload too. Only the trusted manager runs in the host namespace.
  digest=$(manager --jsonl info "$id" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
  # Hash and publish the same bytes, even if a version switch races publication.
  python3 -I - "$unit" "$APP_MANAGER" "$id" "${name%.service}" "$digest" "$compatibility" > "$tmp" <<'PY'
import hashlib, sys
from pathlib import Path
path, manager, app, name, digest, compat = sys.argv[1:]
unit = Path(path).read_bytes()
part = f'PartOf={compat}\n' if compat else ''
header = (f'[Unit]\n{part}\n'
          f'[Service]\nExecStartPre=+{manager} --root / check-service {app} {name} {digest} {hashlib.sha256(unit).hexdigest()}\n'
          f'RuntimeDirectory=rongos/apps/{app}\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n')
sys.stdout.buffer.write(header.encode() + unit)
PY
  chmod 0644 "$tmp"
  publication_event "$id" intended "$target" "$SYSTEMD_DIR/$target"
  if [[ -L $SYSTEMD_DIR/$target ]]; then
    fail "publication target changed before commit: $target"
  fi
  mv -f "$tmp" "$SYSTEMD_DIR/$target"
  publication_event "$id" published "$target" "$SYSTEMD_DIR/$target"
  published+=("$target")
  trap - EXIT
done
next=()
if (( ${#published[@]} )); then next+=("${published[@]}"); fi
for name in ${previous[@]+"${previous[@]}"}; do
  if printf '%s\n' ${current[@]+"${current[@]}"} | grep -Fxq "$name" && ! printf '%s\n' ${next[@]+"${next[@]}"} | grep -Fxq "$name"; then next+=("$name"); fi
done
save_inventory ${next[@]+"${next[@]}"}
if [[ $SKIP_SYSTEMD != 1 && -d $SYSTEMD_RUNTIME_DIR ]]; then app_systemctl daemon-reload; fi
publication_event "$id" reloaded "" "$SYSTEMD_DIR"
save_inventory ${next[@]+"${next[@]}"}
publication_clear "$id"
printf '%s %s\n' "$id" "$result"
