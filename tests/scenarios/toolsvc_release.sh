#!/bin/bash
# Run only as root in disposable Linux Docker. Create the service user there if missing.
set -euo pipefail
if [[ $(uname -s) != Linux || ! -f /.dockerenv || $EUID != 0 ]]; then
    printf 'requires root in a disposable Linux Docker container\n' >&2
    exit 1
fi
id rongos-toolsvc >/dev/null 2>&1 || useradd --system --user-group rongos-toolsvc
cd "$(dirname "$0")/../.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/target}"
cargo build --locked --offline --quiet -p factoryd -p rongos-app -p rongos-toolsvc
bin=$CARGO_TARGET_DIR/debug
root=$(mktemp -d /tmp/rosXXXXXX)
child=
cleanup() {
    if [[ -n $child ]]; then
        kill "$child" 2>/dev/null || true
        wait "$child" || true
    fi
    rm -rf -- "$root"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

export RONGOS_APP_ROOT=$root RONGOS_APP_BIN=$bin/rongos-app SKIP_SYSTEMD=1
export RONGOS_FACTORY_SOCK=$root/f.sock RONGOS_FACTORY_SOCK_GROUP=root RONGOS_FACTORY_STATE=$root/factory/state.json
export RONGOS_FACTORY_ACTORS=$root/actors.toml RONGOS_FACTORY_TOKENS=$root/tokens.toml
export RONGOS_TOOLS_DIR=$root/tools RONGOS_SHARED_ROOT=$root/shared RONGOS_WORKSPACES_ROOT=$root/workspaces
export RONGOS_APP_REGISTRY=$root/var/lib/rongos/apps/registry.json RONGOS_PROC_DIR=$root/proc RONGOS_GATEWAY_LEDGER=$root/ledger
mkdir -p "$root"/{tools,shared,factory,workspaces,etc/rongos/app-approvals}
./packaging/build-rongos-app.sh --app toolsvc --output "$root/toolsvc.app" \
    --manifest apps/toolsvc/Contents/Info.plist --version 1.0.0 --architecture "$(uname -m)" \
    --binary "$bin/rongos-toolsvc" --resource apps/toolsvc/README.md
./deploy/install-app.sh "$root/toolsvc.app"
export RONGOS_MANAGED_KB=1
cp deploy/tools.d/stage1-kb-docs.toml "$root/tools/legacy.toml"
"$bin/factoryd" &
child=$!
python3 -I - "$RONGOS_FACTORY_SOCK" <<'PY'
from pathlib import Path
import sys, time

sock = Path(sys.argv[1])
for _ in range(100):
    if sock.is_socket():
        break
    time.sleep(.05)
else:
    raise SystemExit("factoryd socket timeout")
PY

check_tools() {
    "$bin/factoryctl" --jsonl tool ls | tee "$root/tools.json"
    python3 -I - "$root/tools.json" "$1" <<'PY'
from pathlib import Path
import json, sys

n = int(sys.argv[2])
plugins = json.loads(Path(sys.argv[1]).read_text())['Tools']
assert [p['slot'] for p in plugins] == ['kb.docs'] * n, plugins
for plugin in plugins:
    assert plugin['transport']['kind'] == 'mcp_http', plugin
    assert plugin['transport']['auth_token_file'] == '/var/lib/rongos/apps/org.rongos.factory/toolsvc.token', plugin
    assert [(m['name'], m['kind']) for m in plugin['methods']] == [('kb_search', 'read')], plugin
PY
}

check_reload() {
    "$bin/factoryctl" --jsonl app reload | tee "$root/report"
    python3 -I - "$root/report" "$1" <<'PY'
from pathlib import Path
import json, sys

n = int(sys.argv[2])
r = json.loads(Path(sys.argv[1]).read_text())['AppReload']
assert r['loaded_apps'] == ['org.rongos.toolsvc'] * n and r['loaded_plugins'] == n, r
PY
    check_tools "$1"
}

check_tool_reload() {
    "$bin/factoryctl" --jsonl tool reload
    check_tools "$1"
}

check_tools 0
check_reload 0
approval=$root/etc/rongos/app-approvals/org.rongos.toolsvc.json
printf '["network.external"]' > "$approval"
chmod 600 "$approval"
"$bin/rongos-app" enable org.rongos.toolsvc
"$bin/rongos-app" --jsonl doctor org.rongos.toolsvc
python3 -I - "$root/toolsvc.app" <<'PY'
import hashlib, plistlib, sys
from pathlib import Path

bundle = Path(sys.argv[1])
path = 'Contents/Tools/kb-docs.toml'
manifest = plistlib.loads((bundle / 'Contents/Info.plist').read_bytes())
assert manifest['RongOSTools'] == ['kb-docs.toml']
digest = hashlib.sha256((bundle / path).read_bytes()).hexdigest()
assert digest == manifest['RongOSContentDigest'][path]
assert f'{digest}  {path}' in (bundle / 'Contents/Resources/Contents.sha256').read_text().splitlines()
print(f'{path} sha256={digest}')
PY
"$bin/factoryctl" --jsonl tool reload
"$bin/factoryctl" --jsonl tool ls > "$root/after-tool-reload.json"
check_reload 1
cmp "$root/tools.json" "$root/after-tool-reload.json"
check_reload 1

# An earlier administrator file must not be hidden by the later factory copy.
admin=$root/tools/admin.toml
{ printf 'local_setting = true\n'; cat deploy/tools.d/stage1-kb-docs.toml; } > "$root/admin.original"
cp "$root/admin.original" "$admin"
for source in app tool; do
    if "$bin/factoryctl" --jsonl "$source" reload > "$root/conflict.json"; then exit 1; fi
    grep -F "kb.docs conflict in $admin" "$root/conflict.json"
    cmp "$root/admin.original" "$admin"
    "$bin/factoryctl" --jsonl tool ls | cmp "$root/tools.json" -
done
rm "$admin"
"$bin/rongos-app" disable org.rongos.toolsvc
check_reload 0
"$bin/factoryctl" --jsonl tool reload
"$bin/factoryctl" --jsonl tool ls > "$root/after-tool-reload.json"
python3 -I - "$root/after-tool-reload.json" <<'PYTHON'
import json,sys
with open(sys.argv[1]) as f:
    assert all(p['slot'] != 'kb.docs' for p in json.load(f)['Tools'])
PYTHON

# ToolReload must clear a live slot without an intervening AppReload.
"$bin/rongos-app" enable org.rongos.toolsvc
check_tool_reload 1
"$bin/rongos-app" disable org.rongos.toolsvc
check_tool_reload 0
