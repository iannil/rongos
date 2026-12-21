#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/rongos-app-install.XXXXXX")"
cleanup() {
  chmod -R u+rwX "$WORK_ROOT" 2>/dev/null || true
  rm -rf "$WORK_ROOT"
}
trap cleanup EXIT

APP_ROOT="$WORK_ROOT/root"
PREFIX="$WORK_ROOT/prefix/bin"
ETC="$APP_ROOT/etc/rongos"
VAR="$APP_ROOT/var/lib/rongos"
OPT="$APP_ROOT/opt/rongos"
SYSTEMD_DIR="$WORK_ROOT/systemd"
MANAGER="$REPO_ROOT/target/debug/rongos-app"
BUNDLE="$WORK_ROOT/factory.app"
MARKER="$WORK_ROOT/executed"

mkdir -p "$APP_ROOT" "$PREFIX" "$SYSTEMD_DIR" "$BUNDLE/Contents/MacOS"
mkdir -p "$ETC/tools.d" "$ETC/factory" "$VAR/shared/kb" "$VAR/factory" "$VAR/spaces" \
  "$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/tools.d"
printf legacy-token > "$ETC/toolsvc.token"
printf legacy-kb > "$VAR/shared/kb/legacy.md"
printf legacy-actors > "$ETC/factory/actors.toml"
printf legacy-tokens > "$ETC/factory/tokens.toml"
printf legacy-state > "$VAR/factory/factory.state.json"
printf legacy-space > "$VAR/spaces/space.json"
cat > "$ETC/tools.d/stage1-kb-docs.toml" <<'EOF'
url = "http://127.0.0.1:9200/mcp"
auth_token_file = "/etc/rongos/toolsvc.token"
legacy = true
EOF
printf managed-state > "$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/factory.state.json"
cp "$REPO_ROOT/deploy/tools.d/stage1-kb-docs.toml" \
  "$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/tools.d/stage1-kb-docs.toml"
cargo build -p rongos-app --offline --quiet

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=x86_64 ;;
  arm64|aarch64) ARCH=aarch64 ;;
  *) printf 'unsupported test architecture: %s\n' "$ARCH" >&2; exit 1 ;;
esac

cat > "$BUNDLE/Contents/MacOS/factoryd" <<EOF
#!/bin/sh
printf executed > "$MARKER"
EOF
chmod 0755 "$BUNDLE/Contents/MacOS/factoryd"

BUNDLE="$BUNDLE" ARCH="$ARCH" python3 -I - <<'PY'
import os
import platform
from pathlib import Path

bundle = Path(os.environ["BUNDLE"])
arch = os.environ["ARCH"]
service = "" if platform.system() == "Darwin" else '''<key>RongOSServices</key><array><dict>
<key>Name</key><string>factoryd</string>
<key>Executable</key><string>Contents/MacOS/factoryd</string>
<key>User</key><string>daemon</string>
</dict></array>'''
(bundle / "Contents/Info.plist").write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.factory-migration</string>
<key>CFBundleName</key><string>Factory Migration Fixture</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>RongOSMainExecutable</key><string>Contents/MacOS/factoryd</string>
<key>RongOSArchitectures</key><array><string>{arch}</string></array>
<key>RongOSCapabilities</key><array></array>
{service}
</dict></plist>''')
PY

RONGOS_APP_BIN="$MANAGER" PREFIX="$PREFIX" ETC="$ETC" VAR="$VAR" OPT="$OPT" SYSTEMD_DIR="$SYSTEMD_DIR" SKIP_SYSTEMD=1 \
  "$REPO_ROOT/deploy/install-app.sh" "$BUNDLE"

ETC="$ETC" VAR="$VAR" RONGOS_APP_ROOT="$APP_ROOT" SKIP_SYSTEMD=1 \
  "$REPO_ROOT/deploy/install-factory.sh" --migrate-legacy

test "$(<"$APP_ROOT/var/lib/rongos/apps/org.rongos.toolsvc/toolsvc.token")" = legacy-token
test "$(<"$APP_ROOT/var/lib/rongos/apps/org.rongos.toolsvc/knowledge/legacy.md")" = legacy-kb
test "$(<"$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/actors.toml")" = legacy-actors
test "$(<"$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/tokens.toml")" = legacy-tokens
test "$(<"$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/spaces/space.json")" = legacy-space
test "$(<"$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/factory.state.json")" = managed-state
grep -q '/var/lib/rongos/apps/org.rongos.toolsvc/toolsvc.token' \
  "$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/tools.d/stage1-kb-docs.toml"
grep -q 'legacy = true' \
  "$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/tools.d/stage1-kb-docs.toml"
test "$(<"$ETC/toolsvc.token")" = legacy-token
test -f "$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/legacy-backups/"*/legacy/factory/factory.state.json
test -f "$APP_ROOT/var/lib/rongos/apps/org.rongos.factory/legacy-backups/"*/managed/tools.d/stage1-kb-docs.toml

auto_service="$SYSTEMD_DIR/rongos-app-org.example.factory-migration-factoryd.service"

REGISTRY="$APP_ROOT/var/lib/rongos/apps/registry.json"
python3 -I - "$REGISTRY" <<'PY'
import json
import sys

registry = json.load(open(sys.argv[1], encoding="utf-8"))
record = registry["apps"]["org.example.factory-migration"]
assert record["enabled"] is False, record
assert record["service_state"] == "installed", record
PY

if [ "$(uname -s)" = Darwin ]; then
  test -f "$REPO_ROOT/deploy/systemd/rongos-app@.service"
  [ -z "$(find "$SYSTEMD_DIR" -mindepth 1 -print -quit)" ]
else
  generated="$APP_ROOT/etc/rongos/apps/org.example.factory-migration/.generated/factoryd.service"
  test -s "$generated"
  grep -q 'ExecStart=.*/run/rongos/apps/org.example.factory-migration/bundle/Contents/MacOS/factoryd' "$generated"
  ! grep -q '/usr/local/bin/factoryd' "$generated"
  test -s "$auto_service"
  test ! -e "$SYSTEMD_DIR/multi-user.target.wants/$(basename "$auto_service")"
fi
! test -e "$MARKER"

FAKE_MANAGER="$WORK_ROOT/fake-manager"
cat > "$FAKE_MANAGER" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
root="${FAKE_ROOT:?}"
if [[ "$*" == *register* ]]; then
  printf '{"app_id":"org.example.shell-contract"}\n'
else
  mkdir -p "$root/etc/rongos/apps/org.example.shell-contract/.generated"
  printf '[Unit]\n' > "$root/etc/rongos/apps/org.example.shell-contract/.generated/worker.service"
fi
EOF
chmod 0755 "$FAKE_MANAGER"
FAKE_ROOT="$APP_ROOT" RONGOS_APP_BIN="$FAKE_MANAGER" PREFIX="$PREFIX" ETC="$ETC" VAR="$VAR" SYSTEMD_DIR="$SYSTEMD_DIR" SKIP_SYSTEMD=1 \
  "$REPO_ROOT/deploy/install-app.sh" "$BUNDLE"
contract_unit="$SYSTEMD_DIR/rongos-app-org.example.shell-contract-worker.service"
test -s "$contract_unit"
test ! -e "$SYSTEMD_DIR/multi-user.target.wants/$(basename "$contract_unit")"
rm -f "$contract_unit"

grep -q 'packaging/build-rongos-app.sh' "$REPO_ROOT/deploy/install-factory.sh"
! grep -q 'install -Dm755.*BIN_DIR/factoryd' "$REPO_ROOT/deploy/install-factory.sh"
grep -q 'Requires=rongos-app-org.rongos.factory-factoryd.service' "$REPO_ROOT/deploy/systemd/rongos-factoryd.service"
grep -q 'Requires=rongos-app-org.rongos.toolsvc-toolsvc.service' "$REPO_ROOT/deploy/systemd/rongos-toolsvc.service"
grep -q 'network.external' "$REPO_ROOT/apps/toolsvc/Contents/Info.plist"
! grep -q 'network.gateway' "$REPO_ROOT/apps/toolsvc/Contents/Info.plist"
grep -q -- '--token-file' "$REPO_ROOT/apps/toolsvc/Contents/Info.plist"

data="$APP_ROOT/var/lib/rongos/apps/org.example.factory-migration"
mkdir -p "$data"
printf preserved > "$data/state.txt"

ETC="$ETC" VAR="$VAR" RONGOS_APP_BIN="$MANAGER" SYSTEMD_DIR="$SYSTEMD_DIR" SKIP_SYSTEMD=1 \
  "$REPO_ROOT/deploy/uninstall-app.sh" org.example.factory-migration

test ! -e "$APP_ROOT/Applications/org.example.factory-migration.app"
python3 -I - "$REGISTRY" <<'PY'
import json
import sys

registry = json.load(open(sys.argv[1], encoding="utf-8"))
assert "org.example.factory-migration" not in registry["apps"]
PY
test -f "$data/state.txt"
test "$(printf preserved)" = "$(<"$data/state.txt")"

RONGOS_APP_BIN="$MANAGER" PREFIX="$PREFIX" ETC="$ETC" VAR="$VAR" SYSTEMD_DIR="$SYSTEMD_DIR" SKIP_SYSTEMD=1 \
  "$REPO_ROOT/deploy/install-app.sh" "$BUNDLE"
generated="$APP_ROOT/etc/rongos/apps/org.example.factory-migration/.generated"
mkdir -p "$generated" "$WORK_ROOT/fake-bin"
printf '[Service]\n' > "$generated/worker.service"
exact_unit="$SYSTEMD_DIR/rongos-app-org.example.factory-migration-worker.service"
collision_unit="$SYSTEMD_DIR/rongos-app-org.example.factory-migration-worker-extra.service"
printf '[Unit]\n' > "$exact_unit"
printf '[Unit]\n' > "$collision_unit"
cat > "$WORK_ROOT/fake-bin/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  disable) exit 1 ;;
  list-unit-files) printf '%s enabled\n' "${3:-}" ;;
  *) exit 0 ;;
esac
EOF
chmod 0755 "$WORK_ROOT/fake-bin/systemctl"
if PATH="$WORK_ROOT/fake-bin:$PATH" RONGOS_APP_BIN="$MANAGER" ETC="$ETC" VAR="$VAR" SYSTEMD_DIR="$SYSTEMD_DIR" \
  "$REPO_ROOT/deploy/uninstall-app.sh" org.example.factory-migration; then
  printf 'expected active service disable failure\n' >&2
  exit 1
fi
test -e "$APP_ROOT/Applications/org.example.factory-migration.app"
test -e "$exact_unit"
test -e "$collision_unit"

ETC="$ETC" VAR="$VAR" RONGOS_APP_BIN="$MANAGER" SYSTEMD_DIR="$SYSTEMD_DIR" SKIP_SYSTEMD=1 \
  "$REPO_ROOT/deploy/uninstall-app.sh" org.example.factory-migration
test ! -e "$exact_unit"
test -e "$collision_unit"

mkdir -p "$APP_ROOT/etc/rongos/apps/org.rongos.toolsvc/.generated" \
  "$APP_ROOT/etc/rongos/apps/org.rongos.factory/.generated" "$WORK_ROOT/install-fake-bin"
printf '[Unit]\n' > "$APP_ROOT/etc/rongos/apps/org.rongos.toolsvc/.generated/toolsvc.service"
printf '[Unit]\n' > "$APP_ROOT/etc/rongos/apps/org.rongos.factory/.generated/factoryd.service"
printf '[Unit]\n' > "$SYSTEMD_DIR/rongos-factoryd.service"
printf '[Unit]\n' > "$SYSTEMD_DIR/rongos-toolsvc.service"
cat > "$WORK_ROOT/install-fake-manager" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${*: -1}" in
  info|disable) exit 0 ;;
esac
case "$*" in
  *' info '*) exit 0 ;;
  *' remove org.rongos.toolsvc'*) exit 1 ;;
  *) exit 0 ;;
esac
EOF
chmod 0755 "$WORK_ROOT/install-fake-manager"
cat > "$WORK_ROOT/install-fake-bin/id" <<'EOF'
#!/usr/bin/env bash
printf '0\n'
EOF
cat > "$WORK_ROOT/install-fake-bin/cat" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  /proc/1/comm) printf 'systemd\n' ;;
  /sys/fs/cgroup/cgroup.controllers) printf 'cpu memory\n' ;;
  *) /bin/cat "$@" ;;
esac
EOF
chmod 0755 "$WORK_ROOT/install-fake-bin/id" "$WORK_ROOT/install-fake-bin/cat"
if PATH="$WORK_ROOT/install-fake-bin:$PATH" RONGOS_APP_ROOT="$APP_ROOT" RONGOS_APP_BIN="$WORK_ROOT/install-fake-manager" \
  PREFIX="$PREFIX" ETC="$ETC" VAR="$VAR" OPT="$OPT" SYSTEMD_DIR="$SYSTEMD_DIR" SKIP_SYSTEMD=1 \
  "$REPO_ROOT/deploy/install-factory.sh" --uninstall; then
  printf 'expected install-factory uninstall failure\n' >&2
  exit 1
fi
test -e "$SYSTEMD_DIR/rongos-factoryd.service"
test -e "$SYSTEMD_DIR/rongos-toolsvc.service"
printf 'app install migration passed\n'
