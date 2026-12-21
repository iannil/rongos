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
else
  generated="$APP_ROOT/etc/rongos/apps/org.example.factory-migration/.generated/factoryd.service"
  test -s "$generated"
  grep -q 'ExecStart=.*/run/rongos/apps/org.example.factory-migration/bundle/Contents/MacOS/factoryd' "$generated"
  ! grep -q '/usr/local/bin/factoryd' "$generated"
fi
! test -e "$MARKER"
[ -z "$(find "$SYSTEMD_DIR" -mindepth 1 -print -quit)" ]
grep -q 'packaging/build-rongos-app.sh' "$REPO_ROOT/deploy/install-factory.sh"
! grep -q 'install -Dm755.*BIN_DIR/factoryd' "$REPO_ROOT/deploy/install-factory.sh"
grep -q 'Requires=rongos-app-org.rongos.factory-factoryd.service' "$REPO_ROOT/deploy/systemd/rongos-factoryd.service"
grep -q 'Requires=rongos-app-org.rongos.toolsvc-toolsvc.service' "$REPO_ROOT/deploy/systemd/rongos-toolsvc.service"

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
printf 'app install migration passed\n'
