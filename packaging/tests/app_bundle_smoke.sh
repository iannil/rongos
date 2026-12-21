#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work_root=$(mktemp -d "${TMPDIR:-/tmp}/rongos-app-bundle-smoke.XXXXXX")
trap 'rm -rf "$work_root"' EXIT

mkdir -p "$work_root/bin" "$work_root/output" "$work_root/archives"
smoke_arch=${RONGOS_SMOKE_ARCH:-$(uname -m)}
case "$smoke_arch" in
    amd64) smoke_arch=x86_64 ;;
    arm64) smoke_arch=aarch64 ;;
esac

make_fixture() {
    local name=$1
    cat >"$work_root/bin/$name" <<'EOF'
#!/bin/sh
printf '%s\n' 'APPLICATION CODE MUST NOT RUN' >"${RONGOS_APP_SMOKE_EXECUTED:?}"
EOF
    chmod 0755 "$work_root/bin/$name"
}

make_fixture factoryd
make_fixture factoryctl
make_fixture rongos-toolsvc
make_fixture portal

assert_bundle_contract() {
    local bundle=$1
    local expected_arch=$2
    local expected_main=$3
    local expected_extra=${4:-}

    test -f "$bundle/Contents/Info.plist"
    test -f "$bundle/Contents/MacOS/$expected_main"
    test ! -e "$bundle/var"
    test ! -e "$bundle/etc"
    test ! -e "$bundle/run"
    test ! -e "$bundle/Contents/Data"
    test ! -e "$bundle/Contents/Cache"
    test ! -e "$bundle/Contents/Logs"
    ! find "$bundle" -type f -print0 | xargs -0 grep -Eiq '(^|[^[:alpha:]])(preinstall|postinstall|install_hook|shell_hook)([^[:alpha:]]|$)'

    EXPECTED_ARCH="$expected_arch" EXPECTED_MAIN="$expected_main" EXPECTED_EXTRA="$expected_extra" BUNDLE="$bundle" \
        python3 -I - <<'PY'
import hashlib
import os
import plistlib
from pathlib import Path

bundle = Path(os.environ["BUNDLE"])
contents = bundle / "Contents"
with (contents / "Info.plist").open("rb") as stream:
    manifest = plistlib.load(stream)
assert manifest["CFBundlePackageType"] == "RAPP"
assert manifest["RongOSArchitectures"] == [os.environ["EXPECTED_ARCH"]]
main = manifest["RongOSMainExecutable"]
assert main == f"Contents/MacOS/{os.environ['EXPECTED_MAIN']}"
assert (bundle / main).is_file()
assert manifest["RongOSContentDigest"], "the Bundle must declare content digests"
for relative, expected in manifest["RongOSContentDigest"].items():
    path = bundle / relative
    assert path.is_file(), relative
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    assert actual == expected, (relative, expected, actual)
extra = os.environ["EXPECTED_EXTRA"]
if extra:
    assert (contents / "MacOS" / extra).is_file()
    assert extra in manifest["RongOSExecutables"]
assert (contents / "Resources" / "Contents.sha256").is_file()
PY

    RONGOS_APP_ROOT="$work_root/isolated-root" cargo run -p rongos-app --offline --quiet -- verify "$bundle" >/dev/null
}

build_app() {
    "$repo_root/packaging/build-rongos-app.sh" "$@"
}

build_app \
    --app factory \
    --output "$work_root/output/factory.app" \
    --manifest "$repo_root/apps/factory/Contents/Info.plist" \
    --version 9.8.7 \
    --architecture "$smoke_arch" \
    --binary "$work_root/bin/factoryd" \
    --binary "$work_root/bin/factoryctl" \
    --resource "$repo_root/apps/factory/README.md"
assert_bundle_contract "$work_root/output/factory.app" "$smoke_arch" factoryd factoryctl

test "$(stat -f '%OLp' "$work_root/output/factory.app/Contents/MacOS/factoryd" 2>/dev/null || stat -c '%a' "$work_root/output/factory.app/Contents/MacOS/factoryd")" = 755

build_app \
    --app toolsvc \
    --output "$work_root/output/toolsvc.app" \
    --manifest "$repo_root/apps/toolsvc/Contents/Info.plist" \
    --version 9.8.7 \
    --architecture "$smoke_arch" \
    --binary "$work_root/bin/rongos-toolsvc" \
    --resource "$repo_root/apps/toolsvc/README.md"
assert_bundle_contract "$work_root/output/toolsvc.app" "$smoke_arch" rongos-toolsvc

build_app \
    --app portal \
    --output "$work_root/output/portal.app" \
    --manifest "$repo_root/apps/portal/Contents/Info.plist" \
    --version 9.8.7 \
    --architecture "$smoke_arch" \
    --binary "$work_root/bin/portal" \
    --resource "$repo_root/factory/web/index.html" \
    --resource "$repo_root/apps/portal/README.md"
assert_bundle_contract "$work_root/output/portal.app" "$smoke_arch" portal

old_digest=$(shasum -a 256 "$work_root/output/factory.app/Contents/MacOS/factoryd" | cut -d ' ' -f 1)
build_app \
    --app factory \
    --output "$work_root/output/factory.app" \
    --manifest "$repo_root/apps/factory/Contents/Info.plist" \
    --version 9.8.7 \
    --architecture "$smoke_arch" \
    --binary "$work_root/bin/factoryd" \
    --binary "$work_root/bin/factoryctl" \
    --resource "$repo_root/apps/factory/README.md"
assert_bundle_contract "$work_root/output/factory.app" "$smoke_arch" factoryd factoryctl
test "$(shasum -a 256 "$work_root/output/factory.app/Contents/MacOS/factoryd" | cut -d ' ' -f 1)" = "$old_digest"

"$repo_root/packaging/build-rongos-rapp.sh" \
    --output "$work_root/archives/factory.rapp" \
    --bundle "$work_root/output/factory.app"
"$repo_root/packaging/build-rongos-rapp.sh" \
    --output "$work_root/archives/factory-second.rapp" \
    --bundle "$work_root/output/factory.app"

test "$(shasum -a 256 "$work_root/archives/factory.rapp" | cut -d ' ' -f 1)" = "$(shasum -a 256 "$work_root/archives/factory-second.rapp" | cut -d ' ' -f 1)"

mkdir -p "$work_root/unpacked"
tar -xzf "$work_root/archives/factory.rapp" -C "$work_root/unpacked"
test -f "$work_root/unpacked/manifest.json"
test -d "$work_root/unpacked/Bundles/factory.app"

RAPP_ROOT="$work_root/unpacked" EXPECTED_ARCH="$smoke_arch" python3 -I - <<'PY'
import json
import os
from pathlib import Path

root = Path(os.environ["RAPP_ROOT"])
manifest = json.loads((root / "manifest.json").read_text())
assert manifest["format"] == "rongos-rapp"
assert manifest["version"] == 1
assert len(manifest["bundles"]) == 1
entry = manifest["bundles"][0]
assert entry["id"] == "org.rongos.factory"
assert entry["version"] == "9.8.7"
assert entry["architectures"] == [os.environ["EXPECTED_ARCH"]]
assert entry["path"] == "Bundles/factory.app"
assert entry["digest"].startswith("sha256:")
for member in root.rglob("*"):
    assert not member.is_symlink(), member
assert not any(path.name.endswith((".sh", ".command")) for path in root.rglob("*"))
PY

test ! -e "$work_root/isolated-root/etc"
test ! -e "$work_root/isolated-root/var"
test ! -e "$work_root/isolated-root/usr"
test ! -e "$work_root/APPLICATION-CODE-RAN"

printf '%s\n' 'PASS app bundle and rapp packaging smoke tests'
