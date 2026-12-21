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

assert_rejected() {
    if "$@" >/dev/null 2>&1; then
        printf 'expected command to fail: %s\n' "$*" >&2
        exit 1
    fi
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

mutate_manifest() {
    local source=$1
    local destination=$2
    local mutation=$3
    SOURCE="$source" DESTINATION="$destination" MUTATION="$mutation" python3 -I - <<'PY'
import os
import plistlib
from pathlib import Path

source = Path(os.environ["SOURCE"])
destination = Path(os.environ["DESTINATION"])
mutation = os.environ["MUTATION"]
with source.open("rb") as stream:
    manifest = plistlib.load(stream)
if mutation.startswith("delete:"):
    del manifest[mutation.split(":", 1)[1]]
elif mutation.startswith("set:"):
    field, value = mutation.split(":", 2)[1:]
    manifest[field] = value
elif mutation == "bad_service":
    manifest["RongOSServices"] = [{"Name": "factoryd"}]
elif mutation == "bad_arch":
    manifest["RongOSArchitectures"] = ["wat-arch"]
elif mutation == "unsafe_version":
    manifest["CFBundleVersion"] = "../escape"
else:
    raise SystemExit(f"unknown mutation {mutation}")
with destination.open("wb") as stream:
    plistlib.dump(manifest, stream, fmt=plistlib.FMT_XML, sort_keys=True)
PY
}

for missing_field in CFBundleName CFBundleIdentifier CFBundleVersion RongOSArchitectures RongOSMainExecutable; do
    invalid_manifest="$work_root/$missing_field.plist"
    mutate_manifest "$repo_root/apps/factory/Contents/Info.plist" "$invalid_manifest" "delete:$missing_field"
    assert_rejected build_app --app factory --output "$work_root/output/$missing_field.app" --manifest "$invalid_manifest" \
        --version 9.8.7 --architecture "$smoke_arch" --binary "$work_root/bin/factoryd" --resource "$repo_root/apps/factory/README.md"
    test ! -e "$work_root/output/$missing_field.app"
done

for invalid_mutation in bad_service bad_arch unsafe_version; do
    invalid_manifest="$work_root/$invalid_mutation.plist"
    mutate_manifest "$repo_root/apps/factory/Contents/Info.plist" "$invalid_manifest" "$invalid_mutation"
    assert_rejected build_app --app factory --output "$work_root/output/$invalid_mutation.app" --manifest "$invalid_manifest" \
        --version 9.8.7 --architecture "$smoke_arch" --binary "$work_root/bin/factoryd" --resource "$repo_root/apps/factory/README.md"
    test ! -e "$work_root/output/$invalid_mutation.app"
done

hook_resource="$work_root/post-install.sh"
printf '%s\n' 'forbidden hook resource' >"$hook_resource"
assert_rejected build_app --app factory --output "$work_root/output/hook.app" --manifest "$repo_root/apps/factory/Contents/Info.plist" \
    --version 9.8.7 --architecture "$smoke_arch" --binary "$work_root/bin/factoryd" --resource "$hook_resource"
test ! -e "$work_root/output/hook.app"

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
test -d "$work_root/output/factory.app"
test "$(shasum -a 256 "$work_root/output/factory.app/Contents/MacOS/factoryd" | cut -d ' ' -f 1)" = "$old_digest"

make APP_BUILD_DIR="$work_root/make-output" APP=portal ARCH="$smoke_arch" VERSION=9.8.7 app-bundle >/dev/null
make_digest=$(shasum -a 256 "$work_root/make-output/portal.app/Contents/MacOS/portal" | cut -d ' ' -f 1)
make APP_BUILD_DIR="$work_root/make-output" APP=portal ARCH="$smoke_arch" VERSION=9.8.7 app-bundle >/dev/null
test "$(shasum -a 256 "$work_root/make-output/portal.app/Contents/MacOS/portal" | cut -d ' ' -f 1)" = "$make_digest"
make APP_BUILD_DIR="$work_root/make-image-output" APP=portal ARCH="$smoke_arch" VERSION=9.8.7 app-image >/dev/null
rapp_digest=$(shasum -a 256 "$work_root/make-image-output/portal.rapp" | cut -d ' ' -f 1)
make APP_BUILD_DIR="$work_root/make-image-output" APP=portal ARCH="$smoke_arch" VERSION=9.8.7 app-image >/dev/null
test "$(shasum -a 256 "$work_root/make-image-output/portal.rapp" | cut -d ' ' -f 1)" = "$rapp_digest"

mv_wrapper="$work_root/mv-wrapper"
mkdir -p "$mv_wrapper"
cat >"$mv_wrapper/mv" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
count_file=${RONGOS_MV_COUNT:?}
count=0
if [[ -f $count_file ]]; then
    count=$(cat "$count_file")
fi
count=$((count + 1))
printf '%s\n' "$count" >"$count_file"
if [[ $count -eq 2 ]]; then
    exit 42
fi
exec /bin/mv "$@"
EOF
chmod 0755 "$mv_wrapper/mv"
printf '%s\n' 0 >"$work_root/mv-count"
assert_rejected env PATH="$mv_wrapper:$PATH" RONGOS_MV_COUNT="$work_root/mv-count" "$repo_root/packaging/build-rongos-app.sh" \
    --app factory \
    --output "$work_root/output/factory.app" \
    --manifest "$repo_root/apps/factory/Contents/Info.plist" \
    --version 9.8.7 \
    --architecture "$smoke_arch" \
    --binary "$work_root/bin/factoryd" \
    --binary "$work_root/bin/factoryctl" \
    --resource "$repo_root/apps/factory/README.md"
test -d "$work_root/output/factory.app"
test "$(shasum -a 256 "$work_root/output/factory.app/Contents/MacOS/factoryd" | cut -d ' ' -f 1)" = "$old_digest"
stale_backup="$work_root/output/factory.app.previous.crash"
mv "$work_root/output/factory.app" "$stale_backup"
build_app \
    --app factory \
    --output "$work_root/output/factory.app" \
    --manifest "$repo_root/apps/factory/Contents/Info.plist" \
    --version 9.8.7 \
    --architecture "$smoke_arch" \
    --binary "$work_root/bin/factoryd" \
    --binary "$work_root/bin/factoryctl" \
    --resource "$repo_root/apps/factory/README.md"
test -d "$work_root/output/factory.app"
test ! -e "$stale_backup"

mkdir -p "$work_root/alternate"
cp -a "$work_root/output/factory.app" "$work_root/alternate/factory.app"
mutate_manifest "$work_root/alternate/factory.app/Contents/Info.plist" "$work_root/alternate/factory-info.plist" 'set:CFBundleIdentifier:org.rongos.factory.alt'
mv "$work_root/alternate/factory-info.plist" "$work_root/alternate/factory.app/Contents/Info.plist"

assert_rejected "$repo_root/packaging/build-rongos-rapp.sh" --output "$work_root/archives/duplicate-id.rapp" \
    --bundle "$work_root/output/factory.app" --bundle "$work_root/output/factory.app"
assert_rejected "$repo_root/packaging/build-rongos-rapp.sh" --output "$work_root/archives/duplicate-basename.rapp" \
    --bundle "$work_root/output/factory.app" --bundle "$work_root/alternate/factory.app"
malformed_rapp="$work_root/malformed-rapp.app"
cp -a "$work_root/output/factory.app" "$malformed_rapp"
mutate_manifest "$malformed_rapp/Contents/Info.plist" "$work_root/malformed-rapp-info.plist" 'delete:CFBundleName'
mv "$work_root/malformed-rapp-info.plist" "$malformed_rapp/Contents/Info.plist"
assert_rejected "$repo_root/packaging/build-rongos-rapp.sh" --output "$work_root/archives/malformed.rapp" --bundle "$malformed_rapp"
hook_bundle="$work_root/hook-rapp.app"
cp -a "$work_root/output/factory.app" "$hook_bundle"
printf '%s\n' 'forbidden hook resource' >"$hook_bundle/Contents/Resources/post-install.sh"
assert_rejected "$repo_root/packaging/build-rongos-rapp.sh" --output "$work_root/archives/hook.rapp" --bundle "$hook_bundle"
mv "$work_root/alternate/factory.app" "$work_root/alternate/factory-alt.app"

# Distinct Bundle IDs and basenames use ID-derived roots.
# The archive must stay byte-identical when callers provide the Bundles in reverse order.
"$repo_root/packaging/build-rongos-rapp.sh" --output "$work_root/archives/multi.rapp" \
    --bundle "$work_root/output/factory.app" --bundle "$work_root/alternate/factory-alt.app"
"$repo_root/packaging/build-rongos-rapp.sh" --output "$work_root/archives/multi-reversed.rapp" \
    --bundle "$work_root/alternate/factory-alt.app" --bundle "$work_root/output/factory.app"
test "$(shasum -a 256 "$work_root/archives/multi.rapp" | cut -d ' ' -f 1)" = "$(shasum -a 256 "$work_root/archives/multi-reversed.rapp" | cut -d ' ' -f 1)"
mkdir -p "$work_root/multi-unpacked"
tar -xzf "$work_root/archives/multi.rapp" -C "$work_root/multi-unpacked"
test -d "$work_root/multi-unpacked/Bundles/org.rongos.factory.app"
test -d "$work_root/multi-unpacked/Bundles/org.rongos.factory.alt.app"
test "$(tar -tzf "$work_root/archives/multi.rapp" | sort | uniq -d | wc -l | tr -d ' ')" = 0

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
test -d "$work_root/unpacked/Bundles/org.rongos.factory.app"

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
assert entry["path"] == "Bundles/org.rongos.factory.app"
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
