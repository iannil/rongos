#!/usr/bin/env bash
set -euo pipefail

output=""
bundles=()

usage() {
    printf '%s\n' \
        "Usage: $0 --output PATH.rapp --bundle PATH.app [--bundle PATH.app ...]" \
        "  --output PATH.rapp     deterministic offline archive destination" \
        "  --bundle PATH.app      validated Bundle to include, repeatable"
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --output)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            output=$2
            shift 2
            ;;
        --bundle)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            bundles+=("$2")
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            printf 'unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[[ -n $output && $output == *.rapp ]] || { printf '--output must end in .rapp\n' >&2; exit 2; }
[[ ${#bundles[@]} -gt 0 ]] || { printf 'at least one --bundle is required\n' >&2; exit 2; }
for bundle in "${bundles[@]}"; do
    [[ -d $bundle && ! -L $bundle && $bundle == *.app ]] || { printf 'bundle is not a directory ending in .app: %s\n' "$bundle" >&2; exit 2; }
done

output_parent=$(dirname "$output")
mkdir -p "$output_parent"
output_parent=$(cd "$output_parent" && pwd)
output="$output_parent/$(basename "$output")"
if [[ -L $output ]]; then
    printf 'refusing symlink output: %s\n' "$output" >&2
    exit 2
fi

tmp_archive=$(mktemp "$output_parent/.rapp.tmp.XXXXXX")
cleanup() {
    rm -f "$tmp_archive"
}
trap cleanup EXIT

RAPP_OUTPUT="$tmp_archive" RAPP_BUNDLES=$(printf '%s\n' "${bundles[@]}") \
    python3 -I - <<'PY'
import hashlib
import io
import json
import os
import plistlib
import re
import stat
import tarfile
from pathlib import Path

output = Path(os.environ["RAPP_OUTPUT"])
bundle_paths = [Path(value) for value in os.environ["RAPP_BUNDLES"].splitlines() if value]


def fail(message):
    raise SystemExit(message)


def safe_relative(path):
    relative = path.as_posix()
    if not relative or relative.startswith("/") or ".." in Path(relative).parts:
        fail(f"unsafe archive path: {relative}")
    return relative


def inspect_bundle(bundle):
    if bundle.is_symlink() or not bundle.is_dir() or bundle.suffix != ".app":
        fail(f"invalid Bundle path: {bundle}")
    info = bundle / "Contents/Info.plist"
    if info.is_symlink() or not info.is_file():
        fail(f"Bundle has no regular Contents/Info.plist: {bundle}")
    try:
        with info.open("rb") as stream:
            manifest = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException) as error:
        fail(f"cannot parse {info}: {error}")
    if not isinstance(manifest, dict):
        fail(f"Bundle manifest is not a dictionary: {info}")
    required = ("CFBundleIdentifier", "CFBundleVersion", "CFBundlePackageType", "RongOSArchitectures", "RongOSMainExecutable", "RongOSCapabilities")
    for field in required:
        if field not in manifest:
            fail(f"Bundle manifest is missing {field}: {info}")
    if manifest["CFBundlePackageType"] not in ("APPL", "RAPP"):
        fail(f"unsupported Bundle package type in {info}")
    architectures = manifest["RongOSArchitectures"]
    if not isinstance(architectures, list) or not architectures or not all(isinstance(value, str) for value in architectures):
        fail(f"invalid Bundle architectures in {info}")
    capability_names = set()
    for grant in manifest["RongOSCapabilities"]:
        if not isinstance(grant, dict) or set(grant) != {"name", "authorization"}:
            fail(f"invalid capability declaration in {info}")
        name = grant["name"]
        authorization = grant["authorization"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", name):
            fail(f"invalid capability name in {info}")
        if name in capability_names:
            fail(f"duplicate capability in {info}: {name}")
        capability_names.add(name)
        if authorization not in {"automatic", "admin_approval", "user_confirmation", "sandbox_only", "gateway_only", "read_only"}:
            fail(f"unsupported capability authorization in {info}: {authorization!r}")

    def reject_install_hooks(value):
        if isinstance(value, dict):
            for key, nested in value.items():
                if str(key).lower() in {"preinstall", "postinstall", "install_hook", "shell", "shell_hook"}:
                    fail(f"install hook is forbidden in {info}: {key}")
                reject_install_hooks(nested)
        elif isinstance(value, list):
            for nested in value:
                reject_install_hooks(nested)

    reject_install_hooks(manifest)
    digest_map = manifest.get("RongOSContentDigest")
    if not isinstance(digest_map, dict) or not digest_map:
        fail(f"Bundle has no content digest map: {info}")
    for relative, expected in digest_map.items():
        if not isinstance(relative, str) or not isinstance(expected, str) or len(expected) != 64:
            fail(f"invalid content digest declaration in {info}")
        safe_relative(Path(relative))
        path = bundle / relative
        if path.is_symlink() or not path.is_file():
            fail(f"declared digest file is missing or unsafe: {relative}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected.lower():
            fail(f"content digest mismatch for {relative} in {bundle}")
    main = manifest["RongOSMainExecutable"]
    if not isinstance(main, str) or not main.startswith("Contents/MacOS/"):
        fail(f"invalid main executable path in {info}")
    main_relative = Path(main)
    if main_relative.is_absolute() or ".." in main_relative.parts or main_relative.parts[0:2] != ("Contents", "MacOS"):
        fail(f"unsafe main executable path in {info}")
    main_path = bundle / main_relative
    if main_path.is_symlink() or not main_path.is_file() or not main_path.stat().st_mode & 0o111:
        fail(f"main executable is missing or not executable in {bundle}")
    for path in bundle.rglob("*"):
        relative = path.relative_to(bundle)
        if path.is_symlink():
            fail(f"Bundle contains a symlink: {relative}")
        if path.is_dir():
            continue
        if not path.is_file():
            fail(f"Bundle contains a special file: {relative}")
        if path.name.lower() in {"preinstall", "postinstall", "install_hook", "shell_hook"}:
            fail(f"Bundle contains an install hook file: {relative}")
    return manifest


def bundle_digest(bundle):
    regular_files = []
    for path in bundle.rglob("*"):
        if path.is_file() and not path.is_symlink():
            regular_files.append(path)
    regular_files.sort(key=lambda path: path.relative_to(bundle).as_posix().encode())
    digest = hashlib.sha256()
    for path in regular_files:
        relative = path.relative_to(bundle).as_posix().encode()
        digest.update(relative)
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return "sha256:" + digest.hexdigest()

entries = []
seen_ids = set()
archive_roots = []
for bundle in sorted(bundle_paths, key=lambda path: path.name):
    manifest = inspect_bundle(bundle)
    bundle_id = manifest["CFBundleIdentifier"]
    if not isinstance(bundle_id, str) or bundle_id in seen_ids:
        fail(f"duplicate or invalid Bundle ID: {bundle_id!r}")
    seen_ids.add(bundle_id)
    archive_name = bundle.name
    archive_root = Path("Bundles") / archive_name
    archive_roots.append((archive_root, bundle))
    entries.append({
        "architectures": sorted(manifest["RongOSArchitectures"]),
        "digest": bundle_digest(bundle),
        "id": bundle_id,
        "path": archive_root.as_posix(),
        "version": manifest["CFBundleVersion"],
    })

manifest_bytes = json.dumps(
    {"bundles": entries, "format": "rongos-rapp", "version": 1},
    ensure_ascii=True,
    sort_keys=True,
    separators=(",", ":"),
).encode("utf-8") + b"\n"


def add_entry(tar, name, path=None, data=None):
    info = tarfile.TarInfo(name)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    if data is not None:
        info.mode = 0o644
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
        return
    if path.is_dir():
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        info.size = 0
        tar.addfile(info)
        return
    info.mode = stat.S_IMODE(path.stat().st_mode) & 0o777
    info.size = path.stat().st_size
    with path.open("rb") as stream:
        tar.addfile(info, stream)

with output.open("wb") as raw:
    import gzip
    with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
            add_entry(tar, "manifest.json", data=manifest_bytes)
            for archive_root, bundle in archive_roots:
                add_entry(tar, archive_root.as_posix(), path=bundle)
                members = sorted(bundle.rglob("*"), key=lambda path: path.relative_to(bundle).as_posix().encode())
                for member in members:
                    relative = member.relative_to(bundle)
                    name = archive_root / relative
                    safe_relative(name)
                    add_entry(tar, name.as_posix(), path=member)
PY

mv "$tmp_archive" "$output"
trap - EXIT
printf '%s\n' "$output"
