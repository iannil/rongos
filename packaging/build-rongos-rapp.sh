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
    required = ("CFBundleIdentifier", "CFBundleName", "CFBundleVersion", "CFBundlePackageType", "RongOSArchitectures", "RongOSMainExecutable", "RongOSCapabilities")
    for field in required:
        if field not in manifest:
            fail(f"Bundle manifest is missing {field}: {info}")
    if manifest["CFBundlePackageType"] not in ("APPL", "RAPP"):
        fail(f"unsupported Bundle package type in {info}")
    safe_component = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]$")
    for field in ("CFBundleIdentifier", "CFBundleName", "CFBundleVersion"):
        value = manifest[field]
        if not isinstance(value, str) or not value or any(ord(character) < 32 for character in value):
            fail(f"{field} must be a safe non-empty string in {info}")
    if any(character.isspace() for character in manifest["CFBundleIdentifier"] + manifest["CFBundleVersion"]):
        fail(f"CFBundleIdentifier and CFBundleVersion must not contain whitespace in {info}")
    if not safe_component.fullmatch(manifest["CFBundleIdentifier"]):
        fail(f"unsafe CFBundleIdentifier in {info}")
    if "/" in manifest["CFBundleVersion"] or "\x5c" in manifest["CFBundleVersion"]:
        fail(f"unsafe CFBundleVersion in {info}")
    normalized_architectures = set()
    for value in manifest["RongOSArchitectures"]:
        if not isinstance(value, str):
            fail(f"invalid Bundle architecture in {info}")
        normalized = {"amd64": "x86_64", "arm64": "aarch64"}.get(value, value)
        if normalized not in {"x86_64", "aarch64"}:
            fail(f"unsupported Bundle architecture in {info}: {value}")
        normalized_architectures.add(normalized)
    if not normalized_architectures:
        fail(f"Bundle architecture list is empty in {info}")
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
    services = manifest.get("RongOSServices", [])
    if not isinstance(services, list):
        fail(f"RongOSServices must be an array in {info}")
    service_names = set()
    for service in services:
        if not isinstance(service, dict) or not isinstance(service.get("Name"), str) or not isinstance(service.get("Executable"), str):
            fail(f"each RongOSServices entry requires Name and Executable in {info}")
        name = service["Name"]
        if not safe_component.fullmatch(name) or name in service_names:
            fail(f"unsafe or duplicate service Name in {info}")
        service_names.add(name)
    for path in bundle.rglob("*"):
        if path.is_file() and not path.is_symlink():
            normalized_name = re.sub(r"[^a-z0-9]", "", path.name.lower())
            if normalized_name.startswith(("preinstall", "postinstall", "preinst", "postinst", "installhook", "shellhook")) or normalized_name in {"install", "installsh", "shell", "shellsh"}:
                fail(f"Bundle contains an install hook file: {path.relative_to(bundle)}")
    digest_map = manifest.get("RongOSContentDigest")
    if not isinstance(digest_map, dict) or not digest_map:
        fail(f"Bundle has no content digest map: {info}")
    declared_digest_paths = set()
    for relative, expected in digest_map.items():
        if not isinstance(relative, str) or not isinstance(expected, str) or len(expected) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
            fail(f"invalid content digest declaration in {info}")
        safe_relative(Path(relative))
        path = bundle / relative
        if path.is_symlink() or not path.is_file():
            fail(f"declared digest file is missing or unsafe: {relative}")
        declared_digest_paths.add(relative)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected.lower():
            fail(f"content digest mismatch for {relative} in {bundle}")
    actual_digest_paths = {
        path.relative_to(bundle).as_posix()
        for path in (bundle / "Contents").rglob("*")
        if path.is_file() and not path.is_symlink() and path.name != "Info.plist" and path.name != "Contents.sha256"
    }
    if declared_digest_paths != actual_digest_paths:
        fail(f"content digest map is incomplete in {info}")
    main = manifest["RongOSMainExecutable"]
    if not isinstance(main, str) or not main.startswith("Contents/MacOS/"):
        fail(f"invalid main executable path in {info}")
    main_relative = Path(main)
    if main_relative.is_absolute() or ".." in main_relative.parts or main_relative.parts[0:2] != ("Contents", "MacOS"):
        fail(f"unsafe main executable path in {info}")
    main_path = bundle / main_relative
    if main_path.is_symlink() or not main_path.is_file() or not main_path.stat().st_mode & 0o111:
        fail(f"main executable is missing or not executable in {bundle}")
    for service in services:
        service_relative = Path(service["Executable"])
        if service_relative.is_absolute() or ".." in service_relative.parts or service_relative.parts[0:2] != ("Contents", "MacOS"):
            fail(f"unsafe service executable path in {info}")
        service_path = bundle / service_relative
        if service_path.is_symlink() or not service_path.is_file() or not service_path.stat().st_mode & 0o111:
            fail(f"service executable is missing or not executable in {bundle}")
    for path in bundle.rglob("*"):
        relative = path.relative_to(bundle)
        if path.is_symlink():
            fail(f"Bundle contains a symlink: {relative}")
        if path.is_dir():
            continue
        if not path.is_file():
            fail(f"Bundle contains a special file: {relative}")
        normalized_name = re.sub(r"[^a-z0-9]", "", path.name.lower())
        if normalized_name.startswith(("preinstall", "postinstall", "preinst", "postinst", "installhook", "shellhook")) or normalized_name in {"install", "installsh", "shell", "shellsh"}:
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
seen_basenames = set()
archive_roots = []
for bundle in sorted(bundle_paths, key=lambda path: path.name):
    manifest = inspect_bundle(bundle)
    bundle_id = manifest["CFBundleIdentifier"]
    if not isinstance(bundle_id, str) or bundle_id in seen_ids:
        fail(f"duplicate or invalid Bundle ID: {bundle_id!r}")
    if bundle.name in seen_basenames:
        fail(f"duplicate Bundle basename: {bundle.name}")
    seen_ids.add(bundle_id)
    seen_basenames.add(bundle.name)
    archive_name = f"{bundle_id}.app"
    archive_root = Path("Bundles") / archive_name
    archive_roots.append((archive_root, bundle))
    entries.append({
        "architectures": sorted(manifest["RongOSArchitectures"]),
        "digest": bundle_digest(bundle),
        "id": bundle_id,
        "path": archive_root.as_posix(),
        "version": manifest["CFBundleVersion"],
    })

archive_members = set()
for archive_root, bundle in archive_roots:
    names = [archive_root.as_posix()]
    names.extend((archive_root / path.relative_to(bundle)).as_posix() for path in bundle.rglob("*"))
    for name in names:
        safe_relative(Path(name))
        if name in archive_members:
            fail(f"duplicate archive member path: {name}")
        archive_members.add(name)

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
