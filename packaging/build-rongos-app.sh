#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/.." && pwd)

app=""
output=""
manifest=""
version=""
architecture=""
binaries=()
binary_names=()
resources=()

usage() {
    printf '%s\n' \
        "Usage: $0 --output PATH --binary PATH [--binary PATH ...] --version VERSION --architecture ARCH [options]" \
        "  --app NAME              application template name, defaults to the output basename" \
        "  --manifest PATH         Info.plist template, defaults to apps/NAME/Contents/Info.plist" \
        "  --resource PATH         copy a resource into Contents/Resources" \
        "  --output PATH           destination ending in .app" \
        "  --binary PATH           application binary" \
        "  --binary-name NAME     destination name for the preceding binary" \
        "  --version VERSION      Bundle version" \
        "  --architecture ARCH    x86_64 or aarch64, with amd64 and arm64 aliases"
}

if [[ $# -eq 4 && ${1#-} == "$1" ]]; then
    output=$1
    binaries+=("$2")
    binary_names+=("")
    version=$3
    architecture=$4
    app=$(basename "$output" .app)
else
    while [[ $# -gt 0 ]]; do
        case $1 in
            --app)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                app=$2
                shift 2
                ;;
            --manifest)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                manifest=$2
                shift 2
                ;;
            --output)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                output=$2
                shift 2
                ;;
            --binary)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                binaries+=("$2")
                binary_names+=("")
                shift 2
                ;;
            --binary-name)
                [[ $# -ge 2 && ${#binaries[@]} -gt 0 ]] || { printf '%s\n' '--binary-name must follow --binary' >&2; exit 2; }
                [[ -z ${binary_names[${#binary_names[@]}-1]} ]] || { printf '%s\n' 'each --binary accepts only one --binary-name' >&2; exit 2; }
                binary_names[${#binary_names[@]}-1]=$2
                shift 2
                ;;
            --resource)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                resources+=("$2")
                shift 2
                ;;
            --version)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                version=$2
                shift 2
                ;;
            --architecture|--arch)
                [[ $# -ge 2 ]] || { usage >&2; exit 2; }
                architecture=$2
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
fi

if [[ -z $app && -n $output ]]; then
    app=$(basename "$output" .app)
fi
if [[ -z $manifest && -n $app ]]; then
    manifest="$repo_root/apps/$app/Contents/Info.plist"
fi

[[ -n $app && $app != */* && $app != .* ]] || { printf 'a safe --app name is required\n' >&2; exit 2; }
[[ -n $output && $output == *.app ]] || { printf '--output must end in .app\n' >&2; exit 2; }
[[ -n $manifest && -f $manifest && ! -L $manifest ]] || { printf 'manifest is not a regular file: %s\n' "${manifest:-<missing>}" >&2; exit 2; }
[[ -n $version && $version != */* && $version != *\\* && $version != *$'\n'* && $version != *$'\r'* ]] || { printf 'a safe --version is required\n' >&2; exit 2; }

reject_hook_resource() {
    local source=$1
    local name normalized
    name=$(basename "$source")
    normalized=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]')
    case $normalized in
        preinstall*|postinstall*|preinst*|postinst*|installhook*|shellhook*|install|installsh|shell|shellsh)
            printf 'install hook resource is forbidden: %s\n' "$name" >&2
            exit 2
            ;;
    esac
}

for source in "${resources[@]}"; do
    reject_hook_resource "$source"
done

case $architecture in
    amd64) architecture=x86_64 ;;
    arm64) architecture=aarch64 ;;
    x86_64|aarch64) ;;
    *) printf 'unsupported architecture: %s\n' "$architecture" >&2; exit 2 ;;
esac

[[ ${#binaries[@]} -gt 0 ]] || { printf 'at least one --binary is required\n' >&2; exit 2; }
for source in "${binaries[@]}" "${resources[@]}"; do
    [[ -f $source && ! -L $source ]] || { printf 'input is not a regular non-symlink file: %s\n' "$source" >&2; exit 2; }
done

output_parent=$(dirname "$output")
mkdir -p "$output_parent"
output_parent=$(cd "$output_parent" && pwd)
output="$output_parent/$(basename "$output")"
if [[ -L $output ]]; then
    printf 'refusing symlink output: %s\n' "$output" >&2
    exit 2
fi

recover_backup() {
    local backups=()
    shopt -s nullglob
    backups=("$output".previous.*)
    shopt -u nullglob
    if [[ ! -e $output && ! -L $output ]]; then
        if [[ ${#backups[@]} -eq 1 ]]; then
            mv "${backups[0]}" "$output"
        elif [[ ${#backups[@]} -gt 1 ]]; then
            printf 'multiple stale Bundle backups require manual recovery: %s\n' "$output" >&2
            exit 1
        fi
    elif [[ ${#backups[@]} -gt 0 ]]; then
        rm -rf "${backups[@]}"
    fi
}
recover_backup

tmp_dir=$(mktemp -d "$output_parent/.${app}.app.tmp.XXXXXX")
cleanup() {
    rm -rf "$tmp_dir"
}
trap cleanup EXIT
mkdir -p "$tmp_dir/Contents/MacOS" "$tmp_dir/Contents/Resources"

cp "$manifest" "$tmp_dir/Contents/Info.plist"
for index in "${!binaries[@]}"; do
    source=${binaries[$index]}
    destination=${binary_names[$index]:-$(basename "$source")}
    case $destination in
        ''|.|..|*/*)
            printf 'binary basename is unsafe: %s\n' "$destination" >&2
            exit 2
            ;;
    esac
    cp "$source" "$tmp_dir/Contents/MacOS/$destination"
    chmod 0755 "$tmp_dir/Contents/MacOS/$destination"
done
for source in "${resources[@]}"; do
    destination=$(basename "$source")
    case $destination in
        ''|.|..|*/*)
            printf 'resource basename is unsafe: %s\n' "$destination" >&2
            exit 2
            ;;
    esac
    cp "$source" "$tmp_dir/Contents/Resources/$destination"
    chmod 0644 "$tmp_dir/Contents/Resources/$destination"
done

KB_MANIFEST="$repo_root/deploy/tools.d/stage1-kb-docs.toml" BUNDLE_STAGE="$tmp_dir" BUNDLE_APP="$app" BUNDLE_VERSION="$version" BUNDLE_ARCH="$architecture" \
    python3 -I - <<'PY'
import hashlib
import os
import plistlib
import re
from pathlib import Path

stage = Path(os.environ["BUNDLE_STAGE"])
contents = stage / "Contents"
plist_path = contents / "Info.plist"
app = os.environ["BUNDLE_APP"]
version = os.environ["BUNDLE_VERSION"]
architecture = os.environ["BUNDLE_ARCH"]

with plist_path.open("rb") as stream:
    manifest = plistlib.load(stream)
if not isinstance(manifest, dict):
    raise SystemExit("Info.plist root must be a dictionary")
for field in (
    "CFBundleIdentifier",
    "CFBundleName",
    "CFBundleVersion",
    "CFBundlePackageType",
    "RongOSArchitectures",
    "RongOSMainExecutable",
    "RongOSCapabilities",
):
    if field not in manifest:
        raise SystemExit(f"Info.plist is missing {field}")
if manifest["CFBundlePackageType"] not in ("APPL", "RAPP"):
    raise SystemExit("Info.plist has an unsupported package type")

safe_component = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]$")
for field in ("CFBundleIdentifier", "CFBundleName", "CFBundleVersion"):
    value = manifest[field]
    if not isinstance(value, str) or not value or any(ord(character) < 32 for character in value):
        raise SystemExit(f"{field} must be a safe non-empty string")
if any(character.isspace() for character in manifest["CFBundleIdentifier"] + manifest["CFBundleVersion"]):
    raise SystemExit("CFBundleIdentifier and CFBundleVersion must not contain whitespace")
if not safe_component.fullmatch(manifest["CFBundleIdentifier"]):
    raise SystemExit("CFBundleIdentifier must be a safe single component")
if "/" in manifest["CFBundleVersion"] or "\x5c" in manifest["CFBundleVersion"]:
    raise SystemExit("CFBundleVersion must be a safe single component")

architectures = manifest["RongOSArchitectures"]
if not isinstance(architectures, list) or not architectures:
    raise SystemExit("RongOSArchitectures must be a non-empty array")
def normalize_architecture(value):
    if value == "amd64":
        return "x86_64"
    if value == "arm64":
        return "aarch64"
    return value
normalized_architectures = {normalize_architecture(value) for value in architectures if isinstance(value, str)}
if not normalized_architectures.issubset({"x86_64", "aarch64"}) or architecture not in normalized_architectures:
    raise SystemExit("RongOSArchitectures must list the requested supported architecture")

if not isinstance(manifest["RongOSCapabilities"], list):
    raise SystemExit("RongOSCapabilities must be an array")

capability_names = set()
for grant in manifest["RongOSCapabilities"]:
    if not isinstance(grant, dict) or set(grant) != {"name", "authorization"}:
        raise SystemExit("each capability must contain only name and authorization")
    name = grant["name"]
    authorization = grant["authorization"]
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", name):
        raise SystemExit(f"invalid capability name: {name!r}")
    if name in capability_names:
        raise SystemExit(f"duplicate capability: {name}")
    capability_names.add(name)
    if authorization not in {"automatic", "admin_approval", "user_confirmation", "sandbox_only", "gateway_only", "read_only"}:
        raise SystemExit(f"unsupported capability authorization: {authorization!r}")


def reject_install_hooks(value):
    if isinstance(value, dict):
        for key, nested in value.items():
            if str(key).lower() in {"preinstall", "postinstall", "install_hook", "shell", "shell_hook"}:
                raise SystemExit(f"install hook is forbidden in Info.plist: {key}")
            reject_install_hooks(nested)
    elif isinstance(value, list):
        for nested in value:
            reject_install_hooks(nested)


reject_install_hooks(manifest)
services = manifest.get("RongOSServices", [])
if not isinstance(services, list):
    raise SystemExit("RongOSServices must be an array")
service_names = set()
for service in services:
    if not isinstance(service, dict) or not isinstance(service.get("Name"), str) or not isinstance(service.get("Executable"), str):
        raise SystemExit("each RongOSServices entry requires Name and Executable strings")
    name = service["Name"]
    if not safe_component.fullmatch(name) or name in service_names:
        raise SystemExit("RongOSServices contains an unsafe or duplicate Name")
    service_names.add(name)

manifest["CFBundleVersion"] = version
manifest["RongOSArchitectures"] = [architecture]


def bundle_relative(value, field):
    if not isinstance(value, str):
        raise SystemExit(f"{field} must be a safe path under Contents/MacOS")
    path = Path(value)
    if path.is_absolute() or not value or ".." in path.parts or path.parts[0:2] != ("Contents", "MacOS"):
        raise SystemExit(f"{field} must be a safe path under Contents/MacOS")
    return path


main = manifest["RongOSMainExecutable"]
main_relative = bundle_relative(main, "RongOSMainExecutable")
main_path = stage / main_relative
if not main_path.is_file() or main_path.is_symlink():
    raise SystemExit(f"declared main executable is missing: {main}")
if main_path.stat().st_mode & 0o111 == 0:
    raise SystemExit(f"declared main executable is not executable: {main}")
for service in services:
    service_relative = bundle_relative(service["Executable"], "RongOSServices.Executable")
    service_path = stage / service_relative
    if not service_path.is_file() or service_path.is_symlink() or service_path.stat().st_mode & 0o111 == 0:
        raise SystemExit(f"declared service executable is missing or not executable: {service_relative}")

extra = manifest.get("RongOSExecutables", [])
if not isinstance(extra, list) or not all(isinstance(value, str) for value in extra):
    raise SystemExit("RongOSExecutables must be an array of strings")
for value in extra:
    if value.startswith("Contents/"):
        relative_path = bundle_relative(value, "RongOSExecutables")
    elif isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._-]+", value):
        relative_path = Path("Contents/MacOS") / value
    else:
        raise SystemExit(f"RongOSExecutables contains an unsafe path: {value!r}")
    relative = relative_path.as_posix()
    path = stage / relative_path
    if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o111 == 0:
        raise SystemExit(f"declared executable is missing or not executable: {relative}")

if app == "toolsvc" and manifest.get("CFBundleIdentifier") == "org.rongos.toolsvc":
    if manifest.get("RongOSTools") != ["kb-docs.toml"]:
        raise SystemExit("unexpected toolsvc declaration")
    source = Path(os.environ["KB_MANIFEST"])
    if source.is_symlink() or not source.is_file():
        raise SystemExit("missing kb declaration")
    raw = source.read_bytes()
    old = b'auth_token_file = "/etc/rongos/toolsvc.token"'
    new = b'auth_token_file = "/var/lib/rongos/apps/org.rongos.factory/toolsvc.token"'
    if raw.count(old) != 1:
        raise SystemExit("unexpected credential reference")
    dst = contents / "Tools" / "kb-docs.toml"
    dst.parent.mkdir(mode=0o755, exist_ok=True)
    with dst.open("xb") as stream:
        stream.write(raw.replace(old, new))
    dst.chmod(0o644)

files = []
for path in sorted(contents.rglob("*")):
    if not path.is_file() or path.is_symlink():
        continue
    relative = path.relative_to(stage).as_posix()
    if relative in ("Contents/Info.plist", "Contents/Resources/Contents.sha256"):
        continue
    files.append((relative, path))
if not files:
    raise SystemExit("Bundle has no declared content files")

digests = {
    relative: hashlib.sha256(path.read_bytes()).hexdigest()
    for relative, path in files
}
manifest["RongOSContentDigest"] = dict(sorted(digests.items()))
with plist_path.open("wb") as stream:
    plistlib.dump(manifest, stream, fmt=plistlib.FMT_XML, sort_keys=True)

checksum_path = contents / "Resources/Contents.sha256"
with checksum_path.open("w", encoding="utf-8", newline="\n") as stream:
    for relative, digest in sorted(digests.items()):
        stream.write(f"{digest}  {relative}\n")

for path in sorted(stage.rglob("*")):
    if path.is_dir():
        os.utime(path, (0, 0), follow_symlinks=False)
    elif path.is_file() and not path.is_symlink():
        os.utime(path, (0, 0), follow_symlinks=False)
        if path.parent.name == "MacOS":
            os.chmod(path, 0o755)
        else:
            os.chmod(path, 0o644)
PY

backup=""
restore_output() {
    local status=$?
    trap - EXIT
    rm -rf "$tmp_dir"
    if [[ -n $backup && ! -e $output && -e $backup ]]; then
        mv "$backup" "$output" || status=1
    fi
    exit "$status"
}
trap restore_output EXIT
if [[ -e $output || -L $output ]]; then
    backup="$output.previous.$$"
    [[ ! -e $backup && ! -L $backup ]] || { printf 'Bundle backup already exists: %s\n' "$backup" >&2; exit 1; }
    if ! mv "$output" "$backup"; then
        printf 'unable to stage existing Bundle for replacement: %s\n' "$output" >&2
        exit 1
    fi
fi
if ! mv "$tmp_dir" "$output"; then
    printf 'unable to publish Bundle atomically: %s\n' "$output" >&2
    exit 1
fi
if [[ -n $backup ]]; then
    rm -rf "$backup"
fi
trap - EXIT
printf '%s\n' "$output"
