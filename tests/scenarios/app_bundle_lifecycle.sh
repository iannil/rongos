#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
cargo build --manifest-path "$repo/Cargo.toml" --offline --quiet -p factoryd -p rongos-model -p rongos-app
python3 -I "$repo/tests/scenarios/app_acceptance.py" "${CARGO_TARGET_DIR:-$repo/target}/debug" "$@"
