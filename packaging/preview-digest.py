"""Pin the static preview entry in an already staged bundle."""
from hashlib import sha256
from pathlib import Path
import sys

root = Path(sys.argv[1])
digest = sha256((root / "agent").read_bytes()).hexdigest()
with (root / "manifest.toml").open("a", encoding="utf-8") as manifest:
    print(f'entry_sha256 = "{digest}"', file=manifest)
