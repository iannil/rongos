#!/bin/sh
# Test the launcher contract without a guest. The stand-in writes a marker on
# the disk it was given, just as the guest persists its allocation watermark.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d /tmp/rongos-qemu-disks.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
export BUILDDIR="$work/build" QEMU_BIN="$work/qemu" TMPDIR="$work"
mkdir "$BUILDDIR"
printf 'preserve-this-disk' > "$BUILDDIR/persist-disk.img"
cat > "$QEMU_BIN" <<'EOF'
#!/bin/sh
set -eu
disk=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -drive) disk=${2#file=}; disk=${disk%%,*}; shift ;;
    -chardev) log=${2#*path=}; log=${log%%,*}; shift ;;
  esac
  shift
done
if [ -n "$disk" ]; then
  printf '%s\n' "$disk" >> "$BUILDDIR/paths"
  if [ "$(head -c 4 "$disk")" = used ]; then
    printf 'TEST-RESULT pass reboot\n' >> "$log"
  else
    printf used | dd of="$disk" conv=notrunc bs=4 count=1 2>/dev/null
    printf 'SUSPEND-PHASE-OK\nTEST-RESULT pass fresh\n' >> "$log"
  fi
else
  printf 'TEST-RESULT pass no-disk\n' >> "$log"
fi
EOF
chmod +x "$QEMU_BIN"
sh tests/run-qemu.sh lifecycle "$work/one" 'pass fresh'
sh tests/run-qemu.sh suspend_resume "$work/two" 'pass fresh'
sh tests/run-qemu.sh deep_suspend "$work/three" 'pass reboot' SUSPEND-PHASE-OK
[ "$(cat "$BUILDDIR/persist-disk.img")" = preserve-this-disk ]
[ "$(wc -l < "$BUILDDIR/paths")" -eq 4 ]
[ "$(sort -u "$BUILDDIR/paths" | wc -l)" -eq 3 ]
[ "$(tail -2 "$BUILDDIR/paths" | sort -u | wc -l)" -eq 1 ]
while IFS= read -r disk; do [ ! -e "$disk" ]; done < "$BUILDDIR/paths"
BUILDDIR="$work/no-disk" sh tests/run-qemu.sh lifecycle "$work/four" 'pass no-disk'
printf 'PASS: fresh per scenario; shared only across a single restart\n'
