"""Run the scoped probe lib test on a disposable Linux/arm64 kernel, without host mounts.

Supply a trusted Image, static BusyBox (with mount, sleep and poweroff), the
agentd lib test executable and the audited fixture, all built for that guest.
The kernel needs cgroup2 (cpu, memory, pids), file locking, tmpfs with xattrs
and POSIX ACL, memfd seals, inotify, devtmpfs, procfs, sysfs, AF_UNIX, mount,
net, IPC and UTS namespaces and seccomp filters. No USER_NS dependency.

  cargo test --locked --offline -p agentd --lib --no-run --target aarch64-unknown-linux-musl
  rustc --edition=2021 --target aarch64-unknown-linux-musl -C relocation-model=static \
      -C strip=symbols agentd/tests/fixtures/scoped_probe.rs -o scoped-probe
  python3 -I agentd/tests/fixtures/scoped_guest.py Image busybox agentd-TEST scoped-probe
  python3 -I agentd/tests/fixtures/scoped_guest.py --reconcile ready Image busybox agentd-TEST scoped-probe
"""
import argparse
import gzip
from pathlib import Path
import stat
import subprocess
import tempfile


INIT = b'''#!/bin/sh
export PATH=/bin
fail() { printf 'guest failed\\n'; /bin/busybox poweroff -f; exit 1; }
/bin/busybox chmod 0755 / || fail
/bin/busybox --install -s /bin || fail
mount -t devtmpfs devtmpfs /dev || fail
mount -t proc proc /proc || fail
mount -t sysfs sysfs /sys || fail
mkdir -p /sys/fs/cgroup /var/lib/rongos || fail
mount -t cgroup2 cgroup2 /sys/fs/cgroup || fail
mount -t tmpfs -o mode=0700 tmpfs /root || fail
printf '+cpu +memory +pids\\n' >/sys/fs/cgroup/cgroup.subtree_control || fail
mkdir /sys/fs/cgroup/scoped || fail
printf '+cpu +memory +pids\\n' >/sys/fs/cgroup/scoped/cgroup.subtree_control || fail
export RONGOS_TEST_SCOPED_GUEST=1
/guest-test --ignored --nocapture --exact scoped::launch::guest::isolated_probe_guest || fail
printf 'A43-GUEST-DONE\\n'
poweroff -f
'''


def initramfs(args):
    # newc, including /dev/console without needing mknod on the host.
    data = bytearray()

    def add(name, mode, body=b'', device=(0, 0)):
        label = name.encode() + b'\0'
        fields = (len(data) + 1, mode, 0, 0, 1, 0, len(body), 0, 0, *device, len(label), 0)
        data.extend(('070701' + ''.join(f'{n:08x}' for n in fields)).encode())
        for part in (label, body):
            data.extend(part)
            data.extend(bytes(-len(data) % 4))

    for directory in ('dev', 'bin', 'proc', 'sys', 'root', 'tmp'):
        add(directory, stat.S_IFDIR | 0o755)
    add('dev/console', stat.S_IFCHR | 0o600, device=(5, 1))
    add('dev/null', stat.S_IFCHR | 0o666, device=(1, 3))
    add('bin/busybox', stat.S_IFREG | 0o755, args.busybox.read_bytes())
    add('bin/sh', stat.S_IFLNK | 0o777, b'busybox')
    add('guest-test', stat.S_IFREG | 0o555, args.test.read_bytes())
    add('scoped-probe', stat.S_IFREG | 0o555, args.probe.read_bytes())
    if args.control_mode:
        add('scoped-control', stat.S_IFREG | 0o555, args.control_binary.read_bytes())
    init = INIT.replace(b'/guest-test --ignored', b'A51_TEST_ROLE=restart /guest-test --ignored') if args.recovery else INIT
    if args.expired:
        init = INIT.replace(b'/guest-test --ignored', b'A51_TEST_ROLE=late /guest-test --ignored')
    if args.reconcile:
        role = ('A51_TEST_ROLE=exercise-' + args.reconcile).encode()
        init = INIT.replace(b'/guest-test --ignored', role + b' /guest-test --ignored')
    if args.control_mode:
        guest_line = b'/scoped-control --ignored --nocapture --exact guest::two_service_isolation'
        init = INIT.replace(
            b'/guest-test --ignored --nocapture --exact scoped::launch::guest::isolated_probe_guest',
            guest_line,
        )
        assert guest_line in init, 'control guest line not installed'
        marker = b'export RONGOS_TEST_SCOPED_GUEST=1'
        assert marker in init, 'guest environment line missing'
        init = init.replace(marker, marker + b'\nexport A6_REVISION=' + args.revision.encode())
    add('init', stat.S_IFREG | 0o755, init)
    add('TRAILER!!!', 0)
    return gzip.compress(data, compresslevel=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'busybox', 'test', 'probe'):
        parser.add_argument(name, type=Path)
    parser.add_argument('control_binary', type=Path, nargs='?', metavar='control',
                        help='A6 two-service control binary (--control mode)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--expired', action='store_true', help='Restart after the request deadline (A5.1)')
    mode.add_argument('--recovery', action='store_true', help='Restart the server with a live probe (A5.1)')
    mode.add_argument('--reconcile', choices=('prepared', 'bound', 'launching', 'ready',
                                               'started', 'reaped', 'damaged', 'replaced', 'orphan'),
                      help='Interrupt the disposable owner at this A5.2 boundary')
    mode.add_argument('--control', action='store_true', dest='control_mode',
                      help='Run the A6 two-service control binary')
    parser.add_argument('--revision', help='Tested revision stamped into A6 evidence rows')
    args = parser.parse_args()
    if args.control_mode:
        assert args.revision and args.test and args.probe and args.control_binary, \
            '--control needs --revision, control binary, test and probe'
        import re as _re
        assert _re.fullmatch(r'[0-9A-Za-z._-]+', args.revision), 'unsafe revision'
    elif args.control_binary is not None:
        parser.error('a control binary requires --control')
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / 'initramfs.gz'
        image.write_bytes(initramfs(args))
        try:
            result = subprocess.run([
                'qemu-system-aarch64', '-M', 'virt', '-accel', 'tcg', '-cpu', 'cortex-a72',
                '-smp', '2', '-m', '768M', '-nodefaults', '-no-reboot', '-nographic',
                '-monitor', 'none', '-serial', 'stdio', '-nic', 'none', '-kernel', args.kernel,
                '-initrd', image, '-append', 'console=ttyAMA0 panic=1 quiet rdinit=/init rongos.a42=1',
            ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=480 if args.control_mode else 180)
        except subprocess.TimeoutExpired as timeout:
            partial = timeout.stdout or b''
            print(partial.decode(errors='replace') if isinstance(partial, bytes) else partial)
            raise
    output = result.stdout.decode(errors='replace')
    print(output)
    result.check_returncode()
    evidence = 'A51-RECOVERY-PASS' if args.recovery else 'A43-PROBE-PASS'
    if args.expired:
        evidence = 'A51-LATE-PASS'
    if args.reconcile:
        evidence = 'A52-PASS case=' + args.reconcile + ' '
    if args.control_mode:
        evidence = 'A6-CONTROL-PASS'
    if evidence not in output or 'A43-GUEST-DONE' not in output:
        raise SystemExit('Missing probe or guest completion evidence')


if __name__ == '__main__':
    main()
