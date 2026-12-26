from pathlib import Path
from tempfile import TemporaryDirectory
import errno
import hashlib
from unittest.mock import patch
import json
import os
import subprocess
import sys
import unittest

from blueprint_evidence import check, ROUTES, CASES

# Transcribed by module from the eight A-H business tables.
# Keep this oracle independent of both the checker and generated test archives.
BOOK = '''
01 CDFG alice-1 other-owner expired-revoked
02 G kb-search disabled rollback
03 BCDG four-methods cross-line retry-with-version
04 EGH settled stale reconciled
05 ABDEFGH independent-qa self-or-foreign revoked
06 AH three-reports open-conflict revised
07 ABCDEFH join digest-conflict replayed
08 BC covered missing-report rebuilt
09 ABCDE evidence expired reviewed
10 DH preview cycle reopened
11 C hil wrong-target boot-reverted
12 ABEG retrieved revoked reindexed
13 CDEH canary offline rollback
14 BF accepted stale reconnected
15 FG approved changed-schema reapproved
16 H traceable unavailable recomputed
'''.strip()


def acceptance_pairs():
    for row in BOOK.splitlines():
        module, flows, *cases = row.split()
        for flow in flows:
            for case in cases:
                yield flow, module, case


class Inventory(unittest.TestCase):
    def test_acceptance_book(self):
        expected = list(acceptance_pairs())
        self.assertEqual(len(set(expected)), 153)
        self.assertCountEqual(expected, [(f, m, c) for f in ROUTES for m in ROUTES[f]
                                         for c in CASES[m]])

    def test_requires_originals(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            with self.assertRaises(FileNotFoundError): check(root,'G','a'*40)
            for m in ROUTES['G']:
                p=root/'G'/m
                p.mkdir(parents=True)
                for c in CASES[m]:
                    log=p/(c+'.log')
                    log.write_bytes(b'unit fixture')
                    meta=dict(flow='G',module=m,case=c,revision='a'*40,
                              sha256=hashlib.sha256(log.read_bytes()).hexdigest(),
                              environment='unit',command='fixture',actor='u',trace='t',
                              expected='deny',observed='deny',reviewer='v',verdict='pass')
                    (p/(c+'.json')).write_text(json.dumps(meta))
            self.assertEqual(check(root,'G','a'*40),len(ROUTES['G'])*3)
            log.write_bytes(b'changed')
            with self.assertRaises(ValueError): check(root,'G','a'*40)


REVISION = 'a' * 40
COUNTS = dict(A=15, B=21, C=21, D=21, E=18, F=15, G=21, H=21)


def archive(root, flow):
    for module in ROUTES[flow]:
        folder = root / flow / module
        folder.mkdir(parents=True)
        for case in CASES[module]:
            data = b'unit fixture only'
            meta = dict(flow=flow, module=module, case=case, revision=REVISION,
                        sha256=hashlib.sha256(data).hexdigest(), environment='unit',
                        command='fixture', actor='alice', trace='t', expected='deny',
                        observed='deny', reviewer='bob', verdict='pass')
            (folder / f'{case}.log').write_bytes(data)
            (folder / f'{case}.json').write_text(json.dumps(meta), encoding='utf-8')


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        archive(self.root, 'A')
        self.record = self.root / 'A/05/independent-qa.json'
        self.log = self.record.with_suffix('.log')
        self.meta = json.loads(self.record.read_bytes())

    def test_required_fields_identity_and_review(self):
        for field in self.meta:
            for value in (None, False, 123, [], {}, ' \t\n'):
                with self.subTest(field=field, value=value):
                    meta = self.meta.copy()
                    if value is None:
                        del meta[field]
                    else:
                        meta[field] = value
                    self.record.write_bytes(json.dumps(meta).encode())
                    with self.assertRaisesRegex(ValueError, field):
                        check(self.root, 'A', REVISION)
        for field, value in [('flow', 'G'), ('module', '06'), ('case', 'revoked'),
                             ('revision', 'b' * 40), ('verdict', 'pending'),
                             ('reviewer', 'alice'), ('reviewer', ' alice\t'),
                             ('reviewer', 'al ice')]:
            with self.subTest(field=field, value=value):
                self.record.write_bytes(json.dumps({**self.meta, field: value}).encode())
                with self.assertRaisesRegex(ValueError, field):
                    check(self.root, 'A', REVISION)

    def test_identity_rejects_nonprinting_and_invisible_characters(self):
        for field in ('actor', 'reviewer'):
            for code in (0, 9, 0x7F, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF,
                         0x034F, 0xFE0F, 0xE0100, 0xD800, 0xDFFF):
                with self.subTest(field=field, code=hex(code)):
                    meta = {**self.meta, field: 'sensitive-identity-value' + chr(code) + 'name'}
                    self.record.write_text(json.dumps(meta))
                    with self.assertRaisesRegex(ValueError, field) as raised:
                        check(self.root, 'A', REVISION)
                    self.assertNotIn('sensitive-identity-value', str(raised.exception))

    def test_identity_requires_a_base_character_for_combining_marks(self):
        for field in ('actor', 'reviewer'):
            with self.subTest(field=field):
                meta = {**self.meta, field: ' \N{COMBINING ACUTE ACCENT} '}
                self.record.write_text(json.dumps(meta))
                with self.assertRaisesRegex(ValueError, field):
                    check(self.root, 'A', REVISION)

    def test_identity_normalization_for_independent_review(self):
        decomposed = 'Rene\N{COMBINING ACUTE ACCENT}'
        for actor, reviewer in [('alice', 'ＡＬ ＩＣＥ'), ('Straße', 'STRASSE'),
                                ('René', decomposed)]:
            with self.subTest(actor=actor):
                self.record.write_text(json.dumps(dict(self.meta, actor=actor, reviewer=reviewer)))
                with self.assertRaisesRegex(ValueError, 'reviewer must differ'):
                    check(self.root, 'A', REVISION)
        self.record.write_text(json.dumps(dict(self.meta, actor=decomposed, reviewer='复核员甲')))
        self.assertEqual(check(self.root, 'A', REVISION), 15)

    def test_read_errors_identify_file_and_reason_without_content(self):
        fdopen = os.fdopen
        for target in (self.record, self.log):
            def failing_open(fd, *args, **kwargs):
                stream = fdopen(fd, *args, **kwargs)
                if os.path.samestat(os.fstat(fd), target.stat()):
                    def fail(size):
                        raise OSError(errno.EIO, os.strerror(errno.EIO))
                    stream.read = fail
                return stream

            with self.subTest(target=target), patch('os.fdopen', failing_open):
                with self.assertRaises((ValueError, OSError)) as raised:
                    check(self.root, 'A', REVISION)
                self.assertIn(str(target), str(raised.exception))
                self.assertIn(os.strerror(errno.EIO), str(raised.exception))
                self.assertNotIn('fixture', str(raised.exception))

    def test_invalid_json_and_metadata_limit(self):
        valid = self.record.read_bytes()
        for bad in (b'{"actor":"other",' + valid[1:],
                    b'{"extra":{"k":1,"k":2},' + valid[1:],
                    b'{"extra":NaN,' + valid[1:], b'[]', b'null', b'3', b'"text"',
                    b'{', b'\xff', b'[' * 2000 + b']' * 2000,
                    valid + b' ' * 65536):
            with self.subTest(prefix=bad[:20]):
                self.record.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, 'A/05/independent-qa.json'):
                    check(self.root, 'A', REVISION)

    def test_log_must_have_content_even_with_matching_digest(self):
        def replace(data):
            self.log.write_bytes(data)
            self.meta['sha256'] = hashlib.sha256(data).hexdigest()
            self.record.write_bytes(json.dumps(self.meta).encode())

        for data in (b'', b' \r\n\t' * 40000):
            replace(data)
            with self.assertRaisesRegex(ValueError, 'independent-qa.log'):
                check(self.root, 'A', REVISION)
        replace(b' ' * 131072 + b'content')
        self.assertEqual(check(self.root, 'A', REVISION), 15)
        self.log.write_bytes(b' ' * 131072 + b'changed')
        with self.assertRaisesRegex(ValueError, 'sha256'):
            check(self.root, 'A', REVISION)

    def test_unicode_whitespace_cannot_be_pending_or_complete(self):
        config = self.root / 'site.json'
        config.write_text(json.dumps(dict(root=str(self.root.resolve()), revision=REVISION,
                                          actor='alice', environment='unit')))
        pending = self.record.with_suffix('.pending.json')
        self.log.write_bytes('　'.encode())
        self.meta['sha256'] = hashlib.sha256(self.log.read_bytes()).hexdigest()
        pending.write_text(json.dumps(dict(self.meta, reviewer='', verdict='pending')))
        self.record.unlink()
        for stage in ('draft', 'reviewed'):
            if stage == 'reviewed':
                self.record.write_text(json.dumps(self.meta))
            with self.subTest(stage=stage):
                result = subprocess.run([sys.executable, '-IB',
                                         Path(__file__).with_name('blueprint_collect.py'),
                                         'status', config.resolve(), 'A'],
                                        capture_output=True, text=True, timeout=10)
                row = json.loads(result.stdout)['items'][0]
                self.assertEqual(row['state'], 'invalid')
                self.assertIn('independent-qa.log: empty log', row['error'])
                self.assertNotEqual(result.returncode, 0)
                with self.assertRaisesRegex(ValueError, 'independent-qa.log: empty log'):
                    check(self.root, 'A', REVISION)

    def test_unicode_whitespace_across_chunks_and_legacy_bytes(self):
        def replace(data):
            self.log.write_bytes(data)
            self.meta['sha256'] = hashlib.sha256(data).hexdigest()
            self.record.write_text(json.dumps(self.meta))

        mixed = '\xa0\x85\u1680\u2003\u2028\u2029\u202f\u205f\t\r\n'
        wide = '\u3000'.encode()
        for data in (mixed.encode(), b' ' * 65535 + wide,
                     b' ' * 65534 + wide, wide * 50000):
            with self.subTest(length=len(data)):
                replace(data)
                with self.assertRaisesRegex(ValueError, 'empty log'):
                    check(self.root, 'A', REVISION)
        for suffix in ('实测'.encode(), b'\xff', b'\xe3\x80'):
            with self.subTest(suffix=suffix):
                data = b' ' * 65535 + suffix
                replace(data)
                self.assertEqual(check(self.root, 'A', REVISION), 15)
                self.log.write_bytes(data + b' ')
                with self.assertRaisesRegex(ValueError, 'sha256 mismatch'):
                    check(self.root, 'A', REVISION)

    def test_rejects_symlinks_and_special_files(self):
        with TemporaryDirectory() as outside:
            target = Path(outside) / 'moved'
            for path in (self.root / 'A', self.record.parent, self.record, self.log):
                with self.subTest(path=path):
                    path.rename(target)
                    path.symlink_to(target)
                    try:
                        with self.assertRaisesRegex(ValueError, path.name):
                            check(self.root, 'A', REVISION)
                    finally:
                        path.unlink()
                        target.rename(path)
            alias = Path(outside) / 'alias'
            alias.symlink_to(self.root)
            with self.assertRaisesRegex(ValueError, 'alias'):
                check(alias, 'A', REVISION)
        for path in (self.record, self.log):
            data = path.read_bytes()
            path.unlink()
            path.mkdir()
            with self.assertRaisesRegex(ValueError, path.name):
                check(self.root, 'A', REVISION)
            path.rmdir()
            os.mkfifo(path)
            with self.assertRaisesRegex(ValueError, path.name):
                check(self.root, 'A', REVISION)
            path.unlink()
            path.write_bytes(data)

    def test_isolated_cli(self):
        script = Path(__file__).with_name('blueprint_evidence.py')

        def run(*args):
            return subprocess.run([sys.executable, '-I', script, *args],
                                  capture_output=True, text=True, timeout=10)

        for flow, count in {**COUNTS, 'ALL': 153}.items():
            if flow not in ('A', 'ALL'):
                archive(self.root, flow)
            result = run(self.root, flow, REVISION)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, f'inventory checked {count}\n')
        for args in [(), ('', 'A', REVISION), (self.root, '../A', REVISION),
                     (self.root, 'ALL', 'bad'), (self.root, 'A', REVISION, 'extra')]:
            self.assertNotEqual(run(*args).returncode, 0)
        self.log.write_bytes(b'private-log-value')
        for path in (self.log, self.record):
            if path == self.record:
                path.write_bytes(b'{"private-meta-value":')
            result = run(self.root, 'ALL', REVISION)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('A/05/' + path.name, result.stderr)
            self.assertNotIn('private-', result.stdout + result.stderr)
            self.assertNotIn('Traceback', result.stderr)
        self.record.unlink()
        result = run(self.root, 'A', REVISION)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('A/05/independent-qa.json', result.stderr)

    def test_rejects_hard_links_and_symlink_in_root_ancestry(self):
        for path in (self.record, self.log):
            alias = self.root / 'alias'
            os.link(path, alias)
            with self.assertRaisesRegex(ValueError, path.name):
                check(self.root, 'A', REVISION)
            alias.unlink()
        with TemporaryDirectory() as outside:
            link = Path(outside) / 'link'
            link.symlink_to(self.root.parent)
            with self.assertRaisesRegex(ValueError, 'link'):
                check(link / self.root.name, 'A', REVISION)

    def test_invalid_root(self):
        for root in (None, self.root / 'A' / '..', self.log):
            with self.subTest(root=root), self.assertRaises(ValueError):
                check(root, 'A', REVISION)

    def test_invalid_selectors(self):
        for flow in ('', '../A', 'a', '/A', 'A/B', 'I', None, []):
            with self.subTest(flow=flow), self.assertRaisesRegex(ValueError, 'flow'):
                check(self.root, flow, REVISION)
        for rev in ('a' * 39, 'A' * 40, 'g' * 40, 'a' * 41, REVISION + '\n', None):
            with self.subTest(rev=rev), self.assertRaisesRegex(ValueError, 'revision'):
                check(self.root, 'A', rev)

    def test_all_and_individual_routes(self):
        for flow, count in COUNTS.items():
            if flow != 'A':
                archive(self.root, flow)
            self.assertEqual(check(self.root, flow, REVISION), count)
        self.assertEqual(check(self.root, 'ALL', REVISION), 153)
        (self.root / 'H/16/recomputed.log').unlink()
        with self.assertRaisesRegex(FileNotFoundError, 'H/16/recomputed.log'):
            check(self.root, 'ALL', REVISION)
        self.assertEqual(check(self.root, 'A', REVISION), 15)


if __name__ == '__main__':
    unittest.main()
