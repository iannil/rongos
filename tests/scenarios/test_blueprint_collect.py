"""Disposable fixtures only. No business operations or approvals."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from blueprint_evidence import check
from test_blueprint_evidence import REVISION, acceptance_pairs, archive


SCRIPT = Path(__file__).with_name('blueprint_collect.py')


def write_json(path, obj):
    path.write_text(json.dumps(obj), encoding='utf-8')


class Collection(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / 'archive'
        self.root.mkdir()
        self.config = self.base / 'site.json'
        self.site = dict(root=str(self.root), revision=REVISION, actor='unit-actor',
                         environment='unit-only server/client/bundle/image')
        write_json(self.config, self.site)
        self.fields = self.base / 'fields.json'
        self.case = ('A', '05', 'independent-qa')
        self.info = dict(flow='A', module='05', case='independent-qa', revision=REVISION,
                         trace='fixture-1', expected='测试', observed='unit result',
                         command=f'touch {self.base / "never-execute"}')
        write_json(self.fields, self.info)
        self.source = self.base / 'input/A/05/independent-qa.log'
        self.source.parent.mkdir(parents=True)
        self.data = b'unit-only\r\n' * 7000 + '原始字节'.encode()
        self.source.write_bytes(self.data)
        self.log = self.root / 'A/05/independent-qa.log'
        self.pending = self.log.with_suffix('.pending.json')
        self.final = self.log.with_suffix('.json')

    def cli(self, *args, ok=False):
        result = subprocess.run([sys.executable, '-IB', SCRIPT, *args], capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn('private-test', result.stdout + result.stderr)
        self.assertFalse((self.base / 'never-execute').exists())
        return result

    def collect(self, ok=False):
        return self.cli('collect', self.config, *self.case, self.source, self.fields, ok=ok)

    def test_rejects_wrong_identity_untrusted_fields_and_review_injection(self):
        for path, original, changes in [
            (self.config, self.site, [dict(revision='short'), dict(actor=None),
                                      dict(environment=' '), dict(root='.'), dict(extra='x')]),
            (self.fields, self.info, [dict(flow='G'), dict(module='12'), dict(case='revoked'),
                                      dict(revision='b' * 40), dict(verdict='pass'),
                                      dict(reviewer='other'), dict(sha256='x'), dict(trace=[]),
                                      dict(expected='\t'), dict(observed='x' * 65536)]),
        ]:
            for change in changes:
                with self.subTest(path=path.name, key=next(iter(change))):
                    write_json(path, dict(original, **change))
                    try:
                        self.collect()
                        self.assertFalse(self.log.exists())
                    finally:
                        write_json(path, original)
        self.fields.write_bytes(b'{"trace":"x",' + self.fields.read_bytes()[1:])
        self.collect()
        write_json(self.fields, self.info)
        other = self.source.with_name('revoked.log')
        self.source.rename(other)
        self.cli('collect', self.config, *self.case, other, self.fields)
        for bad in [('ALL', '05', 'independent-qa'), ('A', '01', 'alice-1'),
                    ('A', '05', '../x'), ('A', '05', 'revoked')]:
            self.cli('collect', self.config, *bad, other, self.fields)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_identity_validation_precedes_collection_and_status(self):
        for code in (0, 9, 0x200B, 0xFE0F, 0xD800, 0xDFFF):
            root = self.root / str(code)
            root.mkdir()
            actor = 'sensitive-actor-value' + chr(code)
            write_json(self.config, dict(self.site, root=str(root), actor=actor))
            with self.subTest(code=hex(code), action='collect'):
                result = self.collect()
                self.assertIn('actor', result.stderr)
                self.assertNotIn('sensitive-actor-value', result.stderr)
                self.assertEqual(list(root.iterdir()), [])
            with self.subTest(code=hex(code), action='status'):
                result = self.cli('status', self.config, 'A')
                self.assertIn('actor', result.stderr)
                self.assertNotIn('sensitive-actor-value', result.stderr)
                self.assertFalse(result.stdout)

    def test_no_argument_or_bad_text_disclosure(self):
        result = self.cli('collect', self.config, *self.case, self.source, self.fields,
                          '--reviewer', 'unit-marker-33')
        self.assertNotIn('unit-marker-33', result.stderr)
        for value in ('curl -u unit:unit-marker-33', 'session=unit-marker-33',
                      'url=https://example.invalid?api_key=unit-marker-33',
                      '--access-token unit-marker-33', 'secret_key=unit-marker-33'):
            write_json(self.fields, dict(self.info, command=value))
            result = self.collect()
            self.assertNotIn('unit-marker-33', result.stderr)
            self.assertFalse(self.pending.exists())

    def test_sensitive_and_non_text_inputs_leave_no_archive(self):
        for bad in (b'', b' \n\r', '　'.encode(), b'\xff', b'abc\x00def',
                    b'x' * 65530 + b' Authorization: Bearer private-test',
                    b'{"api_key":"private-test"}', b'--password private-test',
                    b'Cookie: private-test', b'-----BEGIN OPENSSH PRIVATE KEY-----',
                    b'https://user:private-test@example.invalid', b'X-Api-Key: private-test',
                    b'access_token=private-test', b'Bearer private-test'):
            with self.subTest(size=len(bad)):
                self.source.write_bytes(bad)
                self.collect()
                self.assertEqual(self.source.read_bytes(), bad)
                self.assertFalse(self.log.exists())
                self.assertFalse(self.pending.exists())
        self.source.write_bytes(self.data)
        for path, original, field in [(self.config, self.site, 'environment'),
                                      (self.fields, self.info, 'command')]:
            write_json(path, dict(original, **{field: 'TOKEN=private-test'}))
            self.collect()
            self.assertFalse(self.log.exists())
            write_json(path, original)
        write_json(self.fields, dict(self.info, observed='\\' * 31000))
        write_json(self.config, dict(self.site, environment='a' * 5000))
        self.collect()
        self.assertFalse(self.log.exists())

    def test_no_overwrite_or_fill_in_around_any_existing_item(self):
        self.log.parent.mkdir(parents=True)
        for existing in (self.pending, self.final, self.log):
            with self.subTest(existing=existing.name):
                existing.write_bytes(b'private-test')
                self.collect()
                self.assertEqual(existing.read_bytes(), b'private-test')
                self.assertEqual(list(self.log.parent.iterdir()), [existing])
                existing.unlink()
        self.collect(ok=True)
        before = self.pending.read_bytes()
        self.source.write_bytes(b'different')
        self.collect()
        self.assertEqual(self.pending.read_bytes(), before)
        self.assertEqual(self.log.read_bytes(), self.data)

    def test_rejects_links_at_input_and_archive_boundaries(self):
        self.log.parent.mkdir(parents=True)
        for path in (self.source, self.source.parent, self.config, self.fields, self.root,
                     self.root / 'A', self.log.parent):
            with self.subTest(path=path.name):
                moved = self.base / 'moved'
                path.rename(moved)
                path.symlink_to(moved)
                try:
                    self.collect()
                    self.assertFalse(self.log.exists())
                finally:
                    path.unlink()
                    moved.rename(path)
        for path in (self.source, self.config, self.fields):
            alias = self.base / 'hardlink'
            os.link(path, alias)
            self.collect()
            alias.unlink()
        self.final.symlink_to(self.base / 'missing')
        self.collect()
        self.assertFalse(self.log.exists())
        self.final.unlink()
        self.source.unlink()
        os.mkfifo(self.source)
        self.collect()
        self.assertFalse(self.pending.exists())

    def test_rejects_repository_and_traversal(self):
        (self.base / '.git').touch()
        self.collect()
        (self.base / '.git').unlink()
        write_json(self.config, dict(self.site, root=str(self.root / '..' / 'archive')))
        self.collect()
        self.assertEqual(list(self.root.iterdir()), [])

    def status(self, *args, ok=False):
        result = self.cli('status', self.config, *args, ok=ok)
        self.assertTrue(result.stdout, result.stderr)
        return json.loads(result.stdout)

    def test_status_all_empty_complete_and_per_route_missing_files(self):
        empty = self.status()
        self.assertCountEqual([row['path'] for row in empty['items']],
                              ['/'.join(parts) for parts in acceptance_pairs()])
        self.assertEqual(empty['summary']['A']['missing'], 15)
        self.assertTrue(all(row['state'] == 'missing' and len(row['missing']) == 2
                            for row in empty['items']))
        self.assertEqual(list(self.root.iterdir()), [])
        for flow in 'ABCDEFGH':
            archive(self.root, flow)
        full = self.status('ALL', ok=True)
        self.assertEqual(len(full['items']), 153)
        self.assertTrue(all(row['state'] == 'complete' for row in full['items']))
        (self.root / 'H/16/recomputed.log').unlink()
        (self.root / 'H/16/unavailable.json').unlink()
        self.log.unlink()
        result = self.status('H', '--missing')
        self.assertEqual(result['summary']['H']['complete'], 19)
        self.assertEqual([item['missing'] for item in result['items']],
                         [['H/16/unavailable.json'], ['H/16/recomputed.log']])
        self.assertEqual(len(self.status('ALL', '--missing')['items']), 3)
        self.assertEqual(self.status('G', '--missing', ok=True)['items'], [])

    def test_pending_integrity_and_independent_review_agree_with_checker(self):
        archive(self.root, 'A')
        self.log.unlink()
        self.final.unlink()
        self.collect(ok=True)
        draft = json.loads(self.pending.read_bytes())

        def blocked(state):
            result = self.status('A', '--missing')
            self.assertEqual(len(result['items']), 1)
            self.assertEqual(result['items'][0]['state'], state)
            with self.assertRaises((ValueError, FileNotFoundError)):
                check(self.root, 'A', REVISION)

        blocked('pending')
        self.log.write_bytes(b'unit-marker-33')
        blocked('invalid')
        self.log.write_bytes(self.data)
        for change in [dict(verdict='pass'), dict(actor='unit-actor' + chr(0x200B))]:
            with self.subTest(draft=change):
                write_json(self.pending, dict(draft, **change))
                blocked('invalid')
        write_json(self.pending, draft)
        # Simulate externally supplied review records only in this temporary fixture.
        reviewed = dict(draft, reviewer='unit-reviewer', verdict='pass')
        for change in [dict(reviewer='unit- actor'), dict(reviewer='ＵＮＩＴ- actor'),
                       dict(reviewer='reviewer\x00'), dict(reviewer='reviewer\ud800'),
                       dict(verdict='fail'), dict(trace='unit-marker-33'), dict(observed='changed')]:
            with self.subTest(review=change):
                write_json(self.final, dict(reviewed, **change))
                blocked('invalid')
        write_json(self.final, reviewed)
        self.assertEqual(check(self.root, 'A', REVISION), 15)
        self.assertEqual(self.status('A', ok=True)['summary']['A']['complete'], 15)
        self.assertEqual(json.loads(self.pending.read_bytes()), draft)
        self.pending.unlink()
        self.pending.symlink_to(self.final)
        blocked('invalid')

    def test_missing_review_does_not_hide_unsafe_orphan_log(self):
        self.log.parent.mkdir(parents=True)
        self.log.symlink_to(self.source)
        row = self.status('A')['items'][0]
        self.assertEqual(row['state'], 'invalid')
        self.assertEqual(row['missing'], ['A/05/independent-qa.json'])

    def test_status_continues_past_links_and_invalid_records_without_leaks(self):
        archive(self.root, 'A')
        self.final.write_bytes(b'{"unit-marker-33":')
        (self.root / 'A/06/three-reports.log').unlink()
        (self.root / 'A/07/join.log').unlink()
        (self.root / 'A/07/join.log').symlink_to(self.source)
        (self.root / 'A/12/reindexed.log').write_bytes(b'unit-marker-33')
        result = self.status('A', '--missing')
        self.assertEqual(result['summary']['A'], dict(complete=11, pending=0, invalid=3, missing=1))
        self.assertNotIn('unit-marker-33', str(result))

    def test_collect_records_only_pending_and_preserves_original_bytes(self):
        self.assertIn('pending', self.collect(ok=True).stdout)
        self.assertEqual(self.source.read_bytes(), self.data)
        self.assertEqual(self.log.read_bytes(), self.data)
        self.assertFalse(self.final.exists())
        meta = json.loads(self.pending.read_bytes())
        self.assertEqual(meta, dict(self.info, environment=self.site['environment'],
                                    actor=self.site['actor'], verdict='pending', reviewer='',
                                    sha256=hashlib.sha256(self.data).hexdigest()))
        for path in (self.pending, self.log):
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        with self.assertRaises((ValueError, FileNotFoundError)):
            check(self.root, 'A', REVISION)
