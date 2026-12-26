"""Synthetic records for isolated CLI tests only. Never use as business evidence."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).with_name('blueprint_effects.py')


def cli(data, code=0, *options):
    run = subprocess.run([sys.executable, '-I', str(SCRIPT), *options, '-'],
                         input=data if isinstance(data, str) else json.dumps(data),
                         capture_output=True, text=True)
    if run.returncode != code:
        raise AssertionError((run.returncode, run.stderr, run.stdout[:400]))
    return json.loads(run.stdout), run.stderr


def arm(**fields):
    return dict(minutes=dict(work=20, failure=0, rework=0, verification=10), **fields)


def study(rows, n=1, **settings):
    freeze = dict(corpus='blind-v1', tools='t1', model='m1', window='w1',
                  randomization='allocation-log', **settings)
    projects = []
    for i in range(n):
        pairs = json.loads(json.dumps(rows))
        for j, pair in enumerate(pairs):
            pair.update(id=str(j), first='base' if (i+j) % 2 else 'new')
            for side in ('base', 'new'):
                pair[side]['trace'] = f'{i}-{j}-{side}'
        projects.append(dict(project=f'p{i}', complexity='L', pairs=pairs,
                             roster=[r['id'] for r in pairs]))
    return dict(freeze=freeze, projects=projects)


def duplicates(n=1):
    return study([dict(kind=k, base=arm(hit=b), new=arm(hit=t)) for k, b, t in [
        ('synonym', True, True), ('duplicate', False, True),
        ('hard_negative', True, False), ('negative', False, False)]], n, blind=True)


class Effects(unittest.TestCase):
    def test_blind_duplicate_pairs_and_cluster_statistics(self):
        data = {'M1': duplicates(5)}
        data['M1']['projects'][0]['pairs'][1]['new']['hit'] = False
        report, summary = cli(data)
        metric = report['M1']
        self.assertEqual(metric['status'], '未证实')
        self.assertFalse(metric['issues'])
        p = metric['projects'][0]
        self.assertEqual(p['pairs'], 4)
        self.assertEqual(p['base']['precision'], .5)
        self.assertEqual(p['base']['recall'], .5)
        self.assertAlmostEqual(p['new']['f1'], 2/3)
        self.assertAlmostEqual(p['difference']['f1'], 1/6)
        estimate = metric['estimate']['f1']
        self.assertAlmostEqual(estimate['difference'], 13/30)
        self.assertAlmostEqual(estimate['relative'], 13/15)
        self.assertAlmostEqual(estimate['ci95'][0], .3)
        self.assertEqual(estimate['ci95'][1], .5)
        self.assertIn('95%', summary)
        self.assertIn('86.67%', summary)
        self.assertAlmostEqual(estimate['relative_ci95'][0], .6)
        self.assertAlmostEqual(estimate['relative_ci95'][1], 1)
        self.assertEqual(cli(data)[0], report)
        small = cli({'M1': duplicates()}, 1)[0]['M1']
        self.assertIsNone(small['estimate'])
        self.assertEqual(small['projects'][0]['new']['f1'], 1)

    def test_missing_arms_freeze_blind_quality_and_duplicates_block_lift(self):
        for change in (lambda d, p: p['pairs'][0].pop('base'),
                       lambda d, p: d['freeze'].pop('model'),
                       lambda d, p: d['freeze'].update(blind=False),
                       lambda d, p: p['pairs'].pop(),
                       lambda d, p: p['pairs'].append(p['pairs'][0]),
                       lambda d, p: d['projects'].append(p),
                       lambda d, p: p['pairs'][1]['new'].update(trace='0-0-base'),
                       lambda d, p: p['pairs'][0]['new'].update(hit=1)):
            d = duplicates(5)
            change(d, d['projects'][0])
            item = cli({'M1': d}, 1)[0]['M1']
            self.assertTrue(item['issues'])
            self.assertIsNone(item['estimate'])
        d = duplicates(5)
        d['projects'][0]['pairs'][0]['base']['hit'] = False
        item = cli({'M1': d}, 1)[0]['M1']
        self.assertEqual(item['projects'][0]['difference']['f1'], 1)
        self.assertIsNone(item['estimate'])

    def test_conflict_adjudication_high_impact_and_fixed_fpr(self):
        d = study([dict(labels={'a': truth, 'b': False}, ruling={'c': truth},
                        high=truth, base=arm(hit=b), new=arm(hit=t))
                   for truth, b, t in [(True, True, True), (True, False, True),
                                       (False, True, True), (False, False, False)]],
                  5, fpr=.5)
        item = cli({'M2': d})[0]['M2']
        self.assertEqual(item['estimate']['recall']['relative'], 1)
        base = item['projects'][0]['base']
        self.assertEqual(base['missed_high'], ['1'])
        self.assertEqual(base['false_positives'], ['2'])
        self.assertEqual(base['fpr'], .5)
        pair = d['projects'][0]['pairs'][2]
        pair['new']['hit'] = False
        self.assertIsNone(cli({'M2': d}, 1)[0]['M2']['estimate'])
        pair['new']['hit'] = True
        pair['ruling'] = {'b': False}
        self.assertIsNone(cli({'M2': d}, 1)[0]['M2']['estimate'])

    def test_throughput_includes_unsuccessful_work_and_enforces_quality(self):
        def work(key, ok, rework=0):
            if key == 'M3':
                a = arm(approved=ok, defect=False)
                a['minutes'].update(clarification=5, rereview=5)
            elif key == 'M4':
                a = arm(author='alice', reviewer='bob', passed=ok, complete=ok)
                a['minutes'].update(revision=5, fact_check=5)
            else:
                a = arm(deployed=ok, stable=ok, rollback=not ok,
                        incident=None if ok else 10, recovered=None if ok else 25)
            a['minutes'].update(failure=0 if ok else 10, rework=rework)
            return a

        data = {}
        for key, fixed in [('M3', dict(project_type='safety')),
                           ('M4', dict(template='t', difficulty='d', checklist='v1')),
                           ('M5', dict(environments=2, change_size='small'))]:
            data[key] = study([dict(base=work(key, ok, rw), new=work(key, ok))
                               for ok, rw in [(True, 0), (True, 10), (False, 0)]], 5, **fixed)
        report = cli(data)[0]
        m3 = report['M3']['projects'][0]
        self.assertEqual(m3['base']['qualified'], 1)
        self.assertEqual(m3['base']['hours'], 140/60)
        self.assertAlmostEqual(m3['new']['throughput'], 120/130)
        self.assertAlmostEqual(report['M4']['projects'][0]['base']['throughput'], 120/140)
        release = report['M5']['projects'][0]['base']
        self.assertEqual(release['failure_rate'], 1/3)
        self.assertEqual(release['rollback_rate'], 1/3)
        self.assertEqual(release['recovery_minutes'], [15])
        self.assertAlmostEqual(release['throughput'], 120/110)
        successes = json.loads(json.dumps(data))
        for d in successes.values():
            p = d['projects'][0]
            p['pairs'].pop()
        blocked = cli(successes, 1)[0]
        for key in successes:
            self.assertIsNone(blocked[key]['estimate'])
            self.assertIn('失败样本', str(blocked[key]['issues']))
        # A different frozen roster contains only successful releases and reviews.
        for d in successes.values():
            d['projects'][0]['roster'].pop()
        accepted = cli(successes)[0]
        for key in successes:
            self.assertIsNotNone(accepted[key]['estimate'])
            self.assertEqual(accepted[key]['projects'][0]['new']['failures'], 0)
        data['M3']['projects'][0]['pairs'][0]['new']['defect'] = True
        data['M4']['projects'][0]['pairs'][0]['new']['reviewer'] = 'alice'
        data['M5']['projects'][0]['pairs'][2]['new']['minutes']['failure'] = 0
        report = cli(data, 1)[0]
        for key in data:
            self.assertTrue(report[key]['issues'])
            self.assertIsNone(report[key]['estimate'])

    def test_complete_successes_do_not_imply_missing_failures(self):
        ok = arm(approved=1, ready=2, probe=4, queue=1, manual=0,
                 passed=True, cleaned=None, residual=[])
        infra = study([dict(start='cold', base=ok, new=ok)], 5, spec='vm', limit_minutes=5)

        def batch(prefix):
            return arm(approval=prefix, operation=prefix,
                       events=[dict(device='d', receipt=prefix, before='1', after='2', outcome='success')])
        ota = study([dict(targets=['d'], desired='2', base=batch('b'), new=batch('n'))], 5)
        reuse = study([dict(verified=['dep'], verifier='qa', base=arm(A=['dep']),
                            new=arm(A=['dep']))], 5)
        for project in reuse['projects']:
            for side in ('base', 'new'):
                asset = dict(asset='lib', version='v1', space=project['project'])
                project['pairs'][0][side].update(D=[dict(asset, source='other')],
                    H=[dict(asset, window='w1', receipt=side, effective=True)])
        data = {'M6': infra, 'M7': ota, 'M8': reuse}
        output, summary = cli(data)
        for key in data:
            self.assertFalse(output[key]['issues'])
            self.assertIsNotNone(output[key]['estimate'])
        self.assertEqual(output['M6']['projects'][0]['base']['cleanup_minutes'], [])
        self.assertNotIn('hot_p50', output['M6']['estimate'])
        self.assertEqual(output['M7']['estimate']['first_success']['base'], 1)
        self.assertIsNone(output['M7']['projects'][0]['base']['rollback_success'])
        for field in ('rollback_success', 'recovery_p50'):
            self.assertNotIn(field, output['M7']['estimate'])
            self.assertIn(field, output['M7']['unavailable'])
        self.assertIn('未估计', summary)
        self.assertEqual(output['M8']['estimate']['reuse_rate']['base'], 1)
        infra['projects'][0]['pairs'][0]['base'].update(passed=False, cleaned=None)
        ota['projects'][0]['pairs'][0]['base']['events'][0]['outcome'] = 'failed'
        reuse['projects'][0]['pairs'][0]['new']['H'][0].pop('effective')
        output = cli(data, 1)[0]
        for key in data:
            self.assertIsNone(output[key]['estimate'])

    def test_minimum_project_count_is_an_analysis_option(self):
        data = {'M1': duplicates(3)}
        small = cli(data, 1, '--min-projects', '4')[0]['M1']
        self.assertIsNone(small['estimate'])
        self.assertEqual(len(small['projects']), 3)
        item = cli(data, 0, '--min-projects', '3')[0]['M1']
        self.assertEqual(item['min_projects'], 3)
        self.assertIsNotNone(item['estimate'])
        self.assertEqual(item['status'], '未证实')

    def test_decimal_wait_boundary_and_true_overrun(self):
        ok = arm(approved=0, ready=.3, probe=.3, queue=.1, manual=.2,
                 passed=True, cleaned=None, residual=[])
        fail = dict(ok, ready=None, passed=False, cleaned=.4,
                    minutes=dict(ok['minutes'], failure=5))
        d = study([dict(start='cold', base=ok, new=ok), dict(start='hot', base=ok, new=ok),
                   dict(start='cold', base=fail, new=fail)], 5, spec='vm', limit_minutes=.3)
        r = d['projects'][0]['pairs'][0]['new']
        r.update(approved=.1, ready=.3, probe=.4)
        p = cli({'M6': d})[0]['M6']['projects'][0]
        self.assertEqual(p['new']['exceeded'], [])
        self.assertEqual(p['new']['cold_minutes'], [.3])
        self.assertEqual(p['new']['cleanup_minutes'], [.1])
        r['manual'] = .200000001
        item = cli({'M6': d}, 1)[0]['M6']
        self.assertIsNone(item['estimate'])
        self.assertIn('等待超过总时长', str(item['issues']))

    def test_readiness_counts_late_failures_without_skewing_percentiles(self):
        ok = arm(approved=10, ready=12, probe=16, queue=1, manual=2,
                 passed=True, cleaned=None, residual=[])
        failed = dict(ok, ready=None, passed=False, probe=15, cleaned=25,
                      minutes=dict(ok['minutes'], failure=5))
        data = study([dict(start='cold', base=ok, new=ok),
                      dict(start='cold', base=failed, new=dict(failed, probe=18))],
                     5, spec='vm', limit_minutes=5)
        p = cli({'M6': data})[0]['M6']['projects'][0]
        self.assertEqual(p['base']['exceeded'], ['0'])
        self.assertEqual(p['new']['exceeded'], ['0', '1'])
        self.assertEqual(p['new']['cleanup_minutes'], [7])
        for side in ('base', 'new'):
            self.assertEqual(p[side]['all_minutes'], [6])
            self.assertEqual((p[side]['all_p50'], p[side]['all_p95']), (6, 6))

    def test_readiness_separates_start_modes_and_failure_cleanup(self):
        def attempt(t):
            r = arm(approved=10, queue=1, manual=2, ready=12 if t else None,
                    probe=10+t if t else 15, passed=bool(t),
                    cleaned=None if t else 19, residual=[])
            if not t:
                r['minutes']['failure'] = 5
            return r
        data = study([dict(start=s, base=attempt(t), new=attempt(t)) for s, t in
                      [('cold', 5), ('hot', 4), ('cold', 9), ('cold', 0)]],
                     5, spec='vm-v1', limit_minutes=10)
        item = cli({'M6': data})[0]['M6']
        b = item['projects'][0]['base']
        self.assertEqual((b['cold_p50'], b['cold_p95'], b['hot_p95']), (7, 8.8, 4))
        self.assertEqual(b['cleanup_minutes'], [4])
        self.assertEqual(b['queue_minutes'], [1]*4)
        self.assertEqual(b['manual_minutes'], [2]*4)
        data['projects'][0]['pairs'][-1]['new']['residual'] = ['disk']
        item = cli({'M6': data}, 1)[0]['M6']
        self.assertEqual(item['projects'][0]['new']['residual'], ['disk'])
        self.assertIsNone(item['estimate'])
        data['freeze'].pop('limit_minutes')
        self.assertIn('上限', str(cli({'M6': data}, 1)[0]['M6']['issues']))

    def test_ota_uses_target_roster_receipts_versions_and_retests(self):
        def batch(prefix):
            events = []
            for i, result in enumerate(('success', 'offline', 'failed', 'rollback', 'rollback')):
                row = dict(device=str(i), receipt=prefix+str(i), before='1', outcome=result,
                           after=['2', None, '1', '1', 'broken'][i])
                if i >= 2:
                    row.update(fault=12, retest=20, passed=(i == 3))
                events.append(row)
            a = arm(operation='op'+prefix, approval='approval'+prefix, events=events)
            a['minutes']['failure'] = 10
            return a
        d = study([dict(targets=list('01234'), desired='2', base=batch('b'), new=batch('n'))], 5)
        b = cli({'M7': d})[0]['M7']['projects'][0]['base']
        self.assertEqual(b['coverage'], .8)
        self.assertEqual(b['first_success'], .2)
        self.assertEqual(b['rollback_success'], .5)
        self.assertEqual(b['recovery_minutes'], [8])
        self.assertEqual(b['counts'], dict(success=1, offline=1, failed=1, rollback=2))
        a = d['projects'][0]['pairs'][0]['new']
        for change in (dict(device='1'), dict(after='1'), dict(receipt='n1')):
            previous = a['events'][0]
            a['events'][0] = dict(previous, **change)
            self.assertIsNone(cli({'M7': d}, 1)[0]['M7']['estimate'])
            a['events'][0] = previous
        a['events'].pop()
        self.assertIsNone(cli({'M7': d}, 1)[0]['M7']['estimate'])

    @staticmethod
    def reuse_study():
        def usage(prefix):
            r = arm(A=['dep'], D=[dict(asset='a', version=v, space='s', source='other')
                                  for v in '123'],
                    H=[dict(asset='a', version=v, space='s', window='w1', receipt=prefix+v,
                            effective=v != '3') for v in '123'])
            r['minutes']['failure'] = 10
            return r
        d = study([dict(verified=['dep'], verifier='qa', base=usage('b'), new=usage('n'))], 5)
        for project in d['projects']:
            for side in ('base', 'new'):
                r = project['pairs'][0][side]
                for row in r['D'] + r['H']:
                    row['space'] = project['project'] + '-space'
        return d

    def test_reuse_binds_source_across_spaces_and_projects(self):
        d = self.reuse_study()
        for project in d['projects']:
            pair = project['pairs'][0]
            # Version 2 comes from p0, even where a different space consumes it.
            for side in ('base', 'new'):
                pair[side]['D'][1]['source'] = 'p0'
            for row in (pair['new']['D'][1], pair['new']['H'][1]):
                row['space'] += '-new'
        control = cli({'M8': d})[0]['M8']
        self.assertEqual(control['estimate']['reuse_rate']['difference'], 0)
        self.assertEqual(control['projects'][0]['new']['reuse_rate'], 1/3)
        self.assertEqual(control['projects'][1]['new']['reuse_rate'], 2/3)

        for project, sides in [(0, ('new',)), (1, ('base', 'new'))]:
            with self.subTest(project=project):
                changed = json.loads(json.dumps(d))
                for side in sides:
                    changed['projects'][project]['pairs'][0][side]['D'][1]['source'] = 'other'
                item = cli({'M8': changed}, 1)[0]['M8']
                self.assertIn('来源冲突', str(item['issues']))
                self.assertIsNone(item['estimate'])

    def test_reuse_rejects_inconsistent_source_even_on_unused_lock(self):
        d = self.reuse_study()
        locks = d['projects'][-1]['pairs'][0]['new']['D']
        locks.append(dict(locks[0], space='unused', source='elsewhere'))
        item = cli({'M8': d}, 1)[0]['M8']
        self.assertIn('来源冲突', str(item['issues']))
        self.assertIsNone(item['estimate'])

    def test_reuse_keeps_consumption_with_its_project_across_arms(self):
        d = self.reuse_study()
        for project in d['projects']:
            for side in ('base', 'new'):
                r = project['pairs'][0][side]
                r['D'][1]['asset'] = r['H'][1]['asset'] = project['project'] + '/a'
                r['D'][1]['source'] = project['project']
        control = cli({'M8': d})[0]['M8']
        for project in control['projects']:
            self.assertEqual(project['base']['reuse_rate'], 1/3)
            self.assertEqual(project['new']['reuse_rate'], 1/3)
        self.assertEqual(control['estimate']['reuse_rate']['difference'], 0)

        arms = [project['pairs'][0]['new'] for project in d['projects']]
        originals = [(r['D'][1], r['H'][1]) for r in arms]
        arms[1]['D'][1], arms[1]['H'][1] = originals[0]
        duplicate = cli({'M8': d}, 1)[0]['M8']
        self.assertTrue(duplicate['issues'])
        self.assertIsNone(duplicate['estimate'])

        # Move the entire lock and receipt together, preserving every key once per arm.
        for i, arm_data in enumerate(arms):
            arm_data['D'][1], arm_data['H'][1] = originals[i-1]
        rotated = cli({'M8': d}, 1)[0]['M8']
        self.assertIn('消费项目冲突', str(rotated['issues']))
        self.assertIsNone(rotated['estimate'])

    def test_reuse_rejects_conflicting_sources_for_the_same_consumption(self):
        d = self.reuse_study()
        self.assertEqual(cli({'M8': d})[0]['M8']['estimate']['reuse_rate']['difference'], 0)
        for project in d['projects']:
            project['pairs'][0]['base']['D'][1]['source'] = project['project']
        item = cli({'M8': d}, 1)[0]['M8']
        self.assertIn('来源冲突', str(item['issues']))
        self.assertIsNone(item['estimate'])

    def test_impact_and_reuse_join_versions_spaces_and_consumption(self):
        def usage(side):
            locks = [dict(asset='a', version=v, space='team', source='other') for v in '1234']
            records = [dict(asset='a', version=v, space='team', window='w1', receipt=side+v,
                            effective=v == '1' or (v == '2' and side == 'n')) for v in '123']
            r = arm(A=['dep1'] if side == 'b' else ['dep1', 'dep2'], D=locks, H=records)
            r['minutes'].update(failure=10, work=80 if side == 'b' else 20)
            return r
        d = study([dict(verified=['dep1', 'dep2'], verifier='qa',
                        base=usage('b'), new=usage('n'))], 5)
        for project in d['projects']:
            for side in ('base', 'new'):
                a = project['pairs'][0][side]
                for row in a['D'] + a['H']:
                    row['space'] = project['project'] + '-space'
        item = cli({'M8': d})[0]['M8']
        p = item['projects'][0]
        self.assertEqual(p['new']['consumed'], 3)
        self.assertEqual(p['new']['reuse_rate'], 2/3)
        self.assertEqual(p['difference']['impact_recall'], .5)
        self.assertAlmostEqual(p['saved_hours'], 1)
        self.assertAlmostEqual(item['estimate']['saved_hours']['difference'], 1)
        a = d['projects'][0]['pairs'][0]['new']
        for row in a['D'] + a['H']:
            row['asset'] = 'local'
        for lock in a['D']:
            lock['source'] = 'p0'
        local = cli({'M8': d}, 1)[0]['M8']
        self.assertEqual(local['projects'][0]['new']['reuse_rate'], 0)
        self.assertIsNone(local['projects'][0]['saved_hours'])
        self.assertIsNone(local['estimate'])
        for row in a['D'] + a['H']:
            row['asset'] = 'a'
        for lock in a['D']:
            lock['source'] = 'other'
        a['H'][0]['receipt'] = 'b1'
        self.assertIsNone(cli({'M8': d}, 1)[0]['M8']['estimate'])
        a['H'][0]['receipt'] = 'n1'
        a['H'].append(dict(a['H'][0], receipt='replay'))
        item = cli({'M8': d}, 1)[0]['M8']
        self.assertEqual(item['projects'][0]['new']['consumed'], 3)
        self.assertIsNone(item['estimate'])
        a['H'].pop()
        a['H'][0]['version'] = 'unknown'
        self.assertIsNone(cli({'M8': d}, 1)[0]['M8']['estimate'])
        a['H'] = []
        self.assertIsNone(cli({'M8': d}, 1)[0]['M8']['estimate'])

    def test_frozen_context_is_auditable_and_cannot_be_overridden(self):
        d = duplicates(5)
        item = cli({'M1': d})[0]['M1']
        self.assertEqual(item['freeze'], d['freeze'])
        self.assertEqual(item['projects'][0]['base']['minutes']['verification'], 40)
        for obj, field in [(d, 'lift'), (d['projects'][0], 'model'),
                           (d['projects'][0]['pairs'][0], 'window'),
                           (d['projects'][0]['pairs'][0]['base'], 'f1')]:
            with self.subTest(field=field):
                obj[field] = 'override'
                self.assertIsNone(cli({'M1': d}, 1)[0]['M1']['estimate'])
                obj.pop(field)
        for pair in d['projects'][0]['pairs']:
            pair['new']['hit'] = False
        self.assertIsNone(cli({'M1': d}, 1)[0]['M1']['estimate'])

    def test_literal_rework_is_validated_before_float_conversion(self):
        good = arm(approved=True, defect=False)
        good['minutes'].update(clarification=5, rereview=5)
        reworked = dict(good, minutes=dict(good['minutes'], rework=10))
        fail = dict(good, approved=False, minutes=dict(good['minutes'], failure=5))
        d = study([dict(base=r, new=good if r is reworked else r)
                   for r in (good, reworked, fail)], 5, project_type='safety')
        raw = json.dumps({'M3': d})
        self.assertEqual(raw.count('"rework": 10'), 5)
        for literal in ['1e-400', '-1e-400', '9.999999999999999999e-10']:
            with self.subTest(literal=literal):
                item = cli(raw.replace('"rework": 10', '"rework": '+literal), 1)[0]['M3']
                self.assertIsNone(item['estimate'])
                self.assertIn('耗时', str(item['issues']))
        ok = cli(raw.replace('"rework": 10', '"rework": 1e-9'))[0]['M3']
        self.assertEqual(ok['projects'][0]['base']['qualified'], 1)

    def test_invalid_times_do_not_turn_into_infinite_throughput(self):
        r = arm(approved=False, defect=False)
        r['minutes'] = dict(work=0, failure=1e-315, rework=0, verification=0,
                            clarification=0, rereview=0)
        good = dict(r, approved=True)
        d = study([dict(base=r, new=r), dict(base=good, new=good)], 5, project_type='safety')
        self.assertIsNone(cli({'M3': d}, 1)[0]['M3']['estimate'])

    def test_no_measurements_or_precomputed_claim(self):
        for data, code in [({}, 1), ({'M1': {'lift': 0.7}}, 1),
                           ('{"M1": {}, "M1": {}}', 2), ('[NaN]', 2)]:
            with self.subTest(data=data):
                report, summary = cli(data, code)
                self.assertEqual(set(report), {'M%d' % i for i in range(1, 9)})
                for key, metric in report.items():
                    self.assertIn(key, summary)
                    self.assertIn('未证实', summary)
                    self.assertEqual(metric['status'], '未证实')
                    self.assertTrue(metric['issues'])
                    self.assertIsNone(metric['estimate'])


if __name__ == '__main__':
    unittest.main()
