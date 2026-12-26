"""Offline paired measurements only. See blueprint_effects.md for the contract."""
import argparse
from decimal import Decimal
import json
import random
from statistics import mean
from pathlib import Path
import sys


NAMES = {'M1': '重复识别', 'M2': '冲突检测', 'M3': '评审吞吐', 'M4': '文档吞吐',
         'M5': '发布吞吐', 'M6': '基础设施', 'M7': 'OTA', 'M8': '影响与复用'}


# Additional fields on the frozen design, paired unit, and observation respectively.
FIELDS = {
    'M1': ('blind', 'kind', 'hit'),
    'M2': ('fpr', 'labels ruling high', 'hit'),
    'M3': ('project_type', '', 'approved defect'),
    'M4': ('template difficulty checklist', '', 'author reviewer passed complete'),
    'M5': ('environments change_size', '', 'deployed stable rollback incident recovered'),
    'M6': ('spec limit_minutes', 'start', 'approved ready probe passed queue manual cleaned residual'),
    'M7': ('', 'desired targets', 'approval operation events'),
    'M8': ('', 'verified verifier', 'A D H'),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check_fields(obj, allowed):
    require(isinstance(obj, dict) and obj.keys() <= set(allowed.split()), '对象类型错误或含未定义字段')


def unique_object(items):
    data = dict(items)
    require(len(data) == len(items), '重复 JSON 键')
    return data


def invalid_number(_):
    raise ValueError('非法数值')


def text(x):
    require(isinstance(x, str) and x and x == x.strip() and x.isprintable(), '缺标识或版本')
    return x


def flag(x):
    require(type(x) is bool, '须为布尔值')
    return x


def number(x):
    require(type(x) in (Decimal, int) and (x == 0 or Decimal('1e-9') <= x <= 10**15),
            '耗时或数量无效')
    return x


def rows(x):
    require(isinstance(x, list) and x, '缺样本')
    return x


def once(seen, value):
    require(value not in seen, '重复标识或观测')
    seen.add(value)


def ids(items):
    values = set()
    for item in rows(items):
        once(values, text(item))
    return values


def ratio(a, b):
    return a / b if b else None


def classification(pairs, side, issues, freeze):
    kinds = {text(p['kind']) for p in pairs}
    require({'synonym', 'hard_negative'} <= kinds <= {
        'synonym', 'duplicate', 'negative', 'hard_negative'}, '缺近义或非重复难例，或类别未知')
    positives = {p['id'] for p in pairs if p['kind'] in ('duplicate', 'synonym')}
    hits = {p['id'] for p in pairs if flag(p[side]['hit'])}
    if not hits:
        issues.append(side + ' 无预测正例，精确率分母为零')
    tp = len(positives & hits)
    return dict(tp=tp, fp=len(hits - positives), fn=len(positives - hits),
                precision=ratio(tp, len(hits)), recall=ratio(tp, len(positives)),
                f1=ratio(2 * tp, len(hits) + len(positives)))


def conflicts(pairs, side, issues, freeze):
    positive, high, hits = set(), set(), set()
    for p in pairs:
        labels, ruling = p['labels'], p['ruling']
        require(isinstance(labels, dict) and len(labels) == 2 and isinstance(ruling, dict)
                and len(ruling) == 1 and labels.keys().isdisjoint(ruling), '需双人标注及独立裁决')
        for actor, vote in {**labels, **ruling}.items():
            text(actor)
            flag(vote)
        if next(iter(ruling.values())):
            positive.add(p['id'])
        if flag(p['high']):
            high.add(p['id'])
        if flag(p[side]['hit']):
            hits.add(p['id'])
    fp = hits - positive
    fpr = ratio(len(fp), len(pairs) - len(positive))
    if fpr != float(number(freeze['fpr'])):
        issues.append(side + ' 实测误报率与冻结值不符')
    return dict(recall=ratio(len(positive & hits), len(positive)), fpr=fpr,
                missed_high=sorted((high & positive) - hits), false_positives=sorted(fp))


def failure_work(record):
    require(record['minutes']['failure'] > 0, '未计失败工时')


def throughput(records, qualified, failures):
    hours = float(sum(sum(r['minutes'].values()) for r in records)) / 60
    return dict(qualified=qualified, failures=failures, hours=hours, throughput=qualified / hours)


def reviews(pairs, side, issues, freeze):
    text(freeze['project_type'])
    records = [p[side] for p in pairs]
    qualified = failures = defects = 0
    for r in records:
        defects += flag(r['defect'])
        if not flag(r['approved']):
            failures += 1
            failure_work(r)
        elif not r['minutes']['rework']:
            qualified += 1
    return dict(throughput(records, qualified, failures), defect_rate=defects / len(records))


def documents(pairs, side, issues, freeze):
    for key in ('template', 'difficulty', 'checklist'):
        text(freeze[key])
    records = [p[side] for p in pairs]
    qualified = 0
    for r in records:
        require(text(r['author']) != text(r['reviewer']), '非独立评审')
        passed, complete = flag(r['passed']), flag(r['complete'])
        if passed and complete:
            qualified += 1
        else:
            failure_work(r)
    return throughput(records, qualified, len(records) - qualified)


def releases(pairs, side, issues, freeze):
    text(freeze['change_size'])
    require(type(freeze['environments']) is int and freeze['environments'] > 0, '环境数无效')
    records = [p[side] for p in pairs]
    failures = rollbacks = 0
    recovery = []
    for r in records:
        deployed, stable, rollback = flag(r['deployed']), flag(r['stable']), flag(r['rollback'])
        rollbacks += rollback
        require(not stable or (deployed and not rollback), '稳定结果与发布状态冲突')
        if not stable:
            failures += 1
            failure_work(r)
            start = number(r['incident'])
            if r['recovered'] is None:
                issues.append('存在未恢复发布')
            else:
                recovery.append(number(number(r['recovered']) - start))
        else:
            require(r['incident'] is None and r['recovered'] is None, '故障与稳定记录冲突')
    n = len(records)
    return dict(throughput(records, n - failures, failures), failure_rate=failures / n,
                rollback_rate=rollbacks / n, recovery_minutes=recovery)


def percentile(values, q):
    if not values:
        return None
    values = sorted(map(float, values))
    position = (len(values) - 1) * q
    left = int(position)
    right = min(left + 1, len(values) - 1)
    return values[left] + (values[right] - values[left]) * (position - left)


def infrastructure(pairs, side, issues, freeze):
    text(freeze['spec'])
    limit = freeze.get('limit_minutes')
    durations = {'cold': [], 'hot': []}
    cleanup, residual, queue, manual, over = [], [], [], [], []
    for p in pairs:
        r = p[side]
        mode = text(p['start'])
        require(mode in durations, '启动模式未知')
        start, end = number(r['approved']), number(r['probe'])
        elapsed = number(end - start)
        queue.append(number(r['queue']))
        manual.append(number(r['manual']))
        require(queue[-1] + manual[-1] <= elapsed, '等待超过总时长')
        if r['ready'] is not None:
            require(start <= number(r['ready']) <= end, '资源就绪时间无效')
        require(isinstance(r['residual'], list), '缺残留清单')
        residual.extend(text(resource) for resource in r['residual'])
        if flag(r['passed']):
            require(r['ready'] is not None and r['cleaned'] is None, '就绪或清理记录不符')
            durations[mode].append(elapsed)
        else:
            failure_work(r)
            cleanup.append(number(number(r['cleaned']) - end))
        if limit is not None and elapsed > limit:
            over.append(p['id'])
    if residual:
        issues.append(side + ' 有资源残留')
    result = dict(cleanup_minutes=cleanup, residual=residual, queue_minutes=queue,
                  manual_minutes=manual, exceeded=over if limit is not None else None)
    durations['all'] = durations['cold'] + durations['hot']
    for mode, values in durations.items():
        result[mode + '_minutes'] = values
        result[mode + '_p50'] = percentile(values, .50)
        result[mode + '_p95'] = percentile(values, .95)
    return result


def ota(pairs, side, issues, freeze):
    counts = dict(success=0, offline=0, failed=0, rollback=0)
    recovery, rolled_back = [], 0
    for p in pairs:
        desired, devices = text(p['desired']), set()
        r = p[side]
        has_fault = False
        for e in rows(r['events']):
            once(devices, text(e['device']))
            before, outcome = text(e['before']), text(e['outcome'])
            fields = 'device receipt before after outcome'
            if outcome in ('failed', 'rollback'):
                fields += ' fault retest passed'
            check_fields(e, fields)
            require(outcome in counts and before != desired, '目标版本或状态无效')
            counts[outcome] += 1
            if outcome == 'offline':
                require(e['after'] is None, '离线设备不能报告实测版本')
                continue
            after = text(e['after'])
            if outcome == 'success':
                require(after == desired, '成功设备版本不符')
                continue
            has_fault = True
            duration = number(number(e['retest']) - number(e['fault']))
            if flag(e['passed']):
                require(after == (before if outcome == 'rollback' else desired), '恢复版本不符')
                recovery.append(duration)
                rolled_back += outcome == 'rollback'
        require(devices == ids(p['targets']), '缺目标回执或目标不符')
        if has_fault:
            failure_work(r)
    n = sum(counts.values())
    return dict(counts=counts, targets=n, coverage=(n - counts['offline']) / n,
                first_success=counts['success'] / n, rollback_success=ratio(rolled_back, counts['rollback']),
                recovery_minutes=recovery, recovery_p50=percentile(recovery, .50))


def asset_key(row):
    return (text(row['asset']), text(row['version']), text(row['space']))


def reuse(pairs, side, issues, freeze):
    verified = found = effective = failures = 0
    consumed, receipts = {}, set()
    for p in pairs:
        text(p['verifier'])
        truth = ids(p['verified'])
        r = p[side]
        predictions = r['A']
        require(isinstance(predictions, list), '缺影响分析')
        verified += len(truth)
        found += len(truth & ids(predictions)) if predictions else 0
        locks = {}
        for lock in rows(r['D']):
            check_fields(lock, 'asset version space source')
            key = asset_key(lock)
            require(key not in locks, '重复版本锁')
            source = text(lock['source'])
            require(freeze['sources'].setdefault(key[:2], source) == source, '同一资产版本来源冲突')
            locks[key] = source
        for event in rows(r['H']):
            check_fields(event, 'asset version space window receipt effective')
            key = asset_key(event)
            require(key in locks and text(event['window']) == freeze['window'], '消费与版本锁或窗口不符')
            consumer = freeze['consumers'].setdefault(key, freeze['consumer'])
            require(consumer == freeze['consumer'], '同一消费键跨组消费项目冲突')
            receipt, ok = text(event['receipt']), flag(event['effective'])
            if not ok:
                failure_work(r)
            if key in consumed:
                require(consumed[key] == ok, '同一消费键结果冲突')
                issues.append(side + ' 重复消费已去重')
                continue
            once(receipts, receipt)
            consumed[key] = ok
            effective += ok and locks[key] != consumer
            failures += not ok
    return dict(verified=verified, found=found, impact_recall=ratio(found, verified),
                consumed=len(consumed), effective_cross_project=effective,
                reuse_rate=ratio(effective, len(consumed)), failures=failures,
                hours=float(sum(sum(p[side]['minutes'].values()) for p in pairs)) / 60)


SCORERS = {'M1': (classification, ('f1',)), 'M2': (conflicts, ('recall',)),
           'M3': (reviews, ('throughput',)), 'M4': (documents, ('throughput',)),
           'M5': (releases, ('throughput',)),
           'M6': (infrastructure, ('all_p50', 'all_p95', 'cold_p50', 'cold_p95', 'hot_p50', 'hot_p95')),
           'M7': (ota, ('coverage', 'first_success', 'rollback_success', 'recovery_p50')),
           'M8': (reuse, ('impact_recall', 'reuse_rate', 'hours'))}


def paired_project(key, project, traces, issues, freeze):
    check_fields(project, 'project complexity roster pairs')
    name = text(project['project'])
    pairs = rows(project['pairs'])
    observed = set()
    totals = {'base': {}, 'new': {}}
    for pair in pairs:
        check_fields(pair, 'id first base new ' + FIELDS[key][1])
        once(observed, text(pair['id']))
        require(pair['first'] in ('base', 'new'), '缺配对顺序')
        for side in ('base', 'new'):
            record = pair[side]
            check_fields(record, 'trace minutes ' + FIELDS[key][2])
            once(traces, text(record['trace']))
            if key == 'M7':
                for ref in ('approval', 'operation'):
                    once(traces, (name, ref, text(record[ref])))
                for event in rows(record['events']):
                    once(traces, (name, 'receipt', text(event['receipt'])))
            minutes = record['minutes']
            categories = {'work', 'failure', 'rework', 'verification'}
            if key == 'M3':
                categories.update(('clarification', 'rereview'))
            elif key == 'M4':
                categories.update(('revision', 'fact_check'))
            require(isinstance(minutes, dict) and minutes.keys() == categories, '工时分类不全')
            for category, value in minutes.items():
                totals[side][category] = totals[side].get(category, 0) + number(value)
            if key in ('M3', 'M4', 'M5', 'M8'):
                require(sum(minutes.values()) > 0, '零工时')
    require(ids(project['roster']) == observed, '配对清单不符，须包含全部成功与失败样本')
    if key == 'M8':
        freeze = dict(freeze, consumer=name)
        for side in ('base', 'new'):
            uses = [row for p in pairs for row in rows(p[side]['H'])]
            for receipt in {text(row['receipt']) for row in uses}:
                once(traces, (name, 'receipt', receipt))
            for value in {asset_key(row) for row in uses}:
                once(traces, (side, value, freeze['window']))
    score, fields = SCORERS[key]
    base = score(pairs, 'base', issues, freeze)
    new = score(pairs, 'new', issues, freeze)
    base['minutes'], new['minutes'] = totals['base'], totals['new']
    if key == 'M3' and new['defect_rate'] > base['defect_rate']:
        issues.append('缺陷率恶化')
    diff = {}
    for field in fields:
        a, b = base[field], new[field]
        diff[field] = None if a is None or b is None else b - a
        if diff[field] is None and field in ('cold_p50', 'cold_p95', 'hot_p50', 'hot_p95',
                                            'rollback_success', 'recovery_p50'):
            # No such startup, rollback or recovery in at least one arm.
            continue
        if diff[field] is None or not a:
            issues.append(f'{field} 分母或基线为零')
    result = dict(project=name, complexity=text(project['complexity']), pairs=len(pairs),
                  ids=sorted(observed), base=base, new=new, difference=diff)
    if key == 'M8':
        if not new['effective_cross_project']:
            issues.append('新组无跨项目有效复用')
        result['saved_hours'] = None if issues else -diff['hours']
    return result


def interval(samples):
    samples.sort()
    return [samples[49], samples[1949]]  # nearest ranks at 2.5% and 97.5% of 2000


def bootstrap(projects, field, relative):
    # Resample entire paired projects. Both arms share the same sampled indices.
    rng = random.Random(20261222)
    pairs = [(p['base'][field], p['new'][field]) for p in projects]
    n = len(pairs)
    differences, changes = [], []
    for _ in range(2000):
        sample = rng.choices(pairs, k=n)
        a, b = map(sum, zip(*sample))
        differences.append((b - a) / n)
        if relative:
            changes.append(b / a - 1)
    base, new = map(mean, zip(*pairs))
    result = dict(base=base, new=new, difference=new - base, ci95=interval(differences))
    if relative:
        result.update(relative=new / base - 1, relative_ci95=interval(changes))
    return result


def measure(key, data, item):
    require(key in SCORERS and isinstance(data, dict), '缺项目原始数据')
    check_fields(data, 'freeze projects')
    freeze = data['freeze']
    required = 'corpus tools model window randomization'
    check_fields(freeze, required + ' ' + FIELDS[key][0])
    for field in required.split():
        text(freeze[field])
    if key == 'M1':
        require(flag(freeze['blind']), '非盲测')
    if key == 'M6' and ('limit_minutes' not in freeze or not number(freeze['limit_minutes'])):
        item['issues'].append('缺环境规格对应的时间上限')
    seen, traces = set(), set()
    # Across both arms of one window, only consumption depends on the space.
    design = dict(freeze, sources={}, consumers={}) if key == 'M8' else freeze
    for project in rows(data['projects']):
        name = text(project['project'])
        once(seen, name)
        issues = []
        item['projects'].append(paired_project(key, project, traces, issues, design))
        item['issues'].extend(name + ' ' + message for message in dict.fromkeys(issues))
    item['freeze'] = freeze
    item['projects'].sort(key=lambda p: p['project'])
    for field in SCORERS[key][1]:
        missing = [p['project'] for p in item['projects'] if p['difference'][field] is None]
        if missing:
            item['unavailable'][field] = missing
    minimum = item['min_projects']
    if len(seen) < minimum:
        item['issues'].append(f'项目不足 {minimum} 个，只列原始分布')
    if not item['issues']:
        relative = key in ('M1', 'M2', 'M3', 'M4', 'M5')
        estimates = {f: bootstrap(item['projects'], f, relative) for f in SCORERS[key][1]
                     if f not in item['unavailable']}
        if key == 'M8':
            hours = estimates.pop('hours')
            estimates['saved_hours'] = dict(difference=-hours['difference'],
                                            ci95=[-x for x in reversed(hours['ci95'])])
        item['estimate'] = estimates


def report(data, min_projects, error=None):
    result = {}
    for key in NAMES:
        item = dict(status='未证实', issues=[], projects=[], estimate=None,
                    min_projects=min_projects, unavailable={})
        result[key] = item
        if error or key not in data:
            item['issues'].append(error or '缺数据')
            continue
        try:
            measure(key, data[key], item)
        except (KeyError, TypeError, ValueError, ArithmeticError) as exc:
            item['issues'].append('原始数据不完整或无效 ' + str(exc))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', help='UTF-8 JSON file or - for stdin')
    parser.add_argument('--min-projects', type=int, default=5,
                        help='minimum paired projects for bootstrap (>= 2, default 5)')
    args = parser.parse_args()
    try:
        require(args.min_projects >= 2, '区间估计至少需要两个独立项目')
        raw = sys.stdin.buffer.read() if args.input == '-' else Path(args.input).read_bytes()
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                          parse_float=Decimal, parse_constant=invalid_number)
        require(isinstance(data, dict) and data.keys() <= NAMES.keys(), '顶层须为 M1–M8 对象')
        output = report(data, args.min_projects)
        code = int(not data or any(output[k]['issues'] for k in data))
    except (OSError, ValueError, RecursionError, ArithmeticError) as exc:
        output = report({}, args.min_projects, str(exc))
        code = 2
    print(json.dumps(output, ensure_ascii=False, allow_nan=False, default=float, indent=2))
    for key, item in output.items():
        print(key, NAMES[key], item['status'], '，'.join(item['issues']), file=sys.stderr)
        for field, projects in item['unavailable'].items():
            print(' ', field, '未估计，以下项目缺可比观测', '、'.join(projects), file=sys.stderr)
        for p in item['projects']:
            differences = '，'.join(f'{k} {v:+.5g}' if v is not None else k + ' 不可算'
                                    for k, v in p['difference'].items())
            print(' ', p['project'], p['pairs'], '对，新组减基线', differences, file=sys.stderr)
        for field, value in (item['estimate'] or {}).items():
            lo, hi = value['ci95']
            line = f"  {field} 平均差 {value['difference']:+.5g}，95% CI [{lo:.5g}, {hi:.5g}]"
            if 'relative' in value:
                lo, hi = value['relative_ci95']
                line += f"，相对变化 {value['relative']:+.2%}，95% CI [{lo:.2%}, {hi:.2%}]"
            print(line, file=sys.stderr)
    return code


if __name__ == '__main__':
    sys.exit(main())
