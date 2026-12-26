//! 16.1–16.2 每个已提交步骤尝试为一个观测单位。仅在调用方授权范围内复算。
use super::Complexity;
use crate::ratio::ratio;
use crate::workflow_event::{EventLogEntry, WorkflowEventLog};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 部门、项目与版本由服务端解析。计量时间来自读数，业务时间用于选窗。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reading {
    pub event_id: String,
    pub revision: u32,
    pub department: String,
    pub project: String,
    pub version: String,
    pub line: String,
    pub complexity: Complexity,
    pub occurred_ms: u64,
    pub sampled_ms: Option<u64>,
    pub estimated_tokens: Option<u64>,
    pub actual_tokens: Option<u64>,
    pub success: bool,
    pub quality_passed: Option<bool>,
    pub defect_escaped: Option<bool>,
    pub release_stable: Option<bool>,
    pub rework_minutes: Option<u64>,
    pub reuse_id: Option<String>,
    // 留存填报值供核对，收益只认 VerifiedUse。
    pub saved_minutes: Option<u64>,
    pub review_minutes: Option<u64>,
    pub anomaly: bool,
    pub exclusion: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub source: EventLogEntry,
    pub reading: Reading,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationBook {
    by_event: BTreeMap<String, Vec<Observation>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    MissingEvent,
    Scope,
    InvalidReading,
    Conflict,
    RevisionGap,
    Identity,
    InvalidWindow,
}

/// [start_ms, end_ms) 固定业务窗，now_ms 和 ttl_ms 均由服务端指定。
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Window {
    pub start_ms: u64,
    pub end_ms: u64,
    pub now_ms: u64,
    pub ttl_ms: u64,
}

/// 仅由 T4 已核实的实际消费台账提供，按唯一使用记录 ID 索引。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedUse {
    pub event_id: String,
    pub saved_minutes: u64,
    pub review_minutes: u64,
}

/// T3 按同一授权域、筛选条件和业务窗提供。07 没有业务时间，范围不明须传 None。
#[derive(Clone, Copy, Default)]
pub struct ReportOptions<'a> {
    pub expected: Option<&'a std::collections::BTreeSet<String>>,
    pub rejections: Option<&'a [Error]>,
    pub strata_offset: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub window: Window,
    pub expected_events: Option<usize>,
    pub missing_events: Option<usize>,
    pub missing_ids: Vec<String>,
    pub rejected: Option<usize>,
    pub conflicts: Option<usize>,
    pub next_strata_offset: Option<usize>,
    pub formula_failure_exclusion_warning: bool,
    pub revision_failure_exclusion_warning: bool,
    pub samples: usize,
    pub revisions: usize,
    pub anomalies: usize,
    pub failures: usize,
    pub failure_exclusion_warning: bool,
    pub backtests: Vec<Backtest>,
    pub strata_count: usize,
    pub v1: Formula,
    pub v2: Formula,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Backtest {
    pub organization: String,
    pub line: String,
    pub complexity: Complexity,
    pub version: String,
    pub samples: usize,
    pub pairs: usize,
    pub observed_ms: Option<[u64; 2]>,
    pub estimated_range: Option<[u64; 2]>,
    /// 成对样本的平均（实耗 − 估算），单位 token。
    pub mean_error_tokens: Option<f64>,
    pub calibrated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Formula {
    pub version: String,
    pub definition: String,
    pub diagnostic_only: bool,
    pub first_pass: Metric,
    pub rework_hours: Metric,
    pub defect_escape: Metric,
    pub reuse_net: Metric,
    pub stable_release: Metric,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Metric {
    pub definition: String,
    pub numerator: Option<i128>,
    /// 原始整数的十进制表示，供 JSON 数值范围之外及浏览器精确展示。
    pub numerator_decimal: Option<String>,
    pub included_count: usize,
    pub revision_excluded_failures: usize,
    pub denominator: u64,
    pub value: Option<f64>,
    pub unavailable: Option<String>,
    pub included: Vec<String>,
    pub included_failures: usize,
    pub excluded: BTreeMap<String, String>,
    pub excluded_count: usize,
    pub excluded_failures: usize,
}

impl ObservationBook {
    pub fn history(&self, event_id: &str) -> &[Observation] {
        self.by_event.get(event_id).map_or(&[], Vec::as_slice)
    }

    pub fn latest(&self) -> impl Iterator<Item = &Observation> {
        self.by_event.values().filter_map(|rows| rows.last())
    }

    /// 首版为 1，后续只能追加相邻版本。旧版本原样重放返回 Ok(false)。
    pub fn record(
        &mut self,
        log: &WorkflowEventLog,
        organization: &str,
        space: &str,
        reading: Reading,
    ) -> Result<bool, Error> {
        let id = &reading.event_id;
        let history = self.history(id);
        let seq = log.seq_of(id).ok_or(Error::MissingEvent)?;
        // 07 裁剪后仍需匹配永久回执，禁止仅凭客户端提交的 ID 重建快照。
        let event =
            log.get(seq).or_else(|| history.first().map(|s| &s.source.event)).ok_or(Error::MissingEvent)?;
        let receipt = log.receipt_of(&event.key()).ok_or(Error::MissingEvent)?;
        if event.event_id != *id
            || receipt.event_id != *id
            || receipt.seq != seq
            || receipt.digest != event.digest
        {
            return Err(Error::Conflict);
        }
        if event.organization != organization || event.space_id != space {
            return Err(Error::Scope);
        }
        let index = reading.revision.checked_sub(1).ok_or(Error::RevisionGap)? as usize;
        if let Some(previous) = history.get(index) {
            return if previous.reading == reading
                && previous.source.seq == seq
                && previous.source.event == *event
            {
                Ok(false)
            } else {
                Err(Error::Conflict)
            };
        }
        if index != history.len() {
            return Err(Error::RevisionGap);
        }
        if let Some(first) = history.first() {
            let r = &first.reading;
            if first.source.seq != seq
                || first.source.event != *event
                || r.department != reading.department
                || r.project != reading.project
                || r.version != reading.version
                || r.line != reading.line
                || r.complexity != reading.complexity
                || r.occurred_ms != reading.occurred_ms
                || r.success != reading.success
                || r.estimated_tokens != reading.estimated_tokens
            {
                return Err(Error::Identity);
            }
        }
        if [&reading.department, &reading.project, &reading.version, &reading.line]
            .into_iter()
            .chain(reading.reuse_id.iter())
            .chain(reading.exclusion.iter())
            .any(|s| s.trim().is_empty() || s.len() > 256)
        {
            return Err(Error::InvalidReading);
        }
        let source = EventLogEntry { seq, event: event.clone() };
        self.by_event.entry(id.clone()).or_default().push(Observation { source, reading });
        Ok(true)
    }

    /// 先按服务端授权与业务窗筛选，再让两版公式和回测共享同一批最新读数。
    pub fn report(
        &self,
        window: Window,
        visible: impl Fn(&Observation) -> bool,
        uses: &BTreeMap<String, VerifiedUse>,
    ) -> Result<Report, Error> {
        self.report_with(window, visible, uses, ReportOptions::default())
    }

    pub fn report_with(
        &self,
        window: Window,
        visible: impl Fn(&Observation) -> bool,
        uses: &BTreeMap<String, VerifiedUse>,
        options: ReportOptions<'_>,
    ) -> Result<Report, Error> {
        if window.start_ms >= window.end_ms {
            return Err(Error::InvalidWindow);
        }
        let rows: Vec<_> = self
            .latest()
            .filter(|s| visible(s))
            .filter(|s| (window.start_ms..window.end_ms).contains(&s.reading.occurred_ms))
            .map(|s| Row { observation: s, exclusion: window.exclusion(&s.reading) })
            .collect();
        let mut missing_ids = Vec::new();
        let missing_events = options.expected.map(|expected| {
            // rows 由按事件 ID 排序的 by_event 生成，已完成权限与业务窗过滤。
            let mut count = 0;
            for id in expected {
                if rows.binary_search_by(|r| r.observation.reading.event_id.cmp(id)).is_err() {
                    count += 1;
                    if missing_ids.len() < DETAIL_LIMIT {
                        missing_ids.push(id.clone());
                    }
                }
            }
            count
        });
        let mut groups = BTreeMap::new();
        for row in &rows {
            let r = &row.observation.reading;
            let org = &row.observation.source.event.organization;
            groups.entry((org, &r.line, r.complexity as u8, &r.version)).or_insert_with(Vec::new).push(row);
        }
        let strata_count = groups.len();
        let backtests = groups
            .into_values()
            .skip(options.strata_offset)
            .take(DETAIL_LIMIT)
            .map(|group| backtest(&group))
            .collect();
        let next = options.strata_offset.saturating_add(DETAIL_LIMIT);
        let v1 = formula(&rows, false, uses, self, window);
        let v2 = formula(&rows, true, uses, self, window);
        let metrics =
            [&v1.first_pass, &v1.rework_hours, &v1.defect_escape, &v1.reuse_net, &v1.stable_release];
        let formula_failure_exclusion_warning = metrics.iter().any(|m| m.included_failures > 0);
        let revision_failure_exclusion_warning = metrics.iter().any(|m| m.revision_excluded_failures > 0);
        Ok(Report {
            window,
            expected_events: options.expected.map(|ids| ids.len()),
            missing_events,
            missing_ids,
            rejected: options.rejections.map(|errors| errors.len()),
            conflicts: options
                .rejections
                .map(|errors| errors.iter().filter(|e| **e == Error::Conflict).count()),
            next_strata_offset: (next < strata_count).then_some(next),
            formula_failure_exclusion_warning,
            revision_failure_exclusion_warning,
            samples: rows.len(),
            strata_count,
            backtests,
            revisions: rows.iter().map(|s| s.observation.reading.revision.saturating_sub(1) as usize).sum(),
            anomalies: rows.iter().filter(|s| s.observation.reading.anomaly).count(),
            failures: rows.iter().filter(|s| !s.observation.reading.success).count(),
            failure_exclusion_warning: formula_failure_exclusion_warning
                || revision_failure_exclusion_warning,
            v1,
            v2,
        })
    }
}

/// 各明细列表单独限长。分子、分母、排除数、分层总数均在截取前计算。
pub const DETAIL_LIMIT: usize = 64;

struct Row<'a> {
    observation: &'a Observation,
    exclusion: Option<&'a str>,
}

impl Window {
    fn exclusion(self, r: &Reading) -> Option<&str> {
        if let Some(reason) = &r.exclusion {
            return Some(reason);
        }
        match r.sampled_ms {
            None => Some("missing_sampled_ms"),
            Some(t) if t > self.now_ms || r.occurred_ms > self.now_ms => Some("future"),
            Some(t) if self.ttl_ms == 0 || self.now_ms - t > self.ttl_ms => Some("expired"),
            Some(_) => None,
        }
    }
}

fn backtest(rows: &[&Row]) -> Backtest {
    fn extend(range: &mut Option<[u64; 2]>, value: u64) {
        let [lo, hi] = range.get_or_insert([value; 2]);
        *lo = (*lo).min(value);
        *hi = (*hi).max(value);
    }
    let first = rows[0].observation;
    let mut estimated_range = None;
    let mut observed_ms = None;
    let mut pairs = 0;
    let mut error = 0i128;
    for row in rows.iter().filter(|s| s.exclusion.is_none()) {
        let r = &row.observation.reading;
        if let (Some(estimate), Some(actual)) = (r.estimated_tokens, r.actual_tokens) {
            pairs += 1;
            extend(&mut estimated_range, estimate);
            extend(&mut observed_ms, r.occurred_ms);
            error += i128::from(actual) - i128::from(estimate);
        }
    }
    Backtest {
        organization: first.source.event.organization.clone(),
        line: first.reading.line.clone(),
        complexity: first.reading.complexity,
        version: first.reading.version.clone(),
        samples: rows.len(),
        pairs,
        observed_ms,
        estimated_range,
        mean_error_tokens: (pairs > 0).then(|| error as f64 / pairs as f64),
        calibrated: pairs >= 3,
    }
}

enum Unit {
    TaskSum,
    TaskAny,
    TaskAll,
    Use,
}

fn formula(
    rows: &[Row],
    diagnostic: bool,
    uses: &BTreeMap<String, VerifiedUse>,
    book: &ObservationBook,
    window: Window,
) -> Formula {
    let measure = |definition: &str,
                   unit: Unit,
                   scale: u64,
                   read: &dyn Fn(&Observation) -> Result<i128, &'static str>| {
        let mut included = Vec::new();
        let mut excluded = BTreeMap::new();
        let (mut included_failures, mut excluded_failures) = (0, 0);
        let (mut included_count, mut revision_excluded_failures) = (0, 0);
        let mut totals = BTreeMap::new();
        for row in rows {
            let r = &row.observation.reading;
            let current = row.exclusion.map_or_else(|| read(row.observation), Err);
            // 在同一时钟、同一核验台账下比较历史版本，独立于 v2 的成功筛选。
            if !r.success
                && r.revision > 1
                && current.is_err()
                && book.history(&r.event_id).iter().any(|old| {
                    old.reading.revision < r.revision
                        && window.exclusion(&old.reading).is_none()
                        && read(old).is_ok()
                })
            {
                revision_excluded_failures += 1;
            }
            let result = match current {
                Ok(_) if diagnostic && !r.success => Err("failed"),
                other => other,
            };
            match result {
                Ok(value) => {
                    let e = &row.observation.source.event;
                    let usage = matches!(unit, Unit::Use).then_some(&e.event_id);
                    let key = (&e.organization, &e.space_id, &e.workflow_id, &e.step, usage);
                    totals
                        .entry(key)
                        .and_modify(|total: &mut i128| {
                            *total = match unit {
                                Unit::TaskAny => (*total).max(value),
                                Unit::TaskAll => (*total).min(value),
                                Unit::TaskSum | Unit::Use => *total + value,
                            };
                        })
                        .or_insert(value);
                    included_count += 1;
                    included_failures += usize::from(!r.success);
                    if included.len() < DETAIL_LIMIT {
                        included.push(r.event_id.clone());
                    }
                }
                Err(reason) => {
                    excluded_failures += usize::from(!r.success);
                    if excluded.len() < DETAIL_LIMIT {
                        excluded.insert(r.event_id.clone(), reason.to_owned());
                    }
                }
            }
        }
        let denominator = totals.len() as u64;
        let sum: i128 = totals.into_values().sum();
        // i128 容纳至多 isize::MAX 个 u64 的和。JSON 整数和展示除法均须可表示。
        let numerator =
            (denominator > 0 && (i64::MIN as i128..=u64::MAX as i128).contains(&sum)).then_some(sum);
        let value = ratio(numerator.map(|n| n.unsigned_abs() as u64), Some(denominator), true)
            .map(|v| v.copysign(sum as f64) / scale as f64);
        let unavailable = if denominator == 0 {
            Some("no_eligible_readings".into())
        } else if numerator.is_none() {
            Some("overflow".into())
        } else {
            None
        };
        Metric {
            definition: definition.into(),
            numerator,
            denominator,
            value,
            unavailable,
            included,
            included_failures,
            excluded,
            numerator_decimal: (denominator > 0).then(|| sum.to_string()),
            revision_excluded_failures,
            included_count,
            excluded_count: rows.len() - included_count,
            excluded_failures,
        }
    };
    Formula {
        version: if diagnostic { "v2" } else { "v1" }.into(),
        definition: if diagnostic {
            "仅成功尝试，用于偏差诊断，不可作为主指标"
        } else {
            "全量有效尝试，包含失败"
        }
        .into(),
        diagnostic_only: diagnostic,
        first_pass: measure(
            "首试质量通过任务数 / 有首试质量结果的任务数",
            Unit::TaskSum,
            1,
            &|s| {
                if s.source.event.attempt != 1 {
                    return Err("retry");
                }
                s.reading.quality_passed.map(i128::from).ok_or("missing")
            },
        ),
        rework_hours: measure(
            "各次返工总分钟 / 有返工读数的任务数 / 60（小时）",
            Unit::TaskSum,
            60,
            &|s| s.reading.rework_minutes.map(i128::from).ok_or("missing"),
        ),
        defect_escape: measure(
            "任一次发生缺陷逃逸的任务数 / 有逃逸结果的任务数",
            Unit::TaskAny,
            1,
            &|s| s.reading.defect_escaped.map(i128::from).ok_or("missing"),
        ),
        reuse_net: measure(
            "实际节省减复核总分钟 / 已核实使用次数（分钟）",
            Unit::Use,
            1,
            &|s| {
                let id = s.reading.reuse_id.as_ref().ok_or("missing")?;
                let usage =
                    uses.get(id).filter(|u| u.event_id == s.reading.event_id).ok_or("unverified_use")?;
                Ok(i128::from(usage.saved_minutes) - i128::from(usage.review_minutes))
            },
        ),
        stable_release: measure(
            "已知发布结果均稳定的任务数 / 有发布结果的任务数",
            Unit::TaskAll,
            1,
            &|s| s.reading.release_stable.map(i128::from).ok_or("missing"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow_event::WorkflowEvent;

    const WINDOW: Window = Window { start_ms: 10, end_ms: 50, now_ms: 100, ttl_ms: 10 };

    fn commit(log: &mut WorkflowEventLog, id: &str, org: &str, task: &str, attempt: u32) -> Reading {
        log.commit(WorkflowEvent::new(org, "space", task, "test", attempt, "raw", id, None).unwrap())
            .unwrap();
        Reading {
            event_id: id.into(),
            revision: 1,
            department: "dept".into(),
            project: "proj".into(),
            version: "v1".into(),
            line: "main".into(),
            complexity: Complexity::Simple,
            occurred_ms: 10,
            sampled_ms: Some(90),
            estimated_tokens: Some(12),
            actual_tokens: Some(10),
            success: true,
            quality_passed: Some(true),
            defect_escaped: Some(false),
            release_stable: Some(true),
            rework_minutes: Some(0),
            reuse_id: None,
            saved_minutes: None,
            review_minutes: None,
            anomaly: false,
            exclusion: None,
        }
    }

    fn report(book: &ObservationBook) -> Report {
        book.report(WINDOW, |_| true, &BTreeMap::new()).unwrap()
    }

    #[test]
    fn ratio_missing_denominator_and_nonzero_fraction() {
        assert_eq!(crate::ratio::ratio(Some(4), None, true), None);
        assert_eq!(crate::ratio::ratio(Some(3), Some(4), true), Some(0.75));
    }

    #[test]
    fn only_committed_in_scope_and_snapshot_survives_pruning() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let r = commit(&mut log, "a", "org", "job", 1);
        let pending =
            WorkflowEvent::new("org", "space", "job", "test", 2, "raw", "b", Some("missing")).unwrap();
        assert!(log.commit(pending).is_err());
        let mut absent = r.clone();
        absent.event_id = "b".into();
        assert_eq!(book.record(&log, "org", "space", absent), Err(Error::MissingEvent));
        assert_eq!(book.record(&log, "org", "else", r.clone()), Err(Error::Scope));
        assert_eq!(book.record(&log, "else", "space", r.clone()), Err(Error::Scope));
        assert_eq!(book.latest().count(), 0);
        assert_eq!(book.record(&log, "org", "space", r.clone()), Ok(true));
        let original = log.get(1).unwrap().clone();
        log.confirm("sub", 1).unwrap();
        assert_eq!(
            ObservationBook::default().record(&log, "org", "space", r.clone()),
            Err(Error::MissingEvent)
        );
        assert_eq!(book.record(&log, "org", "space", r), Ok(false));
        let item = book.latest().next().unwrap();
        assert_eq!(item.source.seq, 1);
        assert_eq!(item.source.event, original);
        assert_eq!(report(&book).v1.first_pass.value, Some(1.0));
    }

    #[test]
    fn revisions_are_contiguous_immutable_and_replayable() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let mut r = commit(&mut log, "a", "org", "job", 1);
        r.actual_tokens = None;
        r.rework_minutes = None;
        book.record(&log, "org", "space", r.clone()).unwrap();
        assert_eq!(report(&book).backtests[0].pairs, 0);
        let mut fix = r.clone();
        fix.rework_minutes = Some(30);
        fix.actual_tokens = Some(0);
        assert_eq!(book.record(&log, "org", "space", fix.clone()), Err(Error::Conflict));
        fix.revision = 3;
        assert_eq!(book.record(&log, "org", "space", fix.clone()), Err(Error::RevisionGap));
        fix.revision = 2;
        for bad in [
            Reading { project: "else".into(), ..fix.clone() },
            Reading { estimated_tokens: Some(0), ..fix.clone() },
            Reading { success: false, ..fix.clone() },
        ] {
            assert_eq!(book.record(&log, "org", "space", bad), Err(Error::Identity));
        }
        assert_eq!(book.record(&log, "org", "space", fix.clone()), Ok(true));
        assert_eq!(book.record(&log, "org", "space", fix), Ok(false));
        assert_eq!(book.record(&log, "org", "space", r), Ok(false));
        let restored: ObservationBook = serde_json::from_slice(&serde_json::to_vec(&book).unwrap()).unwrap();
        assert_eq!(restored.history("a").len(), 2);
        assert_eq!(restored.history("a")[0].reading.actual_tokens, None);
        let out = report(&restored);
        assert_eq!((out.samples, out.revisions, out.backtests[0].pairs), (1, 1, 1));
        assert_eq!(out.v1.rework_hours.value, Some(0.5));
        assert_eq!(serde_json::to_vec(&out).unwrap(), serde_json::to_vec(&report(&book)).unwrap());
    }

    #[test]
    fn failed_attempt_and_retry_are_separate_and_bias_is_visible() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let mut fail = commit(&mut log, "a", "org", "job", 1);
        fail.success = false;
        fail.quality_passed = Some(false);
        fail.rework_minutes = Some(90);
        fail.release_stable = Some(false);
        fail.defect_escaped = Some(true);
        fail.anomaly = true;
        for r in [fail, commit(&mut log, "b", "org", "job", 2), commit(&mut log, "c", "org", "job2", 1)] {
            book.record(&log, "org", "space", r).unwrap();
        }
        let out = report(&book);
        assert_eq!((out.samples, out.failures, out.anomalies), (3, 1, 1));
        assert_eq!((out.v1.first_pass.numerator, out.v1.first_pass.denominator), (Some(1), 2));
        assert_eq!(out.v1.first_pass.excluded["b"], "retry");
        assert_eq!(out.v1.rework_hours.value, Some(0.75));
        assert_eq!(out.v1.rework_hours.included, ["a", "b", "c"]);
        assert_eq!(out.v1.rework_hours.excluded_count, 0);
        assert_eq!(out.v1.defect_escape.value, Some(0.5));
        assert_eq!(out.v1.stable_release.value, Some(0.5));
        assert_eq!(out.v1.stable_release.included, ["a", "b", "c"]);
        assert_eq!(out.v1.stable_release.included_failures, 1);
        assert_eq!(out.v2.stable_release.value, Some(1.0));
        assert_eq!(out.v2.stable_release.excluded["a"], "failed");
        assert_eq!(out.v2.stable_release.excluded_failures, 1);
        assert_eq!(out.v2.first_pass.value, Some(1.0));
        assert!(out.v2.diagnostic_only && out.failure_exclusion_warning);
    }

    #[test]
    fn retry_without_first_quality_cannot_replace_first_and_minutes_accumulate() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let mut first = commit(&mut log, "first", "org", "job", 1);
        first.quality_passed = None;
        first.rework_minutes = Some(30);
        let mut retry = commit(&mut log, "retry", "org", "job", 2);
        retry.rework_minutes = Some(60);
        for r in [first, retry] {
            book.record(&log, "org", "space", r).unwrap();
        }
        let out = report(&book);
        assert_eq!(out.v1.rework_hours.value, Some(1.5));
        assert_eq!(out.v1.first_pass.value, None);
        assert_eq!(out.v1.defect_escape.denominator, 1);
        assert_eq!(out.v1.stable_release.denominator, 1);
    }

    #[test]
    fn exclusion_revision_cannot_silence_failed_sample_warning() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let mut r = commit(&mut log, "fail", "org", "job", 1);
        r.success = false;
        r.quality_passed = Some(false);
        book.record(&log, "org", "space", r.clone()).unwrap();
        assert!(report(&book).failure_exclusion_warning);
        r.revision = 2;
        r.exclusion = Some("manual".into());
        book.record(&log, "org", "space", r.clone()).unwrap();
        let out = report(&book);
        assert!(out.failure_exclusion_warning);
        let json = serde_json::to_value(&out).unwrap();
        assert_eq!(json["formula_failure_exclusion_warning"], false);
        assert_eq!(json["revision_failure_exclusion_warning"], true);
        assert_eq!(out.v1.first_pass.excluded["fail"], "manual");
        r.revision = 3;
        r.exclusion = None;
        r.quality_passed = None;
        book.record(&log, "org", "space", r).unwrap();
        let json = serde_json::to_value(report(&book)).unwrap();
        assert_eq!(json["formula_failure_exclusion_warning"], true);
        assert_eq!(json["revision_failure_exclusion_warning"], true);
    }

    #[test]
    fn reading_clock_missing_and_manual_exclusions_do_not_manufacture_zero() {
        let mut book = ObservationBook::default();
        let mut log = WorkflowEventLog::default();
        assert_eq!(report(&book).v1.rework_hours.value, None);
        for (id, ts) in [("stale", Some(89)), ("future", Some(101)), ("missing", None), ("omit", Some(100))] {
            let mut r = commit(&mut log, id, "org", id, 1);
            r.sampled_ms = ts;
            if id == "omit" {
                r.exclusion = Some("duplicate source".into());
            }
            book.record(&log, "org", "space", r).unwrap();
        }
        let out = report(&book);
        let m = out.v1.rework_hours;
        assert_eq!((m.value, m.numerator, m.denominator), (None, None, 0));
        assert!(m.unavailable.is_some());
        assert_eq!(m.excluded["stale"], "expired");
        assert_eq!(m.excluded["future"], "future");
        assert_eq!(m.excluded["missing"], "missing_sampled_ms");
        assert_eq!(m.excluded["omit"], "duplicate source");
        assert_eq!(out.backtests[0].pairs, 0);
        let mut r = commit(&mut log, "valid", "org", "ok", 1);
        r.defect_escaped = None;
        book.record(&log, "org", "space", r).unwrap();
        let out = report(&book);
        assert_eq!(out.v1.rework_hours.value, Some(0.0));
        assert_eq!(out.v1.defect_escape.value, None);
        assert_eq!(out.v1.defect_escape.excluded["valid"], "missing");
        let later = Window { now_ms: 101, ..WINDOW };
        assert_eq!(
            book.report(later, |s| s.reading.event_id == "valid", &BTreeMap::new())
                .unwrap()
                .v1
                .first_pass
                .value,
            None
        );
        let offline = Window { now_ms: 112, ..WINDOW };
        assert_eq!(book.report(offline, |_| true, &BTreeMap::new()).unwrap().v1.first_pass.value, None);
    }

    #[test]
    fn only_matching_consumption_earns_signed_net_minutes() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let mut r = commit(&mut log, "e", "org", "job", 1);
        r.reuse_id = Some("use".into());
        r.saved_minutes = Some(999);
        r.review_minutes = Some(0);
        book.record(&log, "org", "space", r).unwrap();
        let unverified = report(&book).v1.reuse_net;
        assert_eq!(unverified.value, None);
        assert_eq!(unverified.excluded["e"], "unverified_use");
        for (id, want) in [("other", None), ("e", Some(-4.0))] {
            let uses = BTreeMap::from([(
                "use".into(),
                VerifiedUse { event_id: id.into(), saved_minutes: 1, review_minutes: 5 },
            )]);
            let net = book.report(WINDOW, |_| true, &uses).unwrap().v1.reuse_net;
            assert_eq!(net.value, want);
            assert_eq!(net.denominator, u64::from(want.is_some()));
        }
    }

    #[test]
    fn backtests_separate_each_axis_and_only_calibrate_three_complete_pairs() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        for id in ["a", "b", "c", "org2", "line", "complex", "version", "before", "end"] {
            let org = if id == "org2" { "other" } else { "org" };
            let mut r = commit(&mut log, id, org, id, 1);
            match id {
                "b" => {
                    r.occurred_ms = 40;
                    r.estimated_tokens = Some(9);
                }
                "line" => r.line = "side".into(),
                "complex" => r.complexity = Complexity::Complex,
                "version" => r.version = "v2".into(),
                "before" => r.occurred_ms = 9,
                "end" => r.occurred_ms = 50,
                _ => (),
            }
            book.record(&log, org, "space", r).unwrap();
        }
        let out = report(&book);
        assert_eq!((out.samples, out.backtests.len()), (7, 5));
        let b = out.backtests.iter().find(|s| s.calibrated).unwrap();
        assert_eq!((b.pairs, b.observed_ms, b.estimated_range), (3, Some([10, 40]), Some([9, 12])));
        assert_eq!(b.mean_error_tokens, Some(-1.0));
        assert_eq!(out.backtests.iter().filter(|s| !s.calibrated).count(), 4);
        assert_eq!(
            book.report(WINDOW, |s| s.source.event.organization == "org", &BTreeMap::new()).unwrap().samples,
            6
        );
    }

    #[test]
    fn diagnostic_warns_only_when_failed_readings_drop_out() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let mut r = commit(&mut log, "failed", "org", "task", 1);
        r.success = false;
        r.quality_passed = None;
        r.defect_escaped = None;
        r.rework_minutes = None;
        r.release_stable = None;
        book.record(&log, "org", "space", r).unwrap();
        assert!(!report(&book).failure_exclusion_warning);
    }

    #[test]
    fn bounded_drilldown_keeps_full_counts_and_alerts() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        for i in 0..=DETAIL_LIMIT {
            let id = format!("e{i:04}");
            let mut r = commit(&mut log, &id, "org", &id, 1);
            r.version = id;
            r.success = i != DETAIL_LIMIT;
            book.record(&log, "org", "space", r).unwrap();
        }
        let out = report(&book);
        assert_eq!((out.strata_count, out.backtests.len()), (DETAIL_LIMIT + 1, DETAIL_LIMIT));
        assert_eq!(out.v1.first_pass.included.len(), DETAIL_LIMIT);
        assert_eq!(out.v1.first_pass.denominator, DETAIL_LIMIT as u64 + 1);
        assert_eq!(out.v1.reuse_net.excluded.len(), DETAIL_LIMIT);
        assert_eq!(out.v1.reuse_net.excluded_count, DETAIL_LIMIT + 1);
        assert!(out.failure_exclusion_warning);
        assert_eq!(out.v2.first_pass.excluded_failures, 1);
    }

    #[test]
    fn expected_and_rejected_are_scoped_unknown_or_counted() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        let mut a = commit(&mut log, "a", "org", "job", 1);
        let b = commit(&mut log, "b", "org", "job2", 1);
        commit(&mut log, "secret", "other", "job", 1);
        book.record(&log, "org", "space", a.clone()).unwrap();
        a.rework_minutes = Some(12);
        let conflict = book.record(&log, "org", "space", a).unwrap_err();
        let unknown = report(&book);
        assert_eq!((unknown.missing_events, unknown.conflicts), (None, None));
        let expected = ["a".to_owned(), "b".to_owned()].into_iter().collect();
        let errors = [conflict, Error::RevisionGap];
        let options =
            ReportOptions { expected: Some(&expected), rejections: Some(&errors), ..Default::default() };
        let scoped = |book: &ObservationBook| {
            book.report_with(WINDOW, |s| s.source.event.organization == "org", &BTreeMap::new(), options)
                .unwrap()
        };
        let out = scoped(&book);
        assert_eq!((out.expected_events, out.missing_events), (Some(2), Some(1)));
        assert_eq!(out.missing_ids, ["b"]);
        assert_eq!((out.rejected, out.conflicts), (Some(2), Some(1)));
        book.record(&log, "org", "space", b).unwrap();
        assert_eq!(scoped(&book).missing_events, Some(0));
    }

    #[test]
    fn second_page_reaches_the_only_calibrated_stratum() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        for i in 0..DETAIL_LIMIT + 3 {
            let id = format!("e{i:04}");
            let mut r = commit(&mut log, &id, "org", &id, 1);
            r.version = if i < DETAIL_LIMIT { id } else { "last".into() };
            book.record(&log, "org", "space", r).unwrap();
        }
        let first = report(&book);
        assert_eq!(first.next_strata_offset, Some(DETAIL_LIMIT));
        let options = ReportOptions { strata_offset: DETAIL_LIMIT, ..Default::default() };
        let page = book.report_with(WINDOW, |_| true, &BTreeMap::new(), options).unwrap();
        assert_eq!(page.backtests.len(), 1);
        assert_eq!(page.backtests[0].version, "last");
        assert!(page.backtests[0].calibrated);
        assert_eq!(page.next_strata_offset, None);
        assert_eq!(page.v1.first_pass.denominator, first.v1.first_pass.denominator);
    }

    #[test]
    fn extreme_values_never_wrap_or_break_json() {
        let mut log = WorkflowEventLog::default();
        let mut book = ObservationBook::default();
        for id in ["a", "b"] {
            let mut r = commit(&mut log, id, "org", id, 1);
            r.rework_minutes = Some(u64::MAX);
            r.estimated_tokens = Some(u64::MAX);
            r.actual_tokens = Some(0);
            book.record(&log, "org", "space", r).unwrap();
        }
        let out = report(&book);
        assert_eq!(out.v1.rework_hours.unavailable.as_deref(), Some("overflow"));
        assert_eq!(out.v1.rework_hours.value, None);
        assert_eq!(out.backtests[0].mean_error_tokens, Some(-(u64::MAX as f64)));
        let json = serde_json::to_value(&out).unwrap();
        assert_eq!(json["v1"]["rework_hours"]["numerator_decimal"], "36893488147419103230");
    }
}
