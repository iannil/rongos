//! 13.3 交付与运维中心：事件聚合、AI 诊断报告、恢复失败转研发、修复版本用户复核入知识库
//! 与发布耗时（按事件时间线打点计算相邻阶段耗时）。

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Alert,
    Log,
    Trace,
    VersionDiff,
    ManualRef,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IncidentEvidence {
    pub evidence_id: String,
    pub kind: EvidenceKind,
    pub ref_id: String,
    pub summary: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TimelineEntry {
    pub stage: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DurationSegment {
    pub from_stage: String,
    pub to_stage: String,
    pub elapsed_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IncidentEvent {
    pub incident_id: String,
    pub organization: String,
    pub space_id: String,
    pub ticket_id: String,
    pub release_id: String,
    pub version_diff: String,
    pub affected_services: Vec<String>,
    pub recovery_attempts: u32,
    pub recovery_succeeded: bool,
    pub created_at_ms: u64,
    pub evidence: Vec<IncidentEvidence>,
    #[serde(default)]
    pub timeline: Vec<TimelineEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CandidateCause {
    pub cause: String,
    pub confidence: u8,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IncidentReport {
    pub report_id: String,
    pub incident_id: String,
    pub reported_by: String,
    pub evidence_refs: Vec<String>,
    pub candidate_causes: Vec<CandidateCause>,
    pub recap: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FixRecord {
    pub fix_id: String,
    pub incident_id: String,
    pub version_label: String,
    pub artifact_digest: String,
    pub submitted_by: String,
    pub reviewed: bool,
    pub reviewed_by: String,
    pub review_accepted: bool,
    pub reviewed_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct KnowledgeEntry {
    pub entry_id: String,
    pub incident_id: String,
    pub fix_id: String,
    pub title: String,
    pub handling_steps: Vec<String>,
    pub published_by: String,
    pub at_ms: u64,
}

pub fn must_escalate_to_dev(recovery_attempts: u32, recovery_succeeded: bool) -> bool {
    recovery_attempts > 0 && !recovery_succeeded
}

pub fn validate_evidence(e: &IncidentEvidence) -> Result<(), String> {
    if e.evidence_id.is_empty() {
        return Err("证据 ID 不得为空（evidence）".into());
    }
    if e.ref_id.is_empty() {
        return Err(format!("证据引用不得为空（evidence）: {}", e.evidence_id));
    }
    if e.summary.is_empty() {
        return Err(format!("证据摘要不得为空（evidence）: {}", e.evidence_id));
    }
    Ok(())
}

pub fn validate_report(incident: &IncidentEvent, report: &IncidentReport) -> Result<(), String> {
    if report.report_id.is_empty() || report.report_id.len() > 64 {
        return Err(format!(
            "报告 ID 不得为空或超过 64 字符（report）: {:?}",
            report.report_id
        ));
    }
    if report.incident_id != incident.incident_id {
        return Err(format!(
            "报告所属事件不符（incident）: {} != {}",
            report.incident_id, incident.incident_id
        ));
    }
    if report.reported_by.is_empty() {
        return Err(format!("报告提交人不得为空（reported_by）: {}", report.report_id));
    }
    if report.evidence_refs.is_empty() {
        return Err(format!("报告证据引用不得为空（evidence）: {}", report.report_id));
    }
    let mut seen = BTreeSet::new();
    for evidence_ref in &report.evidence_refs {
        if !seen.insert(evidence_ref.as_str()) {
            return Err(format!("报告证据引用重复（evidence）: {evidence_ref}"));
        }
        if !incident
            .evidence
            .iter()
            .any(|evidence| &evidence.evidence_id == evidence_ref)
        {
            return Err(format!(
                "报告引用了未知证据引用（evidence: 未知证据引用）: {evidence_ref}"
            ));
        }
    }
    if report.candidate_causes.is_empty() {
        return Err(format!(
            "候选原因不得为空（candidate_causes）: {}",
            report.report_id
        ));
    }
    for candidate in &report.candidate_causes {
        if candidate.cause.is_empty() {
            return Err(format!("候选原因不得为空（cause）: {}", report.report_id));
        }
        if candidate.confidence > 100 {
            return Err(format!(
                "候选原因置信度超出 0..=100（confidence）: {} > 100",
                candidate.confidence
            ));
        }
        if candidate.evidence_refs.is_empty() {
            return Err(format!(
                "候选原因证据引用不得为空（evidence-ref）: {}",
                candidate.cause
            ));
        }
        for evidence_ref in &candidate.evidence_refs {
            if !report.evidence_refs.contains(evidence_ref) {
                return Err(format!(
                    "候选原因引用了报告证据之外的证据（evidence-ref）: {evidence_ref}"
                ));
            }
        }
    }
    if report.recap.is_empty() {
        return Err(format!("复盘报告不得为空（recap）: {}", report.report_id));
    }
    Ok(())
}

pub fn review_fix(
    fix: &mut FixRecord,
    reviewer: &str,
    accepted: bool,
    at_ms: u64,
) -> Result<(), String> {
    if reviewer.is_empty() {
        return Err(format!("复核人不得为空（reviewer）: {}", fix.fix_id));
    }
    if reviewer == fix.submitted_by {
        return Err(format!(
            "修复提交者不可自审（separation）: reviewer={reviewer:?} submitted_by={:?}",
            fix.submitted_by
        ));
    }
    if at_ms == 0 {
        return Err(format!("复核时间不得为 0（at_ms）: {}", fix.fix_id));
    }
    if fix.reviewed {
        if fix.reviewed_by == reviewer && fix.review_accepted == accepted {
            return Ok(());
        }
        return Err(format!(
            "修复版本已复核且结论不一致（already-reviewed）: {} reviewed_by={:?} accepted={}",
            fix.fix_id, fix.reviewed_by, fix.review_accepted
        ));
    }
    fix.reviewed = true;
    fix.reviewed_by = reviewer.to_string();
    fix.review_accepted = accepted;
    fix.reviewed_at_ms = at_ms;
    Ok(())
}

pub fn may_publish_knowledge(fix: &FixRecord) -> Result<(), String> {
    if !fix.reviewed {
        return Err(format!(
            "修复版本尚未经用户复核（user-review）: {}",
            fix.fix_id
        ));
    }
    if !fix.review_accepted {
        return Err(format!(
            "修复版本用户复核未通过（user-review-rejected）: {}",
            fix.fix_id
        ));
    }
    Ok(())
}

pub fn release_durations(timeline: &[TimelineEntry]) -> Result<Vec<DurationSegment>, String> {
    for entry in timeline {
        if entry.stage.trim().is_empty() {
            return Err(format!("时间线阶段名不得为空（timeline-stage）: {:?}", entry.stage));
        }
    }
    let mut segments = Vec::new();
    for pair in timeline.windows(2) {
        let (from, to) = (&pair[0], &pair[1]);
        if to.at_ms < from.at_ms {
            return Err(format!(
                "时间线时间戳倒序（timeline-order）: {}:{} -> {}:{}",
                from.stage, from.at_ms, to.stage, to.at_ms
            ));
        }
        segments.push(DurationSegment {
            from_stage: from.stage.clone(),
            to_stage: to.stage.clone(),
            elapsed_ms: to.at_ms - from.at_ms,
        });
    }
    Ok(segments)
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct IncidentStore {
    #[serde(default)]
    pub incidents: BTreeMap<String, IncidentEvent>,
    #[serde(default)]
    pub reports: BTreeMap<String, IncidentReport>,
    #[serde(default)]
    pub fixes: BTreeMap<String, FixRecord>,
    #[serde(default)]
    pub knowledge: BTreeMap<String, KnowledgeEntry>,
}

impl IncidentStore {
    pub fn open_incident(
        &mut self,
        incident: IncidentEvent,
        ticket_exists: bool,
    ) -> Result<(), String> {
        if self.incidents.contains_key(&incident.incident_id) {
            return Ok(());
        }
        if incident.incident_id.is_empty() || incident.incident_id.len() > 64 {
            return Err(format!(
                "事件 ID 不得为空或超过 64 字符（incident）: {:?}",
                incident.incident_id
            ));
        }
        for (label, value) in [
            ("组织", &incident.organization),
            ("空间", &incident.space_id),
            ("关联工单", &incident.ticket_id),
        ] {
            if value.is_empty() {
                return Err(format!(
                    "事件{label}不得为空（incident）: {}",
                    incident.incident_id
                ));
            }
        }
        if !ticket_exists {
            return Err(format!(
                "事件关联的工单不存在（ticket）: {}",
                incident.ticket_id
            ));
        }
        if incident.affected_services.is_empty() {
            return Err(format!(
                "受影响服务不得为空（services）: {}",
                incident.incident_id
            ));
        }
        let mut seen = BTreeSet::new();
        for service in &incident.affected_services {
            if service.is_empty() {
                return Err(format!(
                    "受影响服务不得含空串（services）: {}",
                    incident.incident_id
                ));
            }
            if !seen.insert(service.as_str()) {
                return Err(format!("受影响服务重复（services）: {service}"));
            }
        }
        if incident.recovery_attempts != 0
            || incident.recovery_succeeded
            || !incident.timeline.is_empty()
        {
            return Err(format!(
                "新事件必须处于初始态（incident-initial）: attempts={} succeeded={} timeline={}",
                incident.recovery_attempts,
                incident.recovery_succeeded,
                incident.timeline.len()
            ));
        }
        for evidence in &incident.evidence {
            validate_evidence(evidence)?;
        }
        let incident_id = incident.incident_id.clone();
        self.incidents.insert(incident_id, incident);
        Ok(())
    }

    pub fn add_evidence(
        &mut self,
        incident_id: &str,
        evidence: IncidentEvidence,
    ) -> Result<(), String> {
        let incident = self
            .incidents
            .get_mut(incident_id)
            .ok_or_else(|| format!("事件不存在（incident）: {incident_id}"))?;
        validate_evidence(&evidence)?;
        if let Some(existing) = incident
            .evidence
            .iter()
            .find(|found| found.evidence_id == evidence.evidence_id)
        {
            if existing == &evidence {
                return Ok(());
            }
            return Err(format!(
                "证据 ID 已存在且内容不一致（evidence-id）: {}",
                evidence.evidence_id
            ));
        }
        incident.evidence.push(evidence);
        Ok(())
    }

    pub fn record_report(&mut self, report: IncidentReport) -> Result<(), String> {
        let incident = self
            .incidents
            .get(&report.incident_id)
            .ok_or_else(|| format!("事件不存在（incident）: {}", report.incident_id))?;
        validate_report(incident, &report)?;
        if self.reports.contains_key(&report.report_id) {
            return Ok(());
        }
        self.reports.insert(report.report_id.clone(), report);
        Ok(())
    }

    pub fn record_recovery(
        &mut self,
        incident_id: &str,
        attempt: u32,
        succeeded: bool,
    ) -> Result<(), String> {
        let incident = self
            .incidents
            .get_mut(incident_id)
            .ok_or_else(|| format!("事件不存在（incident）: {incident_id}"))?;
        if attempt == 0 {
            return Err("恢复尝试号必须从 1 起（recovery-attempt）".into());
        }
        if attempt <= incident.recovery_attempts {
            if attempt == incident.recovery_attempts
                && succeeded == incident.recovery_succeeded
            {
                return Ok(());
            }
            return Err(format!(
                "恢复尝试号已记录且结果不一致（recovery-attempt）: 当前尝试号 {}，当前结果 {}",
                incident.recovery_attempts, incident.recovery_succeeded
            ));
        }
        let expected = incident.recovery_attempts + 1;
        if attempt != expected {
            return Err(format!(
                "恢复尝试号不连续（recovery-attempt: 期望尝试号 {expected}）: {attempt}"
            ));
        }
        incident.recovery_attempts = attempt;
        incident.recovery_succeeded = succeeded;
        Ok(())
    }

    pub fn register_fix(&mut self, fix: FixRecord) -> Result<(), String> {
        if self.fixes.contains_key(&fix.fix_id) {
            return Ok(());
        }
        if !self.incidents.contains_key(&fix.incident_id) {
            return Err(format!("事件不存在（incident）: {}", fix.incident_id));
        }
        if fix.fix_id.is_empty() || fix.fix_id.len() > 64 {
            return Err(format!(
                "修复记录 ID 不得为空或超过 64 字符（fix）: {:?}",
                fix.fix_id
            ));
        }
        for (label, value) in [
            ("版本标签", &fix.version_label),
            ("制品摘要", &fix.artifact_digest),
            ("提交人", &fix.submitted_by),
        ] {
            if value.is_empty() {
                return Err(format!("修复{label}不得为空（fix）: {}", fix.fix_id));
            }
        }
        if fix.reviewed
            || !fix.reviewed_by.is_empty()
            || fix.review_accepted
            || fix.reviewed_at_ms != 0
        {
            return Err(format!(
                "新修复版本必须处于未复核初始态（fix-initial）: {}",
                fix.fix_id
            ));
        }
        self.fixes.insert(fix.fix_id.clone(), fix);
        Ok(())
    }

    pub fn review_fix(
        &mut self,
        fix_id: &str,
        reviewer: &str,
        accepted: bool,
        at_ms: u64,
    ) -> Result<(), String> {
        let fix = self
            .fixes
            .get_mut(fix_id)
            .ok_or_else(|| format!("修复记录不存在（fix）: {fix_id}"))?;
        review_fix(fix, reviewer, accepted, at_ms)
    }

    pub fn publish_knowledge(&mut self, entry: KnowledgeEntry) -> Result<(), String> {
        if self.knowledge.contains_key(&entry.entry_id) {
            return Ok(());
        }
        if !self.incidents.contains_key(&entry.incident_id) {
            return Err(format!("事件不存在（incident）: {}", entry.incident_id));
        }
        let fix = self
            .fixes
            .get(&entry.fix_id)
            .ok_or_else(|| format!("修复记录不存在（fix）: {}", entry.fix_id))?;
        if fix.incident_id != entry.incident_id {
            return Err(format!(
                "知识条目事件与修复记录事件不符（incident）: {} != {}",
                entry.incident_id, fix.incident_id
            ));
        }
        if entry.entry_id.is_empty() || entry.entry_id.len() > 64 {
            return Err(format!(
                "知识条目 ID 不得为空或超过 64 字符（knowledge）: {:?}",
                entry.entry_id
            ));
        }
        if entry.title.is_empty() {
            return Err(format!("知识条目标题不得为空（title）: {}", entry.entry_id));
        }
        if entry.handling_steps.is_empty() {
            return Err(format!(
                "处置步骤不得为空（handling_steps）: {}",
                entry.entry_id
            ));
        }
        if entry.handling_steps.iter().any(String::is_empty) {
            return Err(format!(
                "处置步骤不得含空串（handling_steps）: {}",
                entry.entry_id
            ));
        }
        if entry.published_by.is_empty() {
            return Err(format!(
                "知识条目发布人不得为空（published_by）: {}",
                entry.entry_id
            ));
        }
        may_publish_knowledge(fix)?;
        if self
            .knowledge
            .values()
            .any(|found| found.fix_id == entry.fix_id)
        {
            return Err(format!(
                "该修复版本已有知识条目（knowledge-exists）: {}",
                entry.fix_id
            ));
        }
        self.knowledge.insert(entry.entry_id.clone(), entry);
        Ok(())
    }

    pub fn record_timeline(
        &mut self,
        incident_id: &str,
        entry: TimelineEntry,
    ) -> Result<(), String> {
        let incident = self
            .incidents
            .get_mut(incident_id)
            .ok_or_else(|| format!("事件不存在（incident）: {incident_id}"))?;
        if entry.stage.trim().is_empty() {
            return Err(format!("时间线阶段名不得为空（stage）: {:?}", entry.stage));
        }
        if entry.at_ms == 0 {
            return Err(format!(
                "时间线时间戳不得为 0（at_ms）: {}",
                entry.stage
            ));
        }
        if let Some(last) = incident.timeline.last() {
            if last.stage == entry.stage && last.at_ms == entry.at_ms {
                return Ok(());
            }
            if entry.at_ms < last.at_ms {
                return Err(format!(
                    "时间线时间戳倒序（timeline-order）: {}:{} -> {}:{}",
                    last.stage, last.at_ms, entry.stage, entry.at_ms
                ));
            }
        }
        incident.timeline.push(entry);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(id: &str, kind: EvidenceKind) -> IncidentEvidence {
        IncidentEvidence {
            evidence_id: id.into(),
            kind,
            ref_id: format!("ref-{id}"),
            summary: format!("摘要 {id}"),
            at_ms: 100,
        }
    }

    fn incident(incident_id: &str) -> IncidentEvent {
        IncidentEvent {
            incident_id: incident_id.into(),
            organization: "org-alpha".into(),
            space_id: "space-proj".into(),
            ticket_id: "tk-1".into(),
            release_id: "rel-1".into(),
            version_diff: "v1 -> v2".into(),
            affected_services: vec!["svc-a".into()],
            recovery_attempts: 0,
            recovery_succeeded: false,
            created_at_ms: 1_000,
            evidence: vec![
                evidence("ev-1", EvidenceKind::Alert),
                evidence("ev-2", EvidenceKind::Log),
            ],
            timeline: vec![],
        }
    }

    fn report(report_id: &str) -> IncidentReport {
        IncidentReport {
            report_id: report_id.into(),
            incident_id: "inc-1".into(),
            reported_by: "ops".into(),
            evidence_refs: vec!["ev-1".into(), "ev-2".into()],
            candidate_causes: vec![
                CandidateCause {
                    cause: "配置漂移".into(),
                    confidence: 70,
                    evidence_refs: vec!["ev-1".into()],
                },
                CandidateCause {
                    cause: "资源争用".into(),
                    confidence: 30,
                    evidence_refs: vec!["ev-2".into()],
                },
            ],
            recap: "复盘：回退并复测".into(),
            at_ms: 500,
        }
    }

    fn fix_record(fix_id: &str, submitted_by: &str) -> FixRecord {
        FixRecord {
            fix_id: fix_id.into(),
            incident_id: "inc-1".into(),
            version_label: "v2.0.1".into(),
            artifact_digest: "sha256:fix".into(),
            submitted_by: submitted_by.into(),
            reviewed: false,
            reviewed_by: String::new(),
            review_accepted: false,
            reviewed_at_ms: 0,
        }
    }

    #[test]
    fn incident_evidence_report_and_escalation_rules() {
        // 恢复失败转研发
        assert!(!must_escalate_to_dev(0, false));
        assert!(!must_escalate_to_dev(0, true));
        assert!(!must_escalate_to_dev(1, true));
        assert!(must_escalate_to_dev(1, false));
        assert!(must_escalate_to_dev(3, false));

        // 证据校验
        let ev = evidence("ev-1", EvidenceKind::Alert);
        assert!(validate_evidence(&ev).is_ok());
        for mutate in [
            |e: &mut IncidentEvidence| e.evidence_id.clear(),
            |e: &mut IncidentEvidence| e.ref_id.clear(),
            |e: &mut IncidentEvidence| e.summary.clear(),
        ] {
            let mut bad = ev.clone();
            mutate(&mut bad);
            let err = validate_evidence(&bad).unwrap_err();
            assert!(err.contains("evidence"), "{err}");
        }

        // 报告校验全部规则
        let inc = incident("inc-1");
        let good = report("rep-1");
        assert!(validate_report(&inc, &good).is_ok());
        let mut bad = good.clone();
        bad.report_id.clear();
        assert!(validate_report(&inc, &bad).is_err());
        let mut bad = good.clone();
        bad.report_id = "r".repeat(65);
        assert!(validate_report(&inc, &bad).is_err());
        let mut bad = good.clone();
        bad.incident_id = "inc-2".into();
        assert!(validate_report(&inc, &bad).unwrap_err().contains("incident"));
        let mut bad = good.clone();
        bad.reported_by.clear();
        assert!(validate_report(&inc, &bad).is_err());
        let mut bad = good.clone();
        bad.evidence_refs.clear();
        assert!(validate_report(&inc, &bad).unwrap_err().contains("evidence"));
        let mut bad = good.clone();
        bad.evidence_refs = vec!["ev-1".into(), "ev-1".into()];
        assert!(validate_report(&inc, &bad).unwrap_err().contains("evidence"));
        let mut bad = good.clone();
        bad.evidence_refs = vec!["ev-unknown".into()];
        let err = validate_report(&inc, &bad).unwrap_err();
        assert!(err.contains("evidence: 未知证据引用"), "{err}");
        let mut bad = good.clone();
        bad.candidate_causes.clear();
        assert!(validate_report(&inc, &bad).is_err());
        let mut bad = good.clone();
        bad.candidate_causes[0].cause.clear();
        assert!(validate_report(&inc, &bad).unwrap_err().contains("cause"));
        let mut bad = good.clone();
        bad.candidate_causes[0].confidence = 101;
        assert!(validate_report(&inc, &bad).unwrap_err().contains("confidence"));
        let mut bad = good.clone();
        bad.evidence_refs = vec!["ev-1".into()];
        // ev-2 真实存在但未列入报告证据
        assert!(validate_report(&inc, &bad).unwrap_err().contains("evidence-ref"));
        let mut bad = good.clone();
        bad.candidate_causes[0].evidence_refs.clear();
        assert!(validate_report(&inc, &bad).unwrap_err().contains("evidence-ref"));
        let mut bad = good.clone();
        bad.recap.clear();
        assert!(validate_report(&inc, &bad).unwrap_err().contains("recap"));

        // review_fix：separation / at_ms / already-reviewed 幂等
        let mut fix = fix_record("fix-1", "dev");
        assert!(review_fix(&mut fix, "", true, 10).unwrap_err().contains("reviewer"));
        assert!(review_fix(&mut fix, "dev", true, 10).unwrap_err().contains("separation"));
        assert!(review_fix(&mut fix, "user", true, 0).unwrap_err().contains("at_ms"));
        review_fix(&mut fix, "user", true, 500).unwrap();
        assert!(fix.reviewed);
        assert_eq!(fix.reviewed_by, "user");
        assert!(fix.review_accepted);
        assert_eq!(fix.reviewed_at_ms, 500);
        assert!(review_fix(&mut fix, "user", true, 600).is_ok(), "同复核幂等忽略");
        assert_eq!(fix.reviewed_at_ms, 500, "幂等不得改写复核时间");
        assert!(review_fix(&mut fix, "user", false, 600)
            .unwrap_err()
            .contains("already-reviewed"));

        // may_publish_knowledge 两拒 + 放行
        let mut unreviewed = fix_record("fix-2", "dev");
        assert!(may_publish_knowledge(&unreviewed).unwrap_err().contains("user-review"));
        unreviewed.reviewed = true;
        unreviewed.review_accepted = false;
        assert!(may_publish_knowledge(&unreviewed)
            .unwrap_err()
            .contains("user-review-rejected"));
        unreviewed.review_accepted = true;
        assert!(may_publish_knowledge(&unreviewed).is_ok());
    }

    #[test]
    fn release_durations_preserves_full_rollout_timeline() {
        assert!(release_durations(&[]).unwrap().is_empty());
        let single = vec![TimelineEntry { stage: "reported".into(), at_ms: 1000 }];
        assert!(release_durations(&single).unwrap().is_empty());

        let timeline = vec![
            TimelineEntry { stage: "reported".into(), at_ms: 1000 },
            TimelineEntry { stage: "triaged".into(), at_ms: 1600 },
            TimelineEntry { stage: "escalated".into(), at_ms: 2600 },
            TimelineEntry { stage: "fixed".into(), at_ms: 4200 },
            TimelineEntry { stage: "reviewed".into(), at_ms: 5000 },
            TimelineEntry { stage: "closed".into(), at_ms: 6800 },
        ];
        let segments = release_durations(&timeline).unwrap();
        let pairs: Vec<(&str, &str, u64)> = segments
            .iter()
            .map(|s| (s.from_stage.as_str(), s.to_stage.as_str(), s.elapsed_ms))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("reported", "triaged", 600),
                ("triaged", "escalated", 1000),
                ("escalated", "fixed", 1600),
                ("fixed", "reviewed", 800),
                ("reviewed", "closed", 1800),
            ]
        );

        let bad_stage = vec![
            TimelineEntry { stage: "reported".into(), at_ms: 100 },
            TimelineEntry { stage: "  ".into(), at_ms: 200 },
        ];
        assert!(release_durations(&bad_stage)
            .unwrap_err()
            .contains("timeline-stage"));
        let bad_order = vec![
            TimelineEntry { stage: "reported".into(), at_ms: 200 },
            TimelineEntry { stage: "triaged".into(), at_ms: 100 },
        ];
        assert!(release_durations(&bad_order)
            .unwrap_err()
            .contains("timeline-order"));
    }

    #[test]
    fn incident_store_gates_evidence_reports_recovery_and_knowledge() {
        let mut store = IncidentStore::default();
        let mut inc = incident("inc-1");
        inc.recovery_attempts = 1;
        assert!(store
            .open_incident(inc.clone(), true)
            .unwrap_err()
            .contains("incident-initial"));
        inc.recovery_attempts = 0;
        assert!(store
            .open_incident(inc.clone(), false)
            .unwrap_err()
            .contains("ticket"));
        let mut bad_svc = inc.clone();
        bad_svc.affected_services = vec!["".into()];
        assert!(store
            .open_incident(bad_svc, true)
            .unwrap_err()
            .contains("services"));
        let mut bad_svc = inc.clone();
        bad_svc.affected_services = vec!["a".into(), "a".into()];
        assert!(store
            .open_incident(bad_svc, true)
            .unwrap_err()
            .contains("services"));
        store.open_incident(inc.clone(), true).unwrap();
        let mut dup = inc.clone();
        dup.version_diff = "changed".into();
        store.open_incident(dup, true).unwrap();
        assert_eq!(store.incidents["inc-1"], inc, "重复 open 幂等忽略");

        // evidence 追加与幂等/冲突
        let ev3 = evidence("ev-3", EvidenceKind::Trace);
        store.add_evidence("inc-1", ev3.clone()).unwrap();
        store.add_evidence("inc-1", ev3.clone()).unwrap();
        let mut conflict = ev3.clone();
        conflict.summary = "different".into();
        assert!(store
            .add_evidence("inc-1", conflict)
            .unwrap_err()
            .contains("evidence-id"));
        assert!(store
            .add_evidence("missing", evidence("ev-x", EvidenceKind::Log))
            .unwrap_err()
            .contains("incident"));
        assert_eq!(store.incidents["inc-1"].evidence.len(), 3);

        // report 入库与重复幂等
        store.record_report(report("rep-1")).unwrap();
        let mut dup_rep = report("rep-1");
        dup_rep.recap = "changed".into();
        store.record_report(dup_rep).unwrap();
        assert_eq!(store.reports["rep-1"].recap, "复盘：回退并复测");
        let mut orphan = report("rep-x");
        orphan.incident_id = "missing".into();
        assert!(store
            .record_report(orphan)
            .unwrap_err()
            .contains("incident"));

        // recovery 顺序与幂等
        assert!(store
            .record_recovery("inc-1", 0, false)
            .unwrap_err()
            .contains("recovery-attempt"));
        assert!(store
            .record_recovery("inc-1", 2, false)
            .unwrap_err()
            .contains("recovery-attempt: 期望尝试号 1"));
        store.record_recovery("inc-1", 1, true).unwrap();
        store.record_recovery("inc-1", 1, true).unwrap();
        assert!(store
            .record_recovery("inc-1", 1, false)
            .unwrap_err()
            .contains("recovery-attempt"));
        assert_eq!(store.incidents["inc-1"].recovery_attempts, 1);
        assert!(store.incidents["inc-1"].recovery_succeeded);

        // fix 初始态与幂等
        let mut bad_fix = fix_record("fix-bad", "dev");
        bad_fix.reviewed = true;
        assert!(store
            .register_fix(bad_fix)
            .unwrap_err()
            .contains("fix-initial"));
        let fix = fix_record("fix-1", "dev");
        store.register_fix(fix.clone()).unwrap();
        let mut dup_fix = fix.clone();
        dup_fix.version_label = "v9".into();
        store.register_fix(dup_fix).unwrap();
        assert_eq!(store.fixes["fix-1"], fix, "重复 fix 入库幂等忽略");

        // review 后才能发布知识；重复知识条目拒
        let entry = |entry_id: &str, fix_id: &str| KnowledgeEntry {
            entry_id: entry_id.into(),
            incident_id: "inc-1".into(),
            fix_id: fix_id.into(),
            title: "回退并复测".into(),
            handling_steps: vec!["停止扩批".into(), "授权回退".into()],
            published_by: "dev".into(),
            at_ms: 900,
        };
        assert!(store
            .publish_knowledge(entry("kn-1", "fix-1"))
            .unwrap_err()
            .contains("user-review"));
        store.review_fix("fix-1", "user", true, 500).unwrap();
        store.publish_knowledge(entry("kn-1", "fix-1")).unwrap();
        let mut dup_kn = entry("kn-1", "fix-1");
        dup_kn.title = "changed".into();
        store.publish_knowledge(dup_kn).unwrap();
        assert_eq!(store.knowledge["kn-1"].title, "回退并复测");
        assert!(store
            .publish_knowledge(entry("kn-2", "fix-1"))
            .unwrap_err()
            .contains("knowledge-exists"));
        assert!(store
            .review_fix("missing-fix", "user", true, 500)
            .unwrap_err()
            .contains("fix"));
        let mut wrong_incident = entry("kn-3", "fix-1");
        wrong_incident.incident_id = "inc-other".into();
        assert!(store
            .publish_knowledge(wrong_incident)
            .is_err());

        // timeline 门禁与幂等
        assert!(store
            .record_timeline("inc-1", TimelineEntry { stage: "  ".into(), at_ms: 100 })
            .unwrap_err()
            .contains("stage"));
        assert!(store
            .record_timeline("inc-1", TimelineEntry { stage: "reported".into(), at_ms: 0 })
            .unwrap_err()
            .contains("at_ms"));
        store
            .record_timeline("inc-1", TimelineEntry { stage: "reported".into(), at_ms: 1000 })
            .unwrap();
        store
            .record_timeline("inc-1", TimelineEntry { stage: "reported".into(), at_ms: 1000 })
            .unwrap();
        assert_eq!(store.incidents["inc-1"].timeline.len(), 1, "重复末项幂等");
        assert!(store
            .record_timeline("inc-1", TimelineEntry { stage: "triaged".into(), at_ms: 900 })
            .unwrap_err()
            .contains("timeline-order"));
        store
            .record_timeline("inc-1", TimelineEntry { stage: "triaged".into(), at_ms: 1600 })
            .unwrap();
        assert_eq!(store.incidents["inc-1"].timeline.len(), 2);
    }
}
