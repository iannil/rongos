use super::{FactoryStateSnapshot, Signed, SpaceStore};
use crate::build::{case_is_current, RunKind, RunOutcome};
use crate::incident::may_publish_knowledge;
use crate::market::{ComponentVersion, GrantSubject, UsageRecord, VersionStatus};
use crate::metrics::operations::VerifiedUse;
use crate::tickets::TicketStatus;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reuse {
    pub usage_id: String,
    pub event_id: String,
    pub entry_id: String,
    pub run_id: String,
    pub baseline_minutes: u64,
    pub actual_minutes: u64,
    pub review_minutes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credit {
    pub record: Signed<Reuse>,
    pub usage: UsageRecord,
    pub source_space: String,
    pub source_project: String,
    #[serde(default)]
    pub consumer_project: Option<String>,
    pub ticket_id: String,
    pub incident_id: String,
    pub fix_id: String,
    pub build_id: String,
    pub report_id: String,
    pub report_digest: String,
    pub workflow_id: String,
    pub revision: u32,
}

impl Credit {
    // 旧收益只能在原消费项目字段已与读数项目相等时入账。
    pub fn consumer_project(&self) -> &str {
        self.consumer_project.as_deref().unwrap_or(&self.usage.consumer_project_id)
    }

    pub fn projects_match(&self, spaces: &SpaceStore) -> bool {
        spaces.project_of(&self.source_space) == Some(&self.source_project)
            && spaces.project_of(&self.usage.consumer_space_id) == Some(self.consumer_project())
    }
}

impl Reuse {
    // T2 的两项均为无符号数。以基线减去总成本，原始三项独立保留，超支不截零。
    pub fn verified(&self) -> Option<VerifiedUse> {
        Some(VerifiedUse {
            event_id: self.event_id.clone(),
            saved_minutes: self.baseline_minutes,
            review_minutes: self.actual_minutes.checked_add(self.review_minutes)?,
        })
    }
}

impl FactoryStateSnapshot {
    pub(super) fn credit(&mut self, r: &Reuse, actor: &str, at_ms: u64) -> Result<bool, String> {
        if let Some(old) = self.feedback.uses.get(&r.usage_id) {
            if !old.projects_match(&self.spaces) {
                return Err("复用项目归属已变更".into());
            }
            return old.record.retry(r, actor);
        }
        let credit = self.evidence(r, actor, at_ms).ok_or("复用证据不足或不匹配")?;
        self.feedback.uses.insert(r.usage_id.clone(), credit);
        Ok(true)
    }

    fn evidence(&self, r: &Reuse, actor: &str, at_ms: u64) -> Option<Credit> {
        let row = self.observation(&r.event_id)?;
        let event = &row.source.event;
        let usage = self.market.usage(&r.usage_id)?;
        let projects = self.market.verified_projects(&self.spaces, usage)?;
        let version = self.market.version(&usage.component_id, &usage.version)?;
        let org = &event.organization;
        let owner = &version.space_id;
        r.verified()?;
        if r.baseline_minutes == 0
            || usage.usage_id != r.usage_id
            || &usage.organization != org
            || usage.consumer_space_id != event.space_id
            || projects.consumer_project != row.reading.project
            || row.reading.reuse_id.as_ref() != Some(&r.usage_id)
            || usage.at_ms > row.reading.occurred_ms
            || &version.organization != org
            || version.status != VersionStatus::Controlled
            || version.component_id != usage.component_id
            || version.version != usage.version
            || version.artifact_digest != usage.artifact_digest
        {
            return None;
        }
        // 授权按实际消费时刻核对。撤回禁止新增入账，历史读数不再查当前状态。
        if owner != &event.space_id || usage.grant_id.is_some() {
            let grant = self.market.grants.get(usage.grant_id.as_ref()?)?;
            if grant.at_ms > usage.at_ms {
                return None;
            }
            self.market
                .grant_applies(
                    grant,
                    &GrantSubject {
                        organization: org,
                        owner_space_id: owner,
                        component_id: &usage.component_id,
                        version: &usage.version,
                        artifact_digest: &usage.artifact_digest,
                        digest_only: false,
                    },
                    &event.space_id,
                    usage.at_ms,
                )
                .ok()?;
        }
        let entry = self.incidents.knowledge.get(&r.entry_id)?;
        let fix = self.incidents.fixes.get(&entry.fix_id)?;
        let incident = self.incidents.incidents.get(&entry.incident_id)?;
        let ticket = self.tickets.get(&incident.ticket_id)?;
        may_publish_knowledge(fix).ok()?;
        if !matches!(ticket.status, TicketStatus::Resolved { .. } | TicketStatus::Closed)
            || &ticket.space_id != owner
            || &incident.space_id != owner
            || &incident.organization != org
            || fix.incident_id != incident.incident_id
            || fix.version_label != usage.version
            || fix.artifact_digest != usage.artifact_digest
            || entry.at_ms > usage.at_ms
        {
            return None;
        }
        let (build, report) = self.regression(version, &r.run_id)?;
        Some(Credit {
            record: Signed { input: r.clone(), actor: actor.into(), at_ms },
            usage: usage.clone(),
            source_space: owner.clone(),
            source_project: projects.source_project.clone(),
            consumer_project: Some(projects.consumer_project.clone()),
            ticket_id: ticket.id.clone(),
            incident_id: incident.incident_id.clone(),
            fix_id: fix.fix_id.clone(),
            build_id: build.build_id.clone(),
            report_id: report.report_id.clone(),
            report_digest: report.digest.clone(),
            workflow_id: event.workflow_id.clone(),
            revision: row.reading.revision,
        })
    }

    fn regression(
        &self,
        version: &ComponentVersion,
        run_id: &str,
    ) -> Option<(&crate::build::IsolatedBuild, &crate::build::TestReport)> {
        let org = &version.organization;
        let owner = &version.space_id;
        let quality = version.quality.as_ref()?;
        let build = self.builds.builds.get(&quality.build_id)?;
        let run = self.builds.runs.get(run_id)?;
        let report = self.builds.reports.get(&run.report_id)?;
        self.builds.build_is_current(&self.designs, build).ok()?;
        if &build.organization != org
            || &build.space_id != owner
            || build.artifact_digest != version.artifact_digest
            || run.build_id != build.build_id
            || &run.organization != org
            || &run.space_id != owner
            || run.stale.is_some()
            || !matches!(run.kind, RunKind::UnitTest | RunKind::IntegrationTest)
            || self.builds.latest_run(&build.build_id, run.kind)? != run
            || run.outcome != RunOutcome::Passed
            || !quality.report_ids.contains(&run.report_id)
            || report.build_id != build.build_id
            || &report.organization != org
            || &report.space_id != owner
            || report.stale.is_some()
            || report.kind != run.kind
            || report.digest != run.report_digest
        {
            return None;
        }
        for case in &run.case_results {
            case_is_current(&self.designs, &case.case_id).ok()?;
        }
        Some((build, report))
    }
}
