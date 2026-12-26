//! 08.3 按需求列覆盖缺口、三库晋升测试报告闸门、流水线故障转交运维工单与发布反查
//! （分册 08 产品接入第三步）。
//!
//! 领域：
//! - 按组织/空间聚合的需求覆盖缺口报告（每条需求条目逐项列出：有无用例、有无当前有效
//!   构建、四类通过报告是否齐备、是否被 08.1 失效、是否有待复核用例、覆盖结果）。
//!   判定复用 08.2 `coverage_report` 与 `build_coverage::covered`，不另造口径。
//! - 三库晋升的**报告前置闸门**：同一制品摘要从开发库送受控库、再送产品库，须有与该
//!   摘要匹配且当前有效的完整测试报告（四类通过报告 + 需求覆盖无缺口）；缺报告、摘要
//!   错配、旧报告重投一律拒绝。送产品库另须独立 QA 签署（沿 09.3 `QualityApprove` /
//!   `ApprovalBinding` / `may_sign` 语义，决策时刻重核，不新增平行审批）。
//! - 流水线故障记录与转交运维工单（复用 `tickets::TicketStore`，不另起工单系统）。
//! - 发布记录与从发布版本/制品摘要反查七类活动与责任人（2.03）。
//!
//! 归档标签（逐字写在 `GovernanceAudit.reason` 开头）：正常通过 `covered`；缺报告、摘要
//! 错配、旧报告重投与覆盖缺口 `missing-report`；失效后经重建重新通过 `rebuilt`。
//!
//! 边界：不做真实流水线 / CI / 运维工单系统 / 运行监测系统对接——故障、工单、发布与
//! 运行监测均为记录面与闸门口径；真实对接属专项规格（未取得真实环境记录时保持未验）。

use crate::build::{
    case_is_current, current_item, BuildStore, CaseReviewState, CoverageReport, GateReportEntry,
    RunKind, RunOutcome, TestReport,
};
use crate::design::{DesignStore, ReviewConclusion};
use crate::ids::{is_safe_id, is_safe_version};
use crate::promotion::{
    ApprovalRecord, LibraryStage, PromotionRecord, PromotionRequest, PromotionStore, RecheckContext,
    RecheckOutcome, AUDIT_LABEL_APPROVAL_REJECTED, AUDIT_LABEL_QUALITY_EXPIRED,
    AUDIT_LABEL_UNASSESSED,
};
use crate::provenance::ProvenanceStore;
use crate::requirements::RequirementStore;
use crate::standards::StandardsStore;
use crate::tickets::{Ticket, TicketParty, TicketStatus, TicketStore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 08.3 归档标签：正常通过（与 08.2 同一字面量，不另造）。
pub use crate::build::{
    AUDIT_LABEL_BUILD_COVERED as AUDIT_LABEL_RELEASE_COVERED,
    AUDIT_LABEL_BUILD_MISSING_REPORT as AUDIT_LABEL_RELEASE_MISSING_REPORT,
    AUDIT_LABEL_BUILD_REBUILT as AUDIT_LABEL_RELEASE_REBUILT,
};

/// 08.3 审计标签（查询路径）：按需求列覆盖缺口。
pub const AUDIT_LABEL_RELEASE_COVERAGE: &str = "requirement-coverage";
/// 08.3 审计标签（查询路径）：晋升报告闸门校验与旧报告重投校验。
pub const AUDIT_LABEL_RELEASE_GATE: &str = "report-gate";
/// 08.3 审计标签（写路径）：报告闸门晋升。
pub const AUDIT_LABEL_RELEASE_PROMOTION: &str = "report-gated-promotion";
/// 08.3 审计标签（写路径）：发布记录登记。
pub const AUDIT_LABEL_RELEASE_RECORD: &str = "release-record";
/// 08.3 审计标签（查询路径）：发布反查七类活动。
pub const AUDIT_LABEL_RELEASE_TRACE: &str = "release-trace";
/// 08.3 审计标签（写路径）：流水线故障登记。
pub const AUDIT_LABEL_PIPELINE_FAILURE: &str = "pipeline-failure";
/// 08.3 审计标签（写路径）：流水线故障转交运维工单。
pub const AUDIT_LABEL_PIPELINE_HANDOFF: &str = "ops-ticket-handoff";

/// 报告闸门拒绝的专用原因（写在 `missing-report` 归档标签之后；错误与审计都点名）。
pub const REPORT_GATE_REASON_MISSING: &str = "缺报告";
/// 报告闸门拒绝的专用原因：报告在档但结论未通过。
pub const REPORT_GATE_REASON_NOT_PASSED: &str = "报告未通过";
/// 报告闸门拒绝的专用原因：报告绑定构建的制品摘要 ≠ 晋升制品摘要。
pub const REPORT_GATE_REASON_DIGEST_MISMATCH: &str = "摘要错配";
/// 报告闸门拒绝的专用原因：来自已失效构建 / 已修订变更旧版本 / 已被重建取代的旧报告。
pub const REPORT_GATE_REASON_STALE: &str = "旧报告重投";
/// 报告闸门拒绝的专用原因：需求覆盖存在缺口（不做豁免）。
pub const REPORT_GATE_REASON_COVERAGE_GAP: &str = "覆盖缺口";
/// 报告闸门拒绝的专用原因：需求覆盖无法核对（变更未声明必测条目 / 必测条目在空间内不存在）
/// ——这不是「缺口」，不制造缺口行，显式拒绝并点名原因。
pub const REPORT_GATE_REASON_COVERAGE_UNVERIFIABLE: &str = "覆盖不可核对";

/// 标识（发布 ID / 故障 ID / 工单 ID / 报告 ID）的字节上限。
pub const MAX_RELEASE_ID_BYTES: usize = 48;
/// 发布版本标签的字节上限。
pub const MAX_RELEASE_VERSION_BYTES: usize = 32;
/// 故障描述 / 证据引用的字节上限。
pub const MAX_RELEASE_TEXT_BYTES: usize = 2048;
/// 制品摘要的字节上限（与 08.2 同口径）。
pub const MAX_RELEASE_DIGEST_BYTES: usize = 4096;

fn check_id(what: &str, value: &str) -> Result<(), String> {
    if !is_safe_id(value, MAX_RELEASE_ID_BYTES) {
        return Err(format!(
            "{what}非法（须为小写字母数字与 . _ -，≤{MAX_RELEASE_ID_BYTES} 字节）: {value:?}"
        ));
    }
    Ok(())
}

fn check_text(what: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what}不能为空"));
    }
    if value.len() > max {
        return Err(format!("{what}超过 {max} 字节上限"));
    }
    Ok(())
}

fn check_digest(what: &str, value: &str) -> Result<(), String> {
    check_text(what, value, MAX_RELEASE_DIGEST_BYTES)
}

// —— 按需求列覆盖缺口 ——

/// 覆盖缺口的成因（逐项列出；一项需求可同时有多个成因）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageGapReason {
    /// 需求条目没有任何用例。
    NoCase,
    /// 用例的 08.1 依赖已失效（接口版本变更），其结果不计入覆盖。
    InvalidatedCase,
    /// 用例待复核（需求条目已修订）。
    NeedsReviewCase,
    /// 没有当前有效的通过构建。
    NoCurrentBuild,
    /// 缺四类报告中的任一类。
    MissingReport,
    /// 四类报告中有一类结论未通过。
    ReportNotPassed,
    /// 有未通过用例。
    FailedCase,
    /// 没有用例通过（08.2 覆盖率口径下的未覆盖）。
    NotCovered,
}

impl CoverageGapReason {
    pub fn as_label(self) -> &'static str {
        match self {
            CoverageGapReason::NoCase => "no-case",
            CoverageGapReason::InvalidatedCase => "invalidated-case",
            CoverageGapReason::NeedsReviewCase => "needs-review-case",
            CoverageGapReason::NoCurrentBuild => "no-current-build",
            CoverageGapReason::MissingReport => "missing-report",
            CoverageGapReason::ReportNotPassed => "report-not-passed",
            CoverageGapReason::FailedCase => "failed-case",
            CoverageGapReason::NotCovered => "not-covered",
        }
    }
}

/// 一条需求条目的覆盖现状（逐项列出，不静默省略）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequirementCoverageEntry {
    pub item_id: String,
    pub set_id: String,
    pub rev: u64,
    pub organization: String,
    pub space_id: String,
    /// 绑定该条目的用例（升序）。
    pub case_ids: Vec<String>,
    /// 待复核用例（需求条目修订后显式标记）。
    pub needs_review_cases: Vec<String>,
    /// 08.1 依赖已失效的用例（接口版本变更致失效）。
    pub invalidated_cases: Vec<String>,
    /// 有无当前有效构建（`build_is_current`）。
    pub has_current_build: bool,
    /// 当前有效构建 ID（无则空串）。
    pub build_id: String,
    /// 没有当前有效构建时的原因（无则空串）。
    pub build_detail: String,
    /// 缺的四类报告（按 `RunKind::ALL` 次序）。
    pub missing_report_kinds: Vec<String>,
    /// 结论未通过的四类报告。
    pub failing_report_kinds: Vec<String>,
    /// 覆盖结果：真 = `covered`；否则 `gap_reasons` 逐项列出。
    pub covered: bool,
    /// 缺口成因（逐项；空 = 已覆盖）。
    pub gap_reasons: Vec<String>,
}

/// 一条覆盖缺口（需求条目 × 成因）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequirementCoverageGap {
    pub item_id: String,
    pub reason: String,
    pub detail: String,
}

/// 按组织/空间聚合的需求覆盖缺口报告。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequirementCoverageReport {
    pub organization: String,
    pub space_id: String,
    pub entries: Vec<RequirementCoverageEntry>,
    /// 缺口逐项列出（条目 × 成因；同一成因同一条目只列一次）。
    pub gaps: Vec<RequirementCoverageGap>,
    pub covered_items: Vec<String>,
    /// 全部条目均已覆盖（缺口列表为空）。
    pub covered: bool,
}

/// 该（组织, 空间）现行需求条目：每个需求集取最高修订的条目集（升序、去重）。
fn scope_items(
    requirements: &RequirementStore,
    organization: &str,
    space_id: &str,
) -> Vec<(String, u64, String)> {
    let mut latest: BTreeMap<&str, &crate::requirements::RequirementSetRecord> = BTreeMap::new();
    for set in requirements.sets.values() {
        if set.organization != organization || set.space_id != space_id {
            continue;
        }
        let replace = match latest.get(set.set_id.as_str()) {
            Some(current) => set.rev > current.rev,
            None => true,
        };
        if replace {
            latest.insert(set.set_id.as_str(), set);
        }
    }
    let mut out: Vec<(String, u64, String)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for set in latest.values() {
        for item in &set.items {
            if seen.insert(item.item_id.clone()) {
                out.push((item.item_id.clone(), set.rev, set.set_id.clone()));
            }
        }
    }
    out.sort();
    out
}

/// 一条需求条目的覆盖现状（判定复用 08.2：当前有效构建取 `build_is_current`，覆盖结果取
/// `coverage_report`——其内部即 `build_coverage::covered`）。
fn coverage_entry(
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    organization: &str,
    space_id: &str,
    item_id: &str,
    set_id: &str,
    rev: u64,
) -> (RequirementCoverageEntry, Vec<RequirementCoverageGap>) {
    let mut gaps: Vec<(CoverageGapReason, String)> = Vec::new();
    let mut push = |reason: CoverageGapReason, detail: String| {
        if !gaps.iter().any(|(existing, _)| *existing == reason) {
            gaps.push((reason, detail));
        }
    };

    let case_ids: Vec<String> = builds
        .cases
        .values()
        .filter(|case| {
            case.organization == organization
                && case.space_id == space_id
                && case.requirement_item_id == item_id
        })
        .map(|case| case.case_id.clone())
        .collect();
    let mut needs_review_cases: Vec<String> = Vec::new();
    let mut invalidated_cases: Vec<String> = Vec::new();
    for case_id in &case_ids {
        let Some(case) = builds.cases.get(case_id) else {
            continue;
        };
        if case_is_current(designs, case_id).is_err() {
            invalidated_cases.push(case_id.clone());
            continue;
        }
        if matches!(
            builds.case_review_state(requirements, case),
            CaseReviewState::NeedsReview { .. }
        ) {
            needs_review_cases.push(case_id.clone());
        }
    }

    if case_ids.is_empty() {
        push(
            CoverageGapReason::NoCase,
            format!("需求条目 {item_id} 没有用例（06 条目 → 08.2 用例登记）"),
        );
    }
    if !invalidated_cases.is_empty() {
        push(
            CoverageGapReason::InvalidatedCase,
            format!(
                "需求条目 {item_id} 的用例 {} 的 08.1 依赖已失效（接口版本变更），其结果不计入覆盖",
                invalidated_cases.join("、")
            ),
        );
    }
    if !needs_review_cases.is_empty() {
        push(
            CoverageGapReason::NeedsReviewCase,
            format!(
                "需求条目 {item_id} 的用例 {} 待复核（需求条目已修订），不计入覆盖",
                needs_review_cases.join("、")
            ),
        );
    }

    // 当前有效构建：绑定该条目的变更所派生的构建中，`build_is_current` 通过且最新的一条。
    let candidates: Vec<&crate::build::IsolatedBuild> = builds
        .builds
        .values()
        .filter(|build| build.organization == organization && build.space_id == space_id)
        .filter(|build| {
            builds
                .changes
                .get(&build.change_id)
                .is_some_and(|change| change.requirement_items.iter().any(|item| item == item_id))
        })
        .collect();
    let mut current: Option<&crate::build::IsolatedBuild> = None;
    let mut first_error = String::new();
    for build in &candidates {
        match builds.build_is_current(designs, build) {
            Ok(()) => {
                let better = match current {
                    Some(best) => {
                        (build.at_ms, build.build_id.as_str()) > (best.at_ms, best.build_id.as_str())
                    }
                    None => true,
                };
                if better {
                    current = Some(build);
                }
            }
            Err(msg) => {
                if first_error.is_empty() {
                    first_error = format!("{}: {msg}", build.build_id);
                }
            }
        }
    }

    let mut missing_report_kinds: Vec<String> = Vec::new();
    let mut failing_report_kinds: Vec<String> = Vec::new();
    // 四类报告按「当前有效构建（无则最近一条候选构建）」逐类核对并列明缺失
    let report_build = current.or_else(|| {
        candidates
            .iter()
            .copied()
            .max_by(|a, b| (a.at_ms, a.build_id.as_str()).cmp(&(b.at_ms, b.build_id.as_str())))
    });
    if let Some(build) = report_build {
        for kind in RunKind::ALL {
            match builds.latest_run(&build.build_id, kind) {
                None => missing_report_kinds.push(kind.name().to_string()),
                Some(run) if run.stale.is_some() => missing_report_kinds.push(kind.name().to_string()),
                Some(run) if run.outcome == RunOutcome::Failed => {
                    failing_report_kinds.push(kind.name().to_string());
                }
                Some(_) => {}
            }
        }
    }
    let (has_current_build, build_id, build_detail) = match current {
        None => {
            let detail = if candidates.is_empty() {
                format!("需求条目 {item_id} 没有绑定该条目的构建")
            } else {
                format!(
                    "需求条目 {item_id} 绑定该条目的构建共 {} 条，均非当前有效通过构建（首条 {first_error}）",
                    candidates.len()
                )
            };
            push(CoverageGapReason::NoCurrentBuild, detail.clone());
            if let Some(build) = report_build {
                if !missing_report_kinds.is_empty() {
                    push(
                        CoverageGapReason::MissingReport,
                        format!(
                            "最近构建 {} 缺少{}报告（同一构建须有规则检查、单元测试、集成测试与性能测试四类报告）",
                            build.build_id,
                            missing_report_kinds.join("、")
                        ),
                    );
                }
                if !failing_report_kinds.is_empty() {
                    push(
                        CoverageGapReason::ReportNotPassed,
                        format!(
                            "最近构建 {} 的{}报告未通过",
                            build.build_id,
                            failing_report_kinds.join("、")
                        ),
                    );
                }
            }
            (false, String::new(), detail)
        }
        Some(build) => {
            if !missing_report_kinds.is_empty() {
                push(
                    CoverageGapReason::MissingReport,
                    format!(
                        "构建 {} 缺少{}报告（同一构建须有规则检查、单元测试、集成测试与性能测试四类报告）",
                        build.build_id,
                        missing_report_kinds.join("、")
                    ),
                );
            }
            if !failing_report_kinds.is_empty() {
                push(
                    CoverageGapReason::ReportNotPassed,
                    format!(
                        "构建 {} 的{}报告未通过",
                        build.build_id,
                        failing_report_kinds.join("、")
                    ),
                );
            }
            // 覆盖结果与 08.2 `coverage_report` 同口径（其内部即 `build_coverage::covered`）
            match builds.coverage_report(
                designs,
                requirements,
                organization,
                &build.build_id,
                &[item_id.to_string()],
            ) {
                Ok(report) => {
                    for gap in &report.gaps {
                        if !gap.invalidated_cases.is_empty() {
                            push(CoverageGapReason::InvalidatedCase, gap.reason.clone());
                        }
                        if !gap.needs_review_cases.is_empty() {
                            push(CoverageGapReason::NeedsReviewCase, gap.reason.clone());
                        }
                        if !gap.failed_cases.is_empty() {
                            push(CoverageGapReason::FailedCase, gap.reason.clone());
                        }
                        if !case_ids.is_empty()
                            && gap.invalidated_cases.is_empty()
                            && gap.needs_review_cases.is_empty()
                            && gap.failed_cases.is_empty()
                        {
                            push(CoverageGapReason::NotCovered, gap.reason.clone());
                        }
                    }
                }
                Err(msg) => push(CoverageGapReason::NotCovered, msg),
            }
            (true, build.build_id.clone(), String::new())
        }
    };

    let covered = gaps.is_empty();
    let gap_details: Vec<RequirementCoverageGap> = gaps
        .iter()
        .map(|(reason, detail)| RequirementCoverageGap {
            item_id: item_id.to_string(),
            reason: reason.as_label().to_string(),
            detail: detail.clone(),
        })
        .collect();
    let entry = RequirementCoverageEntry {
        item_id: item_id.to_string(),
        set_id: set_id.to_string(),
        rev,
        organization: organization.to_string(),
        space_id: space_id.to_string(),
        case_ids,
        needs_review_cases,
        invalidated_cases,
        has_current_build,
        build_id,
        build_detail,
        missing_report_kinds,
        failing_report_kinds,
        covered,
        gap_reasons: gaps.iter().map(|(reason, _)| reason.as_label().to_string()).collect(),
    };
    (entry, gap_details)
}

/// 按组织/空间列覆盖缺口：范围内每条需求条目逐项列出。
pub fn requirement_coverage(
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    organization: &str,
    space_id: &str,
) -> Result<RequirementCoverageReport, String> {
    check_id("覆盖缺口报告的组织", organization)?;
    check_id("覆盖缺口报告的空间", space_id)?;
    let items = scope_items(requirements, organization, space_id);
    if items.is_empty() {
        return Err(format!(
            "组织 {organization} 空间 {space_id} 内没有需求条目，无法出具覆盖缺口报告（范围内无条目显式拒绝，不静默返回空报告）"
        ));
    }
    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    for (item_id, rev, set_id) in &items {
        let (entry, entry_gaps) =
            coverage_entry(builds, designs, requirements, organization, space_id, item_id, set_id, *rev);
        entries.push(entry);
        gaps.extend(entry_gaps);
    }
    Ok(finish_coverage_report(organization, space_id, entries, gaps))
}

/// 按显式需求条目列表列覆盖缺口：条目在（组织, 空间）内不存在一律显式拒绝（不静默列缺）。
pub fn requirement_coverage_for_items(
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    organization: &str,
    space_id: &str,
    item_ids: &[String],
) -> Result<RequirementCoverageReport, String> {
    check_id("覆盖缺口报告的组织", organization)?;
    check_id("覆盖缺口报告的空间", space_id)?;
    if item_ids.is_empty() {
        return Err("覆盖缺口报告的需求条目列表不能为空".to_string());
    }
    let mut items = Vec::new();
    for item_id in item_ids {
        check_id("覆盖缺口报告的需求条目", item_id)?;
        let Some((set, _)) = current_item(requirements, organization, space_id, item_id) else {
            return Err(format!(
                "需求条目 {item_id} 在组织 {organization} 空间 {space_id} 内不存在（不存在的需求引用显式拒绝，不静默列缺）"
            ));
        };
        items.push((item_id.clone(), set.rev, set.set_id.clone()));
    }
    items.sort();
    items.dedup_by(|a, b| a.0 == b.0);
    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    for (item_id, rev, set_id) in &items {
        let (entry, entry_gaps) =
            coverage_entry(builds, designs, requirements, organization, space_id, item_id, set_id, *rev);
        entries.push(entry);
        gaps.extend(entry_gaps);
    }
    Ok(finish_coverage_report(organization, space_id, entries, gaps))
}

fn finish_coverage_report(
    organization: &str,
    space_id: &str,
    entries: Vec<RequirementCoverageEntry>,
    gaps: Vec<RequirementCoverageGap>,
) -> RequirementCoverageReport {
    let covered_items = entries
        .iter()
        .filter(|entry| entry.covered)
        .map(|entry| entry.item_id.clone())
        .collect();
    RequirementCoverageReport {
        organization: organization.to_string(),
        space_id: space_id.to_string(),
        covered: gaps.is_empty(),
        gaps,
        covered_items,
        entries,
    }
}

// —— 三库晋升的测试报告闸门 ——

/// 报告闸门通过时的报告：绑定的当前有效构建、四类通过报告、需求覆盖与归档标签。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReportGateReport {
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    pub build_id: String,
    /// `covered`（正常通过）或 `rebuilt`（失效后重建通过）
    pub label: String,
    pub reports: Vec<GateReportEntry>,
    /// 本次闸门所按的必测需求条目（取变更登记的需求引用）
    pub required_items: Vec<String>,
    pub coverage: CoverageReport,
}

/// 报告闸门认定的旧报告成因（用于旧报告重投的拒绝文案）。
fn stale_reason(builds: &BuildStore, designs: &DesignStore, build: &crate::build::IsolatedBuild) -> Option<String> {
    if let Some(newer) = builds
        .builds
        .values()
        .find(|other| other.rebuilt_from.as_deref() == Some(build.build_id.as_str()))
    {
        return Some(format!(
            "构建 {} 已被重建 {} 取代",
            build.build_id, newer.build_id
        ));
    }
    if let Some(change) = builds.changes.get(&build.change_id) {
        if change.version != build.change_version {
            return Some(format!(
                "构建 {} 绑定变更 {} 版本 {}，当前变更版本 {}",
                build.build_id, change.change_id, build.change_version, change.version
            ));
        }
    }
    if build.status == crate::build::BuildStatus::Invalidated {
        return Some(format!(
            "构建 {} 已失效（{}）",
            build.build_id,
            build.invalidations.last().map(|i| i.reason.as_str()).unwrap_or("失效原因未记录")
        ));
    }
    if designs
        .admit_dependent(crate::design::DependentKind::Build, &build.build_id)
        .is_err()
    {
        return Some(format!("构建 {} 的 08.1 依赖已失效（接口版本变更）", build.build_id));
    }
    None
}

/// 该构建在档的报告 ID（升序）。
fn report_ids_of(builds: &BuildStore, build_id: &str) -> Vec<String> {
    builds
        .reports
        .values()
        .filter(|report| report.build_id == build_id)
        .map(|report| report.report_id.clone())
        .collect()
}

/// 旧报告重投的拒绝文案：点名旧报告 ID、所属旧构建/变更版本与当前变更版本。
fn stale_rejection(
    builds: &BuildStore,
    build: &crate::build::IsolatedBuild,
    reason: &str,
    report_id: Option<&str>
) -> String {
    let reports = report_ids_of(builds, &build.build_id);
    let named = match report_id {
        Some(id) => format!("旧报告 {id}"),
        None if reports.is_empty() => format!("构建 {} 没有在档报告", build.build_id),
        None => format!("旧报告 {}", reports.join("、")),
    };
    let current_version = builds
        .changes
        .get(&build.change_id)
        .map(|change| change.version)
        .unwrap_or(build.change_version);
    format!(
        "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_STALE}：{named} 所属构建 {}（变更 {} 版本 {}）{reason}；当前变更版本 {current_version}——旧报告不得重投，须重新构建并重新出报告",
        build.build_id, build.change_id, build.change_version
    )
}

/// 三库晋升的报告前置闸门：晋升制品摘要须有**与该摘要匹配且当前有效**的完整测试报告
/// （四类通过报告 + 需求覆盖无缺口）。缺报告、报告未通过、旧报告重投、覆盖缺口一律拒绝。
pub fn report_gate(
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    organization: &str,
    space_id: &str,
    artifact_digest: &str,
) -> Result<ReportGateReport, String> {
    report_gate_for_decision(builds, designs, requirements, organization, space_id, artifact_digest, ReportDecision::Current)
}

pub(crate) enum ReportDecision<'a> {
    Current,
    Product,
    Legacy(&'a crate::wal::LegacyReplay),
}

pub(crate) fn report_gate_for_decision(
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    organization: &str,
    space_id: &str,
    artifact_digest: &str,
    decision: ReportDecision<'_>,
) -> Result<ReportGateReport, String> {
    // 历史晋升在选择构建和逐条核对覆盖时，必须按同一个旧版判据恢复。
    let history = match decision {
        ReportDecision::Legacy(replay) => Some(replay),
        _ => None,
    };
    check_id("报告闸门的组织", organization)?;
    check_id("报告闸门的空间", space_id)?;
    check_digest("报告闸门的制品摘要", artifact_digest)?;
    let bound: Vec<&crate::build::IsolatedBuild> = builds
        .builds
        .values()
        .filter(|build| {
            build.organization == organization
                && build.space_id == space_id
                && build.artifact_digest == artifact_digest
        })
        .collect();
    if bound.is_empty() {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_MISSING}：组织 {organization} 空间 {space_id} 内没有绑定制品摘要 {artifact_digest} 的构建——晋升须有与该制品摘要匹配且当前有效的完整测试报告"
        ));
    }
    let mut current: Option<&crate::build::IsolatedBuild> = None;
    let mut stale: Option<(&crate::build::IsolatedBuild, String)> = None;
    let mut first_error = String::new();
    for build in &bound {
        if let Err(msg) = builds.build_for_decision(designs, build, history) {
            if first_error.is_empty() {
                first_error = msg;
            }
            if stale.is_none() {
                if let Some(reason) = stale_reason(builds, designs, build) {
                    stale = Some((build, reason));
                }
            }
            continue;
        }
        let better = match current {
            Some(best) => (build.at_ms, build.build_id.as_str()) > (best.at_ms, best.build_id.as_str()),
            None => true,
        };
        if better {
            current = Some(build);
        }
    }
    let Some(build) = current else {
        return Err(match stale {
            Some((old, reason)) => stale_rejection(builds, old, &reason, None),
            None => format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_MISSING}：制品摘要 {artifact_digest} 在空间 {space_id} 绑定的构建共 {} 条，均非当前有效通过构建（首条 {first_error}）——晋升须有当前有效的完整测试报告",
                bound.len()
            ),
        });
    };
    let mut reports = Vec::new();
    for kind in RunKind::ALL {
        let Some(run) = builds.latest_run(&build.build_id, kind) else {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_MISSING}：构建 {} 缺少{}报告（同一构建须有规则检查、单元测试、集成测试与性能测试四类通过报告）",
                build.build_id,
                kind.name()
            ));
        };
        if run.stale.is_some() {
            return Err(stale_rejection(
                builds,
                build,
                &format!("的{}报告 {} 已失效", kind.name(), run.report_id),
                Some(run.report_id.as_str()),
            ));
        }
        if run.outcome == RunOutcome::Failed {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_NOT_PASSED}：构建 {} 的{}报告 {} 未通过（运行 {}），不得据此晋升",
                build.build_id,
                kind.name(),
                run.report_id,
                run.run_id
            ));
        }
        reports.push(GateReportEntry {
            kind,
            run_id: run.run_id.clone(),
            report_id: run.report_id.clone(),
        });
    }
    let required_items = builds
        .changes
        .get(&build.change_id)
        .map(|change| change.requirement_items.clone())
        .unwrap_or_default();
    // 覆盖口径：只按变更声明的必测需求条目逐条判定。声明了条目但条目在空间内不存在、或变更
    // 记录缺失导致必测列表为空时，需求覆盖**无法核对**——显式拒绝并点名原因，不制造缺口行
    // （空间内没有需求条目时 08.2 不允许登记变更，也就不存在可核对的构建，闸门在「缺报告」处拒绝）。
    let coverage = if matches!(decision, ReportDecision::Product) {
        product::current_coverage(builds, designs, requirements, build, &required_items)
    } else {
        builds.coverage_for_runs(designs, requirements, organization, &build.build_id, &required_items, history, |_, _| true)
    };
    let coverage = match coverage {
        Ok(report) => report,
        Err(msg) => {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_COVERAGE_UNVERIFIABLE}：构建 {}（变更 {}）的需求覆盖无法核对（{msg}）——覆盖缺口只按变更声明的必测条目逐条判定；必测条目缺失或不存在时显式拒绝，不制造缺口",
                build.build_id, build.change_id
            ));
        }
    };
    // 缺口存在即拒（不做豁免）：`covered` 与 `gaps` 两个口径都要看——同一条目「一条现行通过
    // 用例 + 一条失效/待复核用例」时 `covered` 为真而 `gaps` 非空，缺口列表非空同样拒绝。
    if !coverage.covered || !coverage.gaps.is_empty() {
        let listed = coverage
            .gaps
            .iter()
            .map(|gap| format!("{}：{}", gap.item_id, gap.reason))
            .collect::<Vec<_>>()
            .join("；");
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_COVERAGE_GAP}：构建 {} 的需求覆盖存在缺口（{}）——覆盖缺口不做豁免，缺口存在即拒",
            build.build_id,
            if listed.is_empty() { "覆盖判定未通过".to_string() } else { listed }
        ));
    }
    Ok(ReportGateReport {
        organization: organization.to_string(),
        space_id: space_id.to_string(),
        artifact_digest: artifact_digest.to_string(),
        build_id: build.build_id.clone(),
        label: if build.rebuilt_from.is_some() {
            AUDIT_LABEL_RELEASE_REBUILT.to_string()
        } else {
            AUDIT_LABEL_RELEASE_COVERED.to_string()
        },
        reports,
        required_items,
        coverage,
    })
}

/// 旧报告重投校验：报告须存在、属同一（组织, 空间）、绑定构建的制品摘要与晋升制品摘要
/// 一致，且既未失效也未被取代。摘要错配与旧报告重投一律拒绝（点名旧报告 ID、所属旧
/// 构建/版本与当前版本）。
pub fn check_report_resubmission(
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    organization: &str,
    space_id: &str,
    artifact_digest: &str,
    report_id: &str,
) -> Result<TestReport, String> {
    check_id("旧报告重投校验的组织", organization)?;
    check_id("旧报告重投校验的空间", space_id)?;
    check_digest("旧报告重投校验的制品摘要", artifact_digest)?;
    check_id("旧报告重投校验的报告 ID", report_id)?;
    let Some(report) = builds.reports.get(report_id) else {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_MISSING}：报告 {report_id} 不存在——不得以不存在的报告支撑晋升"
        ));
    };
    if report.organization != organization || report.space_id != space_id {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_MISSING}：报告 {report_id} 不在组织 {organization} 空间 {space_id} 内（实际组织 {} 空间 {}）",
            report.organization, report.space_id
        ));
    }
    let Some(build) = builds.builds.get(&report.build_id) else {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_MISSING}：报告 {report_id} 绑定的构建 {} 不存在",
            report.build_id
        ));
    };
    if build.artifact_digest != artifact_digest {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_DIGEST_MISMATCH}：报告 {report_id} 绑定构建 {} 的制品摘要 {} 与晋升制品摘要 {artifact_digest} 不一致——报告须与晋升制品为同一制品",
            build.build_id, build.artifact_digest
        ));
    }
    if let Some(reason) = stale_reason(builds, designs, build) {
        return Err(stale_rejection(builds, build, &reason, Some(report_id)));
    }
    if let Some(stale) = &report.stale {
        return Err(stale_rejection(
            builds,
            build,
            &format!("已失效（{}）", stale.reason),
            Some(report_id),
        ));
    }
    if builds.build_is_current(designs, build).is_err() {
        let reason = builds
            .build_is_current(designs, build)
            .err()
            .unwrap_or_else(|| "构建不可用".to_string());
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: {REPORT_GATE_REASON_STALE}：报告 {report_id} 所属构建 {} 不是当前有效通过构建（{reason}）——旧报告不得重投",
            build.build_id
        ));
    }
    let _ = requirements;
    Ok(report.clone())
}

/// 送产品库的独立 QA 签署闸门：沿 09.3 `QualityApprove` / `ApprovalBinding` / `may_sign`
/// 语义——须有该制品**同一对象类型**的 QA 审批记录（签署人 ≠ 作者且为在岗 QA，由 09.3
/// `recheck` 强制），并在**晋升决策时刻**按同一 `recheck` 重核（不缓存旧判定）。别的对象类型
/// 的签署不得复用。不新增平行审批路径。
pub fn qa_signoff_gate(
    promotions: &PromotionStore,
    standards: &StandardsStore,
    provenance: &ProvenanceStore,
    organization: &str,
    space_id: &str,
    target_space_id: &str,
    object_type: &str,
    artifact_digest: &str,
    qa: &[(String, String)],
    now: u64,
) -> Result<ApprovalRecord, String> {
    check_digest("QA 签署闸门的制品摘要", artifact_digest)?;
    // M-5：只认**同一对象类型**的独立签署——别的对象类型的审批记录不得复用到本制品。
    let approval = promotions
        .approvals
        .iter()
        .filter(|record| {
            record.organization == organization
                && record.space_id == space_id
                && record.artifact_digest == artifact_digest
                && record.object_type == object_type
        })
        .max_by(|a, b| {
            // 新审批按追加顺序打破同毫秒并列；纯旧台账保留旧 ID 顺序。
            if promotions.approval_builds.contains_key(&a.approval_id) || promotions.approval_builds.contains_key(&b.approval_id) {
                a.at_ms.cmp(&b.at_ms)
            } else {
                (a.at_ms, a.approval_id.as_str()).cmp(&(b.at_ms, b.approval_id.as_str()))
            }
        })
        .cloned();
    let Some(approval) = approval else {
        let other_kinds: Vec<String> = promotions
            .approvals
            .iter()
            .filter(|record| {
                record.organization == organization
                    && record.space_id == space_id
                    && record.artifact_digest == artifact_digest
                    && record.object_type != object_type
            })
            .map(|record| format!("{}（审批 {}）", record.object_type, record.approval_id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        return Err(format!(
            "{AUDIT_LABEL_APPROVAL_REJECTED}: 送产品库须先有独立 QA 签署：制品 {artifact_digest} 在空间 {space_id} 没有对象类型 {object_type} 的 QA 审批记录（沿 09.3 QualityApprove 语义；签署人须 ≠ 作者且为在岗 QA，不新增平行审批）{}",
            if other_kinds.is_empty() {
                String::new()
            } else {
                format!("——已有其它对象类型的签署 {}，不得复用于对象类型 {object_type}", other_kinds.join("、"))
            }
        ));
    };
    let Some(entry) = promotions.stage_of(organization, space_id, artifact_digest) else {
        return Err(format!(
            "{AUDIT_LABEL_APPROVAL_REJECTED}: 制品 {artifact_digest} 在空间 {space_id} 未登记入库——缺作者基准，无法比对签署独立性"
        ));
    };
    if approval.approver == entry.author {
        return Err(format!(
            "{AUDIT_LABEL_APPROVAL_REJECTED}: QA 审批 {} 的批准人 {} 不得为制品作者 {}（自签无效）",
            approval.approval_id, approval.approver, entry.author
        ));
    }
    let ctx = RecheckContext {
        organization: organization.to_string(),
        space_id: space_id.to_string(),
        target_space_id: target_space_id.to_string(),
        object_type: object_type.to_string(),
        artifact_digest: artifact_digest.to_string(),
        author: entry.author.clone(),
        signer: approval.approver.clone(),
        qa: qa.to_vec(),
        now,
    };
    let report = promotions.recheck(&ctx, standards, provenance);
    if report.outcome != RecheckOutcome::Passed {
        let label = if report.expired {
            AUDIT_LABEL_QUALITY_EXPIRED
        } else if report.outcome == RecheckOutcome::Unassessed {
            AUDIT_LABEL_UNASSESSED
        } else {
            AUDIT_LABEL_APPROVAL_REJECTED
        };
        return Err(format!(
            "{label}: 送产品库的独立 QA 签署在晋升决策时刻重核未通过（QA 审批 {}，批准人 {}；逐项：{}）——失效项：{}；明细：{}",
            approval.approval_id,
            approval.approver,
            report.summary(),
            report.failed_items().join("、"),
            report.failed_details().join("；")
        ));
    }
    Ok(approval)
}

/// 报告闸门晋升的落账记录（发布登记据此确认制品经**报告闸门**路径进入产品库）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GatedPromotionRecord {
    pub promotion_id: String,
    pub organization: String,
    pub space_id: String,
    pub target_space_id: String,
    pub artifact_digest: String,
    pub to_stage: LibraryStage,
    /// 闸门认定的当前有效构建
    pub build_id: String,
    /// `covered` 或 `rebuilt`
    pub label: String,
    pub signer: String,
    pub at_ms: u64,
}

/// 报告闸门晋升的结果：09.3 晋升台账记录 + 决策时刻重核报告 + 报告闸门报告。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GatedPromotion {
    pub record: PromotionRecord,
    pub report: crate::promotion::RecheckReport,
    pub gate: ReportGateReport,
    pub gate_record: GatedPromotionRecord,
}

/// 先做 09.3 决策重核，再验报告、独立 QA 和来源，全部通过后同步登记两个台账。
#[allow(clippy::too_many_arguments)]
pub fn promote_with_report_gate(
    promotions: &mut PromotionStore,
    releases: &mut ReleaseStore,
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    standards: &StandardsStore,
    provenance: &ProvenanceStore,
    req: &PromotionRequest,
) -> Result<GatedPromotion, String> {
    promote_gated(promotions,releases,builds,designs,requirements,standards,provenance,req,None)
}

pub(crate) struct ReportInputs<'a> {
    pub gated: bool,
    pub builds: &'a BuildStore,
    pub designs: &'a DesignStore,
    pub requirements: &'a RequirementStore,
}

pub(crate) fn promote_gated(
    promotions: &mut PromotionStore,
    releases: &mut ReleaseStore,
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    standards: &StandardsStore,
    provenance: &ProvenanceStore,
    req: &PromotionRequest,
    history: Option<crate::wal::LegacyReplay>,
) -> Result<GatedPromotion, String> {
    let (record, report, gate) = promotions.promote_bound(
        req, standards, provenance, Some(ReportInputs { gated: true, builds, designs, requirements }), history,
    )?;
    let gate = gate.expect("报告闸门晋升通过时已生成报告");
    let gate_record = GatedPromotionRecord {
        promotion_id: record.promotion_id.clone(),
        organization: record.organization.clone(),
        space_id: record.space_id.clone(),
        target_space_id: record.target_space_id.clone(),
        artifact_digest: record.artifact_digest.clone(),
        to_stage: record.to_stage,
        build_id: gate.build_id.clone(),
        label: gate.label.clone(),
        signer: record.signer.clone(),
        at_ms: record.at_ms,
    };
    releases
        .gated_promotions
        .insert(gate_record.promotion_id.clone(), gate_record.clone());
    Ok(GatedPromotion {
        record,
        report,
        gate,
        gate_record,
    })
}

// —— 流水线故障与运维工单转交 ——

/// 流水线故障类型（记录面；真实流水线对接属专项规格）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum PipelineFailureKind {
    /// 构建执行失败
    BuildExecutionFailed,
    /// 测试运行失败
    RunFailed,
    /// 报告缺失（流水线故障导致）
    MissingReport,
    /// 闸门因基础设施原因阻断
    InfrastructureGateBlocked,
}

impl PipelineFailureKind {
    pub fn as_label(self) -> &'static str {
        match self {
            PipelineFailureKind::BuildExecutionFailed => "build-execution-failed",
            PipelineFailureKind::RunFailed => "run-failed",
            PipelineFailureKind::MissingReport => "missing-report",
            PipelineFailureKind::InfrastructureGateBlocked => "infrastructure-gate-blocked",
        }
    }

    pub fn parse(label: &str) -> Result<PipelineFailureKind, String> {
        match label {
            "build-execution-failed" => Ok(PipelineFailureKind::BuildExecutionFailed),
            "run-failed" => Ok(PipelineFailureKind::RunFailed),
            "missing-report" => Ok(PipelineFailureKind::MissingReport),
            "infrastructure-gate-blocked" => Ok(PipelineFailureKind::InfrastructureGateBlocked),
            other => Err(format!(
                "未知流水线故障类型 {other:?}（仅接受 build-execution-failed/run-failed/missing-report/infrastructure-gate-blocked）——故障类型不静默兜底"
            )),
        }
    }
}

/// 流水线故障记录：来源构建/运行、故障类型、描述与证据引用、责任人（登记人 = 认证调用方）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PipelineFailure {
    pub failure_id: String,
    pub organization: String,
    /// 故障构建所属空间（= 转交工单的空间）
    pub space_id: String,
    pub build_id: String,
    /// 来源运行（构建级故障可为空串）
    #[serde(default)]
    pub run_id: String,
    pub kind: PipelineFailureKind,
    pub detail: String,
    pub evidence_ref: String,
    /// 责任人
    pub owner: String,
    /// 登记人（= 认证调用方）
    pub reported_by: String,
    pub at_ms: u64,
}

/// 故障 → 运维工单的转交记录（故障 ID ↔ 工单 ID 可反查）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TicketHandoff {
    pub failure_id: String,
    pub ticket_id: String,
    pub organization: String,
    pub space_id: String,
    pub by: String,
    pub at_ms: u64,
}

// —— 发布记录与七类活动反查 ——

/// 发布记录：发布 ID、所属（组织, 空间）、发布版本标签、制品摘要（与三库晋升同键）、
/// 发布人（= 认证调用方）与时刻。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRecord {
    pub release_id: String,
    pub organization: String,
    pub space_id: String,
    pub version_label: String,
    pub artifact_digest: String,
    pub released_by: String,
    pub at_ms: u64,
}

/// 七类活动（2.03）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum ActivityKind {
    /// 协同（确认 / 评审）
    Collaboration,
    /// 三库（库阶段与晋升记录）
    Libraries,
    /// 流水线（构建与运行）
    Pipeline,
    /// 构件开发（变更 / 修订 / 提交）
    ComponentDevelopment,
    /// 版本（上下文版本与变更版本）
    Version,
    /// 质量（测试报告 / 覆盖 / QA 签署）
    Quality,
    /// 运行监测（预览与发布记录）
    RuntimeMonitoring,
}

impl ActivityKind {
    pub const ALL: [ActivityKind; 7] = [
        ActivityKind::Collaboration,
        ActivityKind::Libraries,
        ActivityKind::Pipeline,
        ActivityKind::ComponentDevelopment,
        ActivityKind::Version,
        ActivityKind::Quality,
        ActivityKind::RuntimeMonitoring,
    ];

    pub fn as_label(self) -> &'static str {
        match self {
            ActivityKind::Collaboration => "协同",
            ActivityKind::Libraries => "三库",
            ActivityKind::Pipeline => "流水线",
            ActivityKind::ComponentDevelopment => "构件开发",
            ActivityKind::Version => "版本",
            ActivityKind::Quality => "质量",
            ActivityKind::RuntimeMonitoring => "运行监测",
        }
    }
}

/// 一项活动：活动 ID、说明与责任人。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ActivityRecord {
    pub kind: ActivityKind,
    pub activity_id: String,
    pub detail: String,
    pub responsible: String,
    pub at_ms: u64,
}

/// 一类活动的缺口（缺类显式列出，不静默）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ActivityGap {
    pub kind: ActivityKind,
    pub detail: String,
}

/// 从发布版本（或制品摘要）反查的七类活动与责任人。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReleaseTrace {
    pub release_id: String,
    pub organization: String,
    pub space_id: String,
    pub version_label: String,
    pub artifact_digest: String,
    pub released_by: String,
    /// 七类活动（按类别次序，类内按（时刻, 活动 ID）稳定排序）。
    pub activities: Vec<ActivityRecord>,
    /// 缺类缺口（逐类列出）。
    pub gaps: Vec<ActivityGap>,
    pub complete: bool,
}

/// 08.3 状态存储：流水线故障、故障→工单转交、发布记录与报告闸门晋升落账。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseStore {
    pub failures: BTreeMap<String, PipelineFailure>,
    /// 故障 ID → 转交记录
    pub handoffs: BTreeMap<String, TicketHandoff>,
    pub releases: BTreeMap<String, ReleaseRecord>,
    /// 发布决策复核的构建，可能不同于历史晋升构建。旧快照缺此证据，不从摘要补造。
    #[serde(default)]
    pub release_builds: BTreeMap<String, String>,
    /// 报告闸门晋升落账（按晋升 ID）
    #[serde(default)]
    pub gated_promotions: BTreeMap<String, GatedPromotionRecord>,
}

mod product;

impl ReleaseStore {
    /// 流水线故障登记：构建须存在且与声明的组织/空间一致；运行（若给出）须属该构建；
    /// 故障 ID 唯一。
    pub fn register_failure(&mut self, builds: &BuildStore, record: PipelineFailure) -> Result<(), String> {
        check_id("流水线故障 ID", &record.failure_id)?;
        check_id("流水线故障所属组织", &record.organization)?;
        check_text("流水线故障描述", &record.detail, MAX_RELEASE_TEXT_BYTES)?;
        check_text("流水线故障证据引用", &record.evidence_ref, MAX_RELEASE_TEXT_BYTES)?;
        check_text("流水线故障责任人", &record.owner, MAX_RELEASE_TEXT_BYTES)?;
        check_text("流水线故障登记人", &record.reported_by, MAX_RELEASE_TEXT_BYTES)?;
        if self.failures.contains_key(&record.failure_id) {
            return Err(format!("流水线故障 ID 已存在，拒绝重复登记: {}", record.failure_id));
        }
        let Some(build) = builds.builds.get(&record.build_id) else {
            return Err(format!(
                "流水线故障 {} 引用的构建 {} 不存在",
                record.failure_id, record.build_id
            ));
        };
        check_id("流水线故障所属空间", &record.space_id)?;
        if build.organization != record.organization || build.space_id != record.space_id {
            return Err(format!(
                "流水线故障 {} 声明的组织 {}/空间 {} 与构建 {} 所属组织 {}/空间 {} 不一致",
                record.failure_id,
                record.organization,
                record.space_id,
                build.build_id,
                build.organization,
                build.space_id
            ));
        }
        if !record.run_id.is_empty() {
            let Some(run) = builds.runs.get(&record.run_id) else {
                return Err(format!(
                    "流水线故障 {} 引用的运行 {} 不存在",
                    record.failure_id, record.run_id
                ));
            };
            if run.build_id != record.build_id {
                return Err(format!(
                    "流水线故障 {} 引用的运行 {} 不属于构建 {}（实际 {}）",
                    record.failure_id, record.run_id, record.build_id, run.build_id
                ));
            }
        }
        self.failures.insert(record.failure_id.clone(), record);
        Ok(())
    }

    /// 该故障的转交记录（无则 `None`）。
    pub fn handoff_of(&self, failure_id: &str) -> Option<&TicketHandoff> {
        self.handoffs.get(failure_id)
    }

    /// 故障转交运维工单：工单空间 = 故障构建所属空间、报告方 = 研制单位（DevUnit）、
    /// 标题与详情含构建 ID、运行 ID 与故障类型；转交记录留痕（故障 ID ↔ 工单 ID）。
    /// **重复转交同一故障显式拒绝**（点名已转交的工单 ID）——运维工单是对外承诺，重复
    /// 转交不得静默回放旧工单。
    pub fn hand_off_failure(
        &mut self,
        tickets: &mut TicketStore,
        failure_id: &str,
        ticket_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<TicketHandoff, String> {
        check_id("转交工单 ID", ticket_id)?;
        check_text("转交人", by, MAX_RELEASE_TEXT_BYTES)?;
        let Some(failure) = self.failures.get(failure_id).cloned() else {
            return Err(format!("流水线故障不存在: {failure_id}"));
        };
        if let Some(existing) = self.handoffs.get(failure_id) {
            return Err(format!(
                "流水线故障 {failure_id} 已转交运维工单 {}，重复转交被拒（同一故障只转交一次）",
                existing.ticket_id
            ));
        }
        let ticket = Ticket {
            id: ticket_id.to_string(),
            space_id: failure.space_id.clone(),
            reporter: by.to_string(),
            reporter_party: TicketParty::DevUnit,
            title: format!(
                "流水线故障 {}：构建 {}",
                failure.kind.as_label(),
                failure.build_id
            ),
            detail: format!(
                "故障 {}：构建 {}，运行 {}，类型 {}；{}；证据 {}",
                failure.failure_id,
                failure.build_id,
                if failure.run_id.is_empty() { "（无运行级来源）".to_string() } else { failure.run_id.clone() },
                failure.kind.as_label(),
                failure.detail,
                failure.evidence_ref
            ),
            status: TicketStatus::Open,
        };
        tickets.open_recorded(ticket, None, by, at_ms)?;
        let handoff = TicketHandoff {
            failure_id: failure.failure_id.clone(),
            ticket_id: ticket_id.to_string(),
            organization: failure.organization.clone(),
            space_id: failure.space_id.clone(),
            by: by.to_string(),
            at_ms,
        };
        self.handoffs.insert(failure.failure_id.clone(), handoff.clone());
        Ok(handoff)
    }

    /// 从发布 ID 反查七类活动与责任人；缺类显式列缺口。
    pub fn trace_release(
        &self,
        promotions: &PromotionStore,
        builds: &BuildStore,
        designs: &DesignStore,
        organization: &str,
        space_id: &str,
        release_id: &str,
    ) -> Result<ReleaseTrace, String> {
        let Some(release) = self.releases.get(release_id) else {
            return Err(format!("发布记录不存在: {release_id}"));
        };
        if release.organization != organization || release.space_id != space_id {
            return Err(format!(
                "发布 {release_id} 不在组织 {organization} 空间 {space_id} 内（实际组织 {} 空间 {}）",
                release.organization, release.space_id
            ));
        }
        Ok(self.trace_of(promotions, builds, designs, release))
    }

    /// 从制品摘要反查：返回该（组织, 空间, 摘要）的全部发布反查（升序）。
    pub fn traces_by_digest(
        &self,
        promotions: &PromotionStore,
        builds: &BuildStore,
        designs: &DesignStore,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
    ) -> Result<Vec<ReleaseTrace>, String> {
        check_digest("发布反查的制品摘要", artifact_digest)?;
        let releases: Vec<&ReleaseRecord> = self
            .releases
            .values()
            .filter(|release| {
                release.organization == organization
                    && release.space_id == space_id
                    && release.artifact_digest == artifact_digest
            })
            .collect();
        if releases.is_empty() {
            return Err(format!(
                "组织 {organization} 空间 {space_id} 内没有制品摘要 {artifact_digest} 的发布记录——发布反查须从已登记的发布版本或制品摘要出发"
            ));
        }
        Ok(releases
            .into_iter()
            .map(|release| self.trace_of(promotions, builds, designs, release))
            .collect())
    }

    fn trace_of(
        &self,
        promotions: &PromotionStore,
        builds: &BuildStore,
        designs: &DesignStore,
        release: &ReleaseRecord,
    ) -> ReleaseTrace {
        let organization = release.organization.as_str();
        let space_id = release.space_id.as_str();
        let digest = release.artifact_digest.as_str();

        let bound_builds: Vec<&crate::build::IsolatedBuild> = builds
            .builds
            .values()
            .filter(|build| {
                build.organization == organization
                    && build.space_id == space_id
                    && build.artifact_digest == digest
            })
            .collect();
        let build_ids: BTreeSet<&str> = bound_builds.iter().map(|b| b.build_id.as_str()).collect();
        let change_ids: BTreeSet<&str> = bound_builds.iter().map(|b| b.change_id.as_str()).collect();
        let context_ids: BTreeSet<&str> = bound_builds.iter().map(|b| b.context_id.as_str()).collect();
        let candidate_ids: BTreeSet<&str> = change_ids
            .iter()
            .filter_map(|id| builds.changes.get(*id))
            .filter_map(|change| change.candidate_id.as_deref())
            .collect();

        let mut by_kind: BTreeMap<ActivityKind, Vec<ActivityRecord>> = BTreeMap::new();
        let mut push = |kind: ActivityKind, activity_id: String, detail: String, responsible: String, at_ms: u64| {
            by_kind.entry(kind).or_default().push(ActivityRecord {
                kind,
                activity_id,
                detail,
                responsible,
                at_ms,
            });
        };

        // 协同：人工确认（08.2）与设计评审（08.1）
        for confirmation in builds
            .confirmations
            .values()
            .filter(|c| c.organization == organization && change_ids.contains(c.change_id.as_str()))
        {
            push(
                ActivityKind::Collaboration,
                confirmation.confirmation_id.clone(),
                format!(
                    "变更 {} 版本 {} 的差异 {} 人工确认（{}）",
                    confirmation.change_id,
                    confirmation.change_version,
                    confirmation.diff_id,
                    confirmation.decision.as_label()
                ),
                confirmation.by.clone(),
                confirmation.at_ms,
            );
        }
        for review in designs
            .reviews
            .values()
            .filter(|r| r.organization == organization && candidate_ids.contains(r.candidate_id.as_str()))
        {
            push(
                ActivityKind::Collaboration,
                review.review_id.clone(),
                format!(
                    "候选 {} 版本 {} 设计评审（{}）",
                    review.candidate_id,
                    review.candidate_version,
                    match review.conclusion {
                        ReviewConclusion::Approved => "通过",
                        ReviewConclusion::Rejected => "驳回",
                    }
                ),
                review.reviewer.clone(),
                review.at_ms,
            );
        }

        // 三库：库阶段登记与逐级晋升记录
        for entry in promotions.stage_entries.values().filter(|e| {
            e.organization == organization && e.space_id == space_id && e.artifact_digest == digest
        }) {
            push(
                ActivityKind::Libraries,
                format!("stage-{}-{}", entry.space_id, entry.stage.as_label()),
                format!("制品在 {} 库（入库登记）", entry.stage.as_label()),
                entry.registered_by.clone(),
                entry.at_ms,
            );
        }
        for record in promotions.promotion_history(organization, digest) {
            if record.space_id != space_id && record.target_space_id != space_id {
                continue;
            }
            push(
                ActivityKind::Libraries,
                record.promotion_id.clone(),
                format!(
                    "{} 库 → {} 库（空间 {} → {}）",
                    record.from_stage.as_label(),
                    record.to_stage.as_label(),
                    record.space_id,
                    record.target_space_id
                ),
                record.signer.clone(),
                record.at_ms,
            );
        }

        // 流水线：构建、运行与流水线故障
        for build in &bound_builds {
            push(
                ActivityKind::Pipeline,
                build.build_id.clone(),
                format!(
                    "隔离构建（变更 {} 版本 {}，状态 {}）",
                    build.change_id,
                    build.change_version,
                    build.status.as_label()
                ),
                build.created_by.clone(),
                build.at_ms,
            );
        }
        for run in builds.runs.values().filter(|r| build_ids.contains(r.build_id.as_str())) {
            push(
                ActivityKind::Pipeline,
                run.run_id.clone(),
                format!(
                    "{}运行（结论 {}，报告 {}）",
                    run.kind.name(),
                    run.outcome.as_label(),
                    run.report_id
                ),
                run.by.clone(),
                run.at_ms,
            );
        }
        for failure in self
            .failures
            .values()
            .filter(|f| f.organization == organization && build_ids.contains(f.build_id.as_str()))
        {
            push(
                ActivityKind::Pipeline,
                failure.failure_id.clone(),
                format!("流水线故障 {}：{}", failure.kind.as_label(), failure.detail),
                failure.owner.clone(),
                failure.at_ms,
            );
        }

        // 构件开发：变更、差异与合入
        for change in builds
            .changes
            .values()
            .filter(|c| c.organization == organization && change_ids.contains(c.change_id.as_str()))
        {
            push(
                ActivityKind::ComponentDevelopment,
                change.change_id.clone(),
                format!("变更（需求 {}）", change.requirement_items.join("、")),
                change.author.clone(),
                change.at_ms,
            );
        }
        for diff in builds
            .diffs
            .values()
            .filter(|d| d.organization == organization && change_ids.contains(d.change_id.as_str()))
        {
            push(
                ActivityKind::ComponentDevelopment,
                diff.diff_id.clone(),
                format!("差异（变更 {} 版本 {}，{} 个文件）", diff.change_id, diff.change_version, diff.files.len()),
                diff.generated_by.clone(),
                diff.at_ms,
            );
        }
        for merge in builds.merges.values().filter(|m| {
            m.organization == organization
                && change_ids.contains(m.change_id.as_str())
                && m.artifact_digest == digest
        }) {
            push(
                ActivityKind::ComponentDevelopment,
                merge.merge_id.clone(),
                format!("合入（提交 {}）", merge.commit_id),
                merge.by.clone(),
                merge.at_ms,
            );
        }

        // 版本：上下文版本与变更版本
        for context in builds
            .contexts
            .values()
            .filter(|c| c.organization == organization && context_ids.contains(c.context_id.as_str()))
        {
            push(
                ActivityKind::Version,
                format!("{}@{}", context.context_id, context.version),
                format!("上下文版本（源提交 {}）", context.source_commit),
                context.created_by.clone(),
                context.at_ms,
            );
        }
        for change in builds
            .changes
            .values()
            .filter(|c| c.organization == organization && change_ids.contains(c.change_id.as_str()))
        {
            push(
                ActivityKind::Version,
                format!("{}@{}", change.change_id, change.version),
                format!("变更版本（提议提交 {}）", change.proposed_commit),
                change.author.clone(),
                change.at_ms,
            );
        }

        // 质量：测试报告与 QA 签署
        for report in builds
            .reports
            .values()
            .filter(|r| build_ids.contains(r.build_id.as_str()))
        {
            push(
                ActivityKind::Quality,
                report.report_id.clone(),
                format!("{}报告（构建 {}）", report.kind.name(), report.build_id),
                report.by.clone(),
                report.at_ms,
            );
        }
        for approval in promotions.approvals.iter().filter(|a| {
            a.organization == organization && a.space_id == space_id && a.artifact_digest == digest
        }) {
            push(
                ActivityKind::Quality,
                approval.approval_id.clone(),
                format!("独立 QA 签署（事项 {}）", approval.subject),
                approval.approver.clone(),
                approval.at_ms,
            );
        }

        // 运行监测：低码预览与发布记录
        for preview in builds
            .previews
            .values()
            .filter(|p| p.organization == organization && build_ids.contains(p.build_id.as_str()))
        {
            push(
                ActivityKind::RuntimeMonitoring,
                preview.preview_id.clone(),
                format!("低码预览（构建 {}）", preview.build_id),
                preview.by.clone(),
                preview.at_ms,
            );
        }
        push(
            ActivityKind::RuntimeMonitoring,
            release.release_id.clone(),
            format!("发布 {}（制品摘要 {}）", release.version_label, release.artifact_digest),
            release.released_by.clone(),
            release.at_ms,
        );

        let mut activities = Vec::new();
        let mut gaps = Vec::new();
        for kind in ActivityKind::ALL {
            let mut records = by_kind.remove(&kind).unwrap_or_default();
            records.sort_by(|a, b| (a.at_ms, a.activity_id.as_str()).cmp(&(b.at_ms, b.activity_id.as_str())));
            if records.is_empty() {
                gaps.push(ActivityGap {
                    kind,
                    detail: format!(
                        "发布 {}（版本 {}，制品摘要 {}）缺少{}类活动",
                        release.release_id,
                        release.version_label,
                        release.artifact_digest,
                        kind.as_label()
                    ),
                });
            }
            activities.extend(records);
        }
        ReleaseTrace {
            release_id: release.release_id.clone(),
            organization: release.organization.clone(),
            space_id: release.space_id.clone(),
            version_label: release.version_label.clone(),
            artifact_digest: release.artifact_digest.clone(),
            released_by: release.released_by.clone(),
            activities,
            complete: gaps.is_empty(),
            gaps,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    mod product_decisions;

    pub(crate) fn direct_product_build() -> (BuildStore, DesignStore, RequirementStore) {
        let requirements = requirements();
        let mut designs = designs();
        let mut builds = chain(&["set-a-0001"]);
        covered_build(&mut builds, &mut designs, &requirements, "build-7", D, 1_400);
        (builds, designs, requirements)
    }
    use crate::build::{
        BuildContext, CaseInput, CaseResult, CodeChange, ContextDispatch, ContextSource,
        IsolatedBuildInput, LifecycleStatus, PerfMetric, ProjectRecord, RunInput, WorkRef,
    };
    use crate::design::{
        CandidateStatus, DependencyStatus, DependentKind, DesignCandidate, InterfaceDirection,
        InterfaceRecord, InterfaceRef, InterfaceStatus, Tradeoff, ViewElement, ViewKind,
    };
    use crate::promotion::{
        AssessmentConclusion, AssessmentRecord, ClassificationLevel, ClassificationMark, StageEntry,
        TestCase, TestResultRecord,
    };
    use crate::requirements::{build_requirement_set, ItemPlan};
    use crate::standards::{
        Clause, ClauseSignoff, StandardCategory, StandardRecord, StandardScope, StandardStatus,
    };
    use crate::workflow::WorkflowStore;

    const ORG: &str = "alpha";
    const SPACE: &str = "proj-a";
    const D: &str = "sha256:artifact-a";
    const D2: &str = "sha256:artifact-b";

    fn requirements() -> RequirementStore {
        let mut store = RequirementStore::default();
        store
            .import(
                build_requirement_set(
                    ORG,
                    SPACE,
                    "set-a",
                    1,
                    "src-1",
                    "p1#1",
                    "网关须离线推理\n网关须断网冷启",
                    &[
                        ItemPlan {
                            acceptance: vec!["冷启成功率不低于 95%".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                        ItemPlan {
                            acceptance: vec!["断网可用".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                    ],
                    "alice",
                    1_000,
                )
                .unwrap(),
            )
            .unwrap();
        store
    }

    fn import_rev2(store: &mut RequirementStore) {
        store
            .import(
                build_requirement_set(
                    ORG,
                    SPACE,
                    "set-a",
                    2,
                    "src-1",
                    "p1#2",
                    "网关须离线推理\n网关须断网冷启\n网关须记录审计",
                    &[
                        ItemPlan {
                            acceptance: vec!["冷启成功率不低于 99%".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                        ItemPlan {
                            acceptance: vec!["断网可用".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                        ItemPlan {
                            acceptance: vec!["审计留存 180 天".into()],
                            owner: "dave".into(),
                            iteration: "iter-2".into(),
                            capacity: 1,
                        },
                    ],
                    "alice",
                    1_100,
                )
                .unwrap(),
            )
            .unwrap();
    }

    fn candidate(id: &str, items: &[&str]) -> DesignCandidate {
        DesignCandidate {
            candidate_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            requirement_items: items.iter().map(|s| s.to_string()).collect(),
            summary: format!("方案 {id}"),
            tradeoffs: vec![Tradeoff {
                option: "本地推理".into(),
                cost: "算力翻倍".into(),
                rationale: "断网可用".into(),
            }],
            status: CandidateStatus::Draft,
            author: "alice".into(),
            requires_external_receipt: false,
            version: 1,
            at_ms: 2_000,
            history: Vec::new(),
            decision: None,
        }
    }

    fn element(id: &str) -> ViewElement {
        ViewElement {
            element_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            view: ViewKind::Application,
            element_type: "block".into(),
            anchor: format!("{id}#a1"),
            version: 1,
            registered_by: "alice".into(),
            at_ms: 2_100,
            history: Vec::new(),
            review_marks: Vec::new(),
        }
    }

    fn interface_named(interface_id: &str, version: &str, digest: &str) -> InterfaceRecord {
        InterfaceRecord {
            interface_id: interface_id.into(),
            version: version.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            candidate_id: "cand-a".into(),
            direction: InterfaceDirection::Inbound,
            protocol: "grpc".into(),
            endpoint_element_id: "el-app".into(),
            contract_digest: digest.into(),
            status: InterfaceStatus::Draft,
            registered_by: "alice".into(),
            at_ms: 2_200,
            revisions: Vec::new(),
            requires_external_receipt: false,
        }
    }

    fn ifref(interface_id: &str, version: &str) -> InterfaceRef {
        InterfaceRef {
            candidate_id: "cand-a".into(),
            interface_id: interface_id.into(),
            version: version.into(),
        }
    }

    /// 候选 cand-a + 元素 el-app + 受控接口 ifc-a@v1（v2 草稿）。
    fn designs() -> DesignStore {
        let reqs = requirements();
        let mut store = DesignStore::default();
        store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).unwrap();
        store.register_element(element("el-app")).unwrap();
        store.register_interface(interface_named("ifc-a", "v1", "d-a1")).unwrap();
        store.register_interface(interface_named("ifc-a", "v2", "d-a2")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-a", "v1", "carol", 2_300).unwrap();
        store
    }

    /// 候选 + 元素 + 受控接口 ifc-a@v1 与 ifc-b@v1（各带 v2 草稿）。
    fn designs_two_interfaces() -> DesignStore {
        let reqs = requirements();
        let mut store = DesignStore::default();
        store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).unwrap();
        store.register_element(element("el-app")).unwrap();
        for interface_id in ["ifc-a", "ifc-b"] {
            for version in ["v1", "v2"] {
                store
                    .register_interface(interface_named(interface_id, version, &format!("d-{interface_id}-{version}")))
                    .unwrap();
            }
        }
        store.control_interface(ORG, "cand-a", "ifc-a", "v1", "carol", 2_300).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-b", "v1", "carol", 2_310).unwrap();
        store
    }

    fn context_record() -> BuildContext {
        BuildContext {
            context_id: "ctx-a".into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            work: WorkRef::RequirementItem { item_id: "set-a-0001".into() },
            source_commit: "c1".into(),
            commit_digest: "d1".into(),
            version: 1,
            status: LifecycleStatus::Active,
            dispatches: vec![ContextDispatch { by: "alice".into(), source: ContextSource::Ide, at_ms: 1_000 }],
            history: Vec::new(),
            events: Vec::new(),
            created_by: "alice".into(),
            at_ms: 1_000,
        }
    }

    fn change_record(items: &[&str], at: u64) -> CodeChange {
        CodeChange {
            change_id: "chg-a".into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            context_id: "ctx-a".into(),
            context_version: 1,
            requirement_items: items.iter().map(|s| s.to_string()).collect(),
            candidate_id: Some("cand-a".into()),
            baseline_commit: "base-1".into(),
            proposed_commit: "p1".into(),
            commit_digest: "cd-p1".into(),
            patch_digest: "pd-p1".into(),
            patch: "patch of p1".into(),
            version: 1,
            status: LifecycleStatus::Active,
            history: Vec::new(),
            events: Vec::new(),
            author: "alice".into(),
            at_ms: at,
        }
    }

    /// 上下文 ctx-a(v1) + 变更 chg-a(v1) + 差异 diff-a + 确认 cfm-a（bob 确认）。
    fn chain(items: &[&str]) -> BuildStore {
        let reqs = requirements();
        let designs = designs();
        let wfs = WorkflowStore::default();
        let mut store = BuildStore::default();
        store.register_context(&reqs, &wfs, context_record()).unwrap();
        store.register_change(&reqs, &designs, change_record(items, 2_000)).unwrap();
        store
            .register_diff(ORG, "diff-a", "chg-a", 1, vec!["src/a.rs".into()], "差异摘要", "alice", 2_100)
            .unwrap();
        store
            .confirm_diff(ORG, "cfm-a", "chg-a", "diff-a", 1, true, "人工确认", "bob", 2_200)
            .unwrap();
        store
    }

    fn ensure_project(store: &mut BuildStore, at: u64) {
        if !store.projects.contains_key("proj-1") {
            store
                .register_project(ProjectRecord {
                    project_id: "proj-1".into(),
                    organization: ORG.into(),
                    space_id: SPACE.into(),
                    owner: "alice".into(),
                    name: "应用".into(),
                    binding: "repo#a".into(),
                    at_ms: at,
                })
                .unwrap();
        }
    }

    fn register_case(
        store: &mut BuildStore,
        designs: &mut DesignStore,
        reqs: &RequirementStore,
        case_id: &str,
        item_id: &str,
        interface_id: &str,
    ) {
        store
            .register_case(
                designs,
                reqs,
                CaseInput {
                    case_id: case_id.into(),
                    organization: ORG.into(),
                    space_id: SPACE.into(),
                    project_id: Some("proj-1".into()),
                    candidate_id: Some("cand-a".into()),
                    requirement_item_id: item_id.into(),
                    acceptance: None,
                    expected: "预期结果".into(),
                    steps: "步骤摘要".into(),
                    interfaces: vec![ifref(interface_id, "v1")],
                    by: "alice".into(),
                    at_ms: 3_000,
                },
            )
            .unwrap();
    }

    fn build_input(
        build_id: &str,
        digest: &str,
        change_id: &str,
        diff_id: &str,
        confirmation_id: &str,
        at: u64,
    ) -> IsolatedBuildInput {
        IsolatedBuildInput {
            organization: ORG.into(),
            build_id: build_id.into(),
            project_id: "proj-1".into(),
            change_id: change_id.into(),
            diff_id: diff_id.into(),
            confirmation_id: confirmation_id.into(),
            context_version: 1,
            isolation_id: format!("iso-{build_id}"),
            isolation_digest: format!("env-{build_id}"),
            commit_id: "p1".into(),
            artifact_digest: digest.into(),
            interfaces: vec![ifref("ifc-a", "v1")],
            by: "alice".into(),
            at_ms: at,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_input(
        run_id: &str,
        build_id: &str,
        kind: RunKind,
        outcome: RunOutcome,
        report_id: &str,
        cases: &[(&str, bool)],
        by: &str,
        at: u64,
    ) -> RunInput {
        RunInput {
            run_id: run_id.into(),
            organization: ORG.into(),
            build_id: build_id.into(),
            kind,
            outcome,
            report_id: report_id.into(),
            report_digest: format!("rd-{report_id}"),
            report_summary: format!("报告 {report_id}"),
            case_results: cases
                .iter()
                .map(|(case_id, passed)| CaseResult {
                    case_id: (*case_id).to_string(),
                    passed: *passed,
                    reason: if *passed { String::new() } else { "断言失败".into() },
                })
                .collect(),
            metrics: if kind == RunKind::PerformanceTest {
                vec![PerfMetric { name: "latency_p95".into(), value: 100, unit: "ms".into() }]
            } else {
                Vec::new()
            },
            by: by.into(),
            at_ms: at,
        }
    }

    /// 四类运行全部通过（单元测试带用例结果；性能测试带指标）。
    fn four_passing_runs(store: &mut BuildStore, build_id: &str, cases: &[(&str, bool)], at: u64) {
        for (idx, kind) in [
            RunKind::RuleCheck,
            RunKind::UnitTest,
            RunKind::IntegrationTest,
            RunKind::PerformanceTest,
        ]
        .into_iter()
        .enumerate()
        {
            let case_results: &[(&str, bool)] = if kind == RunKind::UnitTest { cases } else { &[] };
            store
                .record_run(run_input(
                    &format!("{build_id}-run-{idx}"),
                    build_id,
                    kind,
                    RunOutcome::Passed,
                    &format!("{build_id}-rep-{idx}"),
                    case_results,
                    "alice",
                    at + idx as u64,
                ))
                .unwrap();
        }
    }

    /// 登记用例 case-1（set-a-0001）并建一条通过的四类报告齐备构建（制品摘要 = digest）。
    fn covered_build(
        store: &mut BuildStore,
        designs: &mut DesignStore,
        reqs: &RequirementStore,
        build_id: &str,
        digest: &str,
        at: u64,
    ) {
        ensure_project(store, at);
        if !store.cases.contains_key("case-1") {
            register_case(store, designs, reqs, "case-1", "set-a-0001", "ifc-a");
        }
        store
            .create_build(designs, build_input(build_id, digest, "chg-a", "diff-a", "cfm-a", at))
            .unwrap();
        store.execute_build(ORG, build_id, "alice", at + 1).unwrap();
        four_passing_runs(store, build_id, &[("case-1", true)], at + 2);
        store.pass_build(designs, ORG, build_id, "alice", at + 20).unwrap();
    }

    /// 09.3 齐备基线：受控标准 + 条款签署 + 分级 + 测评结论；制品入开发库（作者 erin）。
    fn promotion_ready(digest: &str) -> (PromotionStore, StandardsStore, ProvenanceStore) {
        let mut standards = StandardsStore::default();
        standards
            .register_standard(StandardRecord {
                standard_id: "gjb-1".into(),
                category: StandardCategory::Gjb,
                version: "2024".into(),
                status: StandardStatus::Draft,
                scope: StandardScope {
                    organizations: vec![ORG.into()],
                    spaces: vec![SPACE.into()],
                    object_types: Vec::new(),
                },
                source: "src-formal".into(),
                registered_by: "alice".into(),
                at_ms: 1_000,
            })
            .unwrap();
        standards.control_standard("gjb-1", "2024", "carol", 1_100).unwrap();
        standards
            .register_clause(Clause {
                clause_id: "c-sec".into(),
                standard_id: "gjb-1".into(),
                standard_version: "2024".into(),
                topic: "secret".into(),
                anchor: "p1#1".into(),
                rule_version: "r1".into(),
            })
            .unwrap();
        standards
            .register_signoff(ClauseSignoff {
                clause_id: "c-sec".into(),
                digest: digest.into(),
                valid_until_ms: 999_999,
                signed_by: "carol".into(),
                at_ms: 1_200,
            })
            .unwrap();
        let mut store = PromotionStore::default();
        store
            .register_stage(StageEntry {
                organization: ORG.into(),
                space_id: SPACE.into(),
                artifact_digest: digest.into(),
                stage: LibraryStage::Dev,
                author: "erin".into(),
                registered_by: "erin".into(),
                at_ms: 1_300,
            })
            .unwrap();
        store
            .set_classification(ClassificationMark {
                organization: ORG.into(),
                space_id: SPACE.into(),
                artifact_digest: digest.into(),
                level: ClassificationLevel::Internal,
                marked_by: "carol".into(),
                at_ms: 1_400,
            })
            .unwrap();
        store
            .register_assessment(AssessmentRecord {
                assessment_id: "as-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                artifact_digest: digest.into(),
                authority: "authority-1".into(),
                conclusion: AssessmentConclusion::Passed,
                materials_ref: "mat-1".into(),
                valid_until_ms: 999_999,
                at_ms: 1_500,
            })
            .unwrap();
        (store, standards, crate::provenance::tests::signed_product(digest, "p1"))
    }

    fn promo_req(id: &str, digest: &str, to_stage: LibraryStage) -> PromotionRequest {
        PromotionRequest {
            promotion_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            target_space_id: SPACE.into(),
            artifact_digest: digest.into(),
            to_stage,
            object_type: "release".into(),
            signer: "alice".into(),
            qa: vec![("alice".into(), SPACE.into()), ("carol".into(), SPACE.into())],
            at_ms: 6_000,
        }
    }

    fn approval_req(id: &str, digest: &str, signer: &str) -> crate::promotion::ApprovalRequest {
        crate::promotion::ApprovalRequest {
            approval_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            target_space_id: SPACE.into(),
            object_type: "release".into(),
            artifact_digest: digest.into(),
            subject: "送产品库前独立 QA 签署".into(),
            signer: signer.into(),
            qa: vec![("carol".into(), SPACE.into()), ("alice".into(), SPACE.into())],
            at_ms: 5_500,
        }
    }

    /// 产品库晋升所需的 1.06 测试结果 + 达标评价（09.3 既有语义）。
    fn product_evaluation(promotions: &mut PromotionStore, digest: &str) {
        promotions
            .register_test_result(TestResultRecord {
                result_id: "tr-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                artifact_digest: digest.into(),
                tool_identity: "tool-ci".into(),
                build_id: "bld-1".into(),
                process_exit_code: 0,
                cases: vec![TestCase { case_id: "t1".into(), passed: true }],
                source_ref: "wf-a".into(),
                at_ms: 5_600,
            })
            .unwrap();
        let gate = promotions
            .release_quality_gate("ev-1", ORG, SPACE, digest, "release", "carol", 5_700)
            .unwrap();
        assert!(gate.met, "{gate:?}");
    }

    #[test]
    fn requirement_coverage_itemizes_each_item_and_gaps() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001", "set-a-0002"]);
        ensure_project(&mut store, 2_500);
        register_case(&mut store, &mut designs, &reqs, "case-1", "set-a-0001", "ifc-a");

        // 尚无构建：0001 有用例但无当前有效构建，0002 无用例；逐项列出
        let report = requirement_coverage(&store, &designs, &reqs, ORG, SPACE).unwrap();
        assert!(!report.covered);
        assert_eq!(report.entries.len(), 2);
        let e1 = &report.entries[0];
        assert_eq!(e1.item_id, "set-a-0001");
        assert_eq!(e1.case_ids, vec!["case-1".to_string()]);
        assert!(!e1.has_current_build);
        assert!(!e1.covered);
        assert!(e1.gap_reasons.contains(&"no-current-build".to_string()), "{:?}", e1.gap_reasons);
        let e2 = &report.entries[1];
        assert_eq!(e2.item_id, "set-a-0002");
        assert!(e2.case_ids.is_empty());
        assert!(e2.gap_reasons.contains(&"no-case".to_string()), "{:?}", e2.gap_reasons);
        assert!(report.gaps.iter().any(|g| g.item_id == "set-a-0002" && g.reason == "no-case"));
        assert!(report.covered_items.is_empty());

        // 构建通过：0001 覆盖，0002 仍缺用例
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let report = requirement_coverage(&store, &designs, &reqs, ORG, SPACE).unwrap();
        let e1 = report.entries.iter().find(|e| e.item_id == "set-a-0001").unwrap();
        assert!(e1.covered, "{e1:?}");
        assert!(e1.has_current_build);
        assert_eq!(e1.build_id, "bld-1");
        assert!(e1.gap_reasons.is_empty(), "{:?}", e1.gap_reasons);
        assert!(e1.missing_report_kinds.is_empty());
        assert_eq!(report.covered_items, vec!["set-a-0001".to_string()]);
        assert!(!report.covered);
        assert!(report.gaps.iter().all(|g| g.item_id != "set-a-0001"));

        // 显式条目列表：未知条目显式拒绝（不静默列缺）；空列表拒绝；子集报告
        let sub =
            requirement_coverage_for_items(&store, &designs, &reqs, ORG, SPACE, &["set-a-0001".to_string()])
                .unwrap();
        assert!(sub.covered);
        assert!(sub.gaps.is_empty());
        let unknown =
            requirement_coverage_for_items(&store, &designs, &reqs, ORG, SPACE, &["set-a-9999".to_string()])
                .unwrap_err();
        assert!(unknown.contains("set-a-9999"), "{unknown}");
        let empty = requirement_coverage_for_items(&store, &designs, &reqs, ORG, SPACE, &[]).unwrap_err();
        assert!(empty.contains("不能为空"), "{empty}");
        let none = requirement_coverage(&store, &designs, &reqs, ORG, "proj-b").unwrap_err();
        assert!(none.contains("proj-b"), "{none}");
    }

    #[test]
    fn requirement_coverage_lists_the_four_report_kinds_per_item() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        ensure_project(&mut store, 2_500);
        register_case(&mut store, &mut designs, &reqs, "case-1", "set-a-0001", "ifc-a");
        store
            .create_build(&mut designs, build_input("bld-1", D, "chg-a", "diff-a", "cfm-a", 4_000))
            .unwrap();
        store.execute_build(ORG, "bld-1", "alice", 4_001).unwrap();
        store
            .record_run(run_input("bld-1-run-0", "bld-1", RunKind::RuleCheck, RunOutcome::Passed, "rep-0", &[], "alice", 4_010))
            .unwrap();
        store
            .record_run(run_input(
                "bld-1-run-1",
                "bld-1",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "rep-1",
                &[("case-1", false)],
                "alice",
                4_011,
            ))
            .unwrap();
        let report = requirement_coverage(&store, &designs, &reqs, ORG, SPACE).unwrap();
        let e = &report.entries[0];
        assert!(!e.covered);
        assert!(!e.has_current_build);
        assert_eq!(e.missing_report_kinds, vec!["集成测试".to_string(), "性能测试".to_string()]);
        assert_eq!(e.failing_report_kinds, vec!["单元测试".to_string()]);
        for reason in ["no-current-build", "missing-report", "report-not-passed"] {
            assert!(e.gap_reasons.contains(&reason.to_string()), "缺 {reason}: {:?}", e.gap_reasons);
        }
    }

    #[test]
    fn requirement_coverage_flags_needs_review_and_invalidated_cases() {
        // 需求条目修订 → 用例待复核（needs-review），不计入覆盖
        let mut reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let covered_scoped = |store: &BuildStore, designs: &DesignStore, reqs: &RequirementStore| {
            requirement_coverage_for_items(store, designs, reqs, ORG, SPACE, &["set-a-0001".to_string()])
                .unwrap()
                .covered
        };
        assert!(covered_scoped(&store, &designs, &reqs));
        import_rev2(&mut reqs);
        assert!(!covered_scoped(&store, &designs, &reqs));
        let report = requirement_coverage(&store, &designs, &reqs, ORG, SPACE).unwrap();
        let e1 = report.entries.iter().find(|e| e.item_id == "set-a-0001").unwrap();
        assert_eq!(e1.needs_review_cases, vec!["case-1".to_string()]);
        assert!(!e1.covered);
        assert!(e1.gap_reasons.contains(&"needs-review-case".to_string()), "{:?}", e1.gap_reasons);
        assert!(!report.covered);

        // 08.1 接口版本变更 → 用例失效（invalidated），其结果不计入覆盖
        let reqs = requirements();
        let mut designs = designs_two_interfaces();
        let mut store = chain(&["set-a-0001", "set-a-0002"]);
        ensure_project(&mut store, 2_500);
        register_case(&mut store, &mut designs, &reqs, "case-1", "set-a-0001", "ifc-b");
        register_case(&mut store, &mut designs, &reqs, "case-2", "set-a-0002", "ifc-b");
        store
            .create_build(&mut designs, build_input("bld-1", D, "chg-a", "diff-a", "cfm-a", 4_000))
            .unwrap();
        store.execute_build(ORG, "bld-1", "alice", 4_001).unwrap();
        four_passing_runs(&mut store, "bld-1", &[("case-1", true), ("case-2", true)], 4_002);
        store.pass_build(&designs, ORG, "bld-1", "alice", 4_020).unwrap();
        assert!(requirement_coverage(&store, &designs, &reqs, ORG, SPACE).unwrap().covered);
        let outcome = designs.control_interface(ORG, "cand-a", "ifc-b", "v2", "carol", 6_000).unwrap();
        assert!(outcome.invalidated_dependents.contains(&"case-1".to_string()));
        let report = requirement_coverage(&store, &designs, &reqs, ORG, SPACE).unwrap();
        for (idx, case_id) in ["case-1", "case-2"].into_iter().enumerate() {
            let e = &report.entries[idx];
            assert_eq!(e.invalidated_cases, vec![case_id.to_string()], "{e:?}");
            assert!(!e.covered);
            assert!(e.gap_reasons.contains(&"invalidated-case".to_string()), "{:?}", e.gap_reasons);
        }
    }

    #[test]
    fn report_gate_passes_for_current_complete_build_and_labels_rebuilt() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        // 缺报告：无构建绑定该摘要
        let err = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{err}");
        assert!(err.contains(REPORT_GATE_REASON_MISSING) && err.contains(D), "{err}");

        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let gate = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_RELEASE_COVERED);
        assert_eq!(gate.build_id, "bld-1");
        assert_eq!(gate.reports.len(), 4);
        assert!(gate.coverage.covered);
        assert_eq!(gate.required_items, vec!["set-a-0001".to_string()]);

        // 修订 → 重建 → 重新通过：闸门标签 rebuilt
        store.revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 6_000).unwrap();
        store
            .register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/a.rs".into()], "修订差异", "alice", 6_100)
            .unwrap();
        store.confirm_diff(ORG, "cfm-b", "chg-a", "diff-b", 1, true, "重新确认", "bob", 6_200).unwrap();
        let rebuilt = store
            .create_build(&mut designs, build_input("bld-2", D, "chg-a", "diff-b", "cfm-b", 6_300))
            .unwrap();
        assert_eq!(rebuilt.rebuilt_from.as_deref(), Some("bld-1"));
        store.execute_build(ORG, "bld-2", "alice", 6_400).unwrap();
        four_passing_runs(&mut store, "bld-2", &[("case-1", true)], 6_500);
        store.pass_build(&designs, ORG, "bld-2", "alice", 6_600).unwrap();
        let gate = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_RELEASE_REBUILT);
        assert_eq!(gate.build_id, "bld-2");
        assert!(gate.coverage.covered);
    }

    #[test]
    fn report_gate_rejects_digest_mismatch_stale_old_report_and_coverage_gap() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);

        // 摘要错配：点名两个摘要与旧报告 ID
        let err = check_report_resubmission(&store, &designs, &reqs, ORG, SPACE, D2, "bld-1-rep-1").unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{err}");
        assert!(err.contains(REPORT_GATE_REASON_DIGEST_MISMATCH), "{err}");
        assert!(err.contains("bld-1-rep-1") && err.contains(D) && err.contains(D2), "{err}");
        // 当前有效报告与摘要一致 → 通过
        let ok = check_report_resubmission(&store, &designs, &reqs, ORG, SPACE, D, "bld-1-rep-1").unwrap();
        assert_eq!(ok.report_id, "bld-1-rep-1");
        // 不存在的报告 → 缺报告
        let missing =
            check_report_resubmission(&store, &designs, &reqs, ORG, SPACE, D, "rep-ghost").unwrap_err();
        assert!(missing.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT) && missing.contains("rep-ghost"), "{missing}");

        // 旧报告重投：旧版本（变更修订后旧报告已失效）
        store.revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 6_000).unwrap();
        let err = check_report_resubmission(&store, &designs, &reqs, ORG, SPACE, D, "bld-1-rep-1").unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{err}");
        assert!(err.contains(REPORT_GATE_REASON_STALE), "{err}");
        assert!(err.contains("bld-1-rep-1") && err.contains("bld-1"), "{err}");
        assert!(err.contains("版本 1") && err.contains("当前变更版本 2"), "{err}");
        // 晋升闸门同样拒绝旧报告（该摘要已无当前有效构建）
        let err = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT) && err.contains(REPORT_GATE_REASON_STALE), "{err}");

        // 重建（新摘要 D2）→ 旧报告被重建取代
        store
            .register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/a.rs".into()], "修订差异", "alice", 6_100)
            .unwrap();
        store.confirm_diff(ORG, "cfm-b", "chg-a", "diff-b", 1, true, "重新确认", "bob", 6_200).unwrap();
        store
            .create_build(&mut designs, build_input("bld-2", D2, "chg-a", "diff-b", "cfm-b", 6_300))
            .unwrap();
        store.execute_build(ORG, "bld-2", "alice", 6_400).unwrap();
        four_passing_runs(&mut store, "bld-2", &[("case-1", true)], 6_500);
        store.pass_build(&designs, ORG, "bld-2", "alice", 6_600).unwrap();
        let err = check_report_resubmission(&store, &designs, &reqs, ORG, SPACE, D, "bld-1-rep-1").unwrap_err();
        assert!(err.contains(REPORT_GATE_REASON_STALE) && err.contains("已被重建 bld-2 取代"), "{err}");

        // 覆盖缺口：变更要求两条，只覆盖一条 → 闸门拒绝（不做豁免）
        let reqs = requirements();
        let mut designs2 = self::designs();
        let mut store2 = chain(&["set-a-0001", "set-a-0002"]);
        ensure_project(&mut store2, 2_500);
        register_case(&mut store2, &mut designs2, &reqs, "case-1", "set-a-0001", "ifc-a");
        store2
            .create_build(&mut designs2, build_input("bld-1", D, "chg-a", "diff-a", "cfm-a", 4_000))
            .unwrap();
        store2.execute_build(ORG, "bld-1", "alice", 4_001).unwrap();
        four_passing_runs(&mut store2, "bld-1", &[("case-1", true)], 4_002);
        store2.pass_build(&designs2, ORG, "bld-1", "alice", 4_020).unwrap();
        let err = report_gate(&store2, &designs2, &reqs, ORG, SPACE, D).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{err}");
        assert!(err.contains(REPORT_GATE_REASON_COVERAGE_GAP) && err.contains("set-a-0002"), "{err}");

        // 旧报告重投：旧构建（08.1 接口版本变更使构建失效）→ 拒绝并点名旧报告、旧构建与原因
        let reqs = requirements();
        let mut designs3 = designs_two_interfaces();
        let mut store3 = chain(&["set-a-0001"]);
        ensure_project(&mut store3, 2_500);
        register_case(&mut store3, &mut designs3, &reqs, "case-1", "set-a-0001", "ifc-b");
        store3
            .create_build(&mut designs3, build_input("bld-1", D, "chg-a", "diff-a", "cfm-a", 4_000))
            .unwrap();
        store3.execute_build(ORG, "bld-1", "alice", 4_001).unwrap();
        four_passing_runs(&mut store3, "bld-1", &[("case-1", true)], 4_002);
        store3.pass_build(&designs3, ORG, "bld-1", "alice", 4_020).unwrap();
        designs3.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 6_000).unwrap();
        let err = check_report_resubmission(&store3, &designs3, &reqs, ORG, SPACE, D, "bld-1-rep-1").unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{err}");
        assert!(err.contains(REPORT_GATE_REASON_STALE), "{err}");
        assert!(err.contains("bld-1-rep-1") && err.contains("bld-1") && err.contains("08.1 依赖"), "{err}");
        let err = report_gate(&store3, &designs3, &reqs, ORG, SPACE, D).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT) && err.contains(REPORT_GATE_REASON_STALE), "{err}");
    }

    /// I-1：构建的 08.1 依赖不得原地重建——`rebuild_dependent(Build)` 拒绝，失效构建保持失效
    /// （`build_is_current` 为假），报告闸门与送产品库晋升在复活尝试之后仍按缺报告/旧报告重投
    /// 拒绝；恢复只能经 08.2 新建隔离构建（现行受控新接口版本 → 四类新运行 → `pass_build`），
    /// 届时闸门放行且标签为 `rebuilt`，旧 v1 时期报告不得被当作现行报告重投。
    #[test]
    fn build_dependency_rebuild_is_rejected_and_recovery_requires_a_new_build() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let (mut promotions, standards, provenance) = promotion_ready(D);
        let mut releases = ReleaseStore::default();

        // 基线：闸门通过（covered），dev→controlled 逐级晋升通过
        let gate = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap();
        assert_eq!(
            (gate.label.as_str(), gate.build_id.as_str()),
            (AUDIT_LABEL_RELEASE_COVERED, "bld-1")
        );
        let controlled = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("p-1", D, LibraryStage::Controlled),
        )
        .unwrap();
        assert_eq!(controlled.gate_record.build_id, "bld-1");
        product_evaluation(&mut promotions, D);

        // 接口升版：08.1 依赖失效（08.2 不镜像状态）；闸门按旧报告重投拒绝
        let outcome = designs.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 5_000).unwrap();
        assert!(outcome.invalidated_dependents.contains(&"bld-1".to_string()), "{outcome:?}");
        assert!(store.build_is_current(&designs, &store.builds["bld-1"]).is_err());
        let err = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap_err();
        assert!(
            err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT) && err.contains(REPORT_GATE_REASON_STALE),
            "{err}"
        );

        // 原地复活被拒：点名构建 ID + 须新建隔离构建；状态、接口声明与代次原样保留
        let err = designs
            .rebuild_dependent(ORG, DependentKind::Build, "bld-1", &[ifref("ifc-a", "v2")], "alice", 5_100)
            .unwrap_err();
        assert!(err.contains("bld-1") && err.contains("新建隔离构建"), "{err}");
        let kept = designs.dependent(DependentKind::Build, "bld-1").unwrap();
        assert_eq!((kept.generation, kept.status.clone()), (1, DependencyStatus::Invalidated));
        assert_eq!(kept.interfaces, vec![ifref("ifc-a", "v1")], "被拒的复活不得改写依赖声明");
        assert!(
            store.build_is_current(&designs, &store.builds["bld-1"]).is_err(),
            "被拒的复活不得使构建重新现行"
        );

        // 复活尝试之后：闸门与送产品库晋升仍拒绝（缺报告/旧报告重投），阶段停在受控库
        let err = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap_err();
        assert!(
            err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT) && err.contains(REPORT_GATE_REASON_STALE),
            "{err}"
        );
        let err = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("p-2", D, LibraryStage::Product),
        )
        .unwrap_err();
        assert!(
            err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT) && err.contains(REPORT_GATE_REASON_STALE),
            "{err}"
        );
        assert_eq!(
            promotions.stage_of(ORG, SPACE, D).map(|entry| entry.stage),
            Some(LibraryStage::Controlled)
        );
        assert!(!releases.gated_promotions.contains_key("p-2"), "闸门拒绝不得落闸门记录");

        // 恢复：用例依赖重建到现行受控 v2（Case 侧照常）；构建侧必须新建隔离构建
        designs
            .rebuild_dependent(ORG, DependentKind::Case, "case-1", &[ifref("ifc-a", "v2")], "alice", 5_200)
            .unwrap();
        let mut input = build_input("bld-2", D, "chg-a", "diff-a", "cfm-a", 6_000);
        input.interfaces = vec![ifref("ifc-a", "v2")];
        let rebuilt = store.create_build(&mut designs, input).unwrap();
        assert_eq!(rebuilt.rebuilt_from.as_deref(), Some("bld-1"), "08.1 失效后的新建构建按重建归档");
        store.execute_build(ORG, "bld-2", "alice", 6_001).unwrap();
        four_passing_runs(&mut store, "bld-2", &[("case-1", true)], 6_002);
        store.pass_build(&designs, ORG, "bld-2", "alice", 6_100).unwrap();
        assert!(
            store.build_is_current(&designs, &store.builds["bld-1"]).is_err(),
            "旧构建仍失效"
        );

        // 旧 v1 时期报告不得被当作现行报告重投；闸门按新构建放行且标签 rebuilt
        let err =
            check_report_resubmission(&store, &designs, &reqs, ORG, SPACE, D, "bld-1-rep-1").unwrap_err();
        assert!(
            err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT)
                && err.contains(REPORT_GATE_REASON_STALE)
                && err.contains("bld-1"),
            "{err}"
        );
        let gate = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_RELEASE_REBUILT);
        assert_eq!(gate.build_id, "bld-2");
        assert!(gate.coverage.covered && gate.coverage.gaps.is_empty(), "{:?}", gate.coverage.gaps);

        let mut retest = promotions.test_results["tr-1"].clone();
        retest.result_id = "tr-2".into();
        retest.build_id = "bld-2".into();
        retest.at_ms = 6_110;
        promotions.register_test_result(retest).unwrap();
        assert!(promotions.release_quality_gate("ev-2", ORG, SPACE, D, "release", "carol", 6_120).unwrap().met);
        // 送产品库：独立 QA 签署 + rebuilt 闸门 → 通过，闸门记录绑定新构建
        let mut renewed = approval_req("ap-1", D, "carol");
        renewed.at_ms = 6_150;
        promotions.approve_for_build(&renewed, &standards, &provenance, &store, &designs).unwrap();
        let product = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &PromotionRequest { at_ms: 6_200, ..promo_req("p-3", D, LibraryStage::Product) },
        )
        .unwrap();
        assert_eq!(product.record.to_stage, LibraryStage::Product);
        assert_eq!(product.gate.label, AUDIT_LABEL_RELEASE_REBUILT);
        assert_eq!(product.gate_record.build_id, "bld-2");
    }

    /// I-2：同一条目「一条现行通过用例 + 一条 08.1 失效用例」时，08.2 `coverage_report` 的
    /// `covered` 仍为真但 `gaps` 非空——闸门须按缺口列表拒绝（缺口存在即拒，不做豁免）。
    #[test]
    fn report_gate_rejects_when_coverage_gaps_are_listed_despite_covered() {
        let reqs = requirements();
        let mut designs = designs_two_interfaces();
        let mut store = chain(&["set-a-0001"]);
        ensure_project(&mut store, 2_500);
        register_case(&mut store, &mut designs, &reqs, "case-1", "set-a-0001", "ifc-a");
        register_case(&mut store, &mut designs, &reqs, "case-2", "set-a-0001", "ifc-b");
        store
            .create_build(&mut designs, build_input("bld-1", D, "chg-a", "diff-a", "cfm-a", 4_000))
            .unwrap();
        store.execute_build(ORG, "bld-1", "alice", 4_001).unwrap();
        four_passing_runs(&mut store, "bld-1", &[("case-1", true), ("case-2", true)], 4_002);
        store.pass_build(&designs, ORG, "bld-1", "alice", 4_020).unwrap();
        let required = vec!["set-a-0001".to_string()];

        // 失效前：无缺口，闸门通过
        let gate = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap();
        assert!(gate.coverage.covered && gate.coverage.gaps.is_empty());

        // ifc-b 升版 → case-2 失效；构建只依赖 ifc-a，仍现行
        designs.control_interface(ORG, "cand-a", "ifc-b", "v2", "carol", 6_000).unwrap();
        let coverage = store.coverage_report(&designs, &reqs, ORG, "bld-1", &required).unwrap();
        assert!(coverage.covered, "同条目另有现行通过用例 → covered 口径为真");
        assert_eq!(coverage.gaps.len(), 1);
        assert_eq!(coverage.gaps[0].invalidated_cases, vec!["case-2".to_string()]);

        // 闸门按缺口列表拒绝（与覆盖查询面同口径）
        let err = report_gate(&store, &designs, &reqs, ORG, SPACE, D).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{err}");
        assert!(err.contains(REPORT_GATE_REASON_COVERAGE_GAP), "{err}");
        assert!(err.contains("set-a-0001") && err.contains("case-2"), "{err}");
        let report = requirement_coverage(&store, &designs, &reqs, ORG, SPACE).unwrap();
        let entry = report.entries.iter().find(|e| e.item_id == "set-a-0001").unwrap();
        assert!(
            !entry.covered && entry.gap_reasons.contains(&"invalidated-case".to_string()),
            "{entry:?}"
        );
    }

    /// I-1 排序：报告闸门是前置条件，但不得掩盖 09.3 既有的拒绝（越级 / 未登记入库 /
    /// 决策时刻重核未通过）——09.3 全部前置成立时闸门才给出 `missing-report`。
    #[test]
    fn report_gate_never_masks_09_3_rejections() {
        let reqs = requirements();
        let designs = designs();
        let store = chain(&["set-a-0001"]); // 没有任何构建与报告
        let (mut promotions, standards, provenance) = promotion_ready(D);
        let mut releases = ReleaseStore::default();

        // 越级（dev → product）：09.3 拒绝原样给出
        let skip = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-skip", D, LibraryStage::Product),
        )
        .unwrap_err();
        assert!(skip.contains("越级"), "{skip}");
        assert!(!skip.contains(AUDIT_LABEL_RELEASE_MISSING_REPORT), "闸门不得掩盖 09.3 拒绝: {skip}");

        // 未登记入库：09.3 拒绝原样给出
        let none = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-none", D2, LibraryStage::Controlled),
        )
        .unwrap_err();
        assert!(none.contains("未登记入库"), "{none}");

        // 决策时刻重核未通过（缺测评结论）先于闸门给出
        let (mut unassessed, standards_u, provenance_u) = promotion_ready(D);
        unassessed.assessments.remove("as-1");
        let recheck = promote_with_report_gate(
            &mut unassessed,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards_u,
            &provenance_u,
            &promo_req("pr-recheck", D, LibraryStage::Controlled),
        )
        .unwrap_err();
        assert!(recheck.contains("重核未通过"), "{recheck}");
        assert!(!recheck.contains(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{recheck}");

        // 09.3 前置全部成立 → 闸门才拒绝（缺报告）
        let no_report = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-c", D, LibraryStage::Controlled),
        )
        .unwrap_err();
        assert!(no_report.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{no_report}");
        assert!(no_report.contains(REPORT_GATE_REASON_MISSING), "{no_report}");
        assert_eq!(promotions.stage_of(ORG, SPACE, D).map(|e| e.stage), Some(LibraryStage::Dev));
        assert!(promotions.promotions.is_empty(), "任何拒绝都不得落晋升台账");
        assert!(releases.gated_promotions.is_empty());
    }

    /// M-5：QA 签署闸门只认该制品**同一对象类型**的独立签署——别的对象类型的签署不得复用。
    #[test]
    fn qa_signoff_gate_rejects_approval_of_another_object_kind() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let (mut promotions, standards, provenance) = promotion_ready(D);
        let mut releases = ReleaseStore::default();
        promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-c", D, LibraryStage::Controlled),
        )
        .unwrap();
        product_evaluation(&mut promotions, D);

        // 另一对象类型（model）的独立 QA 签署不得满足 release 制品的产品库晋升
        let mut other_kind = approval_req("ap-model", D, "carol");
        other_kind.object_type = "model".into();
        promotions.approve_for_build(&other_kind, &standards, &provenance, &store, &designs).unwrap();
        assert_eq!(promotions.approvals.len(), 1);
        let err = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-p", D, LibraryStage::Product),
        )
        .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_APPROVAL_REJECTED), "{err}");
        assert!(err.contains("release") && err.contains("model"), "{err}");
        assert_eq!(promotions.stage_of(ORG, SPACE, D).map(|e| e.stage), Some(LibraryStage::Controlled));

        // 补上同对象类型的独立签署 → 报告闸门与 QA 签署齐备，通过
        promotions.approve_for_build(&approval_req("ap-ok", D, "carol"), &standards, &provenance, &store, &designs).unwrap();
        let ok = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-p", D, LibraryStage::Product),
        )
        .unwrap();
        assert_eq!(ok.record.to_stage, LibraryStage::Product);
    }

    // 旧版本允许差异生成人确认他人的补丁。分别把压实边界置于产品晋升前后，
    // 证明裸行恢复与已入快照的事实一致，但当前请求和新版 WAL 都不能授权。
    fn replay_legacy_review(product_in_snapshot: bool) {
        use crate::wal::{FactoryStateSnapshot, FactoryWal, FactoryWalOp as Op};
        let mut s = FactoryStateSnapshot::default();
        s.requirements = requirements();
        s.designs = designs();
        s.builds = chain(&["set-a-0001"]);
        covered_build(&mut s.builds, &mut s.designs, &s.requirements, "bld-1", D, 4_000);
        (s.promotions, s.standards, s.provenance) = promotion_ready(D);
        s.apply(&Op::PromotionReportGatedCreate(promo_req("controlled", D, LibraryStage::Controlled))).unwrap();
        product_evaluation(&mut s.promotions, D);
        s.promotions.approve_for_build(&approval_req("qa", D, "carol"), &s.standards, &s.provenance,
            &s.builds, &s.designs).unwrap();
        let req = promo_req("product", D, LibraryStage::Product);
        let promote = Op::PromotionReportGatedCreate(req.clone());
        let release = ReleaseRecord {
            release_id: "old".into(), organization: ORG.into(), space_id: SPACE.into(),
            version_label: "1.0".into(), artifact_digest: D.into(), released_by: "alice".into(), at_ms: 8_000,
        };
        if product_in_snapshot { s.apply(&promote).unwrap(); }
        let reviewer = s.builds.confirmations["cfm-a"].by.clone();
        assert_ne!(reviewer, s.builds.changes["chg-a"].author);
        s.builds.diffs.get_mut("diff-a").unwrap().generated_by = reviewer;
        let dir = std::env::temp_dir().join(format!("factory-legacy-review-{}-{product_in_snapshot}-{}",
            std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let wal = FactoryWal::new(dir.join("state.json"), 100);
        wal.compact(&s).unwrap();
        let line = |op: &Op| format!("{}\n", serde_json::to_string(op).unwrap());
        let mut lines = if product_in_snapshot { String::new() } else { line(&promote) };
        lines.push_str(&line(&Op::ReleaseRegister(release.clone())));
        std::fs::write(wal.wal_path(), lines).unwrap();
        let recovered = wal.load().unwrap();
        assert_eq!(recovered.releases.releases["old"], release);
        assert_eq!(recovered.releases.gated_promotions["product"].build_id, "bld-1");
        assert_eq!(recovered.builds, s.builds);
        assert!(report_gate(&recovered.builds, &recovered.designs, &recovered.requirements, ORG, SPACE, D).is_err());
        wal.compact(&recovered).unwrap();
        let mut restored = wal.load().unwrap();
        assert_eq!(restored.releases, recovered.releases);
        let fresh = ReleaseRecord { release_id: "fresh".into(), ..release.clone() };
        let err = restored.releases.register_release(&restored.promotions, &restored.builds, &restored.designs,
            &restored.requirements, &restored.standards, &restored.provenance, &req.qa, fresh).unwrap_err();
        assert!(err.contains("生成人"), "{err}");
        let modern = if product_in_snapshot {
            Op::ReleaseRegisterChecked { record: release, qa: req.qa }
        } else {
            assert!(s.apply(&promote).unwrap_err().contains("生成人"));
            promote
        };
        wal.compact(&s).unwrap();
        std::fs::write(wal.wal_path(), format!("{}\n", serde_json::json!({"ProductV2": modern}))).unwrap();
        let error = wal.load().unwrap_err().to_string();
        assert!(error.contains("生成人"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_review_preserves_release_wal_after_product_snapshot() {
        replay_legacy_review(true);
    }

    #[test]
    fn legacy_review_preserves_product_and_release_wal_after_controlled_snapshot() {
        replay_legacy_review(false);
    }

    /// M-7：发布登记时刻复核闸门构建仍现行——闸门晋升后构建失效（接口升版）不得登记发布。
    #[test]
    fn release_registration_rechecks_that_the_gated_build_is_still_current() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let (mut promotions, standards, provenance) = promotion_ready(D);
        let mut releases = ReleaseStore::default();
        promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-c", D, LibraryStage::Controlled),
        )
        .unwrap();
        product_evaluation(&mut promotions, D);
        promotions.approve_for_build(&approval_req("ap-ok", D, "carol"), &standards, &provenance, &store, &designs).unwrap();
        promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-p", D, LibraryStage::Product),
        )
        .unwrap();

        // 闸门之后接口升版 → 构建失效
        designs.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 6_000).unwrap();
        let err = releases
            .register_release(
                &promotions,
                &store,
                &designs,
                &reqs, &standards, &provenance, &promo_req("pr-p",D,LibraryStage::Product).qa,
                ReleaseRecord {
                    release_id: "rel-1".into(),
                    organization: ORG.into(),
                    space_id: SPACE.into(),
                    version_label: "1.0.0".into(),
                    artifact_digest: D.into(),
                    released_by: "alice".into(),
                    at_ms: 8_000,
                },
            )
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{err}");
        assert!(err.contains("bld-1") && err.contains("pr-p"), "{err}");
        assert!(releases.releases.is_empty(), "被拒不得落发布台账");
    }

    #[test]
    fn report_gated_promotion_requires_report_and_independent_qa_signoff() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let (mut promotions, standards, provenance) = promotion_ready(D);
        let mut releases = ReleaseStore::default();

        // 越级（dev → product）沿用 09.3 拒绝
        let skip = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-skip", D, LibraryStage::Product),
        )
        .unwrap_err();
        assert!(skip.contains("越级"), "{skip}");

        // dev → controlled：报告闸门通过（covered），记录落账
        let controlled = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-c", D, LibraryStage::Controlled),
        )
        .unwrap();
        assert_eq!(controlled.gate.label, AUDIT_LABEL_RELEASE_COVERED);
        assert_eq!(controlled.record.from_stage, LibraryStage::Dev);
        assert_eq!(controlled.record.to_stage, LibraryStage::Controlled);
        assert_eq!(controlled.gate_record.build_id, "bld-1");
        assert_eq!(releases.gated_promotions.len(), 1);

        // 送产品库：缺独立 QA 签署 → 拒绝，阶段停留在受控库
        product_evaluation(&mut promotions, D);
        let no_qa = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-p", D, LibraryStage::Product),
        )
        .unwrap_err();
        assert!(no_qa.starts_with(AUDIT_LABEL_APPROVAL_REJECTED), "{no_qa}");
        assert!(no_qa.contains("独立 QA") && no_qa.contains(D), "{no_qa}");
        assert_eq!(promotions.stage_of(ORG, SPACE, D).unwrap().stage, LibraryStage::Controlled);

        // 非 QA 签署 → 09.3 拒绝（不落审批记录）
        let non_qa = promotions
            .approve(&approval_req("ap-nonqa", D, "dave"), &standards, &provenance)
            .unwrap_err();
        assert!(non_qa.contains("签署独立性"), "{non_qa}");
        assert!(promotions.approvals.is_empty());
        // 作者自签 → 拒绝（签署人 = 作者 erin 不行；erin 非 QA 但自签先被点名）
        let self_sign = promotions
            .approve(&approval_req("ap-self", D, "erin"), &standards, &provenance)
            .unwrap_err();
        assert!(self_sign.contains("签署独立性"), "{self_sign}");
        assert!(promotions.approvals.is_empty());

        // 独立 QA carol 签署 → 通过；报告闸门与 QA 签署缺一不可（换摘要无报告 → 报告闸门拒）
        promotions.approve_for_build(&approval_req("ap-ok", D, "carol"), &standards, &provenance, &store, &designs).unwrap();
        assert_eq!(promotions.approvals.len(), 1);
        let (mut promotions2, standards2, provenance2) = promotion_ready(D2);
        let (mut promotions, standards, provenance) = (promotions, standards, provenance);
        let no_report = promote_with_report_gate(
            &mut promotions2,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards2,
            &provenance2,
            &promo_req("pr-norep", D2, LibraryStage::Controlled),
        )
        .unwrap_err();
        assert!(no_report.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{no_report}");

        // 决策时刻重核：审批后测评结论被撤 → 产品库晋升拒绝（不缓存旧判定）
        promotions.assessments.remove("as-1");
        let recheck = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-p", D, LibraryStage::Product),
        )
        .unwrap_err();
        assert!(recheck.contains("重核未通过"), "{recheck}");
        assert_eq!(promotions.stage_of(ORG, SPACE, D).unwrap().stage, LibraryStage::Controlled);
        // 补齐后：报告闸门 + 独立 QA 签署齐备 → 产品库晋升通过并落闸门记录
        promotions
            .register_assessment(AssessmentRecord {
                assessment_id: "as-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                artifact_digest: D.into(),
                authority: "authority-1".into(),
                conclusion: AssessmentConclusion::Passed,
                materials_ref: "mat-1".into(),
                valid_until_ms: 999_999,
                at_ms: 8_000,
            })
            .unwrap();
        let product = promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-p", D, LibraryStage::Product),
        )
        .unwrap();
        assert_eq!(product.record.to_stage, LibraryStage::Product);
        assert_eq!(product.gate.label, AUDIT_LABEL_RELEASE_COVERED);
        assert_eq!(product.gate_record.to_stage, LibraryStage::Product);
        assert_eq!(releases.gated_promotions.len(), 2);
        assert_eq!(promotions.stage_of(ORG, SPACE, D).unwrap().stage, LibraryStage::Product);
        assert_eq!(promotions.promotion_history(ORG, D).len(), 2, "逐级历史留存");
    }

    #[test]
    fn pipeline_failure_hands_off_to_the_same_ticket_store_and_rejects_duplicate() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        let mut releases = ReleaseStore::default();
        let mut tickets = TicketStore::default();

        let failure = |id: &str, build_id: &str, space: &str, run_id: &str| PipelineFailure {
            failure_id: id.into(),
            organization: ORG.into(),
            space_id: space.into(),
            build_id: build_id.into(),
            run_id: run_id.into(),
            kind: PipelineFailureKind::RunFailed,
            detail: "集成测试环境容器启动失败".into(),
            evidence_ref: "ci/logs/7781".into(),
            owner: "erin".into(),
            reported_by: "alice".into(),
            at_ms: 7_000,
        };

        // 校验：构建不存在 / 空间不一致 / 运行不属于该构建 / 重复故障 ID
        assert!(releases.register_failure(&store, failure("f-x", "bld-ghost", SPACE, "")).unwrap_err().contains("bld-ghost"));
        let wrong_space = releases.register_failure(&store, failure("f-x", "bld-1", "proj-b", "")).unwrap_err();
        assert!(wrong_space.contains("不一致"), "{wrong_space}");
        assert!(releases.register_failure(&store, failure("f-x", "bld-1", SPACE, "run-ghost")).is_err());
        releases.register_failure(&store, failure("f-1", "bld-1", SPACE, "bld-1-run-2")).unwrap();
        assert!(releases.register_failure(&store, failure("f-1", "bld-1", SPACE, "")).unwrap_err().contains("f-1"));

        // 转交运维工单：同一工单存储；空间 = 故障构建空间；报告方 = DevUnit；标题/详情绑定字段
        let handoff = releases.hand_off_failure(&mut tickets, "f-1", "t-ops-1", "alice", 7_100).unwrap();
        assert_eq!((handoff.failure_id.as_str(), handoff.ticket_id.as_str()), ("f-1", "t-ops-1"));
        assert_eq!(handoff.space_id, SPACE);
        assert_eq!(releases.handoff_of("f-1").unwrap(), &handoff);
        let ticket = tickets.tickets.get("t-ops-1").unwrap();
        assert_eq!(ticket.space_id, SPACE);
        assert_eq!(ticket.reporter_party, TicketParty::DevUnit);
        assert_eq!(ticket.reporter, "alice");
        assert_eq!(ticket.status, TicketStatus::Open);
        assert!(ticket.title.contains("bld-1") && ticket.title.contains("run-failed"), "{}", ticket.title);
        assert!(
            ticket.detail.contains("f-1")
                && ticket.detail.contains("bld-1")
                && ticket.detail.contains("bld-1-run-2")
                && ticket.detail.contains("run-failed")
                && ticket.detail.contains("ci/logs/7781"),
            "{}",
            ticket.detail
        );
        // 重复转交同一故障：显式拒绝并点名已转交的工单
        let dup = releases.hand_off_failure(&mut tickets, "f-1", "t-ops-2", "alice", 7_200).unwrap_err();
        assert!(dup.contains("t-ops-1") && dup.contains("重复"), "{dup}");
        assert!(!tickets.tickets.contains_key("t-ops-2"));

        // 工单后续走既有 TicketTriage → TicketResolve → TicketClose（同一存储）
        tickets.triage("t-ops-1", "ops-1".into()).unwrap();
        tickets.resolve("t-ops-1", "已重启集成环境".into()).unwrap();
        tickets.close("t-ops-1").unwrap();
        assert_eq!(tickets.tickets["t-ops-1"].status, TicketStatus::Closed);
        let _ = designs;
    }

    #[test]
    fn release_registration_requires_gated_product_stage_and_traces_seven_activity_kinds() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain(&["set-a-0001"]);
        covered_build(&mut store, &mut designs, &reqs, "bld-1", D, 4_000);
        // 合入 + 预览（构件开发与运行监测活动）
        store
            .record_merge(&designs, ORG, "mrg-a", "chg-a", "cfm-a", 1, "m1", "md1", D, "carol", 4_100)
            .unwrap();
        store
            .register_preview(
                &designs,
                crate::build::LowCodePreview {
                    preview_id: "pv-1".into(),
                    organization: ORG.into(),
                    space_id: SPACE.into(),
                    project_id: "proj-1".into(),
                    build_id: "bld-1".into(),
                    artifact_digest: D.into(),
                    surface: "http://preview/a".into(),
                    by: "alice".into(),
                    at_ms: 4_150,
                },
            )
            .unwrap();
        let (mut promotions, standards, provenance) = promotion_ready(D);
        let mut releases = ReleaseStore::default();
        let release = |id: &str| ReleaseRecord {
            release_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            version_label: "1.0.0".into(),
            artifact_digest: D.into(),
            released_by: "alice".into(),
            at_ms: 8_000,
        };

        // 制品尚未在产品库 → 拒绝
        let err = releases.register_release(&promotions, &store, &designs, &reqs, &standards, &provenance, &promo_req("pr-p",D,LibraryStage::Product).qa, release("rel-1")).unwrap_err();
        assert!(err.contains("dev 库"), "{err}");
        // 未经报告闸门的 09.3 直晋（到产品库但不经闸门）→ 不得登记发布
        let (mut plain, standards_plain, provenance_plain) = {
            let (s, st, p) = promotion_ready(D);
            (s, st, p)
        };
        plain.promote(&promo_req("p-plain-c", D, LibraryStage::Controlled), &standards_plain, &provenance_plain).unwrap();
        product_evaluation(&mut plain, D);
        plain.approve_for_build(&approval_req("ap-plain", D, "carol"), &standards_plain, &provenance_plain, &store, &designs).unwrap();
        plain.promote_for_build(&promo_req("p-plain-p", D, LibraryStage::Product), &standards_plain, &provenance_plain, &store, &designs, &reqs).unwrap();
        assert_eq!(plain.stage_of(ORG, SPACE, D).unwrap().stage, LibraryStage::Product);
        let ungated = releases.register_release(&plain, &store, &designs, &reqs, &standards_plain, &provenance_plain, &promo_req("pr-p",D,LibraryStage::Product).qa, release("rel-plain")).unwrap_err();
        assert!(ungated.starts_with(AUDIT_LABEL_RELEASE_MISSING_REPORT), "{ungated}");

        // 报告闸门逐级晋升到产品库
        promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-c", D, LibraryStage::Controlled),
        )
        .unwrap();
        product_evaluation(&mut promotions, D);
        promotions.approve_for_build(&approval_req("ap-ok", D, "carol"), &standards, &provenance, &store, &designs).unwrap();
        promote_with_report_gate(
            &mut promotions,
            &mut releases,
            &store,
            &designs,
            &reqs,
            &standards,
            &provenance,
            &promo_req("pr-p", D, LibraryStage::Product),
        )
        .unwrap();
        releases.register_release(&promotions, &store, &designs, &reqs, &standards, &provenance, &promo_req("pr-p",D,LibraryStage::Product).qa, release("rel-1")).unwrap();
        assert!(releases.register_release(&promotions, &store, &designs, &reqs, &standards, &provenance, &promo_req("pr-p",D,LibraryStage::Product).qa, release("rel-1")).is_err(), "重复发布 ID 拒绝");

        // 反查：七类活动与责任人逐类列出，无缺口
        let trace = releases.trace_release(&promotions, &store, &designs, ORG, SPACE, "rel-1").unwrap();
        assert!(trace.complete, "{:?}", trace.gaps);
        assert!(trace.gaps.is_empty());
        assert_eq!(trace.released_by, "alice");
        assert_eq!(trace.version_label, "1.0.0");
        for kind in ActivityKind::ALL {
            let records: Vec<&ActivityRecord> = trace.activities.iter().filter(|a| a.kind == kind).collect();
            assert!(!records.is_empty(), "缺 {} 活动", kind.as_label());
            for record in records {
                assert!(!record.activity_id.is_empty() && !record.responsible.is_empty(), "{record:?}");
            }
        }
        let responsible = |kind: ActivityKind, id: &str| -> String {
            trace
                .activities
                .iter()
                .find(|a| a.kind == kind && a.activity_id == id)
                .unwrap_or_else(|| panic!("缺活动 {kind:?} {id}: {:?}", trace.activities))
                .responsible
                .clone()
        };
        assert_eq!(responsible(ActivityKind::Collaboration, "cfm-a"), "bob");
        assert_eq!(responsible(ActivityKind::Libraries, "pr-c"), "alice");
        assert_eq!(responsible(ActivityKind::Libraries, "pr-p"), "alice");
        assert_eq!(responsible(ActivityKind::Pipeline, "bld-1"), "alice");
        assert_eq!(responsible(ActivityKind::Pipeline, "bld-1-run-1"), "alice");
        assert_eq!(responsible(ActivityKind::ComponentDevelopment, "chg-a"), "alice");
        assert_eq!(responsible(ActivityKind::ComponentDevelopment, "diff-a"), "alice");
        assert_eq!(responsible(ActivityKind::ComponentDevelopment, "mrg-a"), "carol");
        assert_eq!(responsible(ActivityKind::Version, "ctx-a@1"), "alice");
        assert_eq!(responsible(ActivityKind::Version, "chg-a@1"), "alice");
        assert_eq!(responsible(ActivityKind::Quality, "bld-1-rep-1"), "alice");
        assert_eq!(responsible(ActivityKind::Quality, "ap-ok"), "carol");
        assert_eq!(responsible(ActivityKind::RuntimeMonitoring, "pv-1"), "alice");
        assert_eq!(responsible(ActivityKind::RuntimeMonitoring, "rel-1"), "alice");

        // 反向：从制品摘要反查得到同一份追溯
        let by_digest = releases.traces_by_digest(&promotions, &store, &designs, ORG, SPACE, D).unwrap();
        assert_eq!(by_digest, vec![trace.clone()]);
        assert!(releases.traces_by_digest(&promotions, &store, &designs, ORG, SPACE, D2).is_err());

        // 缺类缺口显式列出（不静默）：只有发布记录、无其它活动的发布
        let mut bare = ReleaseStore::default();
        let mut bare_record = release("rel-bare");
        bare_record.artifact_digest = D2.into();
        bare.releases.insert("rel-bare".into(), bare_record);
        let trace = bare.trace_release(&promotions, &store, &designs, ORG, SPACE, "rel-bare").unwrap();
        assert!(!trace.complete);
        assert_eq!(trace.gaps.len(), 6, "{:?}", trace.gaps);
        assert_eq!(
            trace.gaps.iter().map(|g| g.kind).collect::<Vec<_>>(),
            vec![
                ActivityKind::Collaboration,
                ActivityKind::Libraries,
                ActivityKind::Pipeline,
                ActivityKind::ComponentDevelopment,
                ActivityKind::Version,
                ActivityKind::Quality,
            ]
        );
        assert!(trace.activities.iter().any(|a| a.kind == ActivityKind::RuntimeMonitoring && a.activity_id == "rel-bare"));

        // 重放一致：状态经序列化往返后反查结果逐字节相等
        let json = serde_json::to_string(&releases).unwrap();
        let restored: ReleaseStore = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, releases);
        let restored_trace = restored.trace_release(&promotions, &store, &designs, ORG, SPACE, "rel-1").unwrap();
        assert_eq!(serde_json::to_string(&restored_trace).unwrap(), serde_json::to_string(&trace_release_for(&releases, &promotions, &store, &designs, "rel-1")).unwrap());
    }

    fn trace_release_for(
        releases: &ReleaseStore,
        promotions: &PromotionStore,
        store: &BuildStore,
        designs: &DesignStore,
        release_id: &str,
    ) -> ReleaseTrace {
        releases.trace_release(promotions, store, designs, ORG, SPACE, release_id).unwrap()
    }
}
