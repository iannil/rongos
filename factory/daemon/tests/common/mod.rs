//! 10.1 夹具（c4 / h1 共用）：为「旧资产晋升」补齐前置数据——在指定空间灌入一条完整
//! 现行构建链（需求条目 → 候选/受控接口 → 上下文/变更/差异/人审确认/项目/用例 →
//! 隔离构建 → 四类通过运行 → `BuildPass`），并给出与之摘要一致的旧资产补录请求。
//! 只补夹具、不改既有断言：`AssetPromote` 仍须过报告闸门。

#![allow(dead_code)]

use factory_core::build::{CaseResult, ContextSource, PerfMetric, RunKind, RunOutcome, WorkRef};
use factory_core::design::{InterfaceDirection, InterfaceRef, ViewKind};
use factory_core::market::{LicenseRef, QualityRef, SourceRef};
use factory_core::provenance::ToolIdentity;
use factory_core::requirements::ItemPlan;
use factoryd::{FactoryRequest, FactoryResponse};

/// 夹具链路里的两个操作位：作者（登记/推进）与复核者（人审确认）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Author,
    Reviewer,
}

pub const ORG: &str = "alpha";
pub const FIXTURE_DIGEST: &str = "art-legacy-fixture";

fn ifref(candidate_id: &str, interface_id: &str, version: &str) -> InterfaceRef {
    InterfaceRef {
        candidate_id: candidate_id.into(),
        interface_id: interface_id.into(),
        version: version.into(),
    }
}

/// 灌入现行构建链并返回（构建 ID，四类报告 ID 列表）。`space` 须已存在；`digest` 为
/// 构建绑定的制品摘要。调用方须保证 Author / Reviewer 是两个不同的主体。
pub fn seed_build_chain(
    call: &mut dyn FnMut(Role, FactoryRequest) -> FactoryResponse,
    space: &str,
    digest: &str,
    tag: &str,
) -> (String, Vec<String>) {
    let item = format!("set-{tag}-0001");
    let cand = format!("cand-{tag}");
    let ifc = format!("ifc-{tag}");
    let elem = format!("elem-{tag}");
    let ctx = format!("ctx-{tag}");
    let chg = format!("chg-{tag}");
    let diff = format!("diff-{tag}");
    let cfm = format!("cfm-{tag}");
    let proj = format!("proj-{tag}");
    let case = format!("case-{tag}");
    let build = format!("bld-{tag}");

    let r = call(
        Role::Author,
        FactoryRequest::RequirementImport {
            organization: ORG.into(),
            space_id: space.into(),
            set_id: format!("set-{tag}"),
            rev: 1,
            source_id: "src-1".into(),
            source_anchor: "p3#7".into(),
            source_text: "1. 支持离线推理".into(),
            items: vec![ItemPlan {
                acceptance: vec!["支持离线推理".into()],
                owner: "erin".into(),
                iteration: "iter-1".into(),
                capacity: 2,
            }],
        },
    );
    assert!(matches!(r, FactoryResponse::Requirement(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::DesignCandidateRegister {
            organization: ORG.into(),
            space_id: space.into(),
            candidate_id: cand.clone(),
            requirement_items: vec![item.clone()],
            summary: format!("候选 {cand} 方案摘要"),
            tradeoffs: vec![],
            requires_external_receipt: false,
        },
    );
    assert!(matches!(r, FactoryResponse::DesignCandidate(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::DesignElementRegister {
            organization: ORG.into(),
            space_id: space.into(),
            element_id: elem.clone(),
            view: ViewKind::Application,
            element_type: "ApplicationComponent".into(),
            anchor: format!("arch#{tag}"),
        },
    );
    assert!(matches!(r, FactoryResponse::DesignElement(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::DesignInterfaceRegister {
            organization: ORG.into(),
            space_id: space.into(),
            candidate_id: cand.clone(),
            interface_id: ifc.clone(),
            version: "v1".into(),
            direction: InterfaceDirection::Inbound,
            protocol: "grpc".into(),
            endpoint_element_id: elem,
            contract_digest: format!("dg-{ifc}-v1"),
            requires_external_receipt: false,
        },
    );
    assert!(matches!(r, FactoryResponse::DesignInterface(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::DesignInterfaceControl {
            organization: ORG.into(),
            candidate_id: cand.clone(),
            interface_id: ifc.clone(),
            version: "v1".into(),
        },
    );
    assert!(matches!(r, FactoryResponse::DesignInterfaceControl(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::BuildContextRegister {
            organization: ORG.into(),
            space_id: space.into(),
            context_id: ctx.clone(),
            work: WorkRef::RequirementItem { item_id: item.clone() },
            source_commit: "c0".into(),
            commit_digest: format!("dg-c0-{tag}"),
            source: ContextSource::Ide,
        },
    );
    assert!(matches!(r, FactoryResponse::BuildContext(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::BuildChangeRegister {
            organization: ORG.into(),
            space_id: space.into(),
            change_id: chg.clone(),
            context_id: ctx,
            context_version: 1,
            requirement_items: vec![item.clone()],
            candidate_id: Some(cand.clone()),
            baseline_commit: "b0".into(),
            proposed_commit: "p0".into(),
            commit_digest: format!("dg-p0-{tag}"),
            patch_digest: format!("dg-patch-{tag}"),
            patch: "diff --git a/x b/x".into(),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildChange(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::BuildDiffRegister {
            organization: ORG.into(),
            diff_id: diff.clone(),
            change_id: chg.clone(),
            context_version: 1,
            files: vec!["src/a.rs".into()],
            summary: format!("首版差异 {tag}"),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildDiff(_)), "{r:?}");
    let r = call(
        Role::Reviewer,
        FactoryRequest::BuildConfirmationSubmit {
            organization: ORG.into(),
            confirmation_id: cfm.clone(),
            change_id: chg.clone(),
            diff_id: diff.clone(),
            context_version: 1,
            accept: true,
            reason: "人审通过".into(),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildConfirmation(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::BuildProjectRegister {
            organization: ORG.into(),
            space_id: space.into(),
            project_id: proj.clone(),
            owner: "fixture".into(),
            name: format!("应用 {tag}"),
            binding: format!("repo#{tag}"),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildProject(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::BuildCaseRegister {
            organization: ORG.into(),
            space_id: space.into(),
            case_id: case.clone(),
            project_id: Some(proj.clone()),
            candidate_id: Some(cand.clone()),
            requirement_item_id: item,
            acceptance: Some("支持离线推理".into()),
            expected: "冷启成功".into(),
            steps: "启动后离线推理".into(),
            interfaces: vec![ifref(&cand, &ifc, "v1")],
        },
    );
    assert!(matches!(r, FactoryResponse::BuildCase(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::BuildIsolatedCreate {
            organization: ORG.into(),
            build_id: build.clone(),
            project_id: proj,
            change_id: chg,
            diff_id: diff,
            confirmation_id: cfm,
            context_version: 1,
            isolation_id: format!("iso-{tag}"),
            isolation_digest: format!("dg-iso-{tag}"),
            commit_id: "p0".into(),
            artifact_digest: digest.into(),
            interfaces: vec![ifref(&cand, &ifc, "v1")],
        },
    );
    assert!(matches!(r, FactoryResponse::BuildIsolated(_)), "{r:?}");
    let r = call(
        Role::Author,
        FactoryRequest::BuildExecute { organization: ORG.into(), build_id: build.clone() },
    );
    assert!(matches!(r, FactoryResponse::BuildIsolated(_)), "{r:?}");

    let mut reports = Vec::new();
    for (idx, kind) in [
        RunKind::RuleCheck,
        RunKind::UnitTest,
        RunKind::IntegrationTest,
        RunKind::PerformanceTest,
    ]
    .into_iter()
    .enumerate()
    {
        let report_id = format!("{tag}-rep-{idx}");
        let case_results = if kind == RunKind::UnitTest {
            vec![CaseResult { case_id: case.clone(), passed: true, reason: String::new() }]
        } else {
            vec![]
        };
        let metrics = if kind == RunKind::PerformanceTest {
            vec![PerfMetric { name: "latency_p95".into(), value: 100, unit: "ms".into() }]
        } else {
            vec![]
        };
        let r = call(
            Role::Author,
            FactoryRequest::BuildRunRecord {
                organization: ORG.into(),
                run_id: format!("{tag}-run-{idx}"),
                build_id: build.clone(),
                kind,
                outcome: RunOutcome::Passed,
                report_id: report_id.clone(),
                report_digest: format!("dg-{report_id}"),
                report_summary: "报告摘要".into(),
                case_results,
                metrics,
            },
        );
        assert!(matches!(r, FactoryResponse::BuildRun(_)), "{r:?}");
        reports.push(report_id);
    }
    let r = call(
        Role::Author,
        FactoryRequest::BuildPass { organization: ORG.into(), build_id: build.clone() },
    );
    assert!(matches!(r, FactoryResponse::BuildGate(_)), "{r:?}");
    (build, reports)
}

/// 旧资产补录请求（质量证据引用上面灌入的构建与四类报告；摘要与构建绑定一致）。
pub fn legacy_supplement_request(
    space: &str,
    asset_id: &str,
    digest: &str,
    build_id: &str,
    report_ids: &[String],
) -> FactoryRequest {
    FactoryRequest::MarketLegacySupplement {
        organization: ORG.into(),
        space_id: space.into(),
        asset_id: asset_id.into(),
        artifact_digest: digest.into(),
        license: LicenseRef {
            license_id: "apache-2.0".into(),
            text_ref: "licenses/apache-2.0.txt".into(),
        },
        source: SourceRef {
            source_commit: "c0".into(),
            tool: ToolIdentity {
                vendor: "rongos".into(),
                tool_id: "cargo".into(),
                version: "1.85".into(),
            },
            source_ref: "src/legacy".into(),
        },
        quality: QualityRef { build_id: build_id.into(), report_ids: report_ids.to_vec() },
    }
}
