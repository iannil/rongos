    use super::*;
    use crate::assets::AssetRecord;
    use crate::build::{
        BuildContext, CaseInput, CaseResult, CodeChange, ContextDispatch, ContextSource,
        IsolatedBuildInput, LifecycleStatus, PerfMetric, ProjectRecord, RunInput, RunKind,
        RunOutcome, WorkRef,
    };
    use crate::design::{
        CandidateStatus, DesignCandidate, InterfaceDirection, InterfaceRecord, InterfaceRef,
        InterfaceStatus, Tradeoff, ViewElement, ViewKind,
    };
    use crate::lines::{AssemblyPlan, DeployTarget, LineKind};
    use crate::requirements::{build_requirement_set, ItemPlan};
    use crate::workflow::WorkflowStore;

    const ORG: &str = "alpha";
    const SPACE: &str = "proj-a";
    const OTHER: &str = "proj-b";
    const D: &str = "sha256:artifact-a";
    const D2: &str = "sha256:artifact-b";

    // —— 08.2 前置链夹具（与 release.rs 测试同口径） ——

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

    fn designs() -> DesignStore {
        let reqs = requirements();
        let mut store = DesignStore::default();
        store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).unwrap();
        store.register_element(element("el-app")).unwrap();
        store.register_interface(interface_named("ifc-a", "v1", "d-a1")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-a", "v1", "carol", 2_300).unwrap();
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
            .register_project(ProjectRecord {
                project_id: "proj-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                owner: "alice".into(),
                name: "应用".into(),
                binding: "repo#a".into(),
                at_ms: 2_500,
            })
            .unwrap();
        store
    }

    fn register_case(store: &mut BuildStore, designs: &mut DesignStore, reqs: &RequirementStore) {
        store
            .register_case(
                designs,
                reqs,
                CaseInput {
                    case_id: "case-1".into(),
                    organization: ORG.into(),
                    space_id: SPACE.into(),
                    project_id: Some("proj-1".into()),
                    candidate_id: Some("cand-a".into()),
                    requirement_item_id: "set-a-0001".into(),
                    acceptance: None,
                    expected: "预期结果".into(),
                    steps: "步骤摘要".into(),
                    interfaces: vec![ifref("ifc-a", "v1")],
                    by: "alice".into(),
                    at_ms: 3_000,
                },
            )
            .unwrap();
    }

    fn build_input(build_id: &str, digest: &str, at: u64) -> IsolatedBuildInput {
        IsolatedBuildInput {
            organization: ORG.into(),
            build_id: build_id.into(),
            project_id: "proj-1".into(),
            change_id: "chg-a".into(),
            diff_id: "diff-a".into(),
            confirmation_id: "cfm-a".into(),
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

    /// 已执行、四类报告齐备但尚未过闸门的构建（用于「缺报告」之外的分步断言）。
    fn executed_build(
        store: &mut BuildStore,
        designs: &mut DesignStore,
        reqs: &RequirementStore,
        build_id: &str,
        digest: &str,
        at: u64,
    ) {
        if !store.cases.contains_key("case-1") {
            register_case(store, designs, reqs);
        }
        store.create_build(designs, build_input(build_id, digest, at)).unwrap();
        store.execute_build(ORG, build_id, "alice", at + 1).unwrap();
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
        executed_build(store, designs, reqs, build_id, digest, at);
        four_passing_runs(store, build_id, &[("case-1", true)], at + 2);
        store.pass_build(designs, ORG, build_id, "alice", at + 20).unwrap();
    }

    struct Fixture {
        builds: BuildStore,
        designs: DesignStore,
        reqs: RequirementStore,
    }

    /// 需求 / 设计 / 构建链 + 一条当前有效通过构建 bld-1（制品摘要 D）。
    fn fixture() -> Fixture {
        let reqs = requirements();
        let mut designs = designs();
        let mut builds = chain(&["set-a-0001"]);
        covered_build(&mut builds, &mut designs, &reqs, "bld-1", D, 4_000);
        Fixture { builds, designs, reqs }
    }

    // —— 市场记录夹具 ——

    fn version(id: &str, ver: &str, category: ComponentCategory, digest: &str) -> ComponentVersion {
        ComponentVersion {
            component_id: id.into(),
            version: ver.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            category,
            name: format!("{id} 构件"),
            artifact_digest: digest.into(),
            interfaces: DslInterfaces { provides: vec!["sensor.read@1".into()], requires: vec![] },
            inputs: vec!["sensor.raw@1".into()],
            outputs: vec!["sensor.read@1".into()],
            properties: vec!["schema/config.json".into()],
            entrypoint: if category.executable() { Some("hook.sh".into()) } else { None },
            dependencies: Vec::new(),
            license: None,
            source: None,
            quality: None,
            status: VersionStatus::Draft,
            registered_by: "alice".into(),
            at_ms: 5_000,
            history: Vec::new(),
        }
    }

    fn license() -> LicenseRef {
        LicenseRef { license_id: "lic-apache-2".into(), text_ref: "licenses/apache-2.0.txt".into() }
    }

    fn source() -> SourceRef {
        SourceRef {
            source_commit: "c0ffee".into(),
            tool: ToolIdentity { vendor: "vendor-x".into(), tool_id: "builder".into(), version: "1.0".into() },
            source_ref: "repo#a".into(),
        }
    }

    fn quality_of(build_id: &str) -> QualityRef {
        QualityRef {
            build_id: build_id.into(),
            report_ids: (0..4).map(|idx| format!("{build_id}-rep-{idx}")).collect(),
        }
    }

    fn legacy_asset(id: &str, ver: &str) -> AssetRecord {
        AssetRecord {
            id: id.into(),
            kind: AssetKind::Component,
            name: id.into(),
            version: ver.into(),
            rel_path: format!("components/{id}"),
            source_line: "component".into(),
            space_id: String::new(),
            shared_verified: false,
            tags: vec![],
        }
    }

    fn legacy_supplement(asset_id: &str, digest: &str, build_id: &str) -> LegacySupplement {
        LegacySupplement {
            asset_id: asset_id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            artifact_digest: digest.into(),
            license: license(),
            source: source(),
            quality: quality_of(build_id),
            by: "alice".into(),
            at_ms: 6_000,
        }
    }

    fn grant(id: &str, grantee: &str, component_id: &str, ver: &str, until: u64) -> GrantRecord {
        GrantRecord {
            grant_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            grantee_spaces: vec![grantee.into()],
            target: GrantTarget::Version { component_id: component_id.into(), version: ver.into() },
            valid_until_ms: until,
            granted_by: "alice".into(),
            at_ms: 7_000,
        }
    }

    fn consumption(usage_id: &str, component_id: &str, ver: &str, digest: &str) -> ConsumptionInput {
        ConsumptionInput {
            usage_id: usage_id.into(),
            organization: ORG.into(),
            consumer_space_id: OTHER.into(),
            consumer_project_id: "proj-consumer".into(),
            blueprint_id: "bp-1".into(),
            release_id: "rel-1".into(),
            component_id: component_id.into(),
            version: ver.into(),
            artifact_digest: digest.into(),
            grant_id: Some("g-1".into()),
            executable: true,
            by: "bob".into(),
            at_ms: 8_000,
        }
    }

    /// 登记 → 补录 → 晋升为受控的市场版本。
    fn controlled_version(fx: &Fixture, market: &mut MarketStore, id: &str, ver: &str, digest: &str) {
        market.register_version(&AssetCatalog::default(), version(id, ver, ComponentCategory::Business, digest)).unwrap();
        market
            .supplement_version(&fx.builds, id, ver, license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();
        market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, id, ver, "alice", 6_500)
            .unwrap();
    }
