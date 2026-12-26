use super::*;
use crate::provenance::{SignerRevocationAction, SignerRevocationRecord};
use crate::wal::{FactoryStateSnapshot, FactoryWalOp};

fn controlled() -> FactoryStateSnapshot {
    let mut s = FactoryStateSnapshot::default();
    s.requirements = requirements();
    s.designs = designs();
    s.builds = chain(&["set-a-0001"]);
    covered_build(
        &mut s.builds,
        &mut s.designs,
        &s.requirements,
        "bld-1",
        D,
        4000,
    );
    (s.promotions, s.standards, _) = promotion_ready(D);
    s.apply(&FactoryWalOp::PromotionReportGatedCreate(promo_req(
        "controlled",
        D,
        LibraryStage::Controlled,
    )))
    .unwrap();
    product_evaluation(&mut s.promotions, D);
    s.promotions
        .approve_for_build(
            &approval_req("approval", D, "carol"),
            &s.standards,
            &s.provenance,
            &s.builds,
            &s.designs,
        )
        .unwrap();
    s
}

fn product() -> FactoryStateSnapshot {
    let mut s = controlled();
    s.provenance = crate::provenance::tests::signed_product(D, "p1");
    s.apply(&FactoryWalOp::PromotionReportGatedCreate(promo_req(
        "product",
        D,
        LibraryStage::Product,
    )))
    .unwrap();
    s
}

fn release(id: &str) -> ReleaseRecord {
    ReleaseRecord {
        release_id: id.into(),
        organization: ORG.into(),
        space_id: SPACE.into(),
        artifact_digest: D.into(),
        released_by: "alice".into(),
        version_label: "2.0".into(),
        at_ms: 8000,
    }
}

fn register(s: &mut FactoryStateSnapshot, id: &str) -> Result<(), String> {
    s.releases.register_release(
        &s.promotions,
        &s.builds,
        &s.designs,
        &s.requirements,
        &s.standards,
        &s.provenance,
        &promo_req("product", D, LibraryStage::Product).qa,
        release(id),
    )
}

#[test]
fn q1_missing_provenance_blocks_both_wal_promotions_and_direct_call() {
    let mut s = controlled();
    let req = promo_req("product", D, LibraryStage::Product);
    let before = s.promotions.clone();
    assert!(s
        .promotions
        .promote(&req, &s.standards, &s.provenance)
        .is_err());
    assert!(s
        .apply(&FactoryWalOp::PromotionCreate(req.clone()))
        .is_err());
    assert!(s
        .apply(&FactoryWalOp::PromotionReportGatedCreate(req))
        .is_err());
    assert_eq!(s.promotions, before);
    assert!(!s.releases.gated_promotions.contains_key("product"));
}

#[test]
fn q1_recheck_current_signer_and_approval_on_every_release() {
    let mut s = product();
    set_qa(&mut s);
    s.apply(&FactoryWalOp::ReleaseRegister(release("first")))
        .unwrap();
    s.provenance
        .record_signer_revocation(SignerRevocationRecord {
            organization: ORG.into(),
            signer: "signer-1".into(),
            action: SignerRevocationAction::Revoke,
            reason: "retired".into(),
            by: "alice".into(),
            at_ms: 7000,
        })
        .unwrap();
    assert!(register(&mut s, "revoked").is_err());
    let err = s
        .apply(&FactoryWalOp::ReleaseRegister(release("via-wal")))
        .unwrap_err();
    assert!(err.contains("撤销"), "{err}");
    assert_eq!(s.releases.releases.len(), 1);
    let mut s = product();
    s.promotions.approvals.clear();
    assert!(register(&mut s, "no-approval").is_err());
}

#[test]
fn q2_same_ms_lower_id_regression_blocks_before_and_after_evaluation_then_recovers() {
    let mut s = product();
    register(&mut s, "first").unwrap();
    let mut result = s.promotions.test_results["tr-1"].clone();
    result.result_id = "aaa".into();
    result.cases[0].passed = false;
    s.promotions.register_test_result(result.clone()).unwrap();
    assert!(register(&mut s, "without-eval").is_err());
    assert!(
        !s.promotions
            .release_quality_gate("aaa", ORG, SPACE, D, "release", "carol", 5700)
            .unwrap()
            .met
    );
    assert!(register(&mut s, "with-eval").is_err());
    result.result_id = "aa".into();
    result.cases[0].passed = true;
    s.promotions.register_test_result(result).unwrap();
    assert!(register(&mut s, "old-eval").is_err());
    assert!(
        s.promotions
            .release_quality_gate("aa", ORG, SPACE, D, "release", "carol", 5700)
            .unwrap()
            .met
    );
    register(&mut s, "recovered").unwrap();
    assert_eq!(s.releases.releases.len(), 2);
}

#[test]
fn q2_wrong_build_or_expired_assessment_cannot_release() {
    let mut s = product();
    s.promotions.test_results.get_mut("tr-1").unwrap().build_id = "other".into();
    assert!(register(&mut s, "wrong").is_err());
    let mut s = product();
    s.promotions
        .assessments
        .values_mut()
        .next()
        .unwrap()
        .valid_until_ms = 8000;
    assert!(register(&mut s, "expired").is_err());
}

#[test]
fn q1_old_wal_and_snapshot_preserve_history_without_granting_release() {
    use crate::wal::FactoryWal;
    let dir = std::env::temp_dir().join(format!(
        "factory-old-product-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("factory.json");
    let wal = FactoryWal::new(path.clone(), 100);
    let mut s = controlled();
    s.promotions.last_test_ids.clear();
    s.promotions.approvals[0].at_ms = 6100;
    s.promotions.approval_builds.clear();
    let mut old = serde_json::to_value(&s).unwrap();
    old["promotions"]
        .as_object_mut()
        .unwrap()
        .remove("last_test_ids");
    std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
    let promote =
        FactoryWalOp::PromotionReportGatedCreate(promo_req("product", D, LibraryStage::Product));
    assert!(s.apply(&promote).is_err());
    let old_release = FactoryWalOp::ReleaseRegister(release("old"));
    let lines = format!(
        "{}\n{}\n",
        serde_json::to_string(&promote).unwrap(),
        serde_json::to_string(&old_release).unwrap()
    );
    std::fs::write(path.with_extension("wal.jsonl"), lines).unwrap();
    let mut replay = wal.load().unwrap();
    assert!(replay.releases.releases.contains_key("old"));
    assert!(register(&mut replay, "unverified").is_err());
    wal.compact(&replay).unwrap();
    let mut snap = wal.load().unwrap();
    assert_eq!(snap.releases, replay.releases);
    assert_eq!(snap.promotions, replay.promotions);
    assert!(register(&mut snap, "still-blocked").is_err());
    snap.provenance = crate::provenance::tests::signed_product(D, "p1");
    register(&mut snap, "verified").unwrap();
    let lost = FactoryWalOp::ReleaseRegister(ReleaseRecord {
        artifact_digest: D2.into(),
        ..release("unrecoverable")
    });
    std::fs::write(
        path.with_extension("wal.jsonl"),
        format!("{}\n", serde_json::to_string(&lost).unwrap()),
    )
    .unwrap();
    assert!(wal.load().is_err(), "无法重建旧发布不能静默丢失");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn q1_wrong_origin_missing_verification_and_expired_rules_block_even_after_product() {
    let mut s = product();
    s.provenance = crate::provenance::tests::signed_product(D, "other");
    assert!(register(&mut s, "other").is_err());
    s.provenance = crate::provenance::tests::signed_product(D, "p1");
    s.provenance.verifications.clear();
    assert!(register(&mut s, "unsigned").is_err());
    s.provenance = crate::provenance::tests::signed_product(D, "p1");
    let pack = s.provenance.rule_packs.values_mut().next().unwrap();
    pack.valid_until_ms = 8000;
    let mut next = pack.clone();
    assert!(register(&mut s, "expired").unwrap_err().contains("过期"));
    next.version = "2025".into();
    next.at_ms = 7999;
    next.valid_until_ms = 8500;
    s.provenance.set_rule_pack(next).unwrap();
    register(&mut s, "fresh").unwrap();
}

#[test]
fn q2_missing_report_body_blocks_promotion_and_release() {
    let mut s = product();
    s.builds.reports.clear();
    assert!(register(&mut s, "missing").is_err());
    let mut s = controlled();
    s.provenance = crate::provenance::tests::signed_product(D, "p1");
    s.builds.reports.clear();
    assert!(s
        .apply(&FactoryWalOp::PromotionReportGatedCreate(promo_req(
            "product",
            D,
            LibraryStage::Product
        )))
        .is_err());
}

#[test]
fn q2_same_ms_failed_report_and_old_evaluation_cannot_hide_behind_passed_build() {
    let mut s = product();
    let at = s.builds.runs["bld-1-run-1"].at_ms;
    s.builds
        .record_run(run_input(
            "aa",
            "bld-1",
            RunKind::UnitTest,
            RunOutcome::Failed,
            "report-failed",
            &[("case-1", false)],
            "alice",
            at,
        ))
        .unwrap();
    assert!(register(&mut s, "bad").is_err());
    s.builds
        .record_run(run_input(
            "ab",
            "bld-1",
            RunKind::UnitTest,
            RunOutcome::Passed,
            "report-ok",
            &[("case-1", true)],
            "alice",
            7000,
        ))
        .unwrap();
    assert!(register(&mut s, "old-evaluation").is_err());
    let mut result = s.promotions.test_results["tr-1"].clone();
    result.at_ms = 7100;
    result.result_id = "retest".into();
    s.promotions.register_test_result(result).unwrap();
    assert!(
        s.promotions
            .release_quality_gate("new", ORG, SPACE, D, "release", "carol", 7200)
            .unwrap()
            .met
    );
    register(&mut s, "fresh").unwrap();
}

#[test]
fn q2_rebuilt_product_requires_new_tests_and_qa_then_can_ship_again() {
    let mut s = product();
    register(&mut s, "original").unwrap();
    s.designs
        .control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 6100)
        .unwrap();
    assert!(register(&mut s, "invalidated").is_err());
    s.designs
        .rebuild_dependent(
            ORG,
            DependentKind::Case,
            "case-1",
            &[ifref("ifc-a", "v2")],
            "alice",
            6200,
        )
        .unwrap();
    let mut input = build_input("bld-2", D, "chg-a", "diff-a", "cfm-a", 6300);
    input.interfaces = vec![ifref("ifc-a", "v2")];
    s.builds.create_build(&mut s.designs, input).unwrap();
    s.builds.execute_build(ORG, "bld-2", "alice", 6301).unwrap();
    four_passing_runs(&mut s.builds, "bld-2", &[("case-1", true)], 6302);
    s.builds
        .pass_build(&s.designs, ORG, "bld-2", "alice", 6400)
        .unwrap();
    assert!(register(&mut s, "stale-test").is_err());
    let mut test = s.promotions.test_results["tr-1"].clone();
    test.build_id = "bld-2".into();
    test.at_ms = 6500;
    test.result_id = "tr-2".into();
    s.promotions.register_test_result(test).unwrap();
    assert!(
        s.promotions
            .release_quality_gate("ev-2", ORG, SPACE, D, "release", "carol", 6600)
            .unwrap()
            .met
    );
    assert!(register(&mut s, "stale-qa").is_err());
    let mut approval = approval_req("renewed", D, "carol");
    approval.at_ms = 6700;
    s.promotions
        .approve_for_build(
            &approval,
            &s.standards,
            &s.provenance,
            &s.builds,
            &s.designs,
        )
        .unwrap();
    set_qa(&mut s);
    let dir = std::env::temp_dir().join(format!("trace-release-{}", std::process::id()));
    let mut wal = crate::wal::FactoryWal::new(dir.join("state.json"), 100);
    wal.compact(&s).unwrap();
    register(&mut s, "renewed").unwrap();
    assert_eq!(s.releases.releases.len(), 2);
    let renewed = FactoryWalOp::ReleaseRegisterChecked {
        record: release("renewed"),
        qa: vec![("carol".into(), SPACE.into())],
    };
    wal.append(&s, &renewed).unwrap();
    let recovered = wal.load().unwrap();
    assert_eq!(s.releases, recovered.releases);
    wal.compact(&recovered).unwrap();
    let compacted = wal.load().unwrap();
    for state in [&s, &recovered, &compacted] {
        let graph = crate::change::impact::graph(state, ORG, "set-a", 2).unwrap();
        let mut edges: Vec<_> = graph
            .relations
            .iter()
            .filter_map(|edge| {
                let from = &graph.entities[&edge.from];
                let to = &graph.entities[&edge.to];
                (from.kind == "build" && to.kind == "release")
                    .then_some((from.label.as_str(), to.label.as_str()))
            })
            .collect();
        edges.sort();
        assert_eq!(edges, [("bld-1", "original"), ("bld-2", "renewed")]);
    }
    let mut old = serde_json::to_value(&s).unwrap();
    old["releases"]
        .as_object_mut()
        .unwrap()
        .remove("release_builds");
    let mut old: FactoryStateSnapshot = serde_json::from_value(old).unwrap();
    old.requirements
        .import(
            build_requirement_set(
                ORG,
                SPACE,
                "set-a",
                2,
                "src-1",
                "p1#2",
                "改离线规则\n网关须断网冷启",
                &[],
                "alice",
                9000,
            )
            .unwrap(),
        )
        .unwrap();
    old.apply(&FactoryWalOp::RequirementChangeAnalyze {
        organization: ORG.into(),
        set_id: "set-a".into(),
        next_rev: 2,
        max_depth: 8,
        by: "alice".into(),
        at_ms: 9100,
    })
    .unwrap();
    let report = &old.changes.get(ORG, "set-a", 2).unwrap().impact;
    assert!(report.by_group["release"].is_empty());
    assert_eq!(report.unknown, ["original", "renewed"]);
    assert!(!report.truncated);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn q1_stage_register_never_creates_non_dev_even_via_wal() {
    for stage in [LibraryStage::Controlled, LibraryStage::Product] {
        let mut s = FactoryStateSnapshot::default();
        let entry = StageEntry {
            organization: ORG.into(),
            space_id: SPACE.into(),
            artifact_digest: D.into(),
            stage,
            author: "erin".into(),
            registered_by: "erin".into(),
            at_ms: 100,
        };
        assert!(s
            .apply(&FactoryWalOp::PromotionStageRegister(entry.clone()))
            .is_err());
        assert!(s.promotions.register_stage(entry).is_err());
    }
}

fn signed_controlled() -> FactoryStateSnapshot {
    let mut s = controlled();
    s.provenance = crate::provenance::tests::signed_product(D, "p1");
    s
}

#[test]
fn q1_direct_product_needs_real_build_and_no_cross_space_deposit() {
    let mut s = signed_controlled();
    let mut req = promo_req("direct", D, LibraryStage::Product);
    assert!(s
        .promotions
        .promote(&req, &s.standards, &s.provenance)
        .is_err());
    let mut wrong = s.clone();
    wrong
        .promotions
        .test_results
        .get_mut("tr-1")
        .unwrap()
        .build_id = "missing".into();
    assert!(wrong
        .apply(&FactoryWalOp::PromotionCreate(req.clone()))
        .is_err());
    s.promotions
        .register_cross_domain_approval(crate::promotion::CrossDomainApproval {
            approval_id: "cross".into(),
            organization: ORG.into(),
            space_id: "rel-a".into(),
            from_space_id: SPACE.into(),
            artifact_digest: D.into(),
            approved_by: "carol".into(),
            reason: "export".into(),
            valid_until_ms: 9000,
            at_ms: 1000,
        })
        .unwrap();
    req.target_space_id = "rel-a".into();
    let err = s
        .apply(&FactoryWalOp::PromotionReportGatedCreate(req.clone()))
        .unwrap_err();
    assert!(err.contains("同空间"), "{err}");
    assert!(s.promotions.stage_of(ORG, "rel-a", D).is_none());
    req.target_space_id = SPACE.into();
    s.apply(&FactoryWalOp::PromotionCreate(req)).unwrap();
    assert!(!s.releases.gated_promotions.contains_key("direct"));
}

#[test]
fn q2_same_ms_failed_assessment_dominates_older_lexical_id() {
    let mut s = product();
    let mut a = s.promotions.assessments.values().next().unwrap().clone();
    a.assessment_id = "0".into();
    a.conclusion = AssessmentConclusion::Failed;
    s.apply(&FactoryWalOp::AssessmentRegister(a.clone()))
        .unwrap();
    assert!(register(&mut s, "failed-assessment").is_err());
    let mut old = serde_json::to_value(&s).unwrap();
    old["promotions"]
        .as_object_mut()
        .unwrap()
        .remove("last_assessment_ids");
    let mut old: FactoryStateSnapshot = serde_json::from_value(old).unwrap();
    assert!(register(&mut old, "ambiguous").is_err());
    a.assessment_id = "00".into();
    a.conclusion = AssessmentConclusion::Passed;
    s.apply(&FactoryWalOp::AssessmentRegister(a)).unwrap();
    register(&mut s, "new-pass").unwrap();
}

fn run_retest(s: &mut FactoryStateSnapshot) {
    s.builds
        .record_run(run_input(
            "new-run",
            "bld-1",
            RunKind::UnitTest,
            RunOutcome::Passed,
            "new-report",
            &[("case-1", true)],
            "alice",
            7000,
        ))
        .unwrap();
}

fn test_at_7000(s: &mut FactoryStateSnapshot) {
    let mut r = s.promotions.test_results["tr-1"].clone();
    r.result_id = "test-2".into();
    r.at_ms = 7000;
    s.apply(&FactoryWalOp::TestResultRegister(r)).unwrap();
    assert!(
        s.promotions
            .release_quality_gate("ev2", ORG, SPACE, D, "release", "carol", 7000)
            .unwrap()
            .met
    );
}

#[test]
fn q2_report_and_test_in_same_ms_obey_record_order_after_snapshot() {
    for test_first in [true, false] {
        let mut s = product();
        s.builds
            .record_run(run_input(
                "failed",
                "bld-1",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "failed-report",
                &[("case-1", false)],
                "alice",
                6999,
            ))
            .unwrap();
        if test_first {
            test_at_7000(&mut s);
            run_retest(&mut s);
        } else {
            run_retest(&mut s);
            test_at_7000(&mut s);
        }
        let mut restarted = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(register(&mut restarted, "same-ms").is_ok(), !test_first);
    }
}

fn set_qa(s: &mut FactoryStateSnapshot) {
    s.membership_baseline = vec![crate::membership::MembershipRecord {
        organization: ORG.into(),
        space: SPACE.into(),
        principal: "carol".into(),
        post: "qa".into(),
        term: crate::membership::Term {
            not_before: 0,
            not_after: None,
        },
        policy_version: 1,
    }];
}

#[test]
fn q1_checked_register_cannot_supply_a_departed_qa() {
    let mut s = product();
    set_qa(&mut s);
    s.apply(&FactoryWalOp::ReleaseRegister(release("present")))
        .unwrap();
    s.membership_baseline.clear();
    let op = FactoryWalOp::ReleaseRegisterChecked {
        record: release("stale-qa"),
        qa: vec![("carol".into(), SPACE.into())],
    };
    assert!(s.apply(&op).is_err());
    assert!(!s.releases.releases.contains_key("stale-qa"));
}

#[test]
fn q1_unbound_approval_must_postdate_build_even_for_historical_product() {
    let mut s = product();
    s.promotions.approval_builds.clear();
    s.promotions.approvals[0].at_ms = s.builds.builds["bld-1"].at_ms;
    assert!(register(&mut s, "same-ms-approval").is_err());
    s.promotions.approvals[0].at_ms = 1;
    assert!(register(&mut s, "before").is_err());
}

#[test]
fn q1_rebind_same_digest_only_for_controlled_rebuild_with_new_verification() {
    check_rebind(false);
}

#[test]
fn fix2_multiplied_artifacts_rebind_only_with_matching_invalidated_predecessor() {
    check_rebind(true);
}

fn check_rebind(sibling: bool) {
    let mut s = product();
    if sibling {
        covered_build(
            &mut s.builds,
            &mut s.designs,
            &s.requirements,
            "sibling",
            D2,
            5500,
        );
    }
    let mut next = s.provenance.bindings["bind-1"].clone();
    next.binding_id = "bind-2".into();
    next.source_commit = "p2".into();
    next.at_ms = 7100;
    assert!(s
        .apply(&FactoryWalOp::ProvenanceBindingRegister(next.clone()))
        .is_err());
    s.builds
        .revise_change(
            ORG,
            "chg-a",
            1,
            "p2",
            "cd-p2",
            "pd-p2",
            "patch of p2",
            "alice",
            6100,
        )
        .unwrap();
    s.builds
        .register_diff(
            ORG,
            "diff-b",
            "chg-a",
            1,
            vec!["src/a.rs".into()],
            "revision",
            "alice",
            6200,
        )
        .unwrap();
    s.builds
        .confirm_diff(
            ORG, "cfm-b", "chg-a", "diff-b", 1, true, "approved", "bob", 6300,
        )
        .unwrap();
    let mut input = build_input("bld-2", D, "chg-a", "diff-b", "cfm-b", 6400);
    input.commit_id = "p2".into();
    s.builds.create_build(&mut s.designs, input).unwrap();
    s.builds.execute_build(ORG, "bld-2", "alice", 6401).unwrap();
    four_passing_runs(&mut s.builds, "bld-2", &[("case-1", true)], 6402);
    s.builds
        .pass_build(&s.designs, ORG, "bld-2", "alice", 6500)
        .unwrap();
    let mut result = s.promotions.test_results["tr-1"].clone();
    result.result_id = "retest".into();
    result.at_ms = 6700;
    result.build_id = "bld-2".into();
    s.apply(&FactoryWalOp::TestResultRegister(result)).unwrap();
    s.promotions
        .release_quality_gate("re-eval", ORG, SPACE, D, "release", "carol", 6800)
        .unwrap();
    let mut approval = approval_req("re-sign", D, "carol");
    approval.at_ms = 6900;
    s.apply(&FactoryWalOp::QualityApprove(approval)).unwrap();
    assert!(register(&mut s, "wrong-commit")
        .unwrap_err()
        .contains("来源提交"));
    if sibling {
        assert_eq!(
            s.builds.builds["bld-2"].rebuilt_from.as_deref(),
            Some("sibling")
        );
        let mut unrelated = s.clone();
        unrelated.builds.builds.get_mut("bld-1").unwrap().change_id = "other".into();
        assert!(unrelated
            .apply(&FactoryWalOp::ProvenanceBindingRegister(next.clone()))
            .is_err());
        let mut wrong = s.clone();
        wrong.builds.builds.get_mut("bld-1").unwrap().commit_id = "other".into();
        assert!(wrong
            .apply(&FactoryWalOp::ProvenanceBindingRegister(next.clone()))
            .is_err());
    }
    s.apply(&FactoryWalOp::ProvenanceBindingRegister(next.clone()))
        .unwrap();
    assert_eq!(s.provenance.bindings.len(), 2);
    assert!(register(&mut s, "pre-verification")
        .unwrap_err()
        .contains("验签"));
    crate::provenance::tests::reverify_product(&mut s.provenance, D, 7200);
    register(&mut s, "rebuilt").unwrap();
    assert!(s
        .apply(&FactoryWalOp::ProvenanceBindingRegister(next))
        .is_err());
}

#[test]
fn q1_legacy_cross_space_product_can_only_requalify_locally_once_with_new_evidence() {
    requalify_local(false);
}

#[test]
fn fix2_outgoing_then_incoming_legacy_product_can_requalify_once() {
    requalify_local(true);
}

fn requalify_local(outgoing: bool) {
    let mut s = product();
    if outgoing {
        let mut prior = s.promotions.promotions.last().unwrap().clone();
        prior.target_space_id = "third".into();
        prior.cross_domain = true;
        prior.at_ms = 5999;
        prior.promotion_id = "outgoing".into();
        let index = s.promotions.promotions.len() - 1;
        s.promotions.promotions.insert(index, prior);
    }
    let old = s.promotions.promotions.last_mut().unwrap();
    old.space_id = "other".into();
    old.cross_domain = true;
    s.releases
        .gated_promotions
        .get_mut("product")
        .unwrap()
        .space_id = "other".into();
    assert!(register(&mut s, "foreign").is_err());
    let req = FactoryWalOp::PromotionReportGatedCreate(PromotionRequest {
        at_ms: 7500,
        ..promo_req("local", D, LibraryStage::Product)
    });
    let saved = std::mem::take(&mut s.provenance);
    assert!(s.apply(&req).is_err());
    s.provenance = saved;
    s.apply(&req).unwrap();
    register(&mut s, "local-release").unwrap();
    assert!(s
        .apply(&FactoryWalOp::PromotionReportGatedCreate(promo_req(
            "again",
            D,
            LibraryStage::Product
        )))
        .is_err());
}

#[test]
fn q1_same_ms_rebuild_never_reuses_qa_bound_to_previous_build() {
    let mut s = product();
    let mut approval = approval_req("signed-first", D, "carol");
    approval.at_ms = 6500;
    s.apply(&FactoryWalOp::QualityApprove(approval)).unwrap();
    s.designs
        .control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 6500)
        .unwrap();
    s.designs
        .rebuild_dependent(
            ORG,
            DependentKind::Case,
            "case-1",
            &[ifref("ifc-a", "v2")],
            "alice",
            6500,
        )
        .unwrap();
    let mut input = build_input("bld-2", D, "chg-a", "diff-a", "cfm-a", 6500);
    input.interfaces = vec![ifref("ifc-a", "v2")];
    s.builds.create_build(&mut s.designs, input).unwrap();
    s.builds.execute_build(ORG, "bld-2", "alice", 6501).unwrap();
    four_passing_runs(&mut s.builds, "bld-2", &[("case-1", true)], 6502);
    s.builds
        .pass_build(&s.designs, ORG, "bld-2", "alice", 6600)
        .unwrap();
    let mut test = s.promotions.test_results["tr-1"].clone();
    test.build_id = "bld-2".into();
    test.at_ms = 6700;
    test.result_id = "tr-2".into();
    s.apply(&FactoryWalOp::TestResultRegister(test)).unwrap();
    assert!(
        s.promotions
            .release_quality_gate("ev-2", ORG, SPACE, D, "release", "carol", 6800)
            .unwrap()
            .met
    );
    assert!(register(&mut s, "stale-qa").unwrap_err().contains("QA"));
    let mut approval = approval_req("renewed", D, "carol");
    approval.at_ms = 6900;
    s.apply(&FactoryWalOp::QualityApprove(approval)).unwrap();
    register(&mut s, "renewed").unwrap();
}

#[test]
fn fix2_late_lower_id_run_used_for_coverage_invalidates_prior_evaluation_across_wal() {
    use crate::wal::FactoryWal;
    let dir = std::env::temp_dir().join(format!(
        "factory-coverage-order-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut wal = FactoryWal::new(dir.join("state.json"), 100);
    let mut s = product();
    s.builds
        .record_run(run_input(
            "failed",
            "bld-1",
            RunKind::UnitTest,
            RunOutcome::Failed,
            "failed-report",
            &[("case-1", false)],
            "alice",
            6999,
        ))
        .unwrap();
    s.builds
        .record_run(run_input(
            "z",
            "bld-1",
            RunKind::UnitTest,
            RunOutcome::Passed,
            "z-report",
            &[],
            "alice",
            7000,
        ))
        .unwrap();
    test_at_7000(&mut s);
    wal.compact(&s).unwrap();
    let op = FactoryWalOp::BuildRunRecord(run_input(
        "a",
        "bld-1",
        RunKind::UnitTest,
        RunOutcome::Passed,
        "a-report",
        &[("case-1", true)],
        "alice",
        7000,
    ));
    s.apply(&op).unwrap();
    wal.append(&s, &op).unwrap();
    assert!(register(&mut s, "stale").is_err());
    let mut restored = wal.load().unwrap();
    assert!(register(&mut restored, "after-restart").is_err());
    let mut result = restored.promotions.test_results["test-2"].clone();
    result.result_id = "test-3".into();
    restored
        .apply(&FactoryWalOp::TestResultRegister(result))
        .unwrap();
    assert!(register(&mut restored, "no-evaluation").is_err());
    assert!(
        restored
            .promotions
            .release_quality_gate("ev3", ORG, SPACE, D, "release", "carol", 7000)
            .unwrap()
            .met
    );
    register(&mut restored, "fresh").unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn trace_legacy_impact_wal_and_compacted_history_agree() {
    use crate::wal::FactoryWal;
    let dir = std::env::temp_dir().join(format!("trace-history-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut failures = Vec::new();
    for external in [false, true] {
        let mut s = product();
        let text = "修改离线规则\n网关须断网冷启";
        let op = if external {
            FactoryWalOp::RequirementExternalUpdate {
                organization: ORG.into(),
                space_id: SPACE.into(),
                set_id: "set-a".into(),
                source_id: "src-1".into(),
                rev: 2,
                source_anchor: "p2".into(),
                source_text: text.into(),
                items: vec![],
                delivered_by: "alice".into(),
                at_ms: 9000,
                max_depth: 8,
            }
        } else {
            s.requirements
                .import(
                    build_requirement_set(
                        ORG,
                        SPACE,
                        "set-a",
                        2,
                        "src-1",
                        "p2",
                        text,
                        &[],
                        "alice",
                        9000,
                    )
                    .unwrap(),
                )
                .unwrap();
            FactoryWalOp::RequirementChangeAnalyze {
                organization: ORG.into(),
                set_id: "set-a".into(),
                next_rev: 2,
                max_depth: 8,
                by: "alice".into(),
                at_ms: 9000,
            }
        };
        let path = dir.join(format!("history-{external}.json"));
        let mut wal = FactoryWal::new(path.clone(), 100);
        wal.compact(&s).unwrap();
        // 模拟旧程序在同一个快照后写裸行，或在写完后已把旧六组结论压入快照。
        std::fs::write(
            path.with_extension("wal.jsonl"),
            format!("{}\n", serde_json::to_string(&op).unwrap()),
        )
        .unwrap();
        let replay = wal.load().unwrap();
        let mut historical = s.clone();
        if external {
            historical
                .changes
                .deliver_external(
                    &mut historical.requirements,
                    &historical.plans,
                    ORG,
                    SPACE,
                    "set-a",
                    "src-1",
                    2,
                    "p2",
                    text,
                    &[],
                    "alice",
                    9000,
                    8,
                )
                .unwrap();
        } else {
            let analysis = historical
                .changes
                .compute_analysis(
                    &historical.requirements,
                    &historical.plans,
                    ORG,
                    "set-a",
                    2,
                    None,
                    8,
                    "alice",
                    9000,
                )
                .unwrap();
            historical.changes.record_analysis(analysis).unwrap();
        }
        let mut old = serde_json::to_value(&historical).unwrap();
        for change in old["changes"]["changes"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            change["impact"]["by_group"]
                .as_object_mut()
                .unwrap()
                .remove("dispatch");
        }
        let snapshot_path = dir.join(format!("snapshot-{external}.json"));
        std::fs::write(&snapshot_path, serde_json::to_vec(&old).unwrap()).unwrap();
        let compacted = FactoryWal::new(snapshot_path, 100).load().unwrap();
        let original = &compacted.changes.get(ORG, "set-a", 2).unwrap().impact;
        assert!(original.by_group["test"].is_empty());
        assert!(original.omissions.iter().any(|o| o.item_id == "set-a-0001"));
        if replay.changes != compacted.changes {
            failures.push(external);
        }
        wal.compact(&s).unwrap();
        s.apply(&op).unwrap();
        wal.append(&s, &op).unwrap();
        let modern = wal.load().unwrap();
        assert_eq!(modern.changes, s.changes);
        let impact = &modern.changes.get(ORG, "set-a", 2).unwrap().impact;
        assert_eq!(impact.by_group["test"], ["case-1"]);
        assert!(!impact.omissions.iter().any(|o| o.item_id == "set-a-0001"));
        wal.compact(&modern).unwrap();
        assert_eq!(wal.load().unwrap().changes, modern.changes);
    }
    std::fs::remove_dir_all(dir).unwrap();
    assert!(
        failures.is_empty(),
        "裸 WAL 与旧快照不一致（是否外部更新）: {failures:?}"
    );
}

#[test]
fn c1_snapshot_apply_rejects_out_of_scope_expired_or_revoked_qa_on_all_writes() {
    let mut base = signed_controlled();
    let mut req = promo_req("product", D, LibraryStage::Product);
    req.signer = "carol".into();
    req.qa = vec![("carol".into(), SPACE.into())];
    let mut approval = approval_req("qa-new", D, "carol");
    approval.qa = req.qa.clone();
    let ops = [
        FactoryWalOp::QualityApprove(approval),
        FactoryWalOp::PromotionCreate(req.clone()),
        FactoryWalOp::PromotionReportGatedCreate(req),
    ];
    for op in &ops {
        let mut old = base.clone();
        old.apply(op).unwrap();
    }
    set_qa(&mut base);
    for op in &ops {
        base.clone().apply(op).unwrap();
    }
    let mut foreign = base.clone();
    foreign.membership_baseline[0].organization = "beta".into();
    for op in &ops {
        assert!(foreign.apply(op).is_err());
    }
    base.memberships_configured = true;
    for scenario in ["organization", "expired", "future", "watermark", "empty"] {
        let mut s = base.clone();
        match scenario {
            "organization" => s.membership_baseline[0].organization = "beta".into(),
            "expired" => s.membership_baseline[0].term.not_after = Some(5),
            "future" => s.membership_baseline[0].term.not_before = 7,
            "watermark" => s
                .apply(&FactoryWalOp::RevocationAdvance {
                    organization: ORG.into(),
                    space: SPACE.into(),
                    principal: "carol".into(),
                    post: "qa".into(),
                    revoked_through: 1,
                })
                .unwrap(),
            _ => s.membership_baseline.clear(),
        }
        for op in &ops {
            let before = s.promotions.clone();
            assert!(s.apply(op).is_err(), "{scenario}: {op:?}");
            assert_eq!(s.promotions, before);
        }
    }
}

#[test]
fn c1_committed_qa_is_history_not_new_authority() {
    use crate::wal::FactoryWal;
    let dir = std::env::temp_dir().join(format!(
        "factory-qa-history-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut wal = FactoryWal::new(dir.join("state.json"), 100);
    let mut historical = signed_controlled();
    // 模拟升级前记录：审批/晋升已提交，当时仅记录空间岗位，并未要求名单与基线一致。
    set_qa(&mut historical);
    historical.membership_baseline[0].organization = "beta".into();
    historical.memberships_configured = true;
    wal.compact(&historical).unwrap();
    let approval = FactoryWalOp::QualityApprove(approval_req("historical", D, "carol"));
    let promotion = FactoryWalOp::PromotionReportGatedCreate(promo_req(
        "historical-p",
        D,
        LibraryStage::Product,
    ));
    wal.append(&historical, &approval).unwrap();
    wal.append(&historical, &promotion).unwrap();
    let mut recovered = wal.load().unwrap();
    assert!(recovered
        .releases
        .gated_promotions
        .contains_key("historical-p"));
    assert!(recovered
        .promotions
        .approvals
        .iter()
        .any(|a| a.approval_id == "historical"));
    assert!(recovered
        .apply(&FactoryWalOp::ReleaseRegister(release("no-authority")))
        .is_err());
    assert!(historical.apply(&approval).is_err());
    assert!(historical.apply(&promotion).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
