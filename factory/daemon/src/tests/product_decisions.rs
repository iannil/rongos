use super::*;

pub(super) fn sign_product(
    svc: &mut FactoryService<MockRuntimeClient, MockExec>,
    space: &str,
    digest: &str,
) {
    let alice = scoped_caller(1001);
    let (key, pair) = prov_key(&PROV_SEED_A);
    assert!(matches!(
        svc.handle_uds(alice, prov_tool("acme")),
        FactoryResponse::ProvenanceTool(_)
    ));
    assert!(matches!(
        svc.handle_uds(alice, prov_policy_register("sigpol-01", "ed25519", &key)),
        FactoryResponse::SignaturePolicy(_)
    ));
    assert!(
        matches!(svc.handle_uds(alice,prov_policy_control("sigpol-01")),FactoryResponse::SignaturePolicy(p) if p.controlled())
    );
    let mut binding = prov_binding("product-binding", "acme", "release-signer", digest);
    if let FactoryRequest::ProvenanceBindingRegister {
        space_id,
        source_commit,
        ..
    } = &mut binding
    {
        *space_id = space.into();
        *source_commit = "p0".into();
    }
    let r = svc.handle_uds(alice, binding);
    assert!(!matches!(r, FactoryResponse::Err { .. }), "{r:?}");
    let mut verify = prov_verify(
        "product-verification",
        digest,
        "ed25519",
        "root-a",
        "release-signer",
        &prov_sign(&pair, digest),
    );
    if let FactoryRequest::ProvenanceSignatureVerify { space_id, .. } = &mut verify {
        *space_id = space.into();
    }
    let r = svc.handle_uds(alice, verify);
    assert!(
        matches!(r, FactoryResponse::SignatureVerification(_)),
        "{r:?}"
    );
}

const DIGEST: &str = "sha256:product-decisions";
fn ready(name: &str) -> GovEnv {
    let mut env = governed_env(name);
    let alice = scoped_caller(1001);
    let svc = &mut env.svc;
    release_quality_standard(svc, alice);
    release_quality_digest(svc, alice, scoped_caller(1005), DIGEST, "assessment");
    promotion_gate_build_in(svc, alice, scoped_caller(1003), "proj-a", DIGEST, "gate");
    let r = svc.handle_uds(
        alice,
        promotion("controlled", DIGEST, LibraryStage::Controlled),
    );
    assert!(matches!(r, FactoryResponse::Promotion { .. }), "{r:?}");
    quality_test_result(svc, alice, "bld-gate", "tr-1", DIGEST, 0, &[("case", true)]);
    assert!(quality_gate(svc, alice, "ev-1", DIGEST).met);
    release_qa_approve_in(svc, alice, "proj-a", "approval", DIGEST);
    env
}

#[test]
fn q1_both_entries_fail_closed_then_recheck_revocation_after_restart() {
    let mut env = ready("product-q1");
    let alice = scoped_caller(1001);
    for req in [
        promotion("product", DIGEST, LibraryStage::Product),
        gated_promotion("product", DIGEST, LibraryStage::Product),
    ] {
        let r = env.svc.handle_uds(alice, req);
        assert!(
            matches!(
                r,
                FactoryResponse::Err {
                    code: abi::EINVAL,
                    ..
                }
            ),
            "{r:?}"
        );
        assert!(!env.svc.releases.gated_promotions.contains_key("product"));
    }
    sign_product(&mut env.svc, "proj-a", DIGEST);
    let r = env
        .svc
        .handle_uds(alice, promotion("product", DIGEST, LibraryStage::Product));
    assert!(matches!(r, FactoryResponse::Promotion { .. }), "{r:?}");
    assert!(matches!(
        env.svc.handle_uds(alice, release_reg("first", "1", DIGEST)),
        FactoryResponse::Release(_)
    ));
    let r = env.svc.handle_uds(
        alice,
        FactoryRequest::ProvenanceSignerRevoke {
            organization: "alpha".into(),
            signer: "release-signer".into(),
            reason: "retired".into(),
        },
    );
    assert!(matches!(r, FactoryResponse::SignerRevocation(_)), "{r:?}");
    denied(&mut env.svc);
    denied(&mut restart_governed(&env));
}

fn denied(svc: &mut FactoryService<MockRuntimeClient, MockExec>) {
    let r = svc.handle_uds(scoped_caller(1001), release_reg("blocked", "2", DIGEST));
    assert!(
        matches!(
            r,
            FactoryResponse::Err {
                code: abi::EINVAL,
                ..
            }
        ),
        "{r:?}"
    );
    assert!(svc
        .audits
        .iter()
        .any(|a| !a.allowed && a.target == "release-record:alpha:proj-a:blocked"));
    assert!(svc.releases.releases.contains_key("first"));
    assert!(!svc.releases.releases.contains_key("blocked"));
}

#[test]
fn damaged_signer_revocation_cannot_restore_product_release_authority() {
    use factory_core::wal::WalLoadError;
    let mut env = ready("product-revocation-wal");
    let alice = scoped_caller(1001);
    sign_product(&mut env.svc, "proj-a", DIGEST);
    let result = env.svc.handle_uds(alice, promotion("product", DIGEST, LibraryStage::Product));
    assert!(matches!(result, FactoryResponse::Promotion { .. }), "{result:?}");
    assert!(matches!(env.svc.handle_uds(alice, release_reg("first", "1", DIGEST)), FactoryResponse::Release(_)));
    let result = env.svc.handle_uds(alice, FactoryRequest::ProvenanceSignerRevoke {
        organization: "alpha".into(), signer: "release-signer".into(), reason: "retired".into(),
    });
    assert!(matches!(result, FactoryResponse::SignerRevocation(_)), "{result:?}");
    denied(&mut env.svc);
    let path = env.svc.wal.wal_path();
    let original = std::fs::read_to_string(path).unwrap();
    let mut lines: Vec<_> = original.lines().map(String::from).collect();
    let idx = lines.iter().position(|line| line.starts_with(r#"{"ProvenanceSignerRevocation":"#)).unwrap();
    let mut row: serde_json::Value = serde_json::from_str(&lines[idx]).unwrap();
    row["ProvenanceSignerRevocation"]["reason"] = serde_json::json!(" ");
    lines[idx] = row.to_string();
    let damaged = lines.join("\n") + "\n";
    std::fs::write(path, &damaged).unwrap();
    match env.svc.wal.load() {
        Err(WalLoadError::WalRead { source, .. }) => {
            assert!(source.to_string().contains(&format!("第 {} 行", idx + 1)), "{source}");
        }
        Err(other) => panic!("{other}"),
        Ok(_) => {
            let result = restart_governed(&env).handle_uds(alice, release_reg("unexpected", "2", DIGEST));
            panic!("撤销记录损坏仍允许恢复：{result:?}");
        }
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), damaged);
    std::fs::write(path, original).unwrap();
    denied(&mut restart_governed(&env));
}

#[test]
fn q2_result_alone_and_failed_evaluation_block_across_restart() {
    let mut env = ready("product-q2");
    let alice = scoped_caller(1001);
    sign_product(&mut env.svc, "proj-a", DIGEST);
    let r = env.svc.handle_uds(
        alice,
        gated_promotion("product", DIGEST, LibraryStage::Product),
    );
    assert!(
        matches!(r, FactoryResponse::PromotionReportGated { .. }),
        "{r:?}"
    );
    assert!(matches!(
        env.svc.handle_uds(alice, release_reg("first", "1", DIGEST)),
        FactoryResponse::Release(_)
    ));
    quality_test_result(
        &mut env.svc,
        alice,
        "bld-gate",
        "aaa",
        DIGEST,
        0,
        &[("case", false)],
    );
    denied(&mut env.svc);
    assert!(!quality_gate(&mut env.svc, alice, "aaa", DIGEST).met);
    denied(&mut env.svc);
    let mut svc = restart_governed(&env);
    denied(&mut svc);
    quality_test_result(
        &mut svc,
        alice,
        "bld-gate",
        "aa",
        DIGEST,
        0,
        &[("case", true)],
    );
    denied(&mut svc);
    assert!(quality_gate(&mut svc, alice, "aa", DIGEST).met);
    let r = svc.handle_uds(alice, release_reg("recovered", "3", DIGEST));
    assert!(matches!(r, FactoryResponse::Release(_)), "{r:?}");
}

fn drift_qa(env: &GovEnv) {
    let mut members = standard_members();
    members.retain(|m| m.2 != "alice");
    members.push(("alpha", "proj-a", "alice", "pm", 1, None));
    members.push(("beta", "proj-a", "alice", "qa", 1, None));
    write_memberships_file(&env.memberships_path, &members);
}

#[test]
fn c1_foreign_qa_cannot_promote_via_either_entry_or_after_restart() {
    let mut env = ready("c1-drift-promote");
    let alice = scoped_caller(1001);
    sign_product(&mut env.svc, "proj-a", DIGEST);
    drift_qa(&env);
    for request in [
        promotion("old", DIGEST, LibraryStage::Product),
        gated_promotion("new", DIGEST, LibraryStage::Product),
    ] {
        let r = env.svc.handle_uds(alice, request);
        assert!(
            matches!(&r,FactoryResponse::Err{message,..} if message.contains("QA")),
            "{r:?}"
        );
    }
    assert_eq!(
        env.svc
            .promotions
            .stage_of("alpha", "proj-a", DIGEST)
            .unwrap()
            .stage,
        LibraryStage::Controlled
    );
    assert!(env
        .svc
        .audits
        .iter()
        .any(|a| !a.allowed && a.target == "promotion:old"));
    assert!(env
        .svc
        .audits
        .iter()
        .any(|a| !a.allowed && a.target == "promotion:new"));
    let mut restarted = restart_governed(&env);
    let r = restarted.handle_uds(
        scoped_caller(1003),
        gated_promotion("other", DIGEST, LibraryStage::Product),
    );
    assert!(
        matches!(&r, FactoryResponse::Err{message,..} if message.contains("QA")),
        "{r:?}"
    );
    release_qa_approve_in(
        &mut restarted,
        scoped_caller(1003),
        "proj-a",
        "fresh",
        DIGEST,
    );
    let r = restarted.handle_uds(
        scoped_caller(1003),
        gated_promotion("other", DIGEST, LibraryStage::Product),
    );
    assert!(
        matches!(r, FactoryResponse::PromotionReportGated { .. }),
        "{r:?}"
    );
}

#[test]
fn c1_foreign_qa_cannot_approve_or_authorize_another_release() {
    let mut env = ready("c1-drift-approve");
    let alice = scoped_caller(1001);
    sign_product(&mut env.svc, "proj-a", DIGEST);
    let r = env
        .svc
        .handle_uds(alice, promotion("product", DIGEST, LibraryStage::Product));
    assert!(matches!(r, FactoryResponse::Promotion { .. }), "{r:?}");
    assert!(matches!(
        env.svc.handle_uds(alice, release_reg("first", "1", DIGEST)),
        FactoryResponse::Release(_)
    ));
    drift_qa(&env);
    let r = env.svc.handle_uds(
        alice,
        FactoryRequest::QualityApprove {
            approval_id: "forged".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: None,
            artifact_digest: DIGEST.into(),
            object_type: "software".into(),
            subject: "qa".into(),
        },
    );
    assert!(
        matches!(&r,FactoryResponse::Err{message,..} if message.contains("QA")),
        "{r:?}"
    );
    assert!(env
        .svc
        .promotions
        .approvals
        .iter()
        .all(|a| a.approval_id != "forged"));
    denied(&mut env.svc);
    denied(&mut restart_governed(&env));
}
