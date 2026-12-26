use super::*;
use factory_core::{
    build::{BuildStatus, IsolatedBuildInput, RunInput},
    wal::FactoryWalOp as Op,
};

fn old_diff(version: u64) -> Req {
    Req::BuildDiffRegister {
        organization: "alpha".into(),
        diff_id: "other".into(),
        change_id: "chg-ide".into(),
        context_version: version,
        files: vec!["src/a.rs".into()],
        summary: "legacy".into(),
    }
}
fn advance(s: &mut Service) {
    let r = s.handle_uds(
        caller(1001),
        Req::BuildContextAdvance {
            organization: "alpha".into(),
            context_id: "ctx-ide".into(),
            context_version: 1,
            source_commit: "new-base".into(),
            commit_digest: "new-digest".into(),
        },
    );
    assert!(matches!(r, Resp::BuildContext(_)), "{r:?}");
}
fn audit(s: &mut Service, target: &str) {
    let Resp::Audits(rows) = s.handle_uds(UdsCaller::root(None), Req::AuditList) else {
        panic!()
    };
    assert!(
        rows.iter().any(|r| !r.allowed && r.target == target),
        "missing denial for {target}"
    );
}
const STATUS: [&str; 3] = ["status", "alpha", "chg-ide"];
const HISTORY: [&str; 4] = ["status", "alpha", "chg-ide", "diff-ide"];
const REVISE: [&str; 9] = [
    "revise",
    "alpha",
    "chg-ide",
    "1",
    "1",
    "diff-ide",
    "p1",
    "dg-p1",
    "first patch",
];

// Fixture::run always prefixes "ide". Exercise the separate audit command over
// the same framed socket, with the caller supplied only on the service side.
fn cli_audits(
    f: &Fixture,
    s: &mut Service,
    uid: u32,
) -> Vec<factory_core::governance::GovernanceAudit> {
    let socket = f.0.join("audit.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let output = thread::scope(|scope| {
        let child = scope.spawn(|| {
            Command::new(env!("CARGO_BIN_EXE_factoryctl"))
                .args(["--jsonl", "audit", "ls"])
                .env("RONGOS_FACTORY_SOCK", &socket)
                .output()
                .unwrap()
        });
        while !child.is_finished() {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let req = abi::read_msg::<Req>(&mut stream).unwrap();
                    assert!(matches!(req, Req::AuditList));
                    abi::write_msg(&mut stream, &s.handle_uds(caller(uid), req)).unwrap();
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(e) => panic!("{e}"),
            }
        }
        child.join().unwrap()
    });
    fs::remove_file(socket).unwrap();
    assert!(output.status.success(), "{output:?}");
    let Resp::Audits(rows) = serde_json::from_slice(&output.stdout).unwrap() else {
        panic!("{output:?}")
    };
    rows
}

fn assert_no_old_ide_audits(f: &Fixture, s: &mut Service, uid: u32) {
    let rows = cli_audits(f, s, uid);
    let old: Vec<_> = rows
        .iter()
        .filter(|a| {
            a.target.starts_with("build-")
                || a.target.starts_with("isolated-build:")
                || a.target.starts_with("test-run:")
                || a.target.starts_with("test-case:")
                || a.reason.contains("人审通过")
        })
        .map(|a| &a.target)
        .collect();
    assert!(old.is_empty(), "uid {uid} still sees {old:?}");
}

#[test]
fn reassigned_space_denies_current_and_historical_patches() {
    let f = Fixture::new();
    let mut s = f.seed();
    f.run(&mut s, 1001, &REVISE, true);
    let visible = cli_audits(&f, &mut s, 1001);
    assert!(visible
        .iter()
        .any(|a| a.target == "build-change:alpha:chg-ide" && a.reason.contains("p1")));
    assert!(visible
        .iter()
        .any(|a| a.target == "build-confirmation:alpha:cfm-ide" && a.reason.contains("人审通过")));
    let path = f.0.join("members.toml");
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace("alpha", "beta")
        .replace("proj-b", "proj-a");
    fs::write(path, text).unwrap();
    for args in [&STATUS[..], &HISTORY[..]] {
        let result = f.run(&mut s, 1002, args, false);
        assert_eq!(result["Err"]["code"], abi::EPERM, "{result}");
        assert!(!result.to_string().contains("patch"));
    }
    audit(&mut s, "build-change:alpha:chg-ide");
    let query = Req::BuildContextQuery {
        organization: "alpha".into(),
        context_id: "ctx-ide".into(),
    };
    let result = s.handle_uds(caller(1002), query);
    assert!(
        matches!(
            result,
            Resp::Err {
                code: abi::EPERM,
                ..
            }
        ),
        "{result:?}"
    );
    audit(&mut s, "build-context:alpha:ctx-ide");
    // Newly visible space, original author, and original reviewer.
    for uid in [1002, 1001, 1003] {
        assert_no_old_ide_audits(&f, &mut s, uid);
    }
}

#[test]
fn detached_directory_hides_own_build_audits_after_restart() {
    let f = Fixture::new();
    let mut s = f.seed();
    fs::write(f.0.join("members.toml"), "membership = []\n").unwrap();
    assert_no_old_ide_audits(&f, &mut s, 1003);
    drop(s);
    assert_no_old_ide_audits(&f, &mut f.open(), 1001);
}

#[test]
fn legacy_diff_creator_cannot_sign_own_description() {
    let f = Fixture::new();
    let mut s = f.seed();
    let created = s.handle_uds(caller(1003), old_diff(1));
    assert!(matches!(created, Resp::BuildDiff(_)), "{created:?}");
    let denied = f.run(
        &mut s,
        1003,
        &[
            "accept",
            "alpha",
            "chg-ide",
            "1",
            "other",
            "self-sign",
            "ok",
        ],
        false,
    );
    assert!(denied["Err"]["message"].as_str().unwrap().contains("生成"));
    audit(&mut s, "build-confirmation:alpha:self-sign");
    drop(s);
    let mut s = f.open();
    assert!(f.run(&mut s, 1001, &STATUS, true)["IdeStatus"]["confirmation"].is_null());
}

#[test]
fn legacy_registration_requires_revised_change() {
    let f = Fixture::new();
    let mut s = f.seed();
    advance(&mut s);
    let result = s.handle_uds(caller(1001), old_diff(2));
    assert!(
        matches!(
            result,
            Resp::Err {
                code: abi::EINVAL,
                ..
            }
        ),
        "{result:?}"
    );
    audit(&mut s, "build-diff:alpha:other");
    assert!(f.run(&mut s, 1001, &STATUS, true)["IdeStatus"]["diff"].is_null());
}

fn legacy_registration(context_version: u64, by: &str) -> Op {
    Op::BuildDiffRegister {
        organization: "alpha".into(),
        diff_id: "other".into(),
        change_id: "chg-ide".into(),
        context_version,
        files: vec!["src/a.rs".into()],
        summary: "legacy".into(),
        by: by.into(),
        at_ms: 1,
    }
}

#[test]
fn recovered_legacy_mismatch_cannot_be_signed() {
    let f = Fixture::new();
    let mut s = f.seed();
    advance(&mut s);
    // Reproduce a persisted record produced before the live checks existed.
    let mut old = s.snapshot();
    old.apply(&legacy_registration(2, "alice")).unwrap();
    s.wal.compact(&old).unwrap();
    drop(s);
    let mut s = f.open();
    f.run(
        &mut s,
        1003,
        &["accept", "alpha", "chg-ide", "2", "other", "late", "ok"],
        false,
    );
    audit(&mut s, "build-confirmation:alpha:late");
}

fn legacy_acceptance(context_version: u64) -> Op {
    Op::BuildConfirmationSubmit {
        organization: "alpha".into(),
        confirmation_id: "old-review".into(),
        change_id: "chg-ide".into(),
        diff_id: "other".into(),
        context_version,
        accept: true,
        reason: "legacy approval".into(),
        by: "carol".into(),
        at_ms: 2,
    }
}

fn legacy_build(s: &Service, context_version: u64) -> IsolatedBuildInput {
    IsolatedBuildInput {
        organization: "alpha".into(),
        build_id: "old-build".into(),
        project_id: "proj-ide".into(),
        change_id: "chg-ide".into(),
        diff_id: "other".into(),
        confirmation_id: "old-review".into(),
        context_version,
        isolation_id: "iso".into(),
        isolation_digest: "digest".into(),
        commit_id: "p0".into(),
        artifact_digest: "artifact".into(),
        interfaces: s.builds.builds["bld-ide"].interfaces.clone(),
        by: "alice".into(),
        at_ms: 3,
    }
}

fn rejected_build_action(s: &mut Service, request: Req, target: &str) {
    let before = fs::read(s.wal.wal_path()).unwrap();
    let result = s.handle_uds(caller(1001), request);
    let Resp::Err { code, message } = result else {
        panic!("{target}: {result:?}")
    };
    assert_eq!(code, abi::EINVAL, "{message}");
    assert_eq!(fs::read(s.wal.wal_path()).unwrap(), before);
    audit(s, target);
}

fn assert_no_new_build(f: &Fixture, s: &mut Service, version: u64) {
    let view = f.run(s, 1001, &STATUS, true);
    let view = &view["IdeStatus"];
    assert_eq!(view["change_context_version"], 1);
    assert_eq!(view["context_version"], version);
    assert_eq!(view["diff"]["context_version"], version);
    assert_eq!(view["diff"]["status"], "current");
    assert_eq!(view["confirmation"]["context_version"], version);
    assert_eq!(view["confirmation"]["status"], "valid");
    assert_eq!(view["confirmation"]["decision"], "accepted");
    let old = legacy_build(s, version);
    let request = Req::BuildIsolatedCreate {
        organization: old.organization,
        build_id: "new-build".into(),
        project_id: old.project_id,
        change_id: old.change_id,
        diff_id: old.diff_id,
        confirmation_id: old.confirmation_id,
        context_version: version,
        isolation_id: old.isolation_id,
        isolation_digest: old.isolation_digest,
        commit_id: old.commit_id,
        artifact_digest: old.artifact_digest,
        interfaces: old.interfaces,
    };
    rejected_build_action(s, request, "isolated-build:alpha:new-build");
    assert!(!s.builds.builds.contains_key("new-build"));
}

#[test]
fn compacted_legacy_acceptance_cannot_authorize_a_new_build() {
    let f = Fixture::new();
    let mut s = f.seed();
    advance(&mut s);
    let mut old = s.snapshot();
    old.apply(&legacy_registration(2, "alice")).unwrap();
    old.apply(&legacy_acceptance(2)).unwrap();
    s.wal.compact(&old).unwrap();
    drop(s);
    assert_no_new_build(&f, &mut f.open(), 2);
}

#[test]
fn legacy_diff_generator_acceptance_cannot_authorize_a_new_build() {
    let f = Fixture::new();
    let s = f.seed();
    let mut old = s.snapshot();
    old.apply(&legacy_registration(1, "carol")).unwrap();
    old.apply(&legacy_acceptance(1)).unwrap();
    s.wal.compact(&old).unwrap();
    drop(s);
    assert_no_new_build(&f, &mut f.open(), 1);
}

// An older daemon could persist the entire sequence. Keep it replayable even
// when none of those decisions would be admissible for new work today.
fn old_build_wal(f: &Fixture, version: u64, generator: &str, passed: bool) -> Service {
    let mut s = f.seed();
    if version == 2 {
        advance(&mut s);
    }
    let mut old = s.snapshot();
    s.wal.compact(&old).unwrap();
    drop(s);
    let mut s = f.open(); // reset the compaction counter so the entire chain replays
    let input = legacy_build(&s, version);
    let mut append = |op: Op| {
        old.apply(&op).unwrap();
        s.wal.append(&old, &op).unwrap();
    };
    append(legacy_registration(version, generator));
    append(legacy_acceptance(version));
    append(Op::BuildIsolatedCreate(input));
    append(Op::BuildExecute {
        organization: "alpha".into(),
        build_id: "old-build".into(),
        by: "alice".into(),
        at_ms: 4,
    });
    for run in s.builds.runs.values() {
        append(Op::BuildRunRecord(RunInput {
            organization: "alpha".into(),
            build_id: "old-build".into(),
            run_id: format!("old-{}", run.run_id),
            report_id: format!("old-{}", run.report_id),
            kind: run.kind,
            outcome: run.outcome,
            report_digest: run.report_digest.clone(),
            report_summary: "old report".into(),
            case_results: run.case_results.clone(),
            metrics: run.metrics.clone(),
            by: "alice".into(),
            at_ms: 5,
        }));
    }
    if passed {
        append(Op::BuildGate {
            organization: "alpha".into(),
            build_id: "old-build".into(),
            passed: true,
            reason: String::new(),
            by: "alice".into(),
            at_ms: 6,
        });
    }
    drop(s);
    f.open()
}

#[test]
fn old_wal_executed_build_cannot_receive_a_new_pass() {
    let f = Fixture::new();
    let mut s = old_build_wal(&f, 2, "alice", false);
    rejected_build_action(
        &mut s,
        Req::BuildPass {
            organization: "alpha".into(),
            build_id: "old-build".into(),
        },
        "isolated-build:alpha:old-build",
    );
    drop(s);
    assert_eq!(
        f.open().builds.builds["old-build"].status,
        BuildStatus::Executed
    );
}

#[test]
fn old_wal_passed_build_is_history_only() {
    for (version, generator) in [(2, "alice"), (1, "carol")] {
        let f = Fixture::new();
        let mut s = old_build_wal(&f, version, generator, true);
        let build = &s.builds.builds["old-build"];
        assert_eq!(build.status, BuildStatus::Passed);
        assert!(s.builds.build_is_current(&s.designs, build).is_err());
        let before = s.snapshot().builds;
        rejected_build_action(
            &mut s,
            Req::BuildPreviewRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                preview_id: "new-preview".into(),
                project_id: "proj-ide".into(),
                build_id: "old-build".into(),
                artifact_digest: "artifact".into(),
                surface: "test".into(),
            },
            "build-preview:alpha:new-preview",
        );
        rejected_build_action(
            &mut s,
            Req::BuildMergeRecord {
                organization: "alpha".into(),
                merge_id: "new-merge".into(),
                change_id: "chg-ide".into(),
                confirmation_id: "old-review".into(),
                context_version: version,
                commit_id: "p0".into(),
                commit_digest: "digest".into(),
                artifact_digest: "artifact".into(),
            },
            "build-merge:alpha:new-merge",
        );
        drop(s);
        assert_eq!(f.open().builds, before);
    }
}

#[test]
fn old_wal_keeps_existing_preview_and_merge() {
    let f = Fixture::new();
    let mut s = old_build_wal(&f, 2, "alice", true);
    let mut old = s.snapshot();
    for op in [
        Op::BuildPreviewRegister(factory_core::build::LowCodePreview {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            preview_id: "old-preview".into(),
            project_id: "proj-ide".into(),
            build_id: "old-build".into(),
            artifact_digest: "artifact".into(),
            surface: "test".into(),
            by: "alice".into(),
            at_ms: 7,
        }),
        Op::BuildMergeRecord {
            organization: "alpha".into(),
            merge_id: "old-merge".into(),
            change_id: "chg-ide".into(),
            confirmation_id: "old-review".into(),
            context_version: 2,
            commit_id: "p0".into(),
            commit_digest: "digest".into(),
            artifact_digest: "artifact".into(),
            by: "alice".into(),
            at_ms: 8,
        },
    ] {
        old.apply(&op).unwrap();
        s.wal.append(&old, &op).unwrap();
    }
    drop(s);
    let s = f.open();
    assert_eq!(s.builds, old.builds);
    assert!(s
        .builds
        .build_is_current(&s.designs, &s.builds.builds["old-build"])
        .is_err());
}

#[test]
fn baseline_survives_revisions_history_and_restart_then_rebases() {
    let f = Fixture::new();
    let mut s = f.seed();
    let first = f.run(&mut s, 1001, &REVISE, true);
    assert_eq!(first["BuildChange"]["baseline_commit"], "b0");
    f.run(
        &mut s,
        1001,
        &[
            "submit", "alpha", "chg-ide", "1", "2", "@", "diff-two", "new", "src/x",
        ],
        true,
    );
    f.run(
        &mut s,
        1001,
        &[
            "revise",
            "alpha",
            "chg-ide",
            "1",
            "2",
            "diff-two",
            "p2",
            "dg-p2",
            "second patch",
        ],
        true,
    );
    drop(s);
    let mut s = f.open();
    for args in [
        &STATUS[..],
        &HISTORY[..],
        &["status", "alpha", "chg-ide", "diff-two"][..],
    ] {
        assert_eq!(
            f.run(&mut s, 1003, args, true)["IdeStatus"]["baseline_commit"],
            "b0"
        );
    }
    advance(&mut s);
    f.run(
        &mut s,
        1001,
        &[
            "revise", "alpha", "chg-ide", "2", "3", "@", "p3", "dg-p3", "rebased",
        ],
        true,
    );
    drop(s);
    let mut s = f.open();
    assert_eq!(
        f.run(&mut s, 1003, &STATUS, true)["IdeStatus"]["baseline_commit"],
        "new-base"
    );
    assert_eq!(
        f.run(&mut s, 1003, &HISTORY, true)["IdeStatus"]["baseline_commit"],
        "b0"
    );
}

#[test]
fn paused_dispatch_denied_without_append_then_resumes() {
    let f = Fixture::new();
    let mut s = f.seed();
    let r = s.handle_uds(
        caller(1001),
        Req::BuildContextPause {
            organization: "alpha".into(),
            context_id: "ctx-ide".into(),
            reason: "pause".into(),
        },
    );
    let Resp::BuildContext(before) = r else {
        panic!("{r:?}")
    };
    let args = ["dispatch", "alpha", "ctx-ide"];
    f.run(&mut s, 1001, &args, false);
    audit(&mut s, "build-context:alpha:ctx-ide");
    drop(s);
    let mut s = f.open();
    let Resp::BuildContext(after) = s.handle_uds(
        caller(1001),
        Req::BuildContextResume {
            organization: "alpha".into(),
            context_id: "ctx-ide".into(),
            reason: "resume".into(),
        },
    ) else {
        panic!()
    };
    assert_eq!(before.dispatches, after.dispatches);
    assert_eq!(
        f.run(&mut s, 1001, &args, true)["BuildContext"]["dispatches"]
            .as_array()
            .unwrap()
            .len(),
        before.dispatches.len() + 1
    );
}

#[test]
fn competing_revisions_and_late_approval_do_not_cross_versions() {
    let f = Fixture::new();
    let mut s = f.seed();
    // Two clients read the same pending diff. Serialize their writes in the
    // order the daemon lock would admit them, then replay the losing requests.
    assert!(matches!(
        s.handle_uds(caller(1001), old_diff(1)),
        Resp::BuildDiff(_)
    ));
    let mut winning = REVISE;
    winning[5] = "other";
    let mut losing = winning;
    losing[8] = "competing patch";
    let review = [
        "accept",
        "alpha",
        "chg-ide",
        "1",
        "other",
        "late-review",
        "ok",
    ];
    f.run(&mut s, 1001, &winning, true);
    f.run(&mut s, 1001, &losing, false);
    f.run(&mut s, 1003, &review, false);
    audit(&mut s, "build-change:alpha:chg-ide");
    audit(&mut s, "build-confirmation:alpha:late-review");
    drop(s);
    let mut s = f.open();
    let view = f.run(&mut s, 1003, &STATUS, true);
    assert_eq!(view["IdeStatus"]["patch"], "first patch");
    assert!(view["IdeStatus"]["confirmation"].is_null());
    f.run(
        &mut s,
        1001,
        &[
            "submit",
            "alpha",
            "chg-ide",
            "1",
            "2",
            "@",
            "new",
            "new proposal",
            "src/x",
        ],
        true,
    );
    f.run(
        &mut s,
        1003,
        &["reject", "alpha", "chg-ide", "1", "new", "no", "needs work"],
        true,
    );
    f.run(
        &mut s,
        1003,
        &[
            "accept",
            "alpha",
            "chg-ide",
            "1",
            "new",
            "yes",
            "late decision",
        ],
        false,
    );
    let view = f.run(&mut s, 1001, &STATUS, true);
    assert_eq!(view["IdeStatus"]["confirmation"]["decision"], "rejected");
}

#[test]
fn compacted_pre_fix_snapshot_restores_known_baseline_before_next_revision() {
    let f = Fixture::new();
    let mut s = f.seed();
    f.run(&mut s, 1001, &REVISE, true);
    let mut old = s.snapshot();
    old.builds
        .changes
        .get_mut("chg-ide")
        .unwrap()
        .baseline_commit
        .clear();
    s.wal.compact(&old).unwrap();
    drop(s);
    let mut s = f.open();
    assert_eq!(
        f.run(&mut s, 1003, &STATUS, true)["IdeStatus"]["baseline_commit"],
        "b0"
    );
    let next = f.run(
        &mut s,
        1001,
        &[
            "revise", "alpha", "chg-ide", "1", "2", "@", "p2", "dg-p2", "again",
        ],
        true,
    );
    assert_eq!(next["BuildChange"]["history"][1]["baseline_commit"], "b0");
}

fn pause_change() -> Req {
    Req::BuildChangePause {
        organization: "alpha".into(),
        change_id: "chg-ide".into(),
        reason: "hold".into(),
    }
}

#[test]
fn unbound_change_cannot_be_paused_or_returned_by_legacy_api() {
    let f = Fixture::new();
    let mut s = f.seed();
    f.run(&mut s, 1001, &REVISE, true);
    let before = s.snapshot().builds;
    fs::write(f.0.join("members.toml"), "membership = []\n").unwrap();
    let response = s.handle_uds(caller(1005), pause_change());
    assert!(
        matches!(
            response,
            Resp::Err {
                code: abi::EPERM,
                ..
            }
        ),
        "{response:?}"
    );
    let text = serde_json::to_string(&response).unwrap();
    assert!(!text.contains("first patch") && !text.contains("diff --git"));
    audit(&mut s, "build-change:alpha:chg-ide");
    drop(s);
    let mut s = f.open();
    assert_eq!(s.snapshot().builds, before);
    assert!(matches!(
        s.handle_uds(caller(1005), pause_change()),
        Resp::Err {
            code: abi::EPERM,
            ..
        }
    ));
}

#[test]
fn unbound_context_cannot_be_dispatched_or_returned() {
    let f = Fixture::new();
    let mut s = f.seed();
    let before = s.snapshot().builds;
    fs::write(f.0.join("members.toml"), "membership = []\n").unwrap();
    let result = f.run(&mut s, 1005, &["dispatch", "alpha", "ctx-ide"], false);
    assert_eq!(result["Err"]["code"], abi::EPERM);
    assert!(!result.to_string().contains("set-ide-0001"));
    audit(&mut s, "build-context:alpha:ctx-ide");
    drop(s);
    assert_eq!(f.open().snapshot().builds, before);
}

#[test]
fn never_configured_keeps_legacy_role_checks() {
    let f = Fixture::new();
    fs::remove_file(f.0.join("members.toml")).unwrap();
    let mut s = f.seed();
    let rows = cli_audits(&f, &mut s, 1003);
    assert!(rows.iter().any(|a| a.reason.contains("人审通过")));
    assert!(!rows
        .iter()
        .any(|a| a.target == "build-change:alpha:chg-ide"));
    assert!(matches!(
        s.handle_uds(caller(1005), pause_change()),
        Resp::BuildChange(_)
    ));
    f.run(&mut s, 1005, &["dispatch", "alpha", "ctx-ide"], true);
}

fn rebase(f: &Fixture, s: &mut Service) {
    advance(s);
    f.run(
        s,
        1001,
        &[
            "revise", "alpha", "chg-ide", "2", "1", "@", "p2", "dg-p2", "rebased",
        ],
        true,
    );
}
fn rollback(s: &mut Service) {
    let r = s.handle_uds(
        caller(1001),
        Req::BuildChangeRollback {
            organization: "alpha".into(),
            change_id: "chg-ide".into(),
            target_version: 1,
            reason: "restore".into(),
        },
    );
    assert!(matches!(r, Resp::BuildChange(_)), "{r:?}");
}

#[test]
fn rollback_keeps_original_context_until_explicit_revision() {
    let f = Fixture::new();
    let mut s = f.seed();
    rebase(&f, &mut s);
    rollback(&mut s);
    drop(s);
    let mut s = f.open();
    let view = f.run(&mut s, 1001, &STATUS, true);
    assert_eq!(view["IdeStatus"]["change_context_version"], 1);
    assert_eq!(view["IdeStatus"]["context_version"], 2);
    assert_eq!(view["IdeStatus"]["baseline_commit"], "b0");
    assert_eq!(view["IdeStatus"]["patch"], "diff --git a/x b/x");
    assert!(matches!(
        s.handle_uds(caller(1001), old_diff(2)),
        Resp::Err {
            code: abi::EINVAL,
            ..
        }
    ));
    audit(&mut s, "build-diff:alpha:other");
    f.run(
        &mut s,
        1001,
        &[
            "submit", "alpha", "chg-ide", "2", "3", "@", "stale", "old", "src/x",
        ],
        false,
    );
    let fresh = f.run(
        &mut s,
        1001,
        &[
            "revise",
            "alpha",
            "chg-ide",
            "2",
            "3",
            "@",
            "p3",
            "dg-p3",
            "reworked for v2",
        ],
        true,
    );
    assert_eq!(fresh["BuildChange"]["baseline_commit"], "new-base");
    assert!(matches!(
        s.handle_uds(caller(1001), old_diff(2)),
        Resp::BuildDiff(_)
    ));
    f.run(
        &mut s,
        1003,
        &["accept", "alpha", "chg-ide", "2", "other", "fresh", "ok"],
        true,
    );
}

#[test]
fn rollback_blocks_ide_approval_of_legacy_diff_after_compaction() {
    let f = Fixture::new();
    let mut s = f.seed();
    rebase(&f, &mut s);
    rollback(&mut s);
    let mut old = s.snapshot();
    old.apply(&legacy_registration(2, "alice")).unwrap();
    s.wal.compact(&old).unwrap();
    drop(s);
    let mut s = f.open();
    f.run(
        &mut s,
        1003,
        &["accept", "alpha", "chg-ide", "2", "other", "bad", "ok"],
        false,
    );
    audit(&mut s, "build-confirmation:alpha:bad");
}

#[test]
fn legacy_rollback_missing_proof_requires_revision_before_submission() {
    for already_rolled in [false, true] {
        let f = Fixture::new();
        let mut s = f.seed();
        rebase(&f, &mut s);
        if already_rolled {
            rollback(&mut s);
        }
        // Serialized pre-fix snapshots had no per-patch context and could retain
        // the version of the source change after a rollback.
        s.wal.compact(&s.snapshot()).unwrap();
        drop(s);
        let path = f.0.join("state");
        let mut old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let change = &mut old["builds"]["changes"]["chg-ide"];
        change["context_version"] = Value::from(2);
        for item in change["history"].as_array_mut().unwrap() {
            item.as_object_mut().unwrap().remove("context_version");
        }
        fs::write(path, serde_json::to_vec(&old).unwrap()).unwrap();
        let mut s = f.open();
        if !already_rolled {
            rollback(&mut s);
        }
        let r = s.handle_uds(caller(1001), old_diff(2));
        assert!(
            matches!(
                r,
                Resp::Err {
                    code: abi::EINVAL,
                    ..
                }
            ),
            "{r:?}"
        );
        f.run(
            &mut s,
            1001,
            &[
                "revise", "alpha", "chg-ide", "2", "3", "@", "p3", "dg-p3", "reworked",
            ],
            true,
        );
        assert!(matches!(
            s.handle_uds(caller(1001), old_diff(2)),
            Resp::BuildDiff(_)
        ));
    }
}
