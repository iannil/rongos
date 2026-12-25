//! 13.3 交付与运维中心 daemon 集成测试：事件聚合（告警/日志/调用链/版本差异/手册引用）、
//! AI 诊断报告（证据/候选原因与置信度/复盘分列）、恢复失败转研发与工单转研发串联、
//! 修复版本用户复核入知识库、发布耗时（时间线打点）、重启恢复、角色门禁与可见域。
//! UDS 真实连接；临时目录按 pid + 序号 + 纳秒唯一。

use factory_core::governance::ActorRole;
use factory_core::incident::{
    CandidateCause, DurationSegment, EvidenceKind, FixRecord, IncidentEvent, IncidentEvidence,
    IncidentReport, KnowledgeEntry, TimelineEntry,
};
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factory_core::tickets::TicketParty;
use factoryd::auth::ActorDirectory;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest as Request, FactoryResponse as Response, FactoryService};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// 交付测试不真的拉起 Agent。
struct FakeRuntime;
impl RuntimeClient for FakeRuntime {
    fn spawn(&self, _spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
        Ok(1)
    }
    fn suspend(&self, _aid: abi::Aid, _deep: bool) -> Result<(), String> {
        Ok(())
    }
    fn resume(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn kill_tree(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn info(&self, _aid: abi::Aid) -> Result<abi::AgentInfo, String> {
        Err("n/a".into())
    }
    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        Ok(vec![])
    }
    fn logs(&self, _aid: abi::Aid, _tail_lines: usize) -> Result<String, String> {
        Ok(String::new())
    }
    fn wait(&self, _aid: abi::Aid) -> Result<abi::ExitStatus, String> {
        Err("n/a".into())
    }
}

type Svc = FactoryService<FakeRuntime>;

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() % 1_000_000)
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    // 直接放 /tmp：UDS 路径有 SUN_LEN（104）上限，不能使用过长的临时目录名。
    let dir = PathBuf::from("/tmp").join(format!("ri-{tag}-{}-{seq}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_svc(dir: &Path, memberships: Option<&Path>) -> Svc {
    std::fs::create_dir_all(dir.join("workspaces")).unwrap();
    let svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载");
    let svc = match memberships {
        Some(path) => svc.with_memberships(path).expect("成员关系表可加载"),
        None => svc,
    };
    let mut svc = svc
        .with_memory_root(&dir.join("memory"))
        .expect("测试记忆目录可打开");
    svc.gateway_ledger_path = dir.join("ledger.json");
    svc.actors = ActorDirectory::from_entries(vec![
        (1001, "arch".into(), ActorRole::Architect),
        (1002, "dev".into(), ActorRole::Developer),
        (1003, "ops".into(), ActorRole::OpsEngineer),
        (1004, "user".into(), ActorRole::EndUser),
    ])
    .expect("测试身份表可加载");
    svc
}

/// 起一个固定对端身份的 UDS 服务（内核身份由测试给出）。
fn serve(sock: &Path, svc: Arc<Mutex<Svc>>, caller: UdsCaller) {
    let listener = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let svc = svc.clone();
            std::thread::spawn(move || {
                let Ok(req) = abi::read_msg::<Request>(&mut s) else { return };
                let resp = match svc.lock() {
                    Ok(mut g) => g.handle_uds(caller, req),
                    Err(_) => return,
                };
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });
}

fn call(sock: &Path, req: Request) -> Response {
    let mut s = UnixStream::connect(sock).unwrap();
    abi::write_msg(&mut s, &req).unwrap();
    abi::read_msg::<Response>(&mut s).unwrap()
}

struct Rig {
    dir: PathBuf,
    root: PathBuf,
    #[allow(dead_code)]
    arch: PathBuf,
    dev: PathBuf,
    ops: PathBuf,
    user: PathBuf,
    #[allow(dead_code)]
    svc: Arc<Mutex<Svc>>,
    memberships_path: Option<PathBuf>,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        Self::build_rig(tag, None)
    }

    fn with_memberships(tag: &str) -> Rig {
        let dir = tmp_dir(tag);
        let memberships_path = dir.join("memberships.toml");
        let orgs = "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
                    [[organization]]\nid = \"beta\"\ndepartments = [\"dept-b\"]\n";
        let dev = "[[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"dev\"\npost = \"dev\"\nnot_before = 0\npolicy_version = 1\n";
        let ops = "[[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"ops\"\npost = \"ops\"\nnot_before = 0\npolicy_version = 1\n";
        let user = "[[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"user\"\npost = \"qa\"\nnot_before = 0\npolicy_version = 1\n";
        std::fs::write(&memberships_path, format!("{orgs}{dev}{ops}{user}")).unwrap();
        let svc = Arc::new(Mutex::new(build_svc(&dir, Some(&memberships_path))));
        let (root, arch, dev, ops, user) = Self::serve_sockets(&dir, svc.clone());
        Rig {
            dir,
            root,
            arch,
            dev,
            ops,
            user,
            svc,
            memberships_path: Some(memberships_path),
        }
    }

    fn build_rig(tag: &str, memberships_path: Option<PathBuf>) -> Rig {
        let dir = tmp_dir(tag);
        let svc = Arc::new(Mutex::new(build_svc(&dir, memberships_path.as_deref())));
        let (root, arch, dev, ops, user) = Self::serve_sockets(&dir, svc.clone());
        Rig { dir, root, arch, dev, ops, user, svc, memberships_path }
    }

    fn serve_sockets(
        dir: &Path,
        svc: Arc<Mutex<Svc>>,
    ) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
        let root = dir.join("r.sock");
        let arch = dir.join("a.sock");
        let dev = dir.join("d.sock");
        let ops = dir.join("o.sock");
        let user = dir.join("u.sock");
        serve(&root, svc.clone(), UdsCaller::root(None));
        serve(&arch, svc.clone(), UdsCaller { uid: 1001, gid: 1001, pid: None });
        serve(&dev, svc.clone(), UdsCaller { uid: 1002, gid: 1002, pid: None });
        serve(&ops, svc.clone(), UdsCaller { uid: 1003, gid: 1003, pid: None });
        serve(&user, svc.clone(), UdsCaller { uid: 1004, gid: 1004, pid: None });
        (root, arch, dev, ops, user)
    }

    /// 重启用同一状态目录重建服务（h1 风格），返回新服务与新的 root 套接字。
    fn rebuild(&self) -> (Arc<Mutex<Svc>>, PathBuf) {
        let svc = Arc::new(Mutex::new(build_svc(&self.dir, self.memberships_path.as_deref())));
        let sock = self.dir.join(format!("r{}.sock", SEQ.fetch_add(1, Ordering::Relaxed)));
        serve(&sock, svc.clone(), UdsCaller::root(None));
        (svc, sock)
    }
}

fn space(id: &str, kind: SpaceKind, parent: Option<&'static str>, tokens: u64) -> Space {
    Space {
        id: id.into(),
        name: id.into(),
        parent_id: parent.map(String::from),
        kind,
        quota: abi::Quota { tokens, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

fn seed_spaces(sock: &Path) {
    assert!(matches!(
        call(sock, Request::SpaceCreate(space("dept", SpaceKind::Department, None, 1_000_000))),
        Response::Ok
    ));
    assert!(matches!(
        call(sock, Request::SpaceCreate(space("proj", SpaceKind::Project, Some("dept"), 500))),
        Response::Ok
    ));
}

fn seed_org_spaces(sock: &Path) {
    for (id, kind, parent) in [
        ("dept-a", SpaceKind::Department, None),
        ("dept-b", SpaceKind::Department, None),
        ("proj-a", SpaceKind::Project, Some("dept-a")),
        ("proj-b", SpaceKind::Project, Some("dept-b")),
    ] {
        let sp = space(id, kind, parent, 1_000_000);
        assert!(matches!(call(sock, Request::SpaceCreate(sp)), Response::Ok), "创建空间 {id} 失败");
    }
}

fn ticket_open(sock: &Path, id: &str, space_id: &str) {
    match call(
        sock,
        Request::TicketOpen {
            id: id.into(),
            space_id: space_id.into(),
            reporter: "customer".into(),
            reporter_party: TicketParty::EndUser,
            title: format!("故障 {id}"),
            detail: "边缘节点心跳超时".into(),
        },
    ) {
        Response::Ticket(ticket) => assert_eq!(ticket.id, id),
        other => panic!("TicketOpen 失败: {other:?}"),
    }
}

fn incident_event(id: &str, org: &str, space_id: &str, ticket_id: &str) -> IncidentEvent {
    IncidentEvent {
        incident_id: id.into(),
        organization: org.into(),
        space_id: space_id.into(),
        ticket_id: ticket_id.into(),
        release_id: String::new(),
        version_diff: String::new(),
        affected_services: vec!["svc-a".into()],
        recovery_attempts: 0,
        recovery_succeeded: false,
        created_at_ms: 1,
        evidence: vec![],
        timeline: vec![],
    }
}

fn evidence(id: &str, kind: EvidenceKind) -> IncidentEvidence {
    IncidentEvidence {
        evidence_id: id.into(),
        kind,
        ref_id: format!("ref-{id}"),
        summary: format!("摘要 {id}"),
        at_ms: 1_000,
    }
}

fn fix_record(fix_id: &str, incident_id: &str) -> FixRecord {
    FixRecord {
        fix_id: fix_id.into(),
        incident_id: incident_id.into(),
        version_label: "v2.0.1".into(),
        artifact_digest: "sha256:fix".into(),
        submitted_by: "forged-submitter".into(),
        reviewed: true,
        reviewed_by: "forged-reviewer".into(),
        review_accepted: true,
        reviewed_at_ms: 7,
    }
}

fn knowledge_entry(entry_id: &str, incident_id: &str, fix_id: &str) -> KnowledgeEntry {
    KnowledgeEntry {
        entry_id: entry_id.into(),
        incident_id: incident_id.into(),
        fix_id: fix_id.into(),
        title: "回退并复测".into(),
        handling_steps: vec!["停止当前扩批".into(), "按授权回退".into(), "复测设备版本".into()],
        published_by: "forged-publisher".into(),
        at_ms: 9,
    }
}

fn expect_err(resp: Response) -> String {
    match resp {
        Response::Err { message, .. } => message,
        other => panic!("应当被拒绝: {other:?}"),
    }
}

fn expect_eperm(resp: Response) -> String {
    match resp {
        Response::Err { code, message } => {
            assert_eq!(code, abi::EPERM, "应返回 EPERM: {message}");
            message
        }
        other => panic!("应当被拒绝: {other:?}"),
    }
}

fn expect_incident(resp: Response) -> IncidentEvent {
    match resp {
        Response::Incident(incident) => incident,
        other => panic!("expected Incident: {other:?}"),
    }
}

fn expect_view(resp: Response) -> factoryd::IncidentView {
    match resp {
        Response::IncidentView(view) => view,
        other => panic!("expected IncidentView: {other:?}"),
    }
}

// —— 1. 五类证据聚合至同一事件 ——

#[test]
fn evidence_aggregates_alert_log_trace_diff_manual_refs() {
    let rig = Rig::new("t1-evidence");
    seed_spaces(&rig.root);
    ticket_open(&rig.root, "tk-1", "proj");
    ticket_open(&rig.root, "tk-other", "dept");

    // 缺工单
    let missing = incident_event("inc-missing", "org-alpha", "proj", "no-such-ticket");
    let err = expect_err(call(&rig.root, Request::IncidentOpen { incident: missing }));
    assert!(err.contains("incident-ticket"), "{err}");

    // 跨空间工单
    let cross = incident_event("inc-cross", "org-alpha", "dept", "tk-1");
    let err = expect_err(call(&rig.root, Request::IncidentOpen { incident: cross }));
    assert!(err.contains("incident-ticket-space"), "{err}");

    // 伪造创建时刻/恢复状态/时间线被归一化，发布上下文原样保留
    let mut forged = incident_event("inc-1", "org-alpha", "proj", "tk-1");
    forged.created_at_ms = 1;
    forged.recovery_attempts = 4;
    forged.recovery_succeeded = true;
    forged.timeline = vec![TimelineEntry { stage: "reported".into(), at_ms: 5 }];
    forged.release_id = "rel-1".into();
    forged.version_diff = "v1.0.0 -> v1.1.0".into();
    forged.affected_services = vec!["svc-a".into(), "svc-b".into()];
    let opened = expect_incident(call(&rig.root, Request::IncidentOpen { incident: forged }));
    assert!(opened.created_at_ms > 1, "创建时刻须归一化为 daemon now_ms");
    assert_eq!(opened.recovery_attempts, 0, "新事件恢复尝试号归一化为 0");
    assert!(!opened.recovery_succeeded, "新事件恢复状态归一化为未成功");
    assert!(opened.timeline.is_empty(), "新事件时间线归一化为空");
    assert_eq!(opened.release_id, "rel-1");
    assert_eq!(opened.version_diff, "v1.0.0 -> v1.1.0");
    assert_eq!(opened.affected_services, vec!["svc-a".to_string(), "svc-b".to_string()]);

    let five = [
        ("ev-alert", EvidenceKind::Alert, "alert-42", "发布差异带出：v1.0.0 -> v1.1.0，受影响 svc-a/svc-b"),
        ("ev-log", EvidenceKind::Log, "/var/log/rongos/edge.log:120", "重试耗尽"),
        ("ev-trace", EvidenceKind::Trace, "trace:ota:inc-1", "OTA 观察窗口退化"),
        ("ev-diff", EvidenceKind::VersionDiff, "v1.0.0..v1.1.0", "配置项变更 3 处"),
        ("ev-manual", EvidenceKind::ManualRef, "手册#5.06-回退", "历史处置步骤：停止扩批→授权回退→复测"),
    ];
    for (id, kind, ref_id, summary) in five {
        let mut item = evidence(id, kind);
        item.ref_id = ref_id.into();
        item.summary = summary.into();
        let updated = expect_incident(call(
            &rig.ops,
            Request::IncidentEvidenceAdd { incident_id: "inc-1".into(), evidence: item },
        ));
        assert!(updated.evidence.iter().any(|e| e.evidence_id == id));
    }

    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-1".into() }));
    assert_eq!(view.incident.evidence.len(), 5, "五类证据须聚合在同一事件");
    let kinds: Vec<EvidenceKind> = view.incident.evidence.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EvidenceKind::Alert,
            EvidenceKind::Log,
            EvidenceKind::Trace,
            EvidenceKind::VersionDiff,
            EvidenceKind::ManualRef,
        ]
    );
    assert_eq!(view.incident.affected_services, vec!["svc-a".to_string(), "svc-b".to_string()]);
    assert_eq!(view.incident.version_diff, "v1.0.0 -> v1.1.0");
    assert_eq!(view.incident.release_id, "rel-1");

    // 同 evidence_id 同内容重放幂等
    let same = evidence("ev-alert", EvidenceKind::Alert);
    // ev-alert 原内容使用了自定义 ref_id/summary，用视图内记录重放
    let stored = view.incident.evidence[0].clone();
    assert_ne!(stored, same);
    let replay = expect_incident(call(
        &rig.ops,
        Request::IncidentEvidenceAdd { incident_id: "inc-1".into(), evidence: stored.clone() },
    ));
    assert_eq!(replay.evidence.len(), 5, "重复同内容证据不得追加");
    // 同 evidence_id 不同内容拒绝
    let mut conflict = stored;
    conflict.summary = "篡改后的摘要".into();
    let err = expect_err(call(
        &rig.ops,
        Request::IncidentEvidenceAdd { incident_id: "inc-1".into(), evidence: conflict },
    ));
    assert!(err.contains("evidence-id"), "{err}");
    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-1".into() }));
    assert_eq!(view.incident.evidence.len(), 5, "冲突证据不得落盘");
}

// —— 2. AI 诊断报告分列证据、候选原因与置信度、复盘 ——

#[test]
fn ai_report_separates_evidence_causes_confidence_and_recap() {
    let rig = Rig::new("t2-report");
    seed_spaces(&rig.root);
    ticket_open(&rig.root, "tk-1", "proj");
    let mut inc = incident_event("inc-1", "org-alpha", "proj", "tk-1");
    inc.evidence = vec![
        evidence("ev-1", EvidenceKind::Alert),
        evidence("ev-2", EvidenceKind::Log),
    ];
    expect_incident(call(&rig.root, Request::IncidentOpen { incident: inc }));

    let report_arg = IncidentReport {
        report_id: "rep-1".into(),
        incident_id: "inc-1".into(),
        reported_by: "forged-reporter".into(),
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
                evidence_refs: vec!["ev-1".into(), "ev-2".into()],
            },
        ],
        recap: "复盘：停止扩批后回退并复测".into(),
        at_ms: 1,
    };
    let stored = match call(&rig.ops, Request::IncidentReportRecord { report: report_arg }) {
        Response::IncidentReport(report) => report,
        other => panic!("报告提交失败: {other:?}"),
    };
    assert_eq!(stored.reported_by, "ops", "报告提交人须绑定认证调用方");
    assert!(stored.at_ms > 1, "报告时间须归一化为 daemon now_ms");
    assert_eq!(stored.evidence_refs, vec!["ev-1".to_string(), "ev-2".to_string()]);
    assert_eq!(stored.candidate_causes[0].confidence, 70);
    assert_eq!(stored.candidate_causes[1].confidence, 30);
    assert!(stored.recap.contains("回退"));

    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-1".into() }));
    assert_eq!(view.reports.len(), 1);
    assert_eq!(view.reports[0].report_id, "rep-1");
    assert_eq!(view.reports[0].evidence_refs.len(), 2);
    assert_eq!(view.reports[0].candidate_causes.len(), 2);
    assert_eq!(view.reports[0].candidate_causes[0].cause, "配置漂移");
    assert_eq!(view.reports[0].candidate_causes[0].confidence, 70);
    assert_eq!(view.reports[0].candidate_causes[1].confidence, 30);
    assert_eq!(view.reports[0].recap, "复盘：停止扩批后回退并复测");

    let base = |report_id: &str| IncidentReport {
        report_id: report_id.into(),
        incident_id: "inc-1".into(),
        reported_by: "ops".into(),
        evidence_refs: vec!["ev-1".into()],
        candidate_causes: vec![CandidateCause {
            cause: "配置漂移".into(),
            confidence: 70,
            evidence_refs: vec!["ev-1".into()],
        }],
        recap: "复盘".into(),
        at_ms: 10,
    };
    // 未知证据引用
    let mut bad = base("rep-bad");
    bad.evidence_refs = vec!["ev-unknown".into()];
    bad.candidate_causes[0].evidence_refs = vec!["ev-unknown".into()];
    let err = expect_err(call(&rig.ops, Request::IncidentReportRecord { report: bad }));
    assert!(err.contains("evidence"), "{err}");
    // 空 candidate_causes
    let mut bad = base("rep-bad");
    bad.candidate_causes.clear();
    assert!(expect_err(call(&rig.ops, Request::IncidentReportRecord { report: bad })).contains("candidate"));
    // confidence 越界
    let mut bad = base("rep-bad");
    bad.candidate_causes[0].confidence = 101;
    let err = expect_err(call(&rig.ops, Request::IncidentReportRecord { report: bad }));
    assert!(err.contains("confidence"), "{err}");
    // cause 引用未列入 report.evidence_refs 的证据（ev-2 存在但未列入报告证据）
    let mut bad = base("rep-bad");
    bad.candidate_causes[0].evidence_refs = vec!["ev-2".into()];
    let err = expect_err(call(&rig.ops, Request::IncidentReportRecord { report: bad }));
    assert!(err.contains("evidence-ref"), "{err}");
    // 空 recap
    let mut bad = base("rep-bad");
    bad.recap.clear();
    let err = expect_err(call(&rig.ops, Request::IncidentReportRecord { report: bad }));
    assert!(err.contains("recap"), "{err}");

    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-1".into() }));
    assert_eq!(view.reports.len(), 1, "被拒报告均不得落盘");
}

// —— 3. 恢复失败转研发并串联工单转研发工作流 ——

#[test]
fn recovery_failure_requires_dev_escalation_and_ticket_workflow() {
    let rig = Rig::new("t3-recovery");
    seed_spaces(&rig.root);
    ticket_open(&rig.root, "tk-rec", "proj");
    expect_incident(call(
        &rig.root,
        Request::IncidentOpen { incident: incident_event("inc-rec", "org-alpha", "proj", "tk-rec") },
    ));

    let first = match call(
        &rig.ops,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-rec".into(),
            attempt: 1,
            succeeded: true,
        },
    ) {
        Response::IncidentRecovery(outcome) => outcome,
        other => panic!("{other:?}"),
    };
    assert!(!first.escalate_to_dev, "恢复成功不转研发");
    assert_eq!(first.incident.recovery_attempts, 1);
    assert!(first.incident.recovery_succeeded);

    let second = match call(
        &rig.ops,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-rec".into(),
            attempt: 2,
            succeeded: false,
        },
    ) {
        Response::IncidentRecovery(outcome) => outcome,
        other => panic!("{other:?}"),
    };
    assert!(second.escalate_to_dev, "恢复尝试失败须转研发");
    assert_eq!(second.incident.recovery_attempts, 2);
    assert!(!second.incident.recovery_succeeded);

    // 同尝试号同结果幂等
    let replay = match call(
        &rig.ops,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-rec".into(),
            attempt: 2,
            succeeded: false,
        },
    ) {
        Response::IncidentRecovery(outcome) => outcome,
        other => panic!("{other:?}"),
    };
    assert!(replay.escalate_to_dev);
    assert_eq!(replay.incident.recovery_attempts, 2);
    // 同尝试号不同结果拒绝
    let err = expect_err(call(
        &rig.ops,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-rec".into(),
            attempt: 2,
            succeeded: true,
        },
    ));
    assert!(err.contains("recovery-attempt"), "{err}");
    // 尝试号跳号拒绝
    let err = expect_err(call(
        &rig.ops,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-rec".into(),
            attempt: 4,
            succeeded: false,
        },
    ));
    assert!(err.contains("recovery-attempt"), "{err}");

    // 运维据 escalate_to_dev 走既有工单转研发工作流
    let ws = rig.dir.join("workspaces").join("ws-rec");
    std::fs::create_dir_all(&ws).unwrap();
    match call(
        &rig.ops,
        Request::TicketEscalateToWorkflow {
            ticket_id: "tk-rec".into(),
            workflow_id: "wf-07".into(),
            workspace: ws.to_string_lossy().into_owned(),
            line: None,
        },
    ) {
        Response::Ticket(ticket) => assert_eq!(
            ticket.status,
            factory_core::tickets::TicketStatus::EscalatedToDev { workflow_id: "wf-07".into() }
        ),
        other => panic!("工单转研发失败: {other:?}"),
    }
    let tickets = match call(&rig.root, Request::TicketList) {
        Response::Tickets(tickets) => tickets,
        other => panic!("{other:?}"),
    };
    let escalated = tickets.iter().find(|t| t.id == "tk-rec").unwrap();
    assert_eq!(
        escalated.status,
        factory_core::tickets::TicketStatus::EscalatedToDev { workflow_id: "wf-07".into() }
    );

    // 研发随后登记修复版本
    let fix = match call(&rig.dev, Request::IncidentFixRegister { fix: fix_record("fix-rec", "inc-rec") })
    {
        Response::IncidentFix(fix) => fix,
        other => panic!("{other:?}"),
    };
    assert_eq!(fix.submitted_by, "dev");
    assert!(!fix.reviewed);
    assert_eq!(fix.reviewed_by, "");
    assert!(!fix.review_accepted);
    assert_eq!(fix.reviewed_at_ms, 0);
}

// —— 4. 修复版本用户复核后才可入知识库 ——

#[test]
fn fix_version_user_review_gates_knowledge_publish() {
    let rig = Rig::new("t4-fix");
    seed_spaces(&rig.root);
    ticket_open(&rig.root, "tk-fix", "proj");
    expect_incident(call(
        &rig.root,
        Request::IncidentOpen { incident: incident_event("inc-fix", "org-alpha", "proj", "tk-fix") },
    ));

    // Developer 注册 fix-a（伪造字段被归一化）
    let fix_a = match call(
        &rig.dev,
        Request::IncidentFixRegister { fix: fix_record("fix-a", "inc-fix") },
    ) {
        Response::IncidentFix(fix) => fix,
        other => panic!("{other:?}"),
    };
    assert_eq!(fix_a.submitted_by, "dev");
    assert!(!fix_a.reviewed);
    assert_eq!(fix_a.reviewed_by, "");
    assert!(!fix_a.review_accepted);
    assert_eq!(fix_a.reviewed_at_ms, 0);

    // 未复核前发布知识条目拒绝且不落盘
    let err = expect_err(call(
        &rig.dev,
        Request::IncidentKnowledgePublish { entry: knowledge_entry("kn-a1", "inc-fix", "fix-a") },
    ));
    assert!(err.contains("user-review"), "{err}");
    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-fix".into() }));
    assert!(view.knowledge.is_empty(), "未复核不得落知识条目");

    // Developer 无 IncidentReview 权限
    let denied = expect_eperm(call(
        &rig.dev,
        Request::IncidentFixReview { fix_id: "fix-a".into(), accepted: true },
    ));
    assert!(denied.contains("规制拦截"), "{denied}");

    // EndUser 复核拒绝 fix-a
    let rejected = match call(
        &rig.user,
        Request::IncidentFixReview { fix_id: "fix-a".into(), accepted: false },
    ) {
        Response::IncidentFixReview(fix) => fix,
        other => panic!("{other:?}"),
    };
    assert!(rejected.reviewed);
    assert_eq!(rejected.reviewed_by, "user");
    assert!(!rejected.review_accepted);
    assert!(rejected.reviewed_at_ms > 0);
    let err = expect_err(call(
        &rig.dev,
        Request::IncidentKnowledgePublish { entry: knowledge_entry("kn-a2", "inc-fix", "fix-a") },
    ));
    assert!(err.contains("user-review-rejected"), "{err}");
    // 已复核不同结论拒绝
    let err = expect_err(call(
        &rig.user,
        Request::IncidentFixReview { fix_id: "fix-a".into(), accepted: true },
    ));
    assert!(err.contains("already-reviewed"), "{err}");

    // fix-b：用户复核通过后研发发布知识条目
    let _fix_b = match call(
        &rig.dev,
        Request::IncidentFixRegister { fix: fix_record("fix-b", "inc-fix") },
    ) {
        Response::IncidentFix(fix) => fix,
        other => panic!("{other:?}"),
    };
    match call(
        &rig.user,
        Request::IncidentFixReview { fix_id: "fix-b".into(), accepted: true },
    ) {
        Response::IncidentFixReview(fix) => {
            assert!(fix.reviewed && fix.review_accepted);
            assert_eq!(fix.reviewed_by, "user");
        }
        other => panic!("{other:?}"),
    }
    let stored = match call(
        &rig.dev,
        Request::IncidentKnowledgePublish { entry: knowledge_entry("kn-b1", "inc-fix", "fix-b") },
    ) {
        Response::IncidentKnowledge(entry) => entry,
        other => panic!("{other:?}"),
    };
    assert_eq!(stored.entry_id, "kn-b1");
    assert_eq!(stored.published_by, "dev", "发布人须绑定认证调用方");
    assert!(stored.at_ms > 9, "发布时间须归一化为 daemon now_ms");
    assert_eq!(stored.handling_steps.len(), 3);
    // 同 fix-b 另起 entry_id 再发布拒绝
    let err = expect_err(call(
        &rig.dev,
        Request::IncidentKnowledgePublish { entry: knowledge_entry("kn-b2", "inc-fix", "fix-b") },
    ));
    assert!(err.contains("knowledge-exists"), "{err}");

    // Admin 注册 fix-c 后自审拒绝
    let fix_c = match call(
        &rig.root,
        Request::IncidentFixRegister { fix: fix_record("fix-c", "inc-fix") },
    ) {
        Response::IncidentFix(fix) => fix,
        other => panic!("{other:?}"),
    };
    let err = expect_err(call(
        &rig.root,
        Request::IncidentFixReview { fix_id: "fix-c".into(), accepted: true },
    ));
    assert!(err.contains("separation"), "{err}");
    let _ = fix_c;

    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-fix".into() }));
    assert_eq!(view.fixes.len(), 3);
    assert_eq!(view.knowledge.len(), 1);
    assert_eq!(view.knowledge[0].entry_id, "kn-b1");
}

// —— 5. 时间线保留全部发布耗时 ——

#[test]
fn timeline_preserves_release_durations() {
    let rig = Rig::new("t5-timeline");
    seed_spaces(&rig.root);
    ticket_open(&rig.root, "tk-tl", "proj");
    expect_incident(call(
        &rig.root,
        Request::IncidentOpen { incident: incident_event("inc-tl", "org-alpha", "proj", "tk-tl") },
    ));

    let timeline = [
        ("reported", 1_000u64),
        ("triaged", 1_600),
        ("escalated", 2_600),
        ("fixed", 4_200),
        ("reviewed", 5_000),
        ("closed", 6_800),
    ];
    for (stage, at_ms) in timeline {
        let updated = expect_incident(call(
            &rig.ops,
            Request::IncidentTimelineRecord {
                incident_id: "inc-tl".into(),
                stage: stage.into(),
                at_ms,
            },
        ));
        assert_eq!(updated.timeline.last().unwrap().stage, stage);
    }
    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-tl".into() }));
    assert_eq!(
        view.durations,
        vec![
            DurationSegment { from_stage: "reported".into(), to_stage: "triaged".into(), elapsed_ms: 600 },
            DurationSegment { from_stage: "triaged".into(), to_stage: "escalated".into(), elapsed_ms: 1_000 },
            DurationSegment { from_stage: "escalated".into(), to_stage: "fixed".into(), elapsed_ms: 1_600 },
            DurationSegment { from_stage: "fixed".into(), to_stage: "reviewed".into(), elapsed_ms: 800 },
            DurationSegment { from_stage: "reviewed".into(), to_stage: "closed".into(), elapsed_ms: 1_800 },
        ]
    );

    // 乱序拒绝
    let err = expect_err(call(
        &rig.ops,
        Request::IncidentTimelineRecord {
            incident_id: "inc-tl".into(),
            stage: "late".into(),
            at_ms: 3_000,
        },
    ));
    assert!(err.contains("timeline-order"), "{err}");
    // at_ms=0 拒绝
    let err = expect_err(call(
        &rig.ops,
        Request::IncidentTimelineRecord {
            incident_id: "inc-tl".into(),
            stage: "late".into(),
            at_ms: 0,
        },
    ));
    assert!(err.contains("at_ms"), "{err}");
    // 空 stage 拒绝
    let err = expect_err(call(
        &rig.ops,
        Request::IncidentTimelineRecord {
            incident_id: "inc-tl".into(),
            stage: "   ".into(),
            at_ms: 7_000,
        },
    ));
    assert!(err.contains("stage"), "{err}");
    // 重复末项同值幂等
    let replay = expect_incident(call(
        &rig.ops,
        Request::IncidentTimelineRecord {
            incident_id: "inc-tl".into(),
            stage: "closed".into(),
            at_ms: 6_800,
        },
    ));
    assert_eq!(replay.timeline.len(), 6, "重复末项不得追加");
    let view = expect_view(call(&rig.root, Request::IncidentView { incident_id: "inc-tl".into() }));
    assert_eq!(view.durations.len(), 5, "被拒时间线不得改变耗时分段");
}

// —— 6. 重启恢复事件全量状态 ——

#[test]
fn restart_restores_incident_state() {
    let rig = Rig::new("t6-restart");
    seed_spaces(&rig.root);
    ticket_open(&rig.root, "tk-rs", "proj");
    let mut inc = incident_event("inc-rs", "org-alpha", "proj", "tk-rs");
    inc.evidence = vec![evidence("ev-alert", EvidenceKind::Alert)];
    inc.affected_services = vec!["svc-a".into(), "svc-b".into()];
    inc.version_diff = "v1 -> v2".into();
    inc.release_id = "rel-rs".into();
    expect_incident(call(&rig.root, Request::IncidentOpen { incident: inc }));
    for (id, kind) in [
        ("ev-log", EvidenceKind::Log),
        ("ev-trace", EvidenceKind::Trace),
        ("ev-diff", EvidenceKind::VersionDiff),
        ("ev-manual", EvidenceKind::ManualRef),
    ] {
        expect_incident(call(
            &rig.ops,
            Request::IncidentEvidenceAdd {
                incident_id: "inc-rs".into(),
                evidence: evidence(id, kind),
            },
        ));
    }
    match call(
        &rig.ops,
        Request::IncidentReportRecord {
            report: IncidentReport {
                report_id: "rep-rs".into(),
                incident_id: "inc-rs".into(),
                reported_by: "forged".into(),
                evidence_refs: vec!["ev-alert".into(), "ev-log".into()],
                candidate_causes: vec![CandidateCause {
                    cause: "配置漂移".into(),
                    confidence: 70,
                    evidence_refs: vec!["ev-alert".into()],
                }],
                recap: "复盘".into(),
                at_ms: 1,
            },
        },
    ) {
        Response::IncidentReport(_) => {}
        other => panic!("{other:?}"),
    }
    match call(
        &rig.ops,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-rs".into(),
            attempt: 1,
            succeeded: false,
        },
    ) {
        Response::IncidentRecovery(outcome) => assert!(outcome.escalate_to_dev),
        other => panic!("{other:?}"),
    }
    match call(
        &rig.dev,
        Request::IncidentFixRegister { fix: fix_record("fix-rs", "inc-rs") },
    ) {
        Response::IncidentFix(_) => {}
        other => panic!("{other:?}"),
    }
    match call(
        &rig.user,
        Request::IncidentFixReview { fix_id: "fix-rs".into(), accepted: true },
    ) {
        Response::IncidentFixReview(fix) => assert!(fix.reviewed && fix.review_accepted),
        other => panic!("{other:?}"),
    }
    match call(
        &rig.dev,
        Request::IncidentKnowledgePublish { entry: knowledge_entry("kn-rs", "inc-rs", "fix-rs") },
    ) {
        Response::IncidentKnowledge(_) => {}
        other => panic!("{other:?}"),
    }
    for (stage, at_ms) in [("reported", 1_000u64), ("triaged", 1_600)] {
        expect_incident(call(
            &rig.ops,
            Request::IncidentTimelineRecord {
                incident_id: "inc-rs".into(),
                stage: stage.into(),
                at_ms,
            },
        ));
    }

    let (_svc, sock) = rig.rebuild();
    let view = expect_view(call(&sock, Request::IncidentView { incident_id: "inc-rs".into() }));
    assert_eq!(view.incident.incident_id, "inc-rs");
    assert_eq!(view.incident.release_id, "rel-rs");
    assert_eq!(view.incident.version_diff, "v1 -> v2");
    assert_eq!(view.incident.affected_services, vec!["svc-a".to_string(), "svc-b".to_string()]);
    assert_eq!(view.incident.evidence.len(), 5);
    let kinds: Vec<EvidenceKind> = view.incident.evidence.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EvidenceKind::Alert,
            EvidenceKind::Log,
            EvidenceKind::Trace,
            EvidenceKind::VersionDiff,
            EvidenceKind::ManualRef,
        ]
    );
    assert_eq!(view.incident.recovery_attempts, 1);
    assert!(!view.incident.recovery_succeeded);
    assert_eq!(view.incident.timeline.len(), 2);
    assert_eq!(view.reports.len(), 1);
    assert_eq!(view.reports[0].report_id, "rep-rs");
    assert_eq!(view.fixes.len(), 1);
    assert_eq!(view.fixes[0].fix_id, "fix-rs");
    assert!(view.fixes[0].reviewed && view.fixes[0].review_accepted);
    assert_eq!(view.knowledge.len(), 1);
    assert_eq!(view.knowledge[0].entry_id, "kn-rs");
    assert_eq!(
        view.durations,
        vec![DurationSegment {
            from_stage: "reported".into(),
            to_stage: "triaged".into(),
            elapsed_ms: 600,
        }]
    );
}

// —— 7. 角色门禁与可见域 ——

#[test]
fn role_gates_visibility_and_scope() {
    let rig = Rig::with_memberships("t7-roles");
    seed_org_spaces(&rig.root);
    ticket_open(&rig.root, "tk-a", "proj-a");

    // EndUser IncidentOpen 允许（TicketOpen + 成员可见 proj-a）
    let opened = expect_incident(call(
        &rig.user,
        Request::IncidentOpen {
            incident: incident_event("inc-a", "alpha", "proj-a", "tk-a"),
        },
    ));
    assert_eq!(opened.incident_id, "inc-a");
    assert_eq!(opened.organization, "alpha");

    // EndUser 无权写运维类动作
    let denied = expect_eperm(call(
        &rig.user,
        Request::IncidentEvidenceAdd {
            incident_id: "inc-a".into(),
            evidence: evidence("ev-u", EvidenceKind::Log),
        },
    ));
    assert!(denied.contains("规制拦截"), "{denied}");
    let denied = expect_eperm(call(
        &rig.user,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-a".into(),
            attempt: 1,
            succeeded: false,
        },
    ));
    assert!(denied.contains("规制拦截"), "{denied}");

    // Ops 四类运维动作允许
    expect_incident(call(
        &rig.ops,
        Request::IncidentEvidenceAdd {
            incident_id: "inc-a".into(),
            evidence: evidence("ev-1", EvidenceKind::Alert),
        },
    ));
    match call(
        &rig.ops,
        Request::IncidentReportRecord {
            report: IncidentReport {
                report_id: "rep-a".into(),
                incident_id: "inc-a".into(),
                reported_by: "forged".into(),
                evidence_refs: vec!["ev-1".into()],
                candidate_causes: vec![CandidateCause {
                    cause: "配置漂移".into(),
                    confidence: 70,
                    evidence_refs: vec!["ev-1".into()],
                }],
                recap: "复盘".into(),
                at_ms: 1,
            },
        },
    ) {
        Response::IncidentReport(report) => assert_eq!(report.reported_by, "ops"),
        other => panic!("{other:?}"),
    }
    match call(
        &rig.ops,
        Request::IncidentRecoveryRecord {
            incident_id: "inc-a".into(),
            attempt: 1,
            succeeded: false,
        },
    ) {
        Response::IncidentRecovery(outcome) => assert!(outcome.escalate_to_dev),
        other => panic!("{other:?}"),
    }
    expect_incident(call(
        &rig.ops,
        Request::IncidentTimelineRecord {
            incident_id: "inc-a".into(),
            stage: "reported".into(),
            at_ms: 1_000,
        },
    ));

    // Developer 可登记修复版本；无 IncidentReview 权限
    match call(
        &rig.dev,
        Request::IncidentFixRegister { fix: fix_record("fix-a", "inc-a") },
    ) {
        Response::IncidentFix(fix) => assert_eq!(fix.submitted_by, "dev"),
        other => panic!("{other:?}"),
    }
    let denied = expect_eperm(call(
        &rig.dev,
        Request::IncidentFixReview { fix_id: "fix-a".into(), accepted: true },
    ));
    assert!(denied.contains("规制拦截"), "{denied}");

    // EndUser 可复核修复版本；Developer 可发布知识条目
    match call(
        &rig.user,
        Request::IncidentFixReview { fix_id: "fix-a".into(), accepted: true },
    ) {
        Response::IncidentFixReview(fix) => {
            assert!(fix.reviewed && fix.review_accepted);
            assert_eq!(fix.reviewed_by, "user");
        }
        other => panic!("{other:?}"),
    }
    match call(
        &rig.dev,
        Request::IncidentKnowledgePublish { entry: knowledge_entry("kn-a", "inc-a", "fix-a") },
    ) {
        Response::IncidentKnowledge(entry) => assert_eq!(entry.published_by, "dev"),
        other => panic!("{other:?}"),
    }

    // EndUser IncidentView 允许（MetricsRead）
    let view = expect_view(call(&rig.user, Request::IncidentView { incident_id: "inc-a".into() }));
    assert_eq!(view.incident.incident_id, "inc-a");

    // beta/proj-b 的事件对仅有 alpha/proj-a 成员关系的 EndUser 不可见
    ticket_open(&rig.root, "tk-b", "proj-b");
    expect_incident(call(
        &rig.root,
        Request::IncidentOpen { incident: incident_event("inc-b", "beta", "proj-b", "tk-b") },
    ));
    let denied = expect_eperm(call(
        &rig.user,
        Request::IncidentView { incident_id: "inc-b".into() },
    ));
    assert!(denied.contains("成员拦截") || denied.contains("可见"), "{denied}");

    // IncidentOpen 跨空间无成员关系拒绝（beta/proj-b）
    let denied = expect_eperm(call(
        &rig.user,
        Request::IncidentOpen {
            incident: incident_event("inc-user-b", "beta", "proj-b", "tk-b"),
        },
    ));
    assert!(denied.contains("成员拦截"), "{denied}");
}
