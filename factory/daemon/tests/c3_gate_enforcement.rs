//! C3 回归：阶段 Agent 没有正常退出就推不动；门禁阶段没有审批就推不动。
//! 这里的 FakeRuntime 带阻塞 `wait`，服务经 `Arc<Mutex<..>>` 挂了等待线程，
//! 退出状态由等待线程写入工单与 WAL，而不是靠请求时的 `info` 兜底。

use factory_core::governance::ActorRole;
use factory_core::roles::Stage;
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factory_core::workflow::{ArtifactRef, WorkItem, WorkItemStatus};
use factoryd::auth::ActorDirectory;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

type Svc = Arc<Mutex<FactoryService<FakeRuntime>>>;

#[derive(Default)]
struct FakeRuntime {
    agents: Mutex<BTreeMap<abi::Aid, abi::AgentInfo>>,
    cv: Condvar,
    spawned: Mutex<Vec<abi::AgentSpec>>,
    resumed: Mutex<Vec<abi::Aid>>,
    killed: Mutex<Vec<abi::Aid>>,
    logs: Mutex<BTreeMap<abi::Aid, String>>,
}

impl FakeRuntime {
    fn entry(aid: abi::Aid) -> abi::AgentInfo {
        abi::AgentInfo {
            aid,
            parent: 0,
            name: format!("fake-{aid}"),
            state: abi::AgentState::Running,
            quota: abi::Quota::unspecified(),
            pid: None,
            exit: None,
            labels: BTreeMap::new(),
        }
    }

    /// 标记 Agent 以给定退出码结束，并唤醒等待线程。
    fn finish(&self, aid: abi::Aid, code: i32) {
        let mut g = self.agents.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = abi::AgentState::Zombie;
        info.exit = Some(abi::ExitStatus { code: Some(code), signal: None, reason: abi::ExitReason::Normal });
        g.insert(aid, info);
        self.cv.notify_all();
    }

    fn freeze(&self, aid: abi::Aid) {
        let mut g = self.agents.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = abi::AgentState::Suspended { deep: true };
        g.insert(aid, info);
        self.cv.notify_all();
    }

    fn thaw(&self, aid: abi::Aid) {
        let mut g = self.agents.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = abi::AgentState::Running;
        g.insert(aid, info);
        self.cv.notify_all();
    }

    fn put_logs(&self, aid: abi::Aid, text: &str) {
        self.logs.lock().unwrap().insert(aid, text.to_string());
    }

    fn spawned_len(&self) -> usize {
        self.spawned.lock().unwrap().len()
    }

    fn prompt_of(&self, idx: usize) -> String {
        self.spawned.lock().unwrap()[idx].args.last().cloned().unwrap()
    }
}

impl RuntimeClient for FakeRuntime {
    fn spawn(&self, spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
        let mut s = self.spawned.lock().unwrap();
        s.push(spec.clone());
        let aid = s.len() as abi::Aid;
        self.agents.lock().unwrap().insert(aid, Self::entry(aid));
        Ok(aid)
    }

    fn suspend(&self, aid: abi::Aid, _deep: bool) -> Result<(), String> {
        self.freeze(aid);
        Ok(())
    }

    fn resume(&self, aid: abi::Aid) -> Result<(), String> {
        self.resumed.lock().unwrap().push(aid);
        self.thaw(aid);
        Ok(())
    }

    fn kill_tree(&self, aid: abi::Aid) -> Result<(), String> {
        self.killed.lock().unwrap().push(aid);
        self.finish(aid, 137);
        Ok(())
    }

    fn info(&self, aid: abi::Aid) -> Result<abi::AgentInfo, String> {
        self.agents
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("无此 agent: {aid}"))
    }

    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        Ok(self.agents.lock().unwrap().values().cloned().collect())
    }

    fn logs(&self, aid: abi::Aid, _tail_lines: usize) -> Result<String, String> {
        self.logs
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("无日志: {aid}"))
    }

    fn wait(&self, aid: abi::Aid) -> Result<abi::ExitStatus, String> {
        let mut g = self.agents.lock().unwrap();
        loop {
            if let Some(info) = g.get(&aid) {
                if info.state == abi::AgentState::Zombie {
                    if let Some(st) = info.exit {
                        return Ok(st);
                    }
                }
            }
            g = self.cv.wait(g).unwrap();
        }
    }
}

fn actors() -> ActorDirectory {
    ActorDirectory::from_entries(vec![
        (1001, "dev-bob".into(), ActorRole::Developer),
        (1002, "arch-alice".into(), ActorRole::Architect),
        (1003, "ops-olive".into(), ActorRole::OpsEngineer),
    ])
    .unwrap()
}

fn new_service(dir: &Path) -> FactoryService<FakeRuntime> {
    FactoryService::new(
        FakeRuntime::default(),
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载")
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-c3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("workspaces").join("wf")).unwrap();
    dir
}

fn boot(dir: &Path) -> Svc {
    let mut svc = new_service(dir);
    svc.actors = actors();
    let svc = Arc::new(Mutex::new(svc));
    svc.lock().unwrap().attach_watcher(&svc);
    svc
}

fn space(id: &str) -> Space {
    Space {
        id: id.into(),
        name: id.into(),
        parent_id: None,
        kind: SpaceKind::Department,
        quota: abi::Quota { tokens: 200_000, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

fn call(svc: &Svc, uid: u32, req: FactoryRequest) -> FactoryResponse {
    svc.lock().unwrap().handle_uds(UdsCaller { uid, gid: uid, pid: None }, req)
}

fn create_req(id: &str, title: &str, description: &str, ws: &Path, line: Option<&str>) -> FactoryRequest {
    FactoryRequest::WorkflowCreate {
        id: id.into(),
        space_id: "dept-1".into(),
        title: title.into(),
        description: description.into(),
        workspace: ws.to_string_lossy().into_owned(),
        line: line.map(str::to_string),
    }
}

fn advance(id: &str) -> FactoryRequest {
    FactoryRequest::WorkflowAdvance { id: id.into(), artifact: None }
}

fn approve(id: &str) -> FactoryRequest {
    FactoryRequest::WorkflowApproveGate { id: id.into() }
}

fn workflow(resp: FactoryResponse) -> WorkItem {
    match resp {
        FactoryResponse::Workflow(item) => item,
        other => panic!("预期 Workflow，得到 {other:?}"),
    }
}

fn running_aid(resp: FactoryResponse) -> abi::Aid {
    match workflow(resp).status {
        WorkItemStatus::Running { aid } => aid,
        other => panic!("预期 Running，得到 {other:?}"),
    }
}

fn finish(svc: &Svc, aid: abi::Aid, code: i32) {
    svc.lock().unwrap().runtime.finish(aid, code);
}

/// 等等待线程把退出状态写进工单（最多 2 秒）。
fn wait_exit(svc: &Svc, id: &str, aid: abi::Aid) {
    for _ in 0..40 {
        let recorded = svc
            .lock()
            .unwrap()
            .workflows
            .get(id)
            .and_then(|w| w.last_exit)
            .is_some_and(|e| e.aid == aid);
        if recorded {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("阶段 Agent aid={aid} 的退出状态没有被等待线程记录");
}

fn err_code(resp: &FactoryResponse) -> u16 {
    match resp {
        FactoryResponse::Err { code, .. } => *code,
        other => panic!("预期 Err，得到 {other:?}"),
    }
}

#[test]
fn running_stage_cannot_advance_until_the_watcher_records_a_normal_exit() {
    let dir = tmp("running");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    let blocked = call(&svc, 0, advance("wf-1"));
    assert_eq!(err_code(&blocked), abi::EAGAIN, "{blocked:?}");
    assert_eq!(svc.lock().unwrap().runtime.spawned_len(), 1, "被拒的推进不得派发新 Agent");

    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    let item = workflow(call(&svc, 0, advance("wf-1")));
    assert_eq!(item.current_stage, Stage::ArchDesign);
    assert_eq!(item.status, WorkItemStatus::Running { aid: 2 });

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_gate_stage_prompt_carries_description_artifacts_and_previous_log_tail() {
    let dir = tmp("prompt");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(
        &svc,
        0,
        create_req("wf-1", "开发嵌入式心跳模块", "含 4A 评审与自动化测试", &ws, Some("embedded")),
    ));
    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    svc.lock().unwrap().runtime.put_logs(aid1, "第一阶段日志\n需求已澄清");

    let item = workflow(call(
        &svc,
        0,
        FactoryRequest::WorkflowAdvance {
            id: "wf-1".into(),
            artifact: Some(ArtifactRef { name: "需求规格".into(), path: "/w/spec.md".into(), kind: "markdown".into() }),
        },
    ));
    assert_eq!(item.current_stage, Stage::ArchDesign);

    let prompt = svc.lock().unwrap().runtime.prompt_of(1);
    for expected in [
        "[ArchDesign] 工单 wf-1: 开发嵌入式心跳模块",
        "需求描述：含 4A 评审与自动化测试",
        "产线：embedded",
        "- pm: 需求规格（markdown）/w/spec.md",
        "上一阶段 Agent（aid=1）输出尾部：\n第一阶段日志\n需求已澄清",
    ] {
        assert!(prompt.contains(expected), "提示缺少 {expected:?}:\n{prompt}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn design_gate_needs_an_architect_and_ops_gate_needs_an_ops_engineer() {
    let dir = tmp("gates");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    let aid2 = running_aid(call(&svc, 0, advance("wf-1")));

    // 架构设计态正常退出 -> 出口门禁
    finish(&svc, aid2, 0);
    wait_exit(&svc, "wf-1", aid2);
    let gated = workflow(call(&svc, 0, advance("wf-1")));
    assert!(
        matches!(gated.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2),
        "{:?}",
        gated.status
    );
    assert_eq!(svc.lock().unwrap().runtime.spawned_len(), 2, "门禁不得派发新 Agent");
    assert_eq!(err_code(&call(&svc, 0, advance("wf-1"))), abi::EINVAL, "待审时推进必须被拒");
    assert_eq!(err_code(&call(&svc, 1001, approve("wf-1"))), abi::EPERM, "Developer 不得审批设计门禁");

    let item = workflow(call(&svc, 1002, approve("wf-1")));
    assert_eq!(item.current_stage, Stage::DevBuild);
    let aid3 = match item.status {
        WorkItemStatus::Running { aid } => aid,
        ref other => panic!("预期 Running，得到 {other:?}"),
    };

    // 开发构建态、质量验证态：正常退出即推进
    finish(&svc, aid3, 0);
    wait_exit(&svc, "wf-1", aid3);
    let item = workflow(call(&svc, 0, advance("wf-1")));
    assert_eq!(item.current_stage, Stage::QualityVerify);
    let aid4 = match item.status {
        WorkItemStatus::Running { aid } => aid,
        ref other => panic!("预期 Running，得到 {other:?}"),
    };
    finish(&svc, aid4, 0);
    wait_exit(&svc, "wf-1", aid4);
    let item = workflow(call(&svc, 0, advance("wf-1")));
    assert_eq!(item.current_stage, Stage::OpsMaintain);
    let aid5 = match item.status {
        WorkItemStatus::Running { aid } => aid,
        ref other => panic!("预期 Running，得到 {other:?}"),
    };

    // 运维门禁
    finish(&svc, aid5, 0);
    wait_exit(&svc, "wf-1", aid5);
    let gated = workflow(call(&svc, 0, advance("wf-1")));
    assert!(matches!(gated.status, WorkItemStatus::AwaitingApproval { .. }), "{:?}", gated.status);
    assert_eq!(err_code(&call(&svc, 1001, approve("wf-1"))), abi::EPERM);
    assert_eq!(err_code(&call(&svc, 1002, approve("wf-1"))), abi::EPERM, "Architect 不得审批运维门禁");
    let done = workflow(call(&svc, 1003, approve("wf-1")));
    assert_eq!(done.status, WorkItemStatus::Completed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn abnormal_exit_blocks_advance_and_retry_redispatches_the_same_stage() {
    let dir = tmp("retry");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    finish(&svc, aid1, 3);
    wait_exit(&svc, "wf-1", aid1);
    let bad = call(&svc, 0, advance("wf-1"));
    assert_eq!(err_code(&bad), abi::EINVAL, "{bad:?}");

    let item = workflow(call(&svc, 0, FactoryRequest::WorkflowRetryStage { id: "wf-1".into() }));
    assert_eq!(item.current_stage, Stage::ProjectMgmt);
    assert_eq!(item.status, WorkItemStatus::Running { aid: 2 });
    assert_eq!(item.last_exit, None, "重试必须清掉旧的退出记录");
    assert_eq!(err_code(&call(&svc, 0, advance("wf-1"))), abi::EAGAIN, "新 Agent 仍在运行时不得推进");

    // 新 Agent 运行中再次重试：旧 Agent 被终止，重试提示带上一次尝试的日志
    svc.lock().unwrap().runtime.put_logs(2, "第二次尝试失败");
    let item = workflow(call(&svc, 0, FactoryRequest::WorkflowRetryStage { id: "wf-1".into() }));
    assert_eq!(item.status, WorkItemStatus::Running { aid: 3 });
    assert_eq!(*svc.lock().unwrap().runtime.killed.lock().unwrap(), vec![2]);
    let prompt = svc.lock().unwrap().runtime.prompt_of(2);
    assert!(prompt.contains("上一次尝试（aid=2）输出尾部：\n第二次尝试失败"), "{prompt}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn in_flight_pause_approval_only_resumes_and_exit_gate_follows() {
    let dir = tmp("inflight");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    let aid2 = running_aid(call(&svc, 0, advance("wf-1")));

    let paused = workflow(call(
        &svc,
        0,
        FactoryRequest::WorkflowPauseForGate { id: "wf-1".into(), gate_reason: "等待 4A 架构师评审".into() },
    ));
    assert!(matches!(paused.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2));
    // 工单已待审：推进被拒（EINVAL，先审批）。Agent 挂起但工单仍为 Running 时才是 EAGAIN。
    assert_eq!(err_code(&call(&svc, 0, advance("wf-1"))), abi::EINVAL, "待审期间不得推进");
    assert_eq!(err_code(&call(&svc, 1001, approve("wf-1"))), abi::EPERM);

    // 审批只恢复：不推进、不派发新 Agent
    let item = workflow(call(&svc, 1002, approve("wf-1")));
    assert_eq!(item.current_stage, Stage::ArchDesign);
    assert_eq!(item.status, WorkItemStatus::Running { aid: aid2 });
    assert_eq!(svc.lock().unwrap().runtime.spawned_len(), 2);
    assert_eq!(*svc.lock().unwrap().runtime.resumed.lock().unwrap(), vec![aid2]);

    // 恢复后的 Agent 正常退出 -> 再次推进才进入出口门禁
    finish(&svc, aid2, 0);
    wait_exit(&svc, "wf-1", aid2);
    let gated = workflow(call(&svc, 0, advance("wf-1")));
    assert!(matches!(gated.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2));
    let item = workflow(call(&svc, 1002, approve("wf-1")));
    assert_eq!(item.current_stage, Stage::DevBuild);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restart_restores_gate_state_and_exit_record() {
    let dir = tmp("restart");
    let ws = dir.join("workspaces").join("wf");
    {
        let svc = boot(&dir);
        assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
        let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
        finish(&svc, aid1, 0);
        wait_exit(&svc, "wf-1", aid1);
        let aid2 = running_aid(call(&svc, 0, advance("wf-1")));
        finish(&svc, aid2, 0);
        wait_exit(&svc, "wf-1", aid2);
        let gated = workflow(call(&svc, 0, advance("wf-1")));
        assert!(matches!(gated.status, WorkItemStatus::AwaitingApproval { .. }));
    }

    // 重启后的新实例不挂等待线程：门禁状态与退出记录都来自 WAL
    let mut svc = new_service(&dir);
    svc.actors = actors();
    let item = svc.workflows.get("wf-1").unwrap().clone();
    assert!(matches!(item.status, WorkItemStatus::AwaitingApproval { aid: 2, .. }), "{:?}", item.status);
    assert_eq!(item.last_exit.map(|e| (e.aid, e.code)), Some((2, Some(0))));

    let resp = svc.handle_uds(
        UdsCaller { uid: 1002, gid: 1002, pid: None },
        approve("wf-1"),
    );
    assert_eq!(workflow(resp).current_stage, Stage::DevBuild);

    let _ = std::fs::remove_dir_all(&dir);
}
