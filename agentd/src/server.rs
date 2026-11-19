//! UDS 请求处理:每连接一线程;reaper 线程轮询收尸。

use crate::{cgroup, manifest, procexport, state, table::{Agent, Table}};
use abi::{read_msg, write_msg, Aid, AgentSpec, AgentState, ExitReason, ExitStatus, Request, Response};
use std::collections::HashMap;
use std::io::Result;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub struct Ctx {
    pub table: Mutex<Table>,
    /// 收尸对账:pid → (waitpid 原始 status, 预留)。
    /// 子进程在 do_spawn 的 spawn→insert 窗口内退出时,reaper 在表里找不到它,
    /// 状态暂存于此;do_spawn 入表后(同一次表锁内)取出并直接收尸。
    pub pending_exits: Mutex<HashMap<u32, (i32, i32)>>,
    pub cv: Condvar,
    pub proc_dir: PathBuf,
    pub cgroup_enabled: bool,
}

pub fn run(sock: &Path, proc_dir: &Path, cgroup_enabled: bool) -> Result<()> {
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock)?;
    let ctx = Arc::new(Ctx {
        table: Mutex::new(Table::new()),
        pending_exits: Mutex::new(HashMap::new()),
        cv: Condvar::new(),
        proc_dir: proc_dir.to_path_buf(),
        cgroup_enabled,
    });
    let ctx2 = ctx.clone();
    std::thread::spawn(move || reaper_loop(ctx2));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut s = stream;
            let Ok(req) = read_msg::<Request>(&mut s) else { return };
            let resp = handle(&ctx, req);
            let _ = write_msg(&mut s, &resp);
        });
    }
    Ok(())
}

fn handle(ctx: &Arc<Ctx>, req: Request) -> Response {
    match req {
        Request::Spawn(spec) => do_spawn(ctx, spec),
        Request::Info { aid } => {
            // 不能走 with_agent:它持有写锁,锁内再锁 table 会死锁
            let t = ctx.table.lock().unwrap();
            match t.get(aid) {
                Some(a) => Response::Info(t.info(a)),
                None => Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
            }
        }
        Request::List => {
            let snap = ctx.table.lock().unwrap().snapshot();
            Response::List(snap)
        }
        Request::Suspend { aid, .. } => with_agent(ctx, aid, |a| {
            let next = state::transition(a.state, state::Event::Freeze)?;
            if let Some(pid) = a.pid {
                let _ = unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
            }
            a.state = next;
            Ok(Response::Ok)
        }),
        Request::Resume { aid } => with_agent(ctx, aid, |a| {
            let next = state::transition(a.state, state::Event::Unfreeze)?;
            if let Some(pid) = a.pid {
                let _ = unsafe { libc::kill(pid as i32, libc::SIGCONT) };
            }
            a.state = next;
            Ok(Response::Ok)
        }),
        Request::Kill { aid, tree } => {
            // 不存在 → ESRCH;Zombie → Ok(无操作,M1 Task 8 已裁定);活体 → terminate
            let known = ctx.table.lock().unwrap().get(aid).is_some();
            if !known {
                return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") };
            }
            if tree {
                // 级联(spec §3 TREE):锁内收集,锁外逐一 terminate(terminate 自取表锁)
                let victims: Vec<(Aid, ExitReason)> = {
                    let t = ctx.table.lock().unwrap();
                    t.subtree_live(aid)
                        .into_iter()
                        .map(|v| (v, if v == aid { ExitReason::Other } else { ExitReason::ParentKilled }))
                        .collect()
                };
                for (v, reason) in victims {
                    terminate(ctx, v, reason);
                }
            } else {
                terminate(ctx, aid, ExitReason::Other);
            }
            Response::Ok
        }
        Request::Checkpoint { aid, payload, .. } => {
            // 校验在锁内(状态/限额),文件 I/O 在锁外(publish 同款纪律)
            let verdict: std::result::Result<(), (u16, String)> = {
                let t = ctx.table.lock().unwrap();
                match t.get(aid) {
                    None => Err((abi::ESRCH, format!("无此 agent: {aid}"))),
                    Some(a) if a.state != AgentState::Running => {
                        Err((abi::EINVAL, format!("仅 Running 可 checkpoint,当前 {:?}", a.state)))
                    }
                    Some(_) if payload.len() > abi::MAX_FRAME_BYTES => {
                        Err((abi::EINVAL, format!("checkpoint 超限: {} 字节", payload.len())))
                    }
                    Some(_) => Ok(()),
                }
            };
            if let Err((code, message)) = verdict {
                return Response::Err { code, message };
            }
            match crate::checkpoint::store(aid, &payload) {
                Ok(_) => Response::Ok,
                Err(e) => Response::Err { code: abi::EINVAL, message: format!("checkpoint 落盘失败: {e}") },
            }
        }
        Request::Wait { aid } => {
            let mut t = ctx.table.lock().unwrap();
            loop {
                match t.get_mut(aid) {
                    None => return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
                    Some(a) if a.state == AgentState::Zombie => {
                        let st = a.exit.unwrap();
                        let cg = a.cgroup.take();
                        t.agents.remove(&aid);
                        drop(t);
                        if let Some(d) = cg {
                            cgroup::destroy(&d);
                        }
                        publish(ctx);
                        return Response::Status(st);
                    }
                    Some(_) => {
                        t = ctx.cv.wait(t).unwrap();
                    }
                }
            }
        }
    }
}

fn with_agent(ctx: &Arc<Ctx>, aid: Aid, f: impl FnOnce(&mut Agent) -> std::result::Result<Response, String>) -> Response {
    let resp = {
        let mut t = ctx.table.lock().unwrap();
        match t.get_mut(aid) {
            None => Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
            Some(a) => match f(a) {
                Ok(r) => r,
                Err(e) => Response::Err { code: abi::EINVAL, message: e },
            },
        }
    };
    if !matches!(resp, Response::Err { .. }) {
        publish(ctx);
    }
    resp
}

fn do_spawn(ctx: &Arc<Ctx>, spec: AgentSpec) -> Response {
    // 1. 校验 bundle
    let (m, entry) = match manifest::load_bundle(Path::new(&spec.bundle_path)) {
        Ok(x) => x,
        Err(e) => return Response::Err { code: abi::EINVAL, message: e },
    };
    // 2. 父校验 + 登记 aid(spec §6:父须存在且非 Zombie;同一次表锁内完成)
    let (aid, parent_quota) = {
        let mut t = ctx.table.lock().unwrap();
        let parent_quota = if spec.parent == 0 {
            None
        } else {
            match t.get(spec.parent) {
                Some(p) if p.state != AgentState::Zombie => Some(p.quota),
                Some(_) => return Response::Err { code: abi::ESRCH, message: format!("父 agent {} 已终止,不可挂靠", spec.parent) },
                None => return Response::Err { code: abi::ESRCH, message: format!("父 agent 不存在: {}", spec.parent) },
            }
        };
        (t.alloc_aid(), parent_quota)
    };
    let quota = manifest::resolve_spawn_quota(parent_quota.as_ref(), &m, &spec.quota, spec.inherit);
    // 3. cgroup(严格模式:失败即拒绝 spawn,不留半成品)
    let cg = if ctx.cgroup_enabled {
        match cgroup::create(aid, &quota) {
            Ok(d) => Some(d),
            Err(e) => return Response::Err { code: abi::EINVAL, message: format!("cgroup 创建失败: {e}") },
        }
    } else {
        None
    };
    // 4. fork+execveat 受控 spawn:exec 前入 cgroup(消 M1 微秒窗口),持 fd 至 exec(消 TOCTOU)
    let env = [
        (abi::ENV_AID, aid.to_string()),
        ("RONGOS_SOCK", abi::sock_path()),
    ];
    let pid = match crate::spawn::fork_exec(&entry, &spec.args, &env, cg.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            if let Some(d) = &cg {
                cgroup::destroy(d);
            }
            return Response::Err { code: abi::EINVAL, message: format!("启动入口失败: {e}") };
        }
    };
    // 5. 入表 + 对账(同一次表锁):子进程可能在 spawn→insert 窗口内已死并被 reaper 暂存
    {
        let mut t = ctx.table.lock().unwrap();
        // 窗口:步骤 2 父校验锁释放→本锁获取之间父可能死亡(父的死亡事件不会再来),
        // 锁内按当前表复检保证不变式"parent 必指向存在的非 Zombie agent 或 0"(挂靠 init);
        // inherit 配额保持步骤 2 校验时刻的合法快照,不重算。
        let parent = if spec.parent == 0 {
            0
        } else {
            match t.get(spec.parent) {
                Some(p) if p.state != AgentState::Zombie => spec.parent,
                _ => 0,
            }
        };
        t.agents.insert(aid, Agent {
            aid,
            parent,
            name: m.name.clone(),
            state: AgentState::Running,
            quota,
            pid: Some(pid),
            cgroup: cg,
            wall_deadline: (quota.wall_ms > 0)
                .then(|| std::time::Instant::now() + Duration::from_millis(quota.wall_ms)),
            pending_reason: None,
            zombied_at: None,
            escalating: false,
            exit: None,
        });
        if let Some((status, _)) = ctx.pending_exits.lock().unwrap().remove(&pid) {
            // 早退对账:按暂存 status 直接收尸(reaper 不会再见到该 pid)
            if let Some(a) = t.get_mut(aid) {
                if state::transition(a.state, state::Event::Terminate).is_ok() {
                    mark_zombie(a, status);
                    t.reparent_children(aid);
                }
            }
        }
    }
    publish(ctx);
    // 6. wall 定时器(Task 8 起生效,此处先挂好线程)
    if quota.wall_ms > 0 {
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(quota.wall_ms));
            terminate(&ctx2, aid, ExitReason::WallClockExceeded);
        });
    }
    Response::Spawned(aid)
}

/// 统一终止入口:优雅(SIGTERM)→ 2s 后强制(SIGKILL)。Task 8 供 kill/wall 复用。
pub(crate) fn terminate(ctx: &Arc<Ctx>, aid: Aid, reason: ExitReason) {
    let pid = {
        let mut t = ctx.table.lock().unwrap();
        let Some(a) = t.get_mut(aid) else { return };
        if !matches!(a.state, AgentState::New | AgentState::Running | AgentState::Suspended { .. }) {
            return;
        }
        if a.pending_reason.is_none() {
            a.pending_reason = Some(reason);
        }
        if a.escalating {
            return; // 升级线程已在途:重复 kill/wall 不叠线程,由在途线程兜底
        }
        a.escalating = true;
        a.pid
    };
    let Some(pid) = pid else { return };
    let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let ctx2 = ctx.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        let alive = ctx2
            .table
            .lock()
            .unwrap()
            .get(aid)
            .map(|a| matches!(a.state, AgentState::New | AgentState::Running | AgentState::Suspended { .. }))
            .unwrap_or(false);
        if alive {
            let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
    });
}

fn reaper_loop(ctx: Arc<Ctx>) {
    loop {
        std::thread::sleep(Duration::from_millis(20));
        loop {
            let mut status = 0i32;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }
            let mut t = ctx.table.lock().unwrap();
            let Some(a) = t.agents.values_mut().find(|a| a.pid == Some(pid as u32)) else {
                // spawn→insert 窗口竞态:进程已死但还没入表,状态先暂存,
                // do_spawn 入表时对账(否则退出状态永久丢失,agent 卡死 Running)
                ctx.pending_exits.lock().unwrap().insert(pid as u32, (status, 0));
                continue;
            };
            if state::transition(a.state, state::Event::Terminate).is_err() {
                continue; // 已 Zombie
            }
            let victim = a.aid;
            mark_zombie(a, status);
            t.reparent_children(victim); // 孤儿挂靠 init(spec §6)
            drop(t);
            publish(&ctx);
        }
        // 兜底回收(spec §10):僵尸超过宽限无人认领,agentd 代收(wait 等价语义)
        let expired = {
            let mut t = ctx.table.lock().unwrap();
            t.reap_expired_zombies(std::time::Instant::now())
        };
        if !expired.is_empty() {
            for (_, cg) in &expired {
                if let Some(d) = cg {
                    cgroup::destroy(d);
                }
            }
            publish(&ctx);
        }
    }
}

/// 收尸(须持表锁):按 waitpid 原始 status 填充 exit、置 Zombie、清 pid。
fn mark_zombie(a: &mut Agent, status: i32) {
    let mut reason = a.pending_reason.take().unwrap_or(ExitReason::Normal);
    if matches!(reason, ExitReason::Normal) {
        if let Some(d) = &a.cgroup {
            if cgroup::oom_killed(d) {
                reason = ExitReason::OomKilled;
            }
        }
    }
    a.exit = Some(ExitStatus { code: decode_code(status), signal: decode_sig(status), reason });
    a.state = AgentState::Zombie;
    a.pid = None;
    a.zombied_at = Some(std::time::Instant::now());
    a.escalating = false;
}

fn decode_code(status: i32) -> Option<i32> {
    libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status))
}

fn decode_sig(status: i32) -> Option<i32> {
    libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status))
}

fn publish(ctx: &Arc<Ctx>) {
    let snap = ctx.table.lock().unwrap().snapshot();
    procexport::sync(&ctx.proc_dir, &snap);
    ctx.cv.notify_all();
}
