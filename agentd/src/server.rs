//! UDS 请求处理:每连接一线程;reaper 线程轮询收尸。

use crate::{cgroup, manifest, procexport, state, table::{Agent, Table}};
use abi::{read_msg, write_msg, Aid, AgentSpec, AgentState, ExitReason, ExitStatus, Request, Response};
use std::io::Result;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub struct Ctx {
    pub table: Mutex<Table>,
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
        // Task 8 实现:
        Request::Suspend { .. } | Request::Resume { .. } | Request::Kill { .. } | Request::Wait { .. } => {
            Response::Err { code: abi::EINVAL, message: "该调用 M1 尚未接通".into() }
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
    let quota = manifest::resolve_quota(&m, &spec.quota);
    // 2. 登记 aid
    let aid = ctx.table.lock().unwrap().alloc_aid();
    // 3. cgroup(严格模式:失败即拒绝 spawn,不留半成品)
    let cg = if ctx.cgroup_enabled {
        match cgroup::create(aid, &quota) {
            Ok(d) => Some(d),
            Err(e) => return Response::Err { code: abi::EINVAL, message: format!("cgroup 创建失败: {e}") },
        }
    } else {
        None
    };
    // 4. spawn 进程,注入身份
    let child = std::process::Command::new(&entry)
        .args(&spec.args)
        .env(abi::ENV_AID, aid.to_string())
        .env("RONGOS_SOCK", abi::sock_path())
        .spawn();
    let pid = match child {
        Ok(c) => c.id(),
        Err(e) => {
            if let Some(d) = &cg {
                cgroup::destroy(d);
            }
            return Response::Err { code: abi::EINVAL, message: format!("启动入口失败: {e}") };
        }
    };
    if let Some(d) = &cg {
        cgroup::attach(d, pid);
    }
    // 5. 入表 + 导出
    {
        let mut t = ctx.table.lock().unwrap();
        t.agents.insert(aid, Agent {
            aid,
            parent: spec.parent,
            name: m.name.clone(),
            state: AgentState::Running,
            quota,
            pid: Some(pid),
            cgroup: cg,
            wall_deadline: (quota.wall_ms > 0)
                .then(|| std::time::Instant::now() + Duration::from_millis(quota.wall_ms)),
            pending_reason: None,
            exit: None,
        });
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
        if !matches!(a.state, AgentState::New | AgentState::Running | AgentState::Suspended) {
            return;
        }
        if a.pending_reason.is_none() {
            a.pending_reason = Some(reason);
        }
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
            .map(|a| matches!(a.state, AgentState::New | AgentState::Running | AgentState::Suspended))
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
                continue;
            };
            if state::transition(a.state, state::Event::Terminate).is_err() {
                continue; // 已 Zombie
            }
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
            drop(t);
            publish(&ctx);
        }
    }
}

fn decode_code(status: i32) -> Option<i32> {
    unsafe { libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)) }
}

fn decode_sig(status: i32) -> Option<i32> {
    unsafe { libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status)) }
}

fn publish(ctx: &Arc<Ctx>) {
    let t = ctx.table.lock().unwrap();
    procexport::sync(&ctx.proc_dir, &t);
    drop(t);
    ctx.cv.notify_all();
}
