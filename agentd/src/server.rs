//! UDS 请求处理:每连接一线程;reaper 线程轮询收尸。

use crate::{cgroup, manifest, procexport, state, table::{Agent, ExitAction, Table}};
use abi::{read_msg, write_msg, Aid, AgentSpec, AgentState, ExitReason, ExitStatus, GatewayRequest, Request, Response};
use std::io::Result;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[path = "exit_queue.rs"]
mod exit_queue;

pub struct Ctx {
    exits: exit_queue::ExitQueue,
    pub table: Mutex<Table>,
    pub cv: Condvar,
    pub proc_dir: PathBuf,
    /// M6:运行时快照路径(崩溃重启 re-adopt 依据)
    pub runtime_path: PathBuf,
    pub cgroup_enabled: bool,
    /// 深挂起协作等待上限(spec §3.2:生产 5s;集成测试注入短超时),到期诚实降级 SIGSTOP
    pub suspend_timeout: Duration,
    /// M8:Prometheus 指标与可选审计日志
    pub metrics: Arc<crate::telemetry::AgentdMetrics>,
    pub audit: Option<crate::telemetry::AuditLogger>,
    /// M10:可选 per-agent stdout/stderr 日志目录(RONGOS_AGENT_LOG_DIR)
    pub agent_log_dir: Option<PathBuf>,
    template_dir: Option<PathBuf>,
    recovered_templates: Vec<PathBuf>,
}

struct Management {
    listener: UnixListener,
    _lock: Option<std::fs::File>,
    #[cfg(target_os = "linux")]
    scoped: Option<crate::scoped::online::Pending>,
}

fn bind_management(sock: &Path) -> Result<Management> {
    let config = std::env::var_os("RONGOS_SCOPED_CONFIG");
    // Keep the same socket proof across missing-config restarts. Never
    // unlink an unknown inode to switch back to configured management.
    #[cfg(target_os = "linux")]
    if config.is_some() || crate::scoped::recovery::enrolled() {
        return crate::scoped::online::bind_management(sock, config.as_deref().map(Path::new))
            .map(|(listener, lock, scoped)| Management { listener, _lock: Some(lock), scoped });
    }
    #[cfg(not(target_os = "linux"))]
    if let Some(path) = &config {
        if let Err(reason) = crate::scoped::config::preflight(Some(path)) {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "agentd: scoped: {reason}");
        }
    }
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if config.is_none() {
        let _ = std::fs::remove_file(sock);
    }
    let listener = UnixListener::bind(sock)?;
    // M10:允许非 root 托管 agent 连接 UDS(越权由 SO_PEERCRED 严格拦截)
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o666));
    Ok(Management {
        listener, _lock: None,
        #[cfg(target_os = "linux")]
        scoped: None,
    })
}

fn ordinary_counts(ctx: &Ctx) -> crate::telemetry::StateCounts {
    let t = ctx.table.lock().unwrap();
    crate::telemetry::StateCounts::from_states(t.agents.values().map(|a| &a.state))
}

// Before listeners and the reaper start, only accepted ordinary checkpoints
// are candidates. A conflicting runtime row cannot lend or retire their group.
fn restore_deep_groups(ctx: &Ctx, aids: impl Iterator<Item = Aid>, snap: &crate::runtime::RuntimeSnapshot) {
    if !ctx.cgroup_enabled {
        return;
    }
    let mut claimed = std::collections::HashSet::new();
    for row in &snap.entries {
        claimed.insert(row.aid);
        if let Some(aid) = row.cgroup.as_deref().and_then(|p| Path::new(p).file_name())
            .and_then(|name| name.to_str()?.parse::<Aid>().ok()) {
            claimed.insert(aid);
        }
    }
    let mut candidates = std::collections::HashSet::new();
    for aid in aids {
        if !candidates.insert(aid) {
            claimed.insert(aid);
        }
    }
    for aid in candidates {
        if let Some(group) = cgroup::DeepGroup::recover(aid, claimed.contains(&aid)) {
            ctx.table.lock().unwrap().restore_deep_group(aid, group);
        }
    }
}

pub fn run(sock: &Path, proc_dir: &Path, cgroup_enabled: bool, suspend_timeout: Duration) -> Result<()> {
    let management = bind_management(sock)?;
    let runtime_path = crate::runtime::runtime_path_for(proc_dir);
    // 启动扫描重建(spec §3.3):checkpoint 目录内有效 deep entry → SUSPENDED(DEEP)
    let scanned = match crate::checkpoint::scan_suspended(Path::new(crate::checkpoint::CHECKPOINT_ROOT)) {
        Ok(v) => v,
        // 目录不可读:跳过重建(诚实降级,不崩 agentd;§10 单点语义不变)
        Err(_) => Vec::new(),
    };
    let mut rt_snap = crate::runtime::load_runtime(&runtime_path);
    let mut table = Table::new();
    #[cfg(target_os = "linux")]
    let recovery = crate::scoped::recovery::restore(
        &mut table,
        management.scoped.as_ref().and_then(|p| p.source()),
        |task, pid| {
            scanned.iter().any(|(aid, _)| *aid == task.aid)
                || rt_snap.entries.iter().any(|e| e.aid == task.aid || Some(e.pid) == pid)
        },
    );
    #[cfg(target_os = "linux")]
    let sweep = recovery.sweep;
    #[cfg(target_os = "linux")]
    if recovery.reconciliation.pending > 0 {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "agentd: scoped: {} unresolved transaction(s)", recovery.reconciliation.pending);
    }
    #[cfg(not(target_os = "linux"))]
    let sweep = true;
    let adopted_deep = table.adopt_suspended(scanned);
    let metrics = Arc::new(crate::telemetry::AgentdMetrics::default());
    let agent_log_dir = std::env::var("RONGOS_AGENT_LOG_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut ctx = Ctx {
        table: Mutex::new(table),
        cv: Condvar::new(),
        proc_dir: proc_dir.to_path_buf(),
        runtime_path: runtime_path.clone(),
        exits: exit_queue::ExitQueue::new(&runtime_path),
        cgroup_enabled,
        suspend_timeout,
        metrics: metrics.clone(),
        audit: crate::telemetry::AuditLogger::from_env(),
        agent_log_dir,
        #[cfg(target_os = "linux")]
        template_dir: management.scoped.as_ref().map(|p| p.template_dir().to_owned()),
        #[cfg(not(target_os = "linux"))]
        template_dir: None,
        #[cfg(target_os = "linux")]
        recovered_templates: recovery.templates,
        #[cfg(not(target_os = "linux"))]
        recovered_templates: Vec::new(),
    };
    rt_snap.next_aid = ctx.exits.recover(rt_snap.next_aid, ctx.agent_log_dir.as_deref())?;
    // The table is still private. No table lock covers procfs I/O or cleanup.
    restore_deep_groups(&ctx, adopted_deep.iter().map(|r| r.0), &rt_snap);
    let (adopted_live, dead_cgroups) = ctx.table.get_mut().unwrap()
        .adopt_live(rt_snap, crate::runtime::pid_alive);
    let ctx = Arc::new(ctx);
    for cg in dead_cgroups {
        cgroup::destroy(&cg);
    }
    // F4: 清扫重启前处于 Zombie 宽限期而未落入 runtime.json 的孤儿空 cgroup 目录
    if sweep && ctx.cgroup_enabled {
        let keep_aids = ctx.table.lock().unwrap().cgroup_keep_aids();
        let swept = cgroup::sweep_orphans(&keep_aids);
        if swept > 0 {
            eprintln!("agentd: swept {swept} orphan cgroup dir(s) on startup");
        }
    }
    if let Ok(addr) = std::env::var("RONGOS_METRICS_ADDR") {
        if !addr.is_empty() {
            let ctx_m = ctx.clone();
            crate::telemetry::spawn_http_server(
                addr,
                move || ordinary_counts(&ctx_m),
                metrics,
            );
        }
    }
    // 只为已接管的普通记录开户，DEEP 仍不启动 wall 定时器。
    for (live, rows) in [(false, adopted_deep), (true, adopted_live)] {
        for (aid, parent, quota, labels) in rows {
            let identity = {
                let t = ctx.table.lock().unwrap();
                let Some(a) = t.get(aid) else { continue };
                registration_identity(&a.name, &a.bundle_path, &a.args, &a.quota, &a.labels, &a.ro_mounts)
            };
            ctx.exits.adopt(aid, parent, quota.tokens, labels, identity);
            if live && quota.wall_ms > 0 {
                arm_wall_timer(&ctx, aid, quota.wall_ms);
            }
        }
    }

    if !ctx.table.lock().unwrap().agents.is_empty() {
        publish(&ctx);
    }
    let ctx2 = ctx.clone();
    std::thread::spawn(move || reaper_loop(ctx2));
    // Expiry may sync terminal evidence. Keep it off the waitpid thread.
    let expiry = ctx.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(100));
        reap_expired(&expiry, std::time::Instant::now());
    });
    // 普通恢复、水位合并及清扫完成后，才允许受限端点发布。
    #[cfg(target_os = "linux")]
    if let Some(pending) = management.scoped {
        let view = ctx.table.lock().unwrap().scoped_view();
        crate::scoped::online::start(pending, recovery.authority, view);
    }
    for stream in management.listener.incoming() {
        let Ok(stream) = stream else { continue };
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut s = stream;
            let cred = crate::auth::peer_cred(&s);
            let Ok(req) = read_msg::<Request>(&mut s) else { return };
            let resp = handle(&ctx, cred, req);
            // M8:记录指标与审计(按响应类型轻量计数)
            match &resp {
                Response::Spawned(aid) => {
                    ctx.metrics.spawns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Some(a) = &ctx.audit {
                        a.record("spawn", *aid, cred.map(|c| c.pid), "ok");
                    }
                }
                Response::Err { code, message } if *code == abi::EPERM => {
                    ctx.metrics.auth_denied.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Some(a) = &ctx.audit {
                        a.record("auth_denied", 0, cred.map(|c| c.pid), message);
                    }
                }
                _ => {}
            }
            let _ = write_msg(&mut s, &resp);
        });
    }
    Ok(())
}

fn handle(ctx: &Arc<Ctx>, cred: Option<crate::auth::PeerCred>, req: Request) -> Response {
    // 在鉴权、父查找及文件访问之前分流。新增管理操作必须明确其目标。
    let target = match &req {
        Request::List => None,
        Request::Spawn(spec) => Some(spec.parent),
        Request::Info { aid } | Request::Logs { aid, .. } | Request::Wait { aid }
        | Request::Suspend { aid, .. } | Request::Resume { aid } | Request::Kill { aid, .. }
        | Request::Checkpoint { aid, .. } => Some(*aid),
    };
    if let Some(aid) = target.filter(|&aid| aid != 0 && ctx.table.lock().unwrap().is_scoped(aid)) {
        let message = match req {
            Request::Spawn(_) => format!("父 agent 不存在: {aid}"),
            Request::Logs { .. } => format!("无此 agent 日志: {aid}"),
            _ => format!("无此 agent: {aid}"),
        };
        return Response::Err { code: abi::ESRCH, message };
    }
    let daemon_uid = crate::auth::self_uid();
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
        Request::Logs { aid, tail_lines } => {
            if let Err(msg) = crate::auth::authorize_control(&ctx.table.lock().unwrap(), cred, aid, daemon_uid) {
                return Response::Err { code: abi::EPERM, message: msg };
            }
            let Some(dir) = &ctx.agent_log_dir else {
                return Response::Err {
                    code: abi::EINVAL,
                    message: "未启用 RONGOS_AGENT_LOG_DIR 日志采集".into(),
                };
            };
            let path = dir.join(format!("{aid}.log"));
            match ordinary_log_tail(ctx, aid, &path, tail_lines) {
                Ok(out) => Response::Logs(out),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Response::Err { code: abi::ESRCH, message: format!("无此 agent 日志: {aid}") }
                }
                Err(e) => Response::Err { code: abi::EINVAL, message: format!("读取日志失败: {e}") },
            }
        }
        Request::Suspend { aid, deep: false } => {
            if let Err(msg) = crate::auth::authorize_control(&ctx.table.lock().unwrap(), cred, aid, daemon_uid) {
                return Response::Err { code: abi::EPERM, message: msg };
            }
            with_agent(ctx, aid, |a| {
                let next = state::transition(a.state, state::Event::Freeze)?;
                if let Some(pid) = a.pid {
                    let _ = unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
                }
                a.state = next;
                Ok(Response::Ok)
            })
        }
        Request::Suspend { aid, deep: true } => {
            if let Err(msg) = crate::auth::authorize_control(&ctx.table.lock().unwrap(), cred, aid, daemon_uid) {
                return Response::Err { code: abi::EPERM, message: msg };
            }
            suspend_deep(ctx, aid)
        }
        Request::Resume { aid } => {
            if let Err(msg) = crate::auth::authorize_control(&ctx.table.lock().unwrap(), cred, aid, daemon_uid) {
                return Response::Err { code: abi::EPERM, message: msg };
            }
            // 档位判定(锁内);DEEP 走重建(锁外 IO),轻量走原路径
            let deep_entry = {
                let t = ctx.table.lock().unwrap();
                match t.get(aid) {
                    None => return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
                    Some(a) => match a.state {
                        AgentState::Suspended { deep: false } => None,
                        AgentState::Suspended { deep: true } => Some(crate::checkpoint::Entry {
                            name: a.name.clone(),
                            parent: a.parent,
                            quota: a.quota,
                            args: a.args.clone(),
                            bundle_path: a.bundle_path.clone(),
                            suspend_deep: true,
                            labels: a.labels.clone(),
                            ro_mounts: a.ro_mounts.clone(),
                        }),
                        other => {
                            return Response::Err { code: abi::EINVAL, message: format!("仅 Suspended 可 resume,当前 {other:?}") }
                        }
                    },
                }
            };
            let Some(e) = deep_entry else {
                return with_agent(ctx, aid, |a| {
                    let next = state::transition(a.state, state::Event::Unfreeze)?;
                    if let Some(pid) = a.pid {
                        let _ = unsafe { libc::kill(pid as i32, libc::SIGCONT) };
                    }
                    a.state = next;
                    Ok(Response::Ok)
                });
            };
            // DEEP 重建(spec §3.4):bundle → cgroup → fork_exec(+RONGOS_CHECKPOINT)→ 入表
            // Never reopen a managed account or trust a recycled AID.
            if !ctx.exits.can_resume(aid, e.labels.contains_key(abi::REQUIRE_METERED_REGISTRATION)) {
                return Response::Err { code: abi::EAGAIN, message: "无法核验原网关注册实例".into() };
            }
            let bundle = PathBuf::from(&e.bundle_path);
            let (m, entry) = match manifest::load_excluding(&bundle, ctx.template_dir.as_deref(), &ctx.recovered_templates) {
                Ok(x) => x,
                Err(msg) => {
                    // 失败回退:表条目原样保持 SUSPENDED(DEEP),checkpoint/entry 不删
                    return Response::Err { code: abi::EINVAL, message: format!("resume bundle 加载失败: {msg}") };
                }
            };
            let sandbox = manifest::resolve_sandbox(&m);
            let prepared_mounts = match crate::sandbox::prepare_ro_mounts(&e.ro_mounts, &sandbox) {
                Ok(v) => v,
                Err((code, msg)) => return Response::Err { code, message: msg },
            };
            let output = match ordinary_output(ctx, aid) {
                Ok(output) => output,
                Err(_) => return Response::Err { code: abi::EINVAL, message: "日志文件不可用".into() },
            };
            let mut cg = if ctx.cgroup_enabled {
                let owner = ctx.table.lock().unwrap().borrow_deep_group(aid);
                match owner.and_then(|owner| cgroup::prepare_with_owner(aid, &e.quota, false, owner)) {
                    Ok(d) => Some(d),
                    Err(err) => return Response::Err { code: abi::EINVAL, message: format!("resume cgroup 重建失败: {err}") },
                }
            } else {
                None
            };
            let cp_path = crate::checkpoint::path_for(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
            let env = [
                (abi::ENV_AID, aid.to_string()),
                ("RONGOS_SOCK", abi::sock_path()),
                (abi::ENV_CHECKPOINT, cp_path.to_string_lossy().into_owned()),
            ];
            let child = match crate::spawn::fork_exec_named(
                entry.exec_path(),
                entry.argv0(),
                &e.args,
                &env,
                &sandbox,
                output.as_ref().map(LogOutput::target),
                &prepared_mounts,
                crate::spawn::LaunchMode::Managed(&ctx.table, &mut cg),
            ) {
                Ok(p) => p,
                Err(err) => {
                    return Response::Err { code: abi::EINVAL, message: format!("resume 启动失败: {err}") };
                }
            };
            drop(output);
            let resp: std::result::Result<Response, (u16, String)> = {
                let mut t = ctx.table.lock().unwrap();
                // 父复检先于 get_mut(同一锁段;两段借用不重叠则借用检查可通过)
                let parent = if e.parent != 0 {
                    match t.get(e.parent) {
                        Some(p) if p.state != AgentState::Zombie => e.parent,
                        _ => 0,
                    }
                } else {
                    0
                };
                let pid = child.pid;
                let next = t.get(aid)
                    .ok_or_else(|| (abi::ESRCH, format!("无此 agent: {aid}")))
                    .and_then(|a| state::transition(a.state, state::Event::Unfreeze)
                        .map_err(|msg| (abi::EINVAL, format!("resume 与终止竞争: {msg}"))));
                match next {
                    Err(err) => {
                        // 重建与终止竞争，仍由本次回执决定是否杀进程、交接目录。
                        if t.fail_launch(child, &mut cg).is_none() {
                            let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                        }
                        Err(err)
                    }
                    Ok(next) => {
                        let early_exit = t.finish_launch(child);
                        let a = t.get_mut(aid).expect("同一锁段已检查条目");
                        a.parent = parent;
                        a.state = next;
                        a.pid = Some(pid);
                        a.cgroup = cg.as_mut().map(cgroup::Prepared::commit);
                        a.pending_reason = None;
                        a.zombied_at = None;
                        a.escalating = false;
                        a.exit = None;
                        a.adopted = false;
                        // resume 起算新预算，锁外重挂 wall 定时器。
                        a.wall_deadline = (e.quota.wall_ms > 0)
                            .then(|| std::time::Instant::now() + Duration::from_millis(e.quota.wall_ms));
                        if let Some(status) = early_exit {
                            if state::transition(a.state, state::Event::Terminate).is_ok() {
                                mark_zombie(a, status);
                                t.reparent_children(aid);
                            }
                        }
                        Ok(Response::Ok)
                    }
                }
            };
            drop(cg);
            // 锁外:离开 DEEP 即清 entry.toml(不变式:entry 存在 ⇔ 表中存在 SUSPENDED(DEEP));
            // 两个竞态防御分支的条目已非 DEEP,同样不得残留(M-5 防御性清理)
            crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
            match resp {
                Ok(r) => {
                    publish(ctx);
                    // fix-now I-2:跨重启 resume 须重挂 wall 定时器线程——原线程已随
                    // agentd 进程消失,不重挂则 quota_wall_ms>0 的 agent 永不
                    // WallClockExceeded(静默豁免)。裁定:resume 起算新预算——重启后
                    // 原 spawn 时刻已不存在,resume 是唯一可实现的新预算起算点。
                    // 同 boot 内原 spawn 线程仍在途且到期更早,先到者生效;后到的本
                    // 线程 terminate 返回 false 自然空转,不叠杀。
                    if e.quota.wall_ms > 0 {
                        arm_wall_timer(ctx, aid, e.quota.wall_ms);
                    }
                    r
                }
                Err((code, message)) => Response::Err { code, message },
            }
        }
        Request::Kill { aid, tree } => {
            if let Err(msg) = crate::auth::authorize_control(&ctx.table.lock().unwrap(), cred, aid, daemon_uid) {
                return Response::Err { code: abi::EPERM, message: msg };
            }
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
                    if terminate(ctx, v, reason) {
                        // DEEP 直杀:entry.toml 同步出清(不变式:entry 存在 ⇔ 表中存在 SUSPENDED(DEEP));
                        // reparent 已在 terminate 锁段内完成,此处锁外 IO + publish
                        crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), v);
                        ctx.exits.deep_killed(v);
                        publish(ctx);
                    }
                }
            } else {
                if terminate(ctx, aid, ExitReason::Other) {
                    crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
                    ctx.exits.deep_killed(aid);
                    publish(ctx);
                }
            }
            Response::Ok
        }
        Request::Checkpoint { aid, payload, suspend } => {
            // M7:SO_PEERCRED 校验——托管 agent 不得冒充他人 aid 上报 checkpoint
            if let Err(msg) = crate::auth::authorize_checkpoint(&ctx.table.lock().unwrap(), cred, aid, daemon_uid) {
                return Response::Err { code: abi::EPERM, message: msg };
            }
            // 校验 + 快照在锁内,文件 I/O 在锁外(publish 同款纪律;I-3 重排:
            // 落盘全部成功后才落定 DeepFreeze——写盘失败时状态仍 Running,
            // counter 可重试或由超时降级兜底,均诚实)
            let snapshot = {
                let t = ctx.table.lock().unwrap();
                match t.get(aid) {
                    None => return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
                    Some(a) if a.state != AgentState::Running => {
                        return Response::Err { code: abi::EINVAL, message: format!("仅 Running 可 checkpoint,当前 {:?}", a.state) }
                    }
                    Some(_) if payload.len() > abi::MAX_FRAME_BYTES => {
                        return Response::Err { code: abi::EINVAL, message: format!("checkpoint 超限: {} 字节", payload.len()) }
                    }
                    Some(a) => crate::checkpoint::Entry {
                        name: a.name.clone(),
                        parent: a.parent,
                        quota: a.quota,
                        args: a.args.clone(),
                        bundle_path: a.bundle_path.clone(),
                        suspend_deep: true,
                        labels: a.labels.clone(),
                        ro_mounts: a.ro_mounts.clone(),
                    },
                }
            };
            if let Err(msg) = crate::checkpoint::check_disk_quota(
                Path::new(crate::checkpoint::CHECKPOINT_ROOT),
                aid,
                payload.len(),
                snapshot.quota.disk_bytes,
            ) {
                return Response::Err { code: abi::EAGAIN, message: msg };
            }
            if let Err(e) = crate::checkpoint::store(aid, &payload) {
                return Response::Err { code: abi::EINVAL, message: format!("checkpoint 落盘失败: {e}") };
            }
            if !suspend {
                return Response::Ok;
            }
            if let Err(e) = crate::checkpoint::store_entry_under(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid, &snapshot) {
                return Response::Err { code: abi::EINVAL, message: format!("entry.toml 落盘失败: {e}") };
            }
            // 锁内落定 DeepFreeze + 清 pid(spec §3.1 步 4;suspend_done 轮询的就是
            // 这一状态 + pid 已清)。窗口内状态被改(kill→Zombie)或条目被回收:
            // remove_entry(不留 entry 给非 DEEP 条目)+ Err,诚实失败。
            let deep_exit = {
                let mut t = ctx.table.lock().unwrap();
                match t.get_mut(aid) {
                    None => {
                        drop(t);
                        crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
                        return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") };
                    }
                    Some(a) => match state::transition(a.state, state::Event::DeepFreeze) {
                        Ok(next) => {
                            a.state = next;
                            let adopted = a.adopted;
                            a.pid.take().and_then(|pid| {
                                // 与 reaper 串行，先标记本次退出再发信号。接管的非子进程
                                // 没有 waitpid 事件，不能为它留下等待回执。
                                let receipt = (!adopted).then(|| t.expect_deep_exit(pid));
                                let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                                receipt
                            })
                        }
                        Err(e) => {
                            drop(t);
                            crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
                            return Response::Err { code: abi::EINVAL, message: e };
                        }
                    },
                }
            };
            // 只等本次回执。即使 PID 已被复用，也不再按数字清理新进程的记录。
            if let Some(receipt) = deep_exit {
                let _ = receipt.recv();
            }
            publish(ctx);
            Response::Ok
        }
        Request::Wait { aid } => {
            let mut t = ctx.table.lock().unwrap();
            loop {
                match t.get_mut(aid) {
                    None => return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
                    Some(a) if a.state == AgentState::Zombie => {
                        // Taking the timestamp claims the zombie before leaving
                        // the lock. Expiry must not steal an in-progress Wait.
                        let Some(at) = a.zombied_at.take() else {
                            return Response::Err { code: abi::ESRCH, message: format!("已在回收: {aid}") };
                        };
                        let st = a.exit.unwrap();
                        drop(t);
                        return collect_zombie(ctx, aid, st, at);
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

fn registration_identity(
    name: &str, bundle: &str, args: &[String], quota: &abi::Quota,
    labels: &std::collections::BTreeMap<String, String>, mounts: &[abi::MountSpec],
) -> String {
    let bytes = serde_json::to_vec(&(name, bundle, args, quota, labels, mounts))
        .expect("ordinary registration fields are JSON values");
    abi::sha256::sha256_hex(&bytes)
}

fn do_spawn(ctx: &Arc<Ctx>, spec: AgentSpec) -> Response {
    // 0. A1:校验 labels 合法性
    if let Err(msg) = abi::validate_labels(&spec.labels) {
        return Response::Err { code: abi::EINVAL, message: msg };
    }
    // 1. 校验 bundle 与只读挂载(fail-fast,在分配 aid 与创建 cgroup 之前)
    let (m, entry) = match manifest::load_excluding(Path::new(&spec.bundle_path), ctx.template_dir.as_deref(), &ctx.recovered_templates) {
        Ok(x) => x,
        Err(e) => return Response::Err { code: abi::EINVAL, message: e },
    };
    let sandbox = manifest::resolve_sandbox(&m);
    let prepared_mounts = match crate::sandbox::prepare_ro_mounts(&spec.ro_mounts, &sandbox) {
        Ok(v) => v,
        Err((code, msg)) => return Response::Err { code, message: msg },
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
        let Some(aid) = t.alloc_aid() else {
            return Response::Err { code: abi::EAGAIN, message: "aid 已耗尽".into() };
        };
        (aid, parent_quota)
    };
    // The runtime snapshot omits failed launches and lives on tmpfs. Retire
    // the number durably before creating logs or any external account.
    if let Err(e) = ctx.exits.reserve(aid) {
        eprintln!("agentd: cannot persist aid={aid}: {e}");
        return Response::Err { code: abi::EAGAIN, message: "无法持久化 AID 水位".into() };
    }
    let quota = manifest::resolve_spawn_quota(parent_quota.as_ref(), &m, &spec.quota, spec.inherit);
    let output = match ordinary_output(ctx, aid) {
        Ok(output) => output,
        Err(_) => return Response::Err { code: abi::EINVAL, message: "日志文件不可用".into() },
    };
    // M3b:先开户后 spawn(账户先于进程存在,消首调用竞速);同步短连接,
    // A missing listener may only degrade an ordinary, registration-optional request.
    let identity = registration_identity(&m.name, &spec.bundle_path, &spec.args, &quota, &spec.labels, &spec.ro_mounts);
    if let Err(e) = ctx.exits.register(aid, spec.parent, quota.tokens, spec.labels.clone(), identity) {
        eprintln!("agentd: gateway registration refused aid={aid}: {e}");
        return Response::Err { code: abi::EAGAIN, message: "网关注册未获确认".into() };
    }
    // 3. cgroup(严格模式:失败即拒绝 spawn,不留半成品)
    let mut cg = if ctx.cgroup_enabled {
        match cgroup::prepare(aid, &quota, false) {
            Ok(d) => Some(d),
            Err(e) => {
                ctx.exits.launch_failed(aid);
                return Response::Err { code: abi::EINVAL, message: format!("cgroup 创建失败: {e}") };
            }
        }
    } else {
        None
    };
    // 4. fork+execveat 受控 spawn + M7/A1 沙箱隔离
    let env = [
        (abi::ENV_AID, aid.to_string()),
        ("RONGOS_SOCK", abi::sock_path()),
    ];
    let child = match crate::spawn::fork_exec_named(
        entry.exec_path(),
        entry.argv0(),
        &spec.args,
        &env,
        &sandbox,
        output.as_ref().map(LogOutput::target),
        &prepared_mounts,
        crate::spawn::LaunchMode::Managed(&ctx.table, &mut cg),
    ) {
        Ok(p) => p,
        Err(e) => {
            ctx.exits.launch_failed(aid);
            return Response::Err { code: abi::EINVAL, message: format!("启动入口失败: {e}") };
        }
    };
    drop(output);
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
        let pid = child.pid;
        let early_exit = t.finish_launch(child);
        t.agents.insert(aid, Agent {
            aid,
            parent,
            name: m.name.clone(),
            state: AgentState::Running,
            quota,
            pid: Some(pid),
            cgroup: cg.as_mut().map(cgroup::Prepared::commit),
            wall_deadline: (quota.wall_ms > 0)
                .then(|| std::time::Instant::now() + Duration::from_millis(quota.wall_ms)),
            pending_reason: None,
            zombied_at: None,
            escalating: false,
            exit: None,
            args: spec.args.clone(),
            bundle_path: spec.bundle_path.clone(),
            adopted: false,
            privileged: m.privileged,
            labels: spec.labels,
            ro_mounts: spec.ro_mounts,
        });
        if let Some(status) = early_exit {
            // 早退对账:按暂存 status 直接收尸(reaper 不会再见到该 pid)
            if let Some(a) = t.get_mut(aid) {
                if state::transition(a.state, state::Event::Terminate).is_ok() {
                    mark_zombie(a, status);
                    t.reparent_children(aid);
                }
            }
        }
    }
    drop(cg);
    publish(ctx);
    // 6. wall 定时器(Task 8 起生效,此处先挂好线程)
    if quota.wall_ms > 0 {
        arm_wall_timer(ctx, aid, quota.wall_ms);
    }
    Response::Spawned(aid)
}

/// Legacy notifications have no durable registration identity and cannot be replayed.
fn gw_notify(msg: GatewayRequest) {
    if !matches!(exit_queue::exchange(&msg, None), Ok(abi::GatewayResponse::Ok)) {
        eprintln!("agentd: gateway notification unconfirmed");
    }
}

/// 协作式深挂起(spec §3.1/§3.2):SIGUSR1 请求 → 等待该 agent 的 suspend checkpoint
/// (连接线程内同步轮询;suspend_timeout 到期降级)。Ok = 深挂起完成或已诚实降级。
fn suspend_deep(ctx: &Arc<Ctx>, aid: Aid) -> Response {
    let pid = {
        let t = ctx.table.lock().unwrap();
        match t.get(aid) {
            Some(a) => a.pid,
            None => return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
        }
        // 协作窗口内状态保持 Running:DeepFreeze 由 suspend checkpoint 到达时落定
        // (Checkpoint 臂),超时降级的 Freeze(仅 Running 合法)才走得通(spec §3.2)
    };
    let Some(pid) = pid else {
        return Response::Err { code: abi::EINVAL, message: "无 pid,不可深挂起".into() };
    };
    let _ = unsafe { libc::kill(pid as i32, libc::SIGUSR1) };
    let deadline = std::time::Instant::now() + ctx.suspend_timeout;
    while std::time::Instant::now() < deadline {
        if suspend_done(ctx, aid) {
            return Response::Ok;
        }
        // M-4 fail-fast:窗口内 agent 已终止(或条目消失)→ 立即 EINVAL,
        // 不空等满额超时(终局与降级路径的 transition 失败一致,只是更快)
        {
            let t = ctx.table.lock().unwrap();
            match t.get(aid) {
                Some(a) if a.state == AgentState::Zombie => {
                    return Response::Err {
                        code: abi::EINVAL,
                        message: format!("深挂起窗口内 agent 已终止: {aid}"),
                    };
                }
                None => {
                    return Response::Err {
                        code: abi::EINVAL,
                        message: format!("深挂起窗口内条目被回收: {aid}"),
                    };
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // 截止前最后一查(checkpoint 与超时赛跑的窄窗口)
    if suspend_done(ctx, aid) {
        return Response::Ok;
    }
    // 降级(spec §3.2):SIGSTOP 转轻量档。Running 才可 Freeze——协作窗口内 agent
    // 仍 Running;若恰好已被 kill→Zombie,transition 报错走 Err。
    with_agent(ctx, aid, |a| {
        let next = state::transition(a.state, state::Event::Freeze)?;
        let _ = unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
        a.state = next;
        Ok(Response::Ok)
    })
}

/// 该 agent 的深挂起是否已落定(状态深档 + pid 已清)
fn suspend_done(ctx: &Arc<Ctx>, aid: Aid) -> bool {
    let t = ctx.table.lock().unwrap();
    match t.get(aid) {
        Some(a) => matches!(a.state, AgentState::Suspended { deep: true }) && a.pid.is_none(),
        None => false,
    }
}

/// 统一终止入口:优雅(SIGTERM)→ 2s 后强制(SIGKILL)。Task 8 供 kill/wall 复用。
/// 返回是否发生 DEEP 直杀(调用方须锁外 remove_entry + publish)。
pub(crate) fn terminate(ctx: &Arc<Ctx>, aid: Aid, reason: ExitReason) -> bool {
    let mut deep_killed = false;
    let pid = {
        let mut t = ctx.table.lock().unwrap();
        let Some(a) = t.get_mut(aid) else { return deep_killed };
        if a.pid.is_none() {
            if matches!(a.state, AgentState::Suspended { deep: true }) {
                // DEEP kill(spec §3.4):无进程可杀,直接 Zombie(exit 无 code/signal,
                // reason 用登记值,无登记用本次参数)。reparent 须持锁(此处持表锁):
                // 孤儿挂靠 init;调用方据返回值在锁外清 entry.toml + publish。
                let reason = a.pending_reason.take().unwrap_or(reason);
                a.exit = Some(ExitStatus { code: None, signal: None, reason });
                // This explicit DEEP transition, not later Wait or adopted
                // PID disappearance, owns the bound terminal notification.
                a.adopted = false;
                a.state = AgentState::Zombie;
                a.zombied_at = Some(std::time::Instant::now());
                a.escalating = false;
                t.reparent_children(aid);
                deep_killed = true;
            }
            return deep_killed;
        }
        if !matches!(a.state, AgentState::New | AgentState::Running | AgentState::Suspended { .. }) {
            return deep_killed;
        }
        if a.pending_reason.is_none() {
            a.pending_reason = Some(reason);
        }
        if a.escalating {
            return deep_killed; // 升级线程已在途:重复 kill/wall 不叠线程,由在途线程兜底
        }
        a.escalating = true;
        a.pid
    };
    let Some(pid) = pid else { return deep_killed };
    let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let ctx2 = ctx.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        // M-2:Suspended{deep:true} 不属活体——已收尸/无进程,不可也不必 SIGKILL
        let alive = ctx2
            .table
            .lock()
            .unwrap()
            .get(aid)
            .map(|a| matches!(a.state, AgentState::New | AgentState::Running | AgentState::Suspended { deep: false }))
            .unwrap_or(false);
        if alive {
            let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
    });
    deep_killed
}

/// wall 定时器统一挂装(do_spawn 与 DEEP resume 两处共用;12 行逐字重复的收敛)。
/// 挂装点纪律:表锁外、publish 之后;wall 打在 DEEP 条目上同为直杀,entry 同步出清。
fn arm_wall_timer(ctx: &Arc<Ctx>, aid: Aid, wall_ms: u64) {
    let ctx2 = ctx.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(wall_ms));
        if terminate(&ctx2, aid, ExitReason::WallClockExceeded) {
            // 出清三元组顺序与 kill 路径一致(终审 T7-18,语义等价纯一致性)
            crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
            ctx2.exits.deep_killed(aid);
            publish(&ctx2);
        }
    });
}

/// 仅接收 waitpid 实际回收的事件。发布或回滚都由调用方在锁外执行。
fn route_exit(t: &mut Table, pid: u32, status: i32) -> ExitAction {
    if t.record_scoped_exit(pid, status) {
        return ExitAction::Consumed;
    }
    if let Some(action) = t.reap_ordinary_child(pid, status) {
        return action;
    }
    let Some(a) = t.agents.values_mut().find(|a| a.pid == Some(pid)) else {
        // 未登记子进程的退出不得留给下一次复用该 PID 的启动。
        return ExitAction::Consumed;
    };
    // DEEP 防御：只清 pid，保持挂起，不转 Zombie 或重新挂靠子任务。
    if matches!(a.state, AgentState::Suspended { deep: true }) {
        a.pid = None;
        return ExitAction::Publish;
    }
    if state::transition(a.state, state::Event::Terminate).is_err() {
        return ExitAction::Consumed;
    }
    let victim = a.aid;
    mark_zombie(a, status);
    t.reparent_children(victim);
    ExitAction::Publish
}

/// 非阻塞回收和归属判定不可分割。返回时已释放表锁，调用方才能执行清理。
fn reap_one(ctx: &Ctx) -> Option<ExitAction> {
    reap_from(&ctx.table)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn reap_probe_for_test(table: &Mutex<Table>) -> bool {
    reap_from(table).is_some()
}

fn reap_from(table: &Mutex<Table>) -> Option<ExitAction> {
    let mut t = table.lock().unwrap();
    let mut status = 0;
    let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
    (pid > 0).then(|| route_exit(&mut t, pid as u32, status))
}

fn reaper_loop(ctx: Arc<Ctx>) {
    loop {
        std::thread::sleep(Duration::from_millis(20));
        while let Some(action) = reap_one(&ctx) {
            match action {
                ExitAction::Consumed => (),
                ExitAction::Publish => publish(&ctx),
                ExitAction::Cleanup(group) => drop(group),
            }
        }
        // M6:检测崩溃接管的进程(非本进程子进程,waitpid 收不到)是否已退出
        let mut adopted_died = false;
        {
            let mut t = ctx.table.lock().unwrap();
            let dead_aids: Vec<Aid> = t
                .agents
                .values()
                .filter(|a| a.adopted && matches!(a.state, AgentState::Running | AgentState::Suspended { deep: false }))
                .filter(|a| a.pid.map(|p| !crate::runtime::pid_alive(p)).unwrap_or(true))
                .map(|a| a.aid)
                .collect();
            for aid in dead_aids {
                if let Some(a) = t.get_mut(aid) {
                    if state::transition(a.state, state::Event::Terminate).is_ok() {
                        let mut reason = a.pending_reason.take().unwrap_or(ExitReason::Normal);
                        if matches!(reason, ExitReason::Normal) {
                            if let Some(d) = &a.cgroup {
                                if cgroup::oom_killed(d) {
                                    reason = ExitReason::OomKilled;
                                }
                            }
                        }
                        a.exit = Some(ExitStatus { code: None, signal: None, reason });
                        a.state = AgentState::Zombie;
                        a.pid = None;
                        a.zombied_at = Some(std::time::Instant::now());
                        a.escalating = false;
                        t.reparent_children(aid);
                        adopted_died = true;
                    }
                }
            }
        }
        if adopted_died {
            publish(&ctx);
        }
    }
}

// The collector already owns the timestamp. Restore the original grace
// deadline on persistence failure so a later Wait or expiry can retry.
fn collect_zombie(ctx: &Arc<Ctx>, aid: Aid, st: ExitStatus, at: std::time::Instant) -> Response {
    if st.code.is_some() || st.signal.is_some() {
        if let Err(e) = ctx.exits.exited(aid) {
            if let Some(a) = ctx.table.lock().unwrap().get_mut(aid) { a.zombied_at = Some(at); }
            eprintln!("agentd: cannot persist exit aid={aid}: {e}");
            return Response::Err { code: abi::EIO, message: "退出记录写入失败".into() };
        }
    }
    let (cg, owner, adopted) = {
        let mut t = ctx.table.lock().unwrap();
        let Some(a) = t.agents.remove(&aid) else {
            return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") };
        };
        (a.cgroup, t.take_deep_group(aid), a.adopted)
    };
    // An adopted PID disappearance has no waitpid status and cannot close an account.
    if adopted { ctx.exits.forget(aid); }
    cgroup::retire(cg, owner);
    publish(ctx);
    Response::Status(st)
}

fn reap_expired(ctx: &Arc<Ctx>, now: std::time::Instant) {
    let expired: Vec<_> = ctx.table.lock().unwrap().agents.values_mut()
        .filter(|a| a.state == AgentState::Zombie)
        .filter(|a| a.zombied_at.is_some_and(|at| crate::table::zombie_expired(at, now)))
        .filter_map(|a| Some((a.aid, a.exit?, a.zombied_at.take()?)))
        .collect();
    for (aid, status, at) in expired {
        collect_zombie(ctx, aid, status, at);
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
    // M3b(spec §3.3):自愿退出码 3 = QuotaExceeded(ABI EXIT_QUOTA 约定;
    // 仅在无登记原因(Normal)且正常退出时映射——pending/oom 判定权不因它改变)
    if matches!(reason, ExitReason::Normal)
        && decode_sig(status).is_none()
        && decode_code(status) == Some(abi::EXIT_QUOTA)
    {
        reason = ExitReason::QuotaExceeded;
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
    let (snap, rt_snap) = {
        let t = ctx.table.lock().unwrap();
        (t.snapshot(), t.runtime_snapshot())
    };
    procexport::sync_registered(&ctx.proc_dir, &snap, |aid| ctx.exits.registered(aid));
    let _ = crate::runtime::save_runtime(&ctx.runtime_path, &rt_snap);
    ctx.cv.notify_all();
}

/// M10 加固:单次 `Request::Logs` 尾部读取上限(1 MiB,远低于 abi::MAX_FRAME_BYTES=16 MiB)
const MAX_LOG_READ_BYTES: usize = 1024 * 1024;

// 父进程只在准备至 fork 期间持有文件。任何失败返回都会撤销在途身份。
struct LogOutput<'a> {
    file: std::fs::File,
    pending: &'a Mutex<Table>,
}

impl LogOutput<'_> {
    fn target(&self) -> crate::spawn::LogTarget<'_> {
        crate::spawn::LogTarget::Pinned(&self.file)
    }
}

impl Drop for LogOutput<'_> {
    fn drop(&mut self) {
        // fork 成功时登记已转给子进程，父进程只撤回尚未交接的 fd。
        self.pending.lock().unwrap().cancel_output(self.file.as_raw_fd());
    }
}

fn ordinary_output(ctx: &Ctx, aid: Aid) -> Result<Option<LogOutput<'_>>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Some(dir) = &ctx.agent_log_dir else { return Ok(None) };
    // 首次受限登记可能发生在准备与 fork 之间，不能根据当前预留数跳过固定。
    if std::fs::create_dir_all(dir).is_err() {
        return Ok(None);
    }
    let path = dir.join(format!("{aid}.log"));
    let file = match std::fs::File::options().create(true).append(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path) {
        Ok(file) => file,
        Err(e) => {
            // 这里只可据元数据拒绝已知冲突，不得重新打开或传递这个路径。
            if let Ok(meta) = path.metadata() {
                if !ctx.table.lock().unwrap().ordinary_log(aid, (meta.dev(), meta.ino())) {
                    return Err(e);
                }
            }
            return Ok(None);
        }
    };
    let Ok(meta) = file.metadata() else { return Ok(None) };
    if !meta.is_file() {
        return Ok(None);
    }
    if !ctx.table.lock().unwrap().prepare_output(aid, file.as_raw_fd(), (meta.dev(), meta.ino())) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(Some(LogOutput { file, pending: &ctx.table }))
}

fn ordinary_log_tail(ctx: &Ctx, aid: Aid, path: &Path, lines: usize) -> Result<String> {
    use std::io::ErrorKind::NotFound;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                NotFound.into()
            } else {
                e
            }
        })?;
    let meta = file.metadata()?;
    let allowed = || {
        ctx.table
            .lock()
            .unwrap()
            .ordinary_log(aid, (meta.dev(), meta.ino()))
    };
    if !meta.is_file() || !allowed() {
        return Err(NotFound.into());
    }
    // 只读同一描述符，读期间若发生预留或登记，丢弃结果。
    let text = read_log_tail(&file, lines, MAX_LOG_READ_BYTES)?;
    if !allowed() {
        return Err(NotFound.into());
    }
    Ok(text)
}

/// 仅读取日志文件尾部至多 `max_bytes` 字节再截取末 `tail_lines` 行(0 默认 100 行),
/// 防止超大日志把 agentd 撑爆或超出 UDS 帧上限;非 UTF-8 字节做 lossy 转换。
fn read_log_tail(mut f: &std::fs::File, tail_lines: usize, max_bytes: usize) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};

    let len = f.metadata()?.len();
    let max_u64 = max_bytes as u64;
    let truncated = len > max_u64;
    if truncated {
        f.seek(SeekFrom::End(-(max_bytes as i64)))?;
    }
    let mut buf = Vec::with_capacity((len.min(max_u64)) as usize);
    f.take(max_u64).read_to_end(&mut buf)?;
    let raw = String::from_utf8_lossy(&buf);
    // 截断读取落到行中时丢弃首条残行,保证输出整行边界清晰
    let text = if truncated {
        match raw.find('\n') {
            Some(pos) => &raw[pos + 1..],
            None => raw.as_ref(),
        }
    } else {
        raw.as_ref()
    };
    let ends_with_nl = text.ends_with('\n');
    let limit = if tail_lines == 0 { 100 } else { tail_lines };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(limit);
    let mut out = lines[start..].join("\n");
    if !out.is_empty() && ends_with_nl {
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod legacy_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausted_aid_rejects_ordinary_spawn() {
        let dir = std::env::temp_dir().join(format!("rongos-exhausted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.toml"), "name = 'test'\nentry = 'file'\n").unwrap();
        std::fs::write(dir.join("file"), b"").unwrap();
        let mut table = Table::new();
        table.adopt_live(crate::runtime::RuntimeSnapshot {
            next_aid: Aid::MAX, entries: vec![],
        }, |_| false);
        let ctx = Arc::new(Ctx {
            table: Mutex::new(table), cv: Condvar::new(),
            proc_dir: dir.join("proc"), runtime_path: dir.join("runtime.json"),
            exits: exit_queue::ExitQueue::new(&dir.join("runtime.json")),
            cgroup_enabled: false, suspend_timeout: Duration::ZERO, metrics: Arc::default(),
            audit: None, agent_log_dir: None, template_dir: None, recovered_templates: Vec::new(),
        });
        let response = do_spawn(&ctx, AgentSpec {
            bundle_path: dir.to_string_lossy().into_owned(), parent: 0, quota: abi::Quota::default(),
            inherit: false, priority: 0, args: vec![], labels: Default::default(), ro_mounts: vec![],
        });
        std::fs::remove_dir_all(dir).unwrap();
        assert!(matches!(response, Response::Err { code: abi::EAGAIN, .. }));
        assert!(ctx.table.lock().unwrap().snapshot().is_empty());
    }

    #[test]
    fn read_log_tail_bounds_large_files_and_handles_non_utf8() {
        let dir = std::env::temp_dir().join(format!("rongos-logtail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("1.log");

        // 写 50 行日志,总长约 650B;用 max_bytes=120 验证尾部有界读取与整行对齐
        let mut content = String::new();
        for i in 1..=50 {
            content.push_str(&format!("line-{i:02}-payload\n"));
        }
        std::fs::write(&p, &content).unwrap();

        let tail2 = read_log_tail(&std::fs::File::open(&p).unwrap(), 2, 120).unwrap();
        assert_eq!(tail2, "line-49-payload\nline-50-payload\n");

        let tail_all_window = read_log_tail(&std::fs::File::open(&p).unwrap(), 100, 120).unwrap();
        assert!(tail_all_window.len() <= 120);
        assert!(tail_all_window.ends_with("line-50-payload\n"));
        assert!(tail_all_window.lines().all(|l| l.starts_with("line-")), "不应出现截断半行: {tail_all_window:?}");

        // 非 UTF-8 字节不得报错
        let bin = dir.join("2.log");
        std::fs::write(&bin, b"ok\n\xff\xfe-bad\nlast\n").unwrap();
        let out = read_log_tail(&std::fs::File::open(&bin).unwrap(), 2, 1024).unwrap();
        assert!(out.ends_with("last\n"));
        assert_eq!(out.lines().count(), 2);

        // 实时流式未换行尾部不得伪造 '\n'(防 agsh 增量跟随丢字)
        let partial = dir.join("3.log");
        std::fs::write(&partial, b"Hel").unwrap();
        assert_eq!(read_log_tail(&std::fs::File::open(&partial).unwrap(), 100, 1024).unwrap(), "Hel");
        std::fs::write(&partial, b"Hello\n").unwrap();
        assert_eq!(read_log_tail(&std::fs::File::open(&partial).unwrap(), 100, 1024).unwrap(), "Hello\n");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
