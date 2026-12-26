//! agent 表与运行时记录。线程共享:Arc<Mutex<Table>> + Condvar。

use crate::cgroup::{DeepGroup, Prepared};
use crate::scoped::{owned::{OwnedTask, ScopedTasks, ScopedView}, wire::TaskRef};
use abi::{Aid, AgentInfo, AgentState, ExitReason, ExitStatus, MountSpec, Quota};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// 僵尸兜底回收宽限(spec §10:长期无人回收由 agentd 兜底)。lifecycle.sh 等场景
/// 在宽限内 wait,行为与 M1 一致;超时无人认领才代收。
pub const ZOMBIE_GRACE: Duration = Duration::from_secs(10);

pub fn zombie_expired(at: Instant, now: Instant) -> bool {
    now.duration_since(at) >= ZOMBIE_GRACE
}

pub struct Agent {
    pub aid: Aid,
    pub parent: Aid,
    pub name: String,
    pub state: AgentState,
    pub quota: Quota,
    pub pid: Option<u32>,
    pub cgroup: Option<PathBuf>,
    pub wall_deadline: Option<Instant>,
    /// 定时器/kill 预登记的退出原因;reaper 收尸时取走
    pub pending_reason: Option<ExitReason>,
    /// 进入 Zombie 的时刻;兜底回收器据此判定宽限是否已过
    pub zombied_at: Option<Instant>,
    /// 已有 SIGTERM 升级线程在途(终审 triage:兜底线程无上界 → 每 agent 至多一个)
    pub escalating: bool,
    pub exit: Option<ExitStatus>,
    /// spawn 时的参数与 bundle 路径(DEEP entry 快照源;不进 AgentInfo)
    pub args: Vec<String>,
    pub bundle_path: String,
    /// M6:是否由崩溃重启接管(非当前 agentd 直接子进程,需经 pid_alive 轮询探测退出)
    pub adopted: bool,
    /// M7:是否为受信任服务 agent(如 health,允许经公开 ABI 处置异常同级 agent)
    pub privileged: bool,
    /// A1:应用层元数据标签与受控只读挂载声明
    pub labels: BTreeMap<String, String>,
    pub ro_mounts: Vec<MountSpec>,
}

type Registration = (Aid, Aid, Quota, BTreeMap<String, String>);

// 准备期间由父进程持有的 fd 标识，成功后转为子进程 PID。只保存活跃写者。
#[derive(PartialEq, Eq, Hash)]
enum LogWriter {
    Preparing(std::os::fd::RawFd),
    Child(u32),
}

/// 回执随本次 fork 返回。即使 PID 已被复用，等待入表的线程仍只读自己的状态。
pub(crate) struct Launch {
    pub(crate) pid: u32,
    exit: Arc<OnceLock<i32>>,
}

impl Launch {
    pub(crate) fn new(pid: u32) -> Self {
        Self { pid, exit: Arc::default() }
    }
}

enum Starting {
    Pending(Arc<OnceLock<i32>>),
    Failed(Option<Prepared>), // 失败启动的回滚责任随 PID 保留到唯一 reaper 收尸
}

pub(crate) enum ExitAction {
    Consumed,
    Publish,
    Cleanup(Prepared),
}

pub struct Table {
    pub agents: HashMap<Aid, Agent>,
    next_aid: Aid,
    scoped: ScopedTasks,
    recovery_quarantined: bool,
    isolated_deep: std::collections::HashSet<Aid>,
    log_writers: HashMap<LogWriter, (u64, u64)>,
    // 每次 DEEP 都有独立回执。子进程尚未被 reaper 收走，PID 不会被复用。
    deep_reaps: HashMap<u32, Sender<()>>,
    starting: HashMap<u32, Starting>,
    deep_groups: HashMap<Aid, Arc<DeepGroup>>,
}

impl Table {
    pub fn new() -> Self {
        Self { agents: HashMap::new(), next_aid: 1, scoped: ScopedTasks::default(),
            recovery_quarantined: false, isolated_deep: Default::default(),
            log_writers: HashMap::new(), deep_reaps: HashMap::new(), starting: HashMap::new(),
            deep_groups: HashMap::new() }
    }

    /// MAX 是耗尽水位。分配后即使创建失败也不回退。
    pub fn alloc_aid(&mut self) -> Option<Aid> {
        if self.recovery_quarantined {
            return None;
        }
        let aid = self.next_aid;
        self.next_aid = aid.checked_add(1)?;
        Some(aid)
    }

    pub(crate) fn is_scoped(&self, aid: Aid) -> bool {
        self.scoped.contains(aid)
    }

    pub(crate) fn record_scoped_exit(&mut self, pid: u32, status: i32) -> bool {
        self.scoped.record_exit(pid, status)
    }

    pub(crate) fn prepare_output(&mut self, aid: Aid, fd: std::os::fd::RawFd, id: (u64, u64)) -> bool {
        if !self.ordinary_log(aid, id) {
            return false;
        }
        self.log_writers.insert(LogWriter::Preparing(fd), id);
        true
    }

    pub(crate) fn cancel_output(&mut self, fd: std::os::fd::RawFd) {
        self.log_writers.remove(&LogWriter::Preparing(fd));
    }

    /// 与 fork、waitpid(WNOHANG) 共用表锁。PID 能重用时，前一份回执已写好。
    pub(crate) fn begin_launch(&mut self, launch: &Launch, fd: Option<std::os::fd::RawFd>) {
        self.starting.insert(launch.pid, Starting::Pending(launch.exit.clone()));
        if let Some(id) = fd.and_then(|fd| self.log_writers.remove(&LogWriter::Preparing(fd))) {
            self.log_writers.insert(LogWriter::Child(launch.pid), id);
        }
    }

    /// 已收尸的旧回执可能晚于同号新进程。只移除本次登记。
    pub(crate) fn finish_launch(&mut self, launch: Launch) -> Option<i32> {
        if matches!(self.starting.get(&launch.pid), Some(Starting::Pending(exit))
            if Arc::ptr_eq(exit, &launch.exit)) {
            self.starting.remove(&launch.pid);
        }
        launch.exit.get().copied()
    }

    /// 收尸先到，回滚留给调用方在锁外完成；否则交给 reaper。
    pub(crate) fn fail_launch(&mut self, launch: Launch, group: &mut Option<Prepared>) -> Option<i32> {
        if launch.exit.get().is_some() {
            return self.finish_launch(launch);
        }
        if let Some(start) = self.starting.get_mut(&launch.pid) {
            if matches!(start, Starting::Pending(exit) if Arc::ptr_eq(exit, &launch.exit)) {
                *start = Starting::Failed(group.take());
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn has_launches(&self) -> bool {
        !self.starting.is_empty()
    }

    /// bundle 检查期间可能已经终止。这里只登记在途借用，目录 I/O 留在锁外。
    pub(crate) fn borrow_deep_group(&mut self, aid: Aid) -> std::io::Result<Option<Arc<DeepGroup>>> {
        let a = self.get(aid)
            .filter(|a| matches!(a.state, AgentState::Suspended { deep: true }))
            .ok_or(std::io::ErrorKind::NotFound)?;
        let Some(path) = a.cgroup.clone() else { return Ok(self.deep_groups.get(&aid).cloned()) };
        let owner = self.deep_groups.entry(aid).or_insert_with(|| Arc::new(DeepGroup::new(path)));
        Ok(Some(owner.clone()))
    }

    pub(crate) fn restore_deep_group(&mut self, aid: Aid, group: DeepGroup) {
        self.deep_groups.insert(aid, Arc::new(group));
    }

    /// 和 Zombie 出表在同一锁段。最后一个引用必须在锁外释放。
    pub(crate) fn take_deep_group(&mut self, aid: Aid) -> Option<Arc<DeepGroup>> {
        self.deep_groups.remove(&aid)
    }

    pub(crate) fn expect_deep_exit(&mut self, pid: u32) -> Receiver<()> {
        let (done, receipt) = mpsc::channel();
        self.deep_reaps.insert(pid, done);
        receipt
    }

    /// 与 reaper 的非阻塞 waitpid 共用表锁。DEEP 旧进程不参与普通早退对账。
    pub(crate) fn reap_ordinary_child(&mut self, pid: u32, status: i32) -> Option<ExitAction> {
        self.log_writers.remove(&LogWriter::Child(pid));
        if let Some(start) = self.starting.get_mut(&pid) {
            match start {
                Starting::Pending(exit) => { let _ = exit.set(status); }
                Starting::Failed(group) => {
                    let cleanup = group.take();
                    self.starting.remove(&pid);
                    return Some(cleanup.map_or(ExitAction::Consumed, ExitAction::Cleanup));
                }
            }
            return Some(ExitAction::Consumed);
        }
        if let Some(done) = self.deep_reaps.remove(&pid) {
            let _ = done.send(());
            return Some(ExitAction::Consumed);
        }
        None
    }

    pub(crate) fn ordinary_log(&self, aid: Aid, id: (u64, u64)) -> bool {
        !self.recovery_quarantined && !self.is_scoped(aid) && !self.scoped.owns_log(id)
    }

    pub(crate) fn cgroup_keep_aids(&self) -> std::collections::HashSet<Aid> {
        self.agents.keys().copied().chain(self.scoped.aids())
            .chain(self.isolated_deep.iter().copied()).collect()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "仅 Linux 事件循环读取"))]
    pub(crate) fn scoped_view(&self) -> ScopedView {
        self.scoped.view()
    }

    pub fn get(&self, aid: Aid) -> Option<&Agent> {
        self.agents.get(&aid)
    }

    pub fn get_mut(&mut self, aid: Aid) -> Option<&mut Agent> {
        self.agents.get_mut(&aid)
    }

    pub fn info(&self, a: &Agent) -> AgentInfo {
        AgentInfo {
            aid: a.aid,
            parent: a.parent,
            name: a.name.clone(),
            state: a.state,
            quota: a.quota,
            pid: a.pid,
            exit: a.exit,
            labels: a.labels.clone(),
        }
    }

    pub fn snapshot(&self) -> Vec<AgentInfo> {
        let mut v: Vec<_> = self.agents.values().map(|a| self.info(a)).collect();
        v.sort_by_key(|i| i.aid);
        v
    }

    /// 父 agent 终止后,直接子 agent 挂靠 init(spec §6 孤儿语义)。须持表锁调用。
    /// 孙辈不动:其父(即本例子 agent)若也已死,会由它自己的死亡事件接力挂靠。
    pub fn reparent_children(&mut self, parent: Aid) -> usize {
        let mut n = 0;
        for a in self.agents.values_mut() {
            if a.aid != parent && a.parent == parent {
                a.parent = 0;
                n += 1;
            }
        }
        n
    }

    /// root 及其全部活体后代(New/Running/Suspended),含 root,按 aid 升序。
    /// Zombie 后代视为已死:不可达其子(spec §6 级联沿活链传播)。
    /// 不变式:parent 只能指向已存在的更小 aid(aid 单调分配),故无环;root 不在表时调用方已先 ESRCH。
    pub fn subtree_live(&self, root: Aid) -> Vec<Aid> {
        if self.is_scoped(root) {
            return Vec::new();
        }
        let mut out = vec![root];
        let mut i = 0;
        while i < out.len() {
            let cur = out[i];
            i += 1;
            let mut kids: Vec<Aid> = self
                .agents
                .values()
                .filter(|a| a.parent == cur && a.aid != cur && a.state != AgentState::Zombie)
                .map(|a| a.aid)
                .collect();
            kids.sort_unstable();
            out.extend(kids);
        }
        out.sort_unstable();
        out
    }

    /// 兜底回收:移除超过宽限的 Zombie 记录(语义等同 wait:出表即 ESRCH)。
    /// 返回 (aid, cgroup 目录) 由调用方在锁外销毁 cgroup(publish 同款纪律)。
    pub fn reap_expired_zombies(&mut self, now: Instant) -> Vec<(Aid, Option<PathBuf>)> {
        self.take_expired_zombies(now).into_iter().map(|a| (a.aid, a.cgroup)).collect()
    }

    pub(crate) fn take_expired_zombies(&mut self, now: Instant) -> Vec<Agent> {
        let expired: Vec<Aid> = self
            .agents
            .values()
            .filter(|a| a.state == AgentState::Zombie)
            .filter(|a| a.zombied_at.map(|t| zombie_expired(t, now)).unwrap_or(false))
            .map(|a| a.aid)
            .collect();
        expired
            .iter()
            .map(|aid| self.agents.remove(aid).expect("刚收集的 aid 必在表中"))
            .collect()
    }

    /// 启动扫描重建(spec §3.3):entry → SUSPENDED(DEEP) 条目,无 pid 无 cgroup;
    /// 父不在表(未活过重启)→ 挂靠 init;next_aid 越过最大已见 aid(alloc 避让)。
    /// 返回通过冲突检查的普通开户候选，供锁外通知 Gateway。
    pub fn adopt_suspended(&mut self, entries: Vec<(Aid, crate::checkpoint::Entry)>) -> Vec<Registration> {
        if self.recovery_quarantined {
            return Vec::new();
        }
        let mut adopted = Vec::new();
        for (aid, mut e) in entries {
            if aid == 0 || self.is_scoped(aid) {
                continue;
            }
            self.next_aid = self.next_aid.max(aid.saturating_add(1));
            if self.scoped.protected(e.parent) {
                // The checkpoint remains authoritative even though its parent
                // prevents adoption. Preserve both the aid and the ordinary leaf.
                self.isolated_deep.insert(aid);
                continue;
            }
            if self.is_scoped(e.parent) {
                e.parent = 0;
            }
            adopted.push((aid, e.parent, e.quota, e.labels.clone()));
            self.agents.insert(aid, Agent {
                aid,
                parent: e.parent,
                name: e.name,
                state: AgentState::Suspended { deep: true },
                quota: e.quota,
                pid: None,
                cgroup: None,
                wall_deadline: None,
                pending_reason: None,
                zombied_at: None,
                escalating: false,
                exit: None,
                args: e.args,
                bundle_path: e.bundle_path,
                adopted: false,
                privileged: false,
                labels: e.labels,
                ro_mounts: e.ro_mounts,
            });
        }
        let aids: std::collections::HashSet<Aid> = self.agents.keys().copied().collect();
        for a in self.agents.values_mut() {
            if a.parent != 0 && !aids.contains(&a.parent) {
                a.parent = 0;
            }
        }
        adopted
    }

    /// 导出当前活体进程运行时快照(M6:供 agentd 崩溃重启后 re-adopt)
    pub fn runtime_snapshot(&self) -> crate::runtime::RuntimeSnapshot {
        let mut entries: Vec<crate::runtime::RuntimeEntry> = self
            .agents
            .values()
            .filter(|a| matches!(a.state, AgentState::Running | AgentState::Suspended { deep: false }))
            .filter_map(|a| {
                let pid = a.pid?;
                Some(crate::runtime::RuntimeEntry {
                    aid: a.aid,
                    parent: a.parent,
                    name: a.name.clone(),
                    state: a.state,
                    quota: a.quota,
                    pid,
                    cgroup: a.cgroup.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    args: a.args.clone(),
                    bundle_path: a.bundle_path.clone(),
                    privileged: a.privileged,
                    labels: a.labels.clone(),
                    ro_mounts: a.ro_mounts.clone(),
                })
            })
            .collect();
        entries.sort_by_key(|e| e.aid);
        crate::runtime::RuntimeSnapshot {
            next_aid: self.next_aid,
            entries,
        }
    }

    /// 崩溃重启接管(M6):遍历 runtime 快照,存活进程接管为 adopted=true;
    /// 已在表中的(如 DEEP)跳过;已死进程的 cgroup 返回供锁外清理。
    /// 返回 (接管列表(aid, parent, quota), 待清理的死进程 cgroup 列表)。
    pub fn adopt_live(
        &mut self,
        snap: crate::runtime::RuntimeSnapshot,
        is_alive: impl Fn(u32) -> bool,
    ) -> (Vec<Registration>, Vec<PathBuf>) {
        if self.recovery_quarantined {
            return (Vec::new(), Vec::new());
        }
        self.next_aid = self.next_aid.max(snap.next_aid);
        let mut adopted = Vec::new();
        let mut dead_cgroups = Vec::new();
        for mut e in snap.entries {
            self.next_aid = self.next_aid.max(e.aid.saturating_add(1));
            if e.aid == 0 || self.is_scoped(e.aid) || self.isolated_deep.contains(&e.aid)
                || self.scoped.owns_pid(e.pid) || self.agents.contains_key(&e.aid) {
                continue;
            }
            // 无 cgroup 的普通任务仍可恢复。按字节比较，拒绝 Path 会折叠的别名。
            if !(2..=i32::MAX as u32).contains(&e.pid)
                || self.deep_groups.contains_key(&e.aid)
                || e.cgroup.as_deref().is_some_and(|path| {
                    path != format!("{}/agents/{}", crate::cgroup::CGROUP_BASE, e.aid)
                })
            {
                continue;
            }
            if self.scoped.protected(e.parent) {
                continue;
            }
            if self.is_scoped(e.parent) {
                e.parent = 0;
            }
            if is_alive(e.pid) {
                let wall_deadline = (e.quota.wall_ms > 0)
                    .then(|| Instant::now() + Duration::from_millis(e.quota.wall_ms));
                let labels_for_gw = e.labels.clone();
                self.agents.insert(
                    e.aid,
                    Agent {
                        aid: e.aid,
                        parent: e.parent,
                        name: e.name,
                        state: e.state,
                        quota: e.quota,
                        pid: Some(e.pid),
                        cgroup: e.cgroup.map(PathBuf::from),
                        wall_deadline,
                        pending_reason: None,
                        zombied_at: None,
                        escalating: false,
                        exit: None,
                        args: e.args,
                        bundle_path: e.bundle_path,
                        adopted: true,
                        privileged: e.privileged,
                        labels: e.labels,
                        ro_mounts: e.ro_mounts,
                    },
                );
                adopted.push((e.aid, e.parent, e.quota, labels_for_gw));
            } else if let Some(cg) = e.cgroup {
                dead_cgroups.push(PathBuf::from(cg));
            }
        }
        let aids: std::collections::HashSet<Aid> = self.agents.keys().copied().collect();
        for a in self.agents.values_mut() {
            if a.parent != 0 && !aids.contains(&a.parent) {
                a.parent = 0;
            }
        }
        (adopted, dead_cgroups)
    }
}

// 仅供系统侧创建事务接入，不对旧 RPC 或在线受限请求开放。
#[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code, reason = "仅 Linux 支持离线创建"))]
impl Table {
    /// 先于普通快照恢复。只保留身份，不凭持久记录发布查询行或登记子进程。
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn protect_scoped(
        &mut self,
        task: &TaskRef,
        log: (u64, u64),
        pid: Option<u32>,
    ) -> Result<(), u16> {
        if self.recovery_quarantined
            || task.aid == 0
            || self.agents.contains_key(&task.aid)
            || self.deep_groups.contains_key(&task.aid)
            || self.log_writers.values().any(|id| *id == log)
            || pid.is_some_and(|p| self.ordinary_pid_conflict(p))
        {
            return Err(abi::EINVAL);
        }
        self.scoped.protect(task, log, pid)?;
        self.next_aid = self.next_aid.max(task.aid.checked_add(1).unwrap_or(Aid::MAX));
        Ok(())
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn publish_restored(&mut self, row: OwnedTask) -> Result<(), u16> {
        if self.recovery_quarantined {
            return Err(abi::EAGAIN);
        }
        self.scoped.publish_restored(row)
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn quarantine_recovery(&mut self) {
        self.recovery_quarantined = true;
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn reserve_probe(&mut self, instance: &str, log: (u64, u64)) -> Result<TaskRef, u16> {
        if self.log_writers.values().any(|v| *v == log) || self.scoped.owns_log(log) {
            return Err(abi::EINVAL);
        }
        self.reserve_with_log(instance, Some(log))
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn publish_probe(&mut self, row: OwnedTask, pid: u32) -> Result<(), u16> {
        self.scoped.publish_probe(row, pid)
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn finish_probe(&mut self, task: &TaskRef, pid: u32) -> Result<(), u16> {
        self.scoped.finish_probe(task, pid)
    }

    /// Only after a fresh fork fails to bind, before releasing the reaper lock.
    #[cfg(target_os = "linux")]
    pub(crate) fn reject_scoped_child(&mut self, pid: u32) -> Receiver<()> {
        self.scoped.reject_child(pid)
    }

    #[cfg_attr(not(test), allow(dead_code, reason = "非探针任务的独立登记接口"))]
    pub(crate) fn reserve_scoped(&mut self, instance: &str) -> Result<TaskRef, u16> {
        self.reserve_with_log(instance, None)
    }

    fn reserve_with_log(&mut self, instance: &str, log: Option<(u64, u64)>) -> Result<TaskRef, u16> {
        if !self.scoped.available(instance) {
            return Err(abi::EINVAL);
        }
        let aid = self.alloc_aid().ok_or(abi::EAGAIN)?;
        let task = TaskRef { aid, instance_id: instance.into() };
        self.scoped.reserve(&task, log);
        Ok(task)
    }

    fn ordinary_pid_conflict(&self, pid: u32) -> bool {
        !(2..=i32::MAX as u32).contains(&pid)
            || self.starting.contains_key(&pid)
            || self.deep_reaps.contains_key(&pid)
            || self.agents.values().any(|a| a.pid == Some(pid))
    }

    /// A4 必须持表锁跨越 fork → 绑定，子进程仍在屏障内。禁止从 pending 认领。
    pub(crate) fn bind_scoped_child(&mut self, task: &TaskRef, pid: u32) -> Result<(), u16> {
        if self.ordinary_pid_conflict(pid) {
            return Err(abi::EINVAL);
        }
        self.scoped.bind_child(task, pid)
    }

    pub(crate) fn take_scoped_exit(&mut self, task: &TaskRef, pid: u32) -> Result<Option<i32>, u16> {
        self.scoped.take_exit(task, pid)
    }

    #[cfg_attr(not(test), allow(dead_code, reason = "非探针任务的独立登记接口"))]
    pub(crate) fn register_scoped(&mut self, row: OwnedTask) -> Result<(), u16> {
        let conflict = row.log_id().is_some_and(|id| self.log_writers.values().any(|v| *v == id));
        self.scoped.register(row, conflict)
    }

    pub(crate) fn retire_scoped(&mut self, task: &TaskRef) -> Result<(), u16> {
        self.scoped.retire(task)
    }
}

#[cfg(test)]
mod allocator_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use abi::AgentState;
    use std::time::Duration;

    fn agent(aid: Aid, parent: Aid, state: AgentState) -> Agent {
        Agent {
            aid,
            parent,
            name: format!("a{aid}"),
            state,
            quota: Quota::default(),
            pid: None,
            cgroup: None,
            wall_deadline: None,
            pending_reason: None,
            zombied_at: None,
            escalating: false,
            exit: None,
            args: vec![],
            bundle_path: String::new(),
            adopted: false,
            privileged: false,
            labels: BTreeMap::new(),
            ro_mounts: vec![],
        }
    }
    #[test]
    fn reparent_children_moves_live_and_zombie_kids_to_init() {
        let mut t = Table::new();
        for (aid, parent, st) in [(1, 0, AgentState::Running), (2, 1, AgentState::Running), (3, 1, AgentState::Zombie), (4, 2, AgentState::Running)] {
            t.agents.insert(aid, agent(aid, parent, st));
        }
        assert_eq!(t.reparent_children(1), 2, "2 与 3 挂靠,4 是孙辈不直接动");
        assert_eq!(t.agents[&2].parent, 0);
        assert_eq!(t.agents[&3].parent, 0);
        assert_eq!(t.agents[&4].parent, 2, "孙辈保持指向直接父,由其自己的死亡事件接力");
        assert_eq!(t.agents[&1].parent, 0);
    }

    #[test]
    fn subtree_live_walks_parent_chain_and_skips_zombies() {
        let mut t = Table::new();
        // 结构:1(root,Running) → 2(Running) → 4(Zombie,跳过,其后代 5 不入列)
        //                       ↘ 3(Suspended)
        for (aid, parent, st) in [
            (1, 0, AgentState::Running),
            (2, 1, AgentState::Running),
            (3, 1, AgentState::Suspended { deep: false }),
            (4, 2, AgentState::Zombie),
            (5, 4, AgentState::Running),
            (6, 0, AgentState::Running), // 局外人
        ] {
            t.agents.insert(aid, agent(aid, parent, st));
        }
        assert_eq!(t.subtree_live(1), vec![1, 2, 3], "5 经 Zombie 父不可达,6 局外");
        assert_eq!(t.subtree_live(5), vec![5], "孤儿子自身仍是活体,可被单独终止");
    }

    #[test]
    fn reap_expired_zombies_only_takes_stale_ones() {
        let mut t = Table::new();
        let now = Instant::now();
        let mut fresh = agent(1, 0, AgentState::Zombie);
        fresh.zombied_at = Some(now);
        let mut stale = agent(2, 0, AgentState::Zombie);
        stale.zombied_at = Some(now - ZOMBIE_GRACE - Duration::from_secs(1));
        stale.cgroup = Some(PathBuf::from("/tmp/cg2"));
        let mut live = agent(3, 0, AgentState::Running);
        live.zombied_at = Some(now - ZOMBIE_GRACE - Duration::from_secs(1));
        t.agents.insert(1, fresh);
        t.agents.insert(2, stale);
        t.agents.insert(3, live);
        let reaped = t.reap_expired_zombies(now);
        assert_eq!(reaped, vec![(2, Some(PathBuf::from("/tmp/cg2")))]);
        assert!(!t.agents.contains_key(&2));
        assert!(t.agents.contains_key(&1), "fresh 僵尸保留");
        assert!(t.agents.contains_key(&3), "活体不动");
        assert!(zombie_expired(now - ZOMBIE_GRACE, now));
        assert!(!zombie_expired(now - ZOMBIE_GRACE + Duration::from_millis(1), now));
    }

    #[test]
    fn adopt_suspended_rebuilds_avoids_aid_and_reparents_orphans() {
        let mut t = Table::new();
        // e1→aid 7 挂靠 3(3 被一并采纳,保持挂靠);e2→aid 3 挂靠 9(不在表,挂靠 init)
        let e1 = crate::checkpoint::Entry {
            name: "c1".into(), parent: 3, quota: Quota { cpu_ms: 100, mem_bytes: 1, wall_ms: 0, tokens: 0, pids_max: 0, disk_bytes: 0 },
            args: vec!["x".into()], bundle_path: "/agents/c".into(), suspend_deep: true,
            labels: BTreeMap::new(), ro_mounts: vec![],
        };
        let e2 = crate::checkpoint::Entry { name: "c2".into(), parent: 9, ..e1.clone() };
        t.adopt_suspended(vec![(7, e1), (3, e2)]);
        assert_eq!(t.agents[&3].state, AgentState::Suspended { deep: true });
        assert_eq!(t.agents[&3].pid, None, "重建条目无进程");
        assert_eq!(t.agents[&3].quota.cpu_ms, 100, "quota 从 entry 恢复");
        assert_eq!(t.agents[&3].parent, 0, "父 9 不在表 → 挂靠 init");
        assert_eq!(t.agents[&7].parent, 3, "父 3 在表 → 保持挂靠");
        assert_eq!(t.next_aid, 8, "alloc_aid 避让:越过最大已见 aid");
        assert_eq!(t.alloc_aid(), Some(8));
    }

    #[test]
    fn adopt_live_recovers_alive_and_cleans_dead() {
        let mut t = Table::new();
        let snap = crate::runtime::RuntimeSnapshot {
            next_aid: 10,
            entries: vec![
                crate::runtime::RuntimeEntry {
                    aid: 2,
                    parent: 0,
                    name: "alive".into(),
                    state: AgentState::Running,
                    quota: Quota::default(),
                    pid: 100,
                    cgroup: Some("/sys/fs/cgroup/agents/2".into()),
                    args: vec![],
                    bundle_path: "/agents/counter".into(),
                    privileged: false,
                    labels: BTreeMap::new(),
                    ro_mounts: vec![],
                },
                crate::runtime::RuntimeEntry {
                    aid: 3,
                    parent: 99, // 死父 → 重挂 init
                    name: "dead".into(),
                    state: AgentState::Running,
                    quota: Quota::default(),
                    pid: 200,
                    cgroup: Some("/sys/fs/cgroup/agents/3".into()),
                    args: vec![],
                    bundle_path: "/agents/counter".into(),
                    privileged: false,
                    labels: BTreeMap::new(),
                    ro_mounts: vec![],
                },
            ],
        };
        let (adopted, dead_cgs) = t.adopt_live(snap, |pid| pid == 100);
        assert_eq!(adopted.len(), 1);
        assert_eq!(adopted[0].0, 2);
        assert_eq!(dead_cgs, vec![PathBuf::from("/sys/fs/cgroup/agents/3")]);
        assert!(t.agents[&2].adopted);
        assert_eq!(t.agents[&2].pid, Some(100));
        assert!(!t.agents.contains_key(&3));
        assert_eq!(t.next_aid, 10);
    }
}
