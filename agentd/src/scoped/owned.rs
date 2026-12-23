//! 系统侧持有的独立任务表。只接收已经核实的实例和固定日志句柄。
use super::{
    identity::{self, Grant},
    wire::{self, Limits, TaskRef, TaskState},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    os::unix::fs::MetadataExt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock, RwLockReadGuard,
    },
};

/// v1 最长列表头（含前缀及空数组）124 字节，每项含逗号至多 127 字节
/// （10 位 aid、64 字节无转义实例 ID、running）。124 + 512 * 127 < 65536。
pub const MAX_TASKS_PER_PRINCIPAL: usize = 512;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Owner {
    pub principal: String,
    pub uid: u32,
    pub epoch: u64,
    pub instance_id: String,
}

pub struct OwnedTask {
    #[cfg(target_os = "linux")]
    pub(super) evidence: Option<Arc<super::recovery::Evidence>>,
    pub(super) owner: Owner,
    pub(super) scope: String,
    pub(super) task: TaskRef,
    exited: Arc<AtomicBool>,
    pub(super) template_id: String,
    pub(super) limits: Limits,
    pub(super) log: Option<File>,
    log_id: Option<(u64, u64)>,
    #[cfg(any(test, target_os = "linux"))]
    log_readable: bool,
}

// 仅复用快照已校验、时间未回拨、UID 和到期检查。此处没有真实对端或撤销水位，
// 不能代替在线事务对进程身份和当前授权的核验。
pub(super) fn current_snapshot(grant: &Grant, uid: u32, now: u64) -> bool {
    identity::authorize(grant, &grant.service_instance, uid, now, 0)
}

impl OwnedTask {
    pub(super) fn state(&self) -> TaskState {
        if self.exited.load(Ordering::Acquire) {
            TaskState::Exited
        } else {
            TaskState::Running
        }
    }

    /// The exit observation is shared with the deadline watcher: the moment
    /// the pinned descriptor reports POLLIN, every reader of this row sees
    /// the terminal state without taking the table lock. Only valid before
    /// the row is published, while no reader can hold the built-in flag.
    #[cfg(target_os = "linux")]
    pub(super) fn adopt_exit_flag(&mut self, flag: std::sync::Arc<std::sync::atomic::AtomicBool>) {
        self.exited = flag;
    }

    pub(crate) fn log_id(&self) -> Option<(u64, u64)> {
        self.log_id
    }

    /// 由系统提供已生效的模板、额度和实例独占的普通文件，不授予创建权限。
    pub fn new(
        grant: &Grant,
        task: TaskRef,
        state: TaskState,
        template_id: String,
        limits: Limits,
        log: Option<File>,
        now_ms: u64,
    ) -> Result<Self, &'static str> {
        if !current_snapshot(grant, grant.uid, now_ms)
            || task.aid == 0
            || !wire::valid_id(&task.instance_id)
            || !wire::valid_id(&template_id)
            || !limits.valid()
        {
            return Err("invalid owned task");
        }
        let log_id = if let Some(file) = &log {
            let meta = file.metadata().map_err(|_| "missing log metadata")?;
            if !meta.is_file() {
                return Err("invalid task log");
            }
            Some((meta.dev(), meta.ino()))
        } else {
            None
        };
        Ok(Self {
            #[cfg(target_os = "linux")]
            evidence: None,
            owner: Owner {
                principal: grant.principal.clone(),
                uid: grant.uid,
                epoch: grant.epoch,
                instance_id: task.instance_id.clone(),
            },
            scope: grant.scope.clone(),
            task,
            exited: Arc::new(AtomicBool::new(state == TaskState::Exited)),
            template_id,
            limits,
            // 在表锁外检查同一 fd 的读权限，不读取正文，也不改变普通登记语义。
            #[cfg(any(test, target_os = "linux"))]
            log_readable: log.as_ref().is_some_and(|file| {
                use std::os::fd::AsRawFd;
                let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
                #[cfg(target_os = "linux")]
                if flags & libc::O_PATH != 0 {
                    return false;
                }
                flags >= 0 && matches!(flags & libc::O_ACCMODE, libc::O_RDONLY | libc::O_RDWR)
            }),
            log,
            log_id,
        })
    }
}

#[derive(Default)]
pub struct OwnedTable(BTreeMap<abi::Aid, OwnedTask>);

impl OwnedTable {
    pub fn insert(&mut self, row: OwnedTask) -> Result<(), &'static str> {
        if self.0.contains_key(&row.task.aid) || row.owner.instance_id != row.task.instance_id {
            return Err("invalid or duplicate task reference");
        }
        let mut count = 0;
        for other in self.0.values() {
            if other.task.instance_id == row.task.instance_id
                || (row.log_id.is_some() && row.log_id == other.log_id)
            {
                return Err("duplicate task instance or log");
            }
            if other.owner.principal == row.owner.principal {
                count += 1;
            }
        }
        if count >= MAX_TASKS_PER_PRINCIPAL {
            return Err("task list full");
        }
        self.0.insert(row.task.aid, row);
        Ok(())
    }

    pub(super) fn lookup(&self, aid: abi::Aid, instance: &str) -> Option<&OwnedTask> {
        self.0
            .get(&aid)
            .filter(|row| same_task(&row.task, aid, instance))
    }

    pub(super) fn rows(&self) -> impl Iterator<Item = &OwnedTask> {
        self.0.values()
    }
}

/// 事件循环只取得读端，借用覆盖投影、授权和交付，不再回锁普通表。
#[derive(Clone, Default)]
pub(crate) struct ScopedView(Arc<RwLock<OwnedTable>>);

#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "仅 Linux 事件循环读取")
)]
impl ScopedView {
    fn try_write(&self) -> Result<std::sync::RwLockWriteGuard<'_, OwnedTable>, u16> {
        use std::sync::TryLockError;
        self.0.try_write().map_err(|err| match err {
            TryLockError::WouldBlock => abi::EAGAIN,
            TryLockError::Poisoned(_) => abi::EIO,
        })
    }

    pub(crate) fn read(&self) -> Result<RwLockReadGuard<'_, OwnedTable>, u16> {
        self.0.read().map_err(|_| abi::EIO)
    }
}

struct Reservation {
    instance: String,
    probe_log: Option<(u64, u64)>,
    state: ReservationState,
}

enum ReservationState {
    // 恢复保留不能转为本次启动的新任务，也不参与子进程回收。
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        allow(dead_code, reason = "仅 Linux 执行启动恢复")
    )]
    Protected,
    Pending,
    Registering {
        owner: Owner,
        scope: String,
        log_id: Option<(u64, u64)>,
    },
    Closed,
    // waitpid 单向更新可见状态。正常发布的探针还需 finish 确认后才能交接 PID。
    ProbePublished {
        exited: Arc<AtomicBool>,
        finished: bool,
    },
    ProbeRetired,
}

enum ChildState {
    Bound,
    Exited(i32),
    Taken,
}

/// 由 Table 串行维护。实例及日志身份在本次 daemon 生命周期内不回收。
#[derive(Default)]
pub(crate) struct ScopedTasks {
    reserved: HashMap<abi::Aid, Reservation>,
    logs: HashSet<(u64, u64)>,
    view: ScopedView,
    protected_pids: HashSet<u32>,
    children: HashMap<u32, (TaskRef, ChildState)>,
    rejected: HashMap<u32, std::sync::mpsc::Sender<()>>,
}

impl ScopedTasks {
    pub(crate) fn view(&self) -> ScopedView {
        self.view.clone()
    }

    pub(crate) fn contains(&self, aid: abi::Aid) -> bool {
        self.reserved.contains_key(&aid)
    }

    pub(crate) fn owns_log(&self, id: (u64, u64)) -> bool {
        self.logs.contains(&id)
    }

    pub(crate) fn aids(&self) -> impl Iterator<Item = abi::Aid> + '_ {
        self.reserved.keys().copied()
    }

    pub(crate) fn available(&self, instance: &str) -> bool {
        wire::valid_id(instance) && !self.reserved.values().any(|r| r.instance == instance)
    }

    pub(crate) fn reserve(&mut self, task: &TaskRef, probe_log: Option<(u64, u64)>) {
        self.reserve_as(task, probe_log, ReservationState::Pending);
    }

    fn reserve_as(
        &mut self,
        task: &TaskRef,
        probe_log: Option<(u64, u64)>,
        state: ReservationState,
    ) {
        if let Some(id) = probe_log {
            self.logs.insert(id);
        }
        self.reserved.insert(
            task.aid,
            Reservation {
                instance: task.instance_id.clone(),
                probe_log,
                state,
            },
        );
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn protect(
        &mut self,
        task: &TaskRef,
        log: (u64, u64),
        pid: Option<u32>,
    ) -> Result<(), u16> {
        if log.1 == 0
            || self.contains(task.aid)
            || !self.available(&task.instance_id)
            || self.owns_log(log)
            || pid.is_some_and(|p| self.owns_pid(p))
        {
            return Err(abi::EINVAL);
        }
        self.protected_pids.extend(pid);
        self.reserve_as(task, Some(log), ReservationState::Protected);
        Ok(())
    }

    pub(crate) fn protected(&self, aid: abi::Aid) -> bool {
        self.reserved
            .get(&aid)
            .is_some_and(|r| matches!(r.state, ReservationState::Protected))
    }

    // 仅在系统保留后、登记前绑定一次。回收查询行不能遗失尚待收取的退出。
    pub(crate) fn bind_child(&mut self, task: &TaskRef, pid: u32) -> Result<(), u16> {
        let reservation = self.reserved.get(&task.aid).ok_or(abi::EINVAL)?;
        if reservation.instance != task.instance_id
            || !matches!(reservation.state, ReservationState::Pending)
            || self.protected_pids.contains(&pid)
            || self.rejected.contains_key(&pid)
            || self.children.get(&pid).is_some_and(|(old, state)| {
                !matches!(
                    (state, self.reserved.get(&old.aid).map(|r| &r.state)),
                    (
                        ChildState::Taken,
                        Some(
                            ReservationState::ProbeRetired
                                | ReservationState::ProbePublished { finished: true, .. }
                        )
                    )
                )
            })
            || self
                .children
                .values()
                .any(|(bound, _)| bound.aid == task.aid)
        {
            return Err(abi::EINVAL);
        }
        self.children.insert(pid, (task.clone(), ChildState::Bound));
        Ok(())
    }

    pub(crate) fn owns_pid(&self, pid: u32) -> bool {
        self.protected_pids.contains(&pid)
            || self.children.contains_key(&pid)
            || self.rejected.contains_key(&pid)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn reject_child(&mut self, pid: u32) -> std::sync::mpsc::Receiver<()> {
        // A fresh fork under the waitpid lock cannot reuse an unreaped PID.
        let (done, receipt) = std::sync::mpsc::channel();
        self.rejected.insert(pid, done);
        receipt
    }

    // waitpid 对每个子进程只成功一次。终态保留给原实例，后续真正回收的
    // 同号 PID 可属于普通新进程，绝不能覆盖旧记录或吞掉普通早退。
    pub(crate) fn record_exit(&mut self, pid: u32, status: i32) -> bool {
        if let Some(done) = self.rejected.remove(&pid) {
            let _ = done.send(());
            return true;
        }
        let Some((task, state)) = self.children.get_mut(&pid) else {
            return false;
        };
        if !matches!(state, ChildState::Bound) {
            return false;
        }
        *state = ChildState::Exited(status);
        if let Some(ReservationState::ProbePublished { exited, .. }) =
            self.reserved.get(&task.aid).map(|r| &r.state)
        {
            exited.store(true, Ordering::Release);
        }
        true
    }

    pub(crate) fn take_exit(&mut self, task: &TaskRef, pid: u32) -> Result<Option<i32>, u16> {
        let (bound, state) = self.children.get_mut(&pid).ok_or(abi::EINVAL)?;
        if bound != task {
            return Err(abi::EINVAL);
        }
        match *state {
            ChildState::Exited(status) => {
                *state = ChildState::Taken;
                Ok(Some(status))
            }
            _ => Ok(None),
        }
    }

    /// 父端已在表锁外核验进程和日志，这里只比对构造时从固定 fd 取得的身份。
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn publish_restored(&mut self, row: OwnedTask) -> Result<(), u16> {
        let r = self.reserved.get(&row.task.aid).ok_or(abi::EINVAL)?;
        if !matches!(r.state, ReservationState::Protected)
            || r.instance != row.task.instance_id
            || !row.log_readable
            || r.probe_log != row.log_id
        {
            return Err(abi::EINVAL);
        }
        self.view.try_write()?.insert(row).map_err(|_| abi::EINVAL)
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn publish_probe(&mut self, row: OwnedTask, pid: u32) -> Result<(), u16> {
        let (bound, state) = self.children.get(&pid).ok_or(abi::EINVAL)?;
        if *bound != row.task || row.state() != TaskState::Running || !row.log_readable {
            return Err(abi::EINVAL);
        }
        if !matches!(state, ChildState::Bound) {
            row.exited.store(true, Ordering::Release);
        }
        let log = row.log_id.ok_or(abi::EINVAL)?;
        self.insert_reserved(row, false, Some(log))
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn finish_probe(&mut self, task: &TaskRef, pid: u32) -> Result<(), u16> {
        let (bound, state) = self.children.get(&pid).ok_or(abi::EINVAL)?;
        if bound != task || matches!(state, ChildState::Bound) {
            return Err(abi::EINVAL);
        }
        let r = self.reserved.get_mut(&task.aid).ok_or(abi::EINVAL)?;
        let ReservationState::ProbePublished { finished, .. } = &mut r.state else {
            return Err(abi::EINVAL);
        };
        *finished = true;
        Ok(())
    }

    pub(crate) fn register(&mut self, row: OwnedTask, ordinary_writer: bool) -> Result<(), u16> {
        if self.children.values().any(|(task, state)| {
            *task == row.task
                && matches!(state, ChildState::Bound) != (row.state() == TaskState::Running)
        }) {
            return Err(abi::EINVAL);
        }
        self.insert_reserved(row, ordinary_writer, None)
    }

    fn insert_reserved(
        &mut self,
        row: OwnedTask,
        ordinary_writer: bool,
        probe_log: Option<(u64, u64)>,
    ) -> Result<(), u16> {
        let r = self
            .reserved
            .get_mut(&row.task.aid)
            .filter(|r| r.instance == row.task.instance_id && r.probe_log == probe_log)
            .ok_or(abi::EINVAL)?;
        // 首次匹配即固定归属、作用域和日志身份。即使没有日志，重试也不能换绑。
        match &r.state {
            ReservationState::Pending => {
                if ordinary_writer
                    || (probe_log.is_none() && row.log_id.is_some_and(|id| !self.logs.insert(id)))
                {
                    r.state = ReservationState::Closed;
                    return Err(abi::EINVAL);
                }
                r.state = ReservationState::Registering {
                    owner: row.owner.clone(),
                    scope: row.scope.clone(),
                    log_id: row.log_id,
                };
            }
            ReservationState::Registering {
                owner,
                scope,
                log_id,
            } if *owner == row.owner && *scope == row.scope && *log_id == row.log_id => (),
            _ => return Err(abi::EINVAL),
        }
        // 普通表持锁期间绝不等待读者完成日志或授权 I/O。
        let mut table = self.view.try_write()?;
        let published = probe_log.map(|_| ReservationState::ProbePublished {
            exited: Arc::clone(&row.exited),
            finished: row.state() == TaskState::Exited,
        });
        r.state = ReservationState::Closed;
        table.insert(row).map_err(|_| abi::EINVAL)?;
        if let Some(state) = published {
            r.state = state;
        }
        Ok(())
    }

    pub(crate) fn retire(&mut self, task: &TaskRef) -> Result<(), u16> {
        let r = self
            .reserved
            .get_mut(&task.aid)
            .filter(|r| r.instance == task.instance_id)
            .ok_or(abi::EINVAL)?;
        if r.probe_log.is_some() {
            match r.state {
                ReservationState::Protected | ReservationState::ProbeRetired => {
                    return Err(abi::EINVAL)
                }
                ReservationState::ProbePublished { .. } => {
                    self.view
                        .try_write()?
                        .0
                        .remove(&task.aid)
                        .ok_or(abi::EINVAL)?;
                }
                // 未发布时无查询行，确认失败无需等待其他任务的读者。
                _ => (),
            }
            r.state = ReservationState::ProbeRetired;
            return Ok(());
        }
        let mut table = self.view.try_write()?;
        if matches!(r.state, ReservationState::Closed) && table.0.remove(&task.aid).is_none() {
            return Err(abi::EINVAL);
        }
        r.state = ReservationState::Closed;
        Ok(())
    }
}

pub(super) fn same_task(task: &TaskRef, aid: abi::Aid, instance: &str) -> bool {
    task.aid == aid && task.instance_id == instance
}

#[cfg(test)]
mod probe_tests;

#[test]
fn poisoned_view_is_io_failure_for_registration_and_retirement() {
    let mut tasks = ScopedTasks::default();
    let task = TaskRef {
        aid: 1,
        instance_id: "test".into(),
    };
    tasks.reserve(&task, None);
    let view = tasks.view();
    assert!(std::panic::catch_unwind(|| {
        let _writer = view.0.write().unwrap();
        panic!("poison this isolated view");
    })
    .is_err());
    assert!(view.0.is_poisoned());
    let row = OwnedTask {
        #[cfg(target_os = "linux")]
        evidence: None,
        owner: Owner {
            principal: "a".into(),
            uid: 1001,
            epoch: 7,
            instance_id: "test".into(),
        },
        scope: "area-1".into(),
        task: task.clone(),
        exited: Arc::default(),
        template_id: "probe".into(),
        limits: Limits {
            cpu_ms: 50,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 1000,
        },
        log: None,
        log_id: None,
        log_readable: false,
    };
    assert_eq!(
        (tasks.register(row, false), tasks.retire(&task)),
        (Err(abi::EIO), Err(abi::EIO))
    );
}
