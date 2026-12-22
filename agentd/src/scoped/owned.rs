//! 系统侧持有的独立任务表。只接收已经核实的实例和固定日志句柄。
use super::{
    identity::{self, Grant},
    wire::{self, Limits, TaskRef, TaskState},
};
use std::{collections::BTreeMap, fs::File, os::unix::fs::MetadataExt};

/// v1 最长列表头（含前缀及空数组）124 字节，每项含逗号至多 127 字节
/// （10 位 aid、64 字节无转义实例 ID、running）。124 + 512 * 127 < 65536。
pub const MAX_TASKS_PER_PRINCIPAL: usize = 512;

pub(super) struct Owner {
    pub principal: String,
    pub uid: u32,
    pub epoch: u64,
    pub instance_id: String,
}

pub struct OwnedTask {
    pub(super) owner: Owner,
    pub(super) scope: String,
    pub(super) task: TaskRef,
    pub(super) state: TaskState,
    pub(super) template_id: String,
    pub(super) limits: Limits,
    pub(super) log: Option<File>,
    log_id: Option<(u64, u64)>,
}

// 仅复用快照已校验、时间未回拨、UID 和到期检查。此处没有真实对端或撤销水位，
// 不能代替在线事务对进程身份和当前授权的核验。
pub(super) fn current_snapshot(grant: &Grant, uid: u32, now: u64) -> bool {
    identity::authorize(grant, &grant.service_instance, uid, now, 0)
}

impl OwnedTask {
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
            owner: Owner {
                principal: grant.principal.clone(),
                uid: grant.uid,
                epoch: grant.epoch,
                instance_id: task.instance_id.clone(),
            },
            scope: grant.scope.clone(),
            task,
            state,
            template_id,
            limits,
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

pub(super) fn same_task(task: &TaskRef, aid: abi::Aid, instance: &str) -> bool {
    task.aid == aid && task.instance_id == instance
}
