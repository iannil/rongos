//! agent 表与运行时记录。线程共享:Arc<Mutex<Table>> + Condvar。

use abi::{Aid, AgentInfo, AgentState, ExitReason, ExitStatus, Quota};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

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
    pub exit: Option<ExitStatus>,
}

pub struct Table {
    pub agents: HashMap<Aid, Agent>,
    pub next_aid: Aid,
}

impl Table {
    pub fn new() -> Self {
        Self { agents: HashMap::new(), next_aid: 1 }
    }

    /// aid 单调递增,不复用
    pub fn alloc_aid(&mut self) -> Aid {
        let a = self.next_aid;
        self.next_aid += 1;
        a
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
        }
    }

    pub fn snapshot(&self) -> Vec<AgentInfo> {
        let mut v: Vec<_> = self.agents.values().map(|a| self.info(a)).collect();
        v.sort_by_key(|i| i.aid);
        v
    }
}
