//! agent 表与运行时记录。线程共享:Arc<Mutex<Table>> + Condvar。

use abi::{Aid, AgentInfo, AgentState, ExitReason, ExitStatus, Quota};
use std::collections::HashMap;
use std::path::PathBuf;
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
    pub fn subtree_live(&self, root: Aid) -> Vec<Aid> {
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
        let expired: Vec<Aid> = self
            .agents
            .values()
            .filter(|a| a.state == AgentState::Zombie)
            .filter(|a| a.zombied_at.map(|t| zombie_expired(t, now)).unwrap_or(false))
            .map(|a| a.aid)
            .collect();
        expired
            .iter()
            .map(|aid| {
                let a = self.agents.remove(aid).expect("刚收集的 aid 必在表中");
                (a.aid, a.cgroup)
            })
            .collect()
    }
}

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
}
