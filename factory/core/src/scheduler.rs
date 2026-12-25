//! 14.2 调度域模型（core）。
//!
//! 调度端时间为准；先落租约再投递；节点身份由凭据解析不取自结果正文；
//! 失联暂停分配；旧结果不能覆盖新结果。

use crate::lease_guard;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 调度节点登记记录。`token_sha256` 仅存注册时签发 token 的 sha256 hex，
/// 节点身份由凭据比对解析，不取自结果正文。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeRecord {
    pub node_id: String,
    pub token_sha256: String,
    /// 最大并发在途租约数，>= 1
    pub capacity: u32,
    /// 可承接的团队（非空）
    pub teams: Vec<String>,
    /// 节点沙箱自检申报
    pub sandbox_active: bool,
    pub state: NodeState,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeState {
    Active,
    Suspended,
    Revoked,
}

/// 团队资质：可承接的调度维度与预算部门引用（04 预算池在 Task 4 核验）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TeamProfile {
    pub team: String,
    pub spaces: Vec<String>,
    pub lines: Vec<String>,
    pub department: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TaskRecord {
    pub task_id: String,
    pub space_id: String,
    pub line: String,
    pub title: String,
    /// 越大越优先
    pub priority: u32,
    /// 请求团队
    pub team: String,
    /// 默认 true（Task 4 构造处默认）
    pub sandbox_required: bool,
    /// 任务工作区绝对路径（14.3 快照与制品摘要核验）；旧记录缺省为空串，表示无工作区
    #[serde(default)]
    pub workspace: String,
    pub state: TaskState,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Queued,
    Dispatched,
    Completed,
    Cancelled,
}

/// 任务租约记录：一个任务同时至多一个 `Held`。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LeaseRecord {
    pub task_id: String,
    /// 从 1 起
    pub attempt: u64,
    pub node_id: String,
    pub expires_at_ms: u64,
    pub state: LeaseState,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Held,
    Committed,
    Released,
    Expired,
}

/// `TaskSettled` 生效时留存的结项结果（按 task_id 保存；仅当前最大尝试号可写）。
/// 调度域四类型本身不带结果正文，结项摘要单独成集，避免旧快照/旧构造受额外字段影响。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TaskResult {
    pub task_id: String,
    pub attempt: u64,
    pub node_id: String,
    pub digest: String,
    pub summary: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub node_id: String,
    pub reasons: Vec<String>,
}

/// 拒绝原因（文案含缺失维度）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
}

/// Team Router（8.13）：按团队资质、空间、产线、节点团队、状态、沙箱与容量过滤，
/// 通过后取在途最少节点，平局按 `node_id` 字典序。
pub fn pick_node(
    task: &TaskRecord,
    nodes: &BTreeMap<String, NodeRecord>,
    teams: &BTreeMap<String, TeamProfile>,
    held_by_node: &BTreeMap<String, usize>,
    now_ms: u64,
) -> Result<Assignment, Refusal> {
    let _ = now_ms; // 调度端当前时刻；心跳/过期由调用方按时间另行判定
    let Some(profile) = teams.get(&task.team) else {
        return Err(Refusal {
            reason: format!("团队资质缺失: team={} 未配置 TeamProfile", task.team),
        });
    };
    if !profile.spaces.iter().any(|s| s == &task.space_id) {
        return Err(Refusal {
            reason: format!(
                "空间资质不符: 团队 {} 不可承接空间 {}",
                task.team, task.space_id
            ),
        });
    }
    if !profile.lines.iter().any(|l| l == &task.line) {
        return Err(Refusal {
            reason: format!("产线资质不符: 团队 {} 不可承接产线 {}", task.team, task.line),
        });
    }

    let team_nodes: Vec<&NodeRecord> = nodes
        .values()
        .filter(|n| n.teams.iter().any(|t| t == &task.team))
        .collect();
    if team_nodes.is_empty() {
        return Err(Refusal {
            reason: format!("节点不在团队: 没有节点登记承接团队 {}", task.team),
        });
    }
    let active_nodes: Vec<&NodeRecord> = team_nodes
        .into_iter()
        .filter(|n| n.state == NodeState::Active)
        .collect();
    if active_nodes.is_empty() {
        return Err(Refusal {
            reason: format!("节点已暂停(Suspended): 团队 {} 的节点均非 Active", task.team),
        });
    }
    let sandbox_nodes: Vec<&NodeRecord> = active_nodes
        .into_iter()
        .filter(|n| !task.sandbox_required || n.sandbox_active)
        .collect();
    if sandbox_nodes.is_empty() {
        return Err(Refusal {
            reason: format!(
                "沙箱不足: 任务 {} 要求沙箱但候选节点未通过沙箱自检",
                task.task_id
            ),
        });
    }

    let mut chosen: Option<(&NodeRecord, usize)> = None;
    for n in sandbox_nodes {
        let held = held_by_node.get(&n.node_id).copied().unwrap_or(0);
        if held >= n.capacity as usize {
            continue;
        }
        let better = match chosen {
            None => true,
            Some((c, c_held)) => (held, n.node_id.as_str()) < (c_held, c.node_id.as_str()),
        };
        if better {
            chosen = Some((n, held));
        }
    }
    let Some((node, held)) = chosen else {
        return Err(Refusal {
            reason: format!("容量已满: 团队 {} 的候选节点在途租约均达容量", task.team),
        });
    };

    Ok(Assignment {
        node_id: node.node_id.clone(),
        reasons: vec![
            format!("团队资质匹配: {}", task.team),
            format!("空间匹配: {} 在团队 {} 的资质内", task.space_id, task.team),
            format!("产线匹配: {} 在团队 {} 的资质内", task.line, task.team),
            format!(
                "沙箱要求: {}",
                if task.sandbox_required {
                    "节点沙箱自检通过"
                } else {
                    "任务未要求沙箱"
                }
            ),
            format!("容量匹配: 节点 {} 在途 {}/{}", node.node_id, held, node.capacity),
        ],
    })
}

/// 心跳失联（8.11）：`now - last_seen >= timeout` 即应暂停分配；`timeout == 0` 恒不暂停。
pub fn should_suspend(last_seen_ms: u64, now_ms: u64, timeout_ms: u64) -> bool {
    if timeout_ms == 0 {
        return false;
    }
    now_ms.saturating_sub(last_seen_ms) >= timeout_ms
}

/// 结果提交结论：正常 `accepted`，拒绝 `stale`，无租约 `no_lease`。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommitOutcome {
    Accepted,
    Stale(String),
    NoLease,
}

/// 结果提交（8.11/归档标签）：组合 `lease_guard::accepts`，不重写判断逻辑。
/// 旧结果不能覆盖新结果：尝试号落后必为 `Stale`。
pub fn commit_result(
    lease: Option<(&str, u64, u64)>,
    reply: (&str, u64),
    now_ms: u64,
) -> CommitOutcome {
    if lease_guard::accepts(lease, reply, now_ms) {
        return CommitOutcome::Accepted;
    }
    let Some((lease_node, lease_attempt, expires_at_ms)) = lease else {
        return CommitOutcome::NoLease;
    };
    if reply.0 != lease_node {
        return CommitOutcome::Stale(format!(
            "节点不符: 当前租约节点={lease_node}, 回传节点={}",
            reply.0
        ));
    }
    if reply.1 < lease_attempt {
        return CommitOutcome::Stale(format!(
            "尝试号过期: 当前租约尝试号={lease_attempt}, 回传尝试号={}",
            reply.1
        ));
    }
    if reply.1 > lease_attempt {
        return CommitOutcome::Stale(format!(
            "尝试号不符: 当前租约尝试号={lease_attempt}, 回传尝试号={}",
            reply.1
        ));
    }
    if now_ms >= expires_at_ms {
        return CommitOutcome::Stale(format!(
            "租约已到期: now={now_ms}, expires_at={expires_at_ms}"
        ));
    }
    CommitOutcome::Stale(format!(
        "租约无效: 节点={lease_node}, 尝试号={lease_attempt}, now={now_ms}"
    ))
}

/// 过期回收：`Held` 且 `now >= expires_at` 置 `Expired`，返回过期任务 id；其余不动。
pub fn expire_leases(leases: &mut Vec<LeaseRecord>, now_ms: u64) -> Vec<String> {
    let mut expired = Vec::new();
    for lease in leases.iter_mut() {
        if lease.state == LeaseState::Held && now_ms >= lease.expires_at_ms {
            lease.state = LeaseState::Expired;
            expired.push(lease.task_id.clone());
        }
    }
    expired
}

/// 重分配尝试号：该任务现存最大 attempt + 1，无租约从 1 起。
pub fn next_attempt(leases: &[LeaseRecord], task_id: &str) -> u64 {
    leases
        .iter()
        .filter(|l| l.task_id == task_id)
        .map(|l| l.attempt)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

/// 先落租约再投递：构造 `Held` 租约，`expires_at = now + ttl`。
pub fn make_lease(
    task: &TaskRecord,
    node_id: &str,
    attempt: u64,
    now_ms: u64,
    ttl_ms: u64,
) -> LeaseRecord {
    LeaseRecord {
        task_id: task.task_id.clone(),
        attempt,
        node_id: node_id.to_string(),
        expires_at_ms: now_ms.saturating_add(ttl_ms),
        state: LeaseState::Held,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn profile(team: &str) -> TeamProfile {
        TeamProfile {
            team: team.into(),
            spaces: vec!["proj-a".into()],
            lines: vec!["main".into()],
            department: "dept-a".into(),
        }
    }

    fn node(id: &str, team: &str) -> NodeRecord {
        NodeRecord {
            node_id: id.into(),
            token_sha256: format!("sha-{id}"),
            capacity: 2,
            teams: vec![team.into()],
            sandbox_active: true,
            state: NodeState::Active,
        }
    }

    fn task(team: &str) -> TaskRecord {
        TaskRecord {
            task_id: "task-1".into(),
            space_id: "proj-a".into(),
            line: "main".into(),
            title: "构建任务".into(),
            priority: 5,
            team: team.into(),
            sandbox_required: true,
            workspace: String::new(),
            state: TaskState::Queued,
        }
    }

    #[test]
    fn blueprint_team_router_matches_qualification_capacity_and_sandbox() {
        let t = task("team-a");
        let teams = BTreeMap::from([("team-a".to_string(), profile("team-a"))]);
        let nodes = BTreeMap::from([("n1".to_string(), node("n1", "team-a"))]);
        let held = BTreeMap::new();

        let a = pick_node(&t, &nodes, &teams, &held, 1_000).expect("全匹配必须分配");
        assert_eq!(a.node_id, "n1");
        let joined = a.reasons.join("|");
        for dim in ["团队", "空间", "产线", "沙箱", "容量"] {
            assert!(joined.contains(dim), "reasons 应包含维度 {dim}: {joined}");
        }

        // 团队缺失
        let none: BTreeMap<String, TeamProfile> = BTreeMap::new();
        let r = pick_node(&t, &nodes, &none, &held, 1_000).unwrap_err();
        assert!(r.reason.contains("团队") && r.reason.contains("team-a"), "{}", r.reason);

        // 空间资质不符
        let mut p = profile("team-a");
        p.spaces = vec!["proj-b".into()];
        let teams = BTreeMap::from([("team-a".to_string(), p)]);
        let r = pick_node(&t, &nodes, &teams, &held, 1_000).unwrap_err();
        assert!(r.reason.contains("空间"), "{}", r.reason);

        // 产线资质不符
        let mut p = profile("team-a");
        p.lines = vec!["embedded".into()];
        let teams = BTreeMap::from([("team-a".to_string(), p)]);
        let r = pick_node(&t, &nodes, &teams, &held, 1_000).unwrap_err();
        assert!(r.reason.contains("产线"), "{}", r.reason);

        let teams = BTreeMap::from([("team-a".to_string(), profile("team-a"))]);

        // 节点不在团队
        let other = BTreeMap::from([("n1".to_string(), node("n1", "team-b"))]);
        let r = pick_node(&t, &other, &teams, &held, 1_000).unwrap_err();
        assert!(r.reason.contains("节点不在团队"), "{}", r.reason);

        // 节点暂停
        let mut suspended = node("n1", "team-a");
        suspended.state = NodeState::Suspended;
        let nodes_s = BTreeMap::from([("n1".to_string(), suspended.clone())]);
        let r = pick_node(&t, &nodes_s, &teams, &held, 1_000).unwrap_err();
        assert!(r.reason.contains("Suspended"), "{}", r.reason);
        suspended.state = NodeState::Revoked;
        let nodes_r = BTreeMap::from([("n1".to_string(), suspended)]);
        let r = pick_node(&t, &nodes_r, &teams, &held, 1_000).unwrap_err();
        assert!(r.reason.contains("Suspended"), "{}", r.reason);

        // 沙箱不足
        let mut no_sandbox = node("n1", "team-a");
        no_sandbox.sandbox_active = false;
        let nodes_ns = BTreeMap::from([("n1".to_string(), no_sandbox.clone())]);
        let r = pick_node(&t, &nodes_ns, &teams, &held, 1_000).unwrap_err();
        assert!(r.reason.contains("沙箱"), "{}", r.reason);

        // 任务不要求沙箱时允许无沙箱节点
        let mut t_no_sb = task("team-a");
        t_no_sb.sandbox_required = false;
        assert_eq!(
            pick_node(&t_no_sb, &nodes_ns, &teams, &held, 1_000).unwrap().node_id,
            "n1"
        );

        // 容量满
        let mut small = node("n1", "team-a");
        small.capacity = 1;
        let nodes_c = BTreeMap::from([("n1".to_string(), small)]);
        let full = BTreeMap::from([("n1".to_string(), 1usize)]);
        let r = pick_node(&t, &nodes_c, &teams, &full, 1_000).unwrap_err();
        assert!(r.reason.contains("容量"), "{}", r.reason);
    }

    #[test]
    fn pick_node_prefers_least_loaded_then_node_id() {
        let t = task("team-a");
        let teams = BTreeMap::from([("team-a".to_string(), profile("team-a"))]);
        let nodes = BTreeMap::from([
            ("n2".to_string(), node("n2", "team-a")),
            ("n1".to_string(), node("n1", "team-a")),
        ]);

        let held = BTreeMap::from([("n1".to_string(), 1usize)]);
        assert_eq!(pick_node(&t, &nodes, &teams, &held, 1_000).unwrap().node_id, "n2");

        let none = BTreeMap::new();
        assert_eq!(pick_node(&t, &nodes, &teams, &none, 1_000).unwrap().node_id, "n1");

        let both = BTreeMap::from([("n1".to_string(), 1usize), ("n2".to_string(), 1usize)]);
        assert_eq!(pick_node(&t, &nodes, &teams, &both, 1_000).unwrap().node_id, "n1");
    }

    #[test]
    fn commit_result_accepts_only_current_lease() {
        let lease = Some(("n2", 2, 20));
        assert_eq!(commit_result(lease, ("n2", 2), 19), CommitOutcome::Accepted);

        let node_msg = match commit_result(lease, ("n1", 2), 19) {
            CommitOutcome::Stale(m) => m,
            other => panic!("节点不符应为 Stale: {other:?}"),
        };
        assert!(node_msg.contains("节点"), "{node_msg}");

        let attempt_msg = match commit_result(lease, ("n2", 1), 19) {
            CommitOutcome::Stale(m) => m,
            other => panic!("旧尝试号应为 Stale: {other:?}"),
        };
        assert!(attempt_msg.contains("尝试号") && attempt_msg.contains("过期"), "{attempt_msg}");

        let expiry_msg = match commit_result(lease, ("n2", 2), 20) {
            CommitOutcome::Stale(m) => m,
            other => panic!("到期应为 Stale: {other:?}"),
        };
        assert!(expiry_msg.contains("到期"), "{expiry_msg}");

        assert_ne!(node_msg, attempt_msg);
        assert_ne!(attempt_msg, expiry_msg);
        assert_ne!(node_msg, expiry_msg);

        // 回传尝试号高于当前租约也不能被接受
        assert!(matches!(commit_result(lease, ("n2", 3), 19), CommitOutcome::Stale(_)));

        assert_eq!(commit_result(None, ("n2", 2), 19), CommitOutcome::NoLease);
    }

    #[test]
    fn expire_leases_and_next_attempt() {
        let t = task("team-a");
        let made = make_lease(&t, "n1", 1, 100, 50);
        assert_eq!(
            made,
            LeaseRecord {
                task_id: "task-1".into(),
                attempt: 1,
                node_id: "n1".into(),
                expires_at_ms: 150,
                state: LeaseState::Held,
            }
        );

        assert_eq!(next_attempt(&[], "task-1"), 1);
        let mut leases = vec![made];
        assert_eq!(next_attempt(&leases, "task-1"), 2);
        leases.push(LeaseRecord {
            task_id: "task-1".into(),
            attempt: 2,
            node_id: "n2".into(),
            expires_at_ms: 1_000,
            state: LeaseState::Held,
        });
        leases.push(LeaseRecord {
            task_id: "task-done".into(),
            attempt: 1,
            node_id: "n1".into(),
            expires_at_ms: 50,
            state: LeaseState::Committed,
        });
        assert_eq!(next_attempt(&leases, "task-1"), 3);
        assert_eq!(next_attempt(&leases, "task-new"), 1);

        assert!(expire_leases(&mut leases, 149).is_empty());
        let expired = expire_leases(&mut leases, 150);
        assert_eq!(expired, vec!["task-1".to_string()]);
        assert_eq!(leases[0].state, LeaseState::Expired);
        assert_eq!(leases[1].state, LeaseState::Held, "未到期租约不动");
        assert_eq!(leases[2].state, LeaseState::Committed, "非 Held 租约不动");

        // 已过期之后再次巡检不重复回报
        assert!(expire_leases(&mut leases, 150).is_empty());
    }

    #[test]
    fn heartbeat_timeout_suspends_at_or_after_deadline() {
        assert!(!should_suspend(0, 99, 100));
        assert!(should_suspend(0, 100, 100));
        assert!(should_suspend(0, 101, 100));
        assert!(!should_suspend(0, 1_000_000, 0), "timeout=0 恒不暂停");
        assert!(!should_suspend(500, 100, 100), "时钟回退不误判");
    }
}
