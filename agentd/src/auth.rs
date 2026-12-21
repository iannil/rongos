//! 统一 SO_PEERCRED 鉴权(M7/M10):
//! - Checkpoint:托管 agent(含其派生子进程)只能为自身 aid 上报检查点,严禁冒充他人 aid(返 EPERM);
//! - Kill / Suspend / Resume / Logs:托管 agent(含其派生子进程)仅可操作自身、活体子树后代,
//!   或自身为 privileged 服务 agent(如 health);非托管调用方(agsh/运维)须与 agentd 同 UID 或为 root(uid=0)。

use crate::table::Table;
use abi::Aid;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// 从 UDS 连接提取对端内核凭证。
///
/// Linux supplies a kernel PID through SO_PEERCRED. macOS exposes uid/gid
/// through getpeereid but has no equivalent managed-agent PID, so PID zero is
/// deliberately used and is never eligible for managed-agent lookup.
#[cfg(target_os = "linux")]
pub fn peer_cred(s: &UnixStream) -> Option<PeerCred> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0 && cred.pid > 0).then_some(PeerCred {
        pid: cred.pid as u32,
        uid: cred.uid,
        gid: cred.gid,
    })
}

#[cfg(target_os = "macos")]
pub fn peer_cred(s: &UnixStream) -> Option<PeerCred> {
    let mut uid = 0 as libc::uid_t;
    let mut gid = 0 as libc::gid_t;
    let rc = unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) };
    (rc == 0).then_some(PeerCred {
        pid: 0,
        uid: uid as u32,
        gid: gid as u32,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn peer_cred(_s: &UnixStream) -> Option<PeerCred> {
    None
}

pub fn self_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// 判断 target_aid 是否位于 ancestor_aid 的父子链之下(含自身)
fn is_descendant(table: &Table, ancestor: Aid, target: Aid) -> bool {
    let mut cur = target;
    let mut hops = 0usize;
    let max_hops = table.agents.len() + 1;
    while cur != 0 && hops < max_hops {
        if cur == ancestor {
            return true;
        }
        cur = match table.get(cur) {
            Some(a) => a.parent,
            None => return false,
        };
        hops += 1;
    }
    false
}

/// 从 /proc/<pid>/status 读取 PPid(用于防托管 agent 通过 fork 子进程绕过 SO_PEERCRED 归属识别)
fn read_ppid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

/// 解析对端 PID 所属的托管 agent(直接匹配或沿 /proc/<pid>/status PPid 祖先链匹配)
fn find_caller_agent<'a>(table: &'a Table, pid: u32) -> Option<&'a crate::table::Agent> {
    // macOS credentials have no managed-agent PID. Never let the sentinel zero
    // match a malformed or synthetic table entry and bypass uid authorization.
    if pid == 0 {
        return None;
    }
    if let Some(a) = table.agents.values().find(|a| a.pid == Some(pid)) {
        return Some(a);
    }
    let mut cur = pid;
    for _ in 0..64 {
        let ppid = read_ppid(cur)?;
        if ppid <= 1 || ppid == cur {
            return None;
        }
        if let Some(a) = table.agents.values().find(|a| a.pid == Some(ppid)) {
            return Some(a);
        }
        cur = ppid;
    }
    None
}

/// 校验 Checkpoint 调用者身份:
/// 若 peer_pid(或其祖先)对应表中某个托管 agent,则其 aid 必须等于 req_aid;
/// 非托管调用方(如测试夹具/运维工具)须 uid == 0 或与 agentd 同 uid。
pub fn authorize_checkpoint(
    table: &Table,
    cred: Option<PeerCred>,
    req_aid: Aid,
    daemon_uid: u32,
) -> Result<(), String> {
    let Some(c) = cred else {
        // Missing peer credentials are an authentication failure. This keeps
        // unsupported credential APIs from becoming an authorization bypass.
        return Err("无法获取对端凭证".into());
    };
    if let Some(caller) = find_caller_agent(table, c.pid) {
        if caller.aid != req_aid {
            return Err(format!(
                "越权 checkpoint: pid={} 属于 aid={}, 不得冒充 aid={req_aid}",
                c.pid, caller.aid
            ));
        }
        return Ok(());
    }
    if c.uid == 0 || c.uid == daemon_uid {
        Ok(())
    } else {
        Err(format!("越权 checkpoint: uid={} 无权操作 aid={req_aid}", c.uid))
    }
}

/// 校验 Kill / Suspend / Resume / Logs 控制权:
/// - 若调用者(或其祖先)是托管 agent:仅允许操作自身、自身子树后代、或调用者具有 privileged=true;
/// - 若调用者不是托管 agent(agsh/运维):须 uid == 0 或与 agentd 同 uid。
pub fn authorize_control(
    table: &Table,
    cred: Option<PeerCred>,
    target_aid: Aid,
    daemon_uid: u32,
) -> Result<(), String> {
    let Some(c) = cred else {
        // Missing peer credentials are an authentication failure. This keeps
        // unsupported credential APIs from becoming an authorization bypass.
        return Err("无法获取对端凭证".into());
    };
    if let Some(caller) = find_caller_agent(table, c.pid) {
        if caller.privileged || caller.aid == target_aid || is_descendant(table, caller.aid, target_aid) {
            return Ok(());
        }
        return Err(format!(
            "越权控制: aid={}(pid={}) 无权操作非后代 aid={target_aid}",
            caller.aid, c.pid
        ));
    }
    if c.uid == 0 || c.uid == daemon_uid {
        Ok(())
    } else {
        Err(format!("越权控制: uid={} 无权操作 aid={target_aid}", c.uid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::Agent;
    use abi::{AgentState, Quota};

    fn mk_agent(aid: Aid, parent: Aid, pid: u32, privileged: bool) -> Agent {
        Agent {
            aid,
            parent,
            name: format!("a{aid}"),
            state: AgentState::Running,
            quota: Quota::default(),
            pid: Some(pid),
            cgroup: None,
            wall_deadline: None,
            pending_reason: None,
            zombied_at: None,
            escalating: false,
            exit: None,
            args: vec![],
            bundle_path: String::new(),
            adopted: false,
            privileged,
            labels: std::collections::BTreeMap::new(),
            ro_mounts: vec![],
        }
    }

    #[test]
    fn agent_cannot_spoof_checkpoint_or_kill_unrelated_peer() {
        let mut t = Table::new();
        t.agents.insert(1, mk_agent(1, 0, 1001, false));
        t.agents.insert(2, mk_agent(2, 1, 1002, false)); // 1 的子
        t.agents.insert(3, mk_agent(3, 0, 1003, false)); // 无关同级
        t.agents.insert(4, mk_agent(4, 0, 1004, true));  // health 特权服务 agent

        let c1 = Some(PeerCred { pid: 1001, uid: 0, gid: 0 });
        let c3 = Some(PeerCred { pid: 1003, uid: 0, gid: 0 });
        let c4 = Some(PeerCred { pid: 1004, uid: 0, gid: 0 });
        let non_root_ext = Some(PeerCred { pid: 9999, uid: 1000, gid: 1000 });

        // Checkpoint:只能报自己
        assert!(authorize_checkpoint(&t, c1, 1, 0).is_ok());
        assert!(authorize_checkpoint(&t, c1, 2, 0).is_err());
        assert!(authorize_checkpoint(&t, non_root_ext, 1, 0).is_err());

        // Control:父可控子、可控自身,不可控无关同级
        assert!(authorize_control(&t, c1, 1, 0).is_ok());
        assert!(authorize_control(&t, c1, 2, 0).is_ok());
        assert!(authorize_control(&t, c1, 3, 0).is_err());
        assert!(authorize_control(&t, c3, 1, 0).is_err());

        // Privileged service agent(health) 可处置任意 agent
        assert!(authorize_control(&t, c4, 3, 0).is_ok());

        // 非 root 外部进程拒绝
        assert!(authorize_control(&t, non_root_ext, 1, 0).is_err());
    }

    #[test]
    fn pidless_peer_uses_uid_authorization_without_agent_lookup() {
        let mut t = Table::new();
        t.agents.insert(1, mk_agent(1, 0, 0, true));
        let peer = Some(PeerCred { pid: 0, uid: 1001, gid: 1001 });

        // macOS getpeereid supplies uid/gid but no managed-agent PID. A PID of
        // zero must never be treated as a managed agent identity.
        assert!(authorize_control(&t, peer, 1, 1000).is_err());
        assert!(authorize_control(&t, peer, 1, 1001).is_ok());
    }
}
