//! SO_PEERCRED 身份校验(spec M3b §3.4):对端 pid → procexport pid= 行反查 aid,
//! 与消息 aid 比对。零 agentd 改动(proc 文件即事实源);v0 单用户 root,uid 不比。
//! 扫描代价 O(agent 数),原型可接受。

use abi::Aid;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// SO_PEERCRED 取对端 (pid, uid)(M7 扩展:供 Register/Unregister 鉴权)
#[cfg(target_os = "linux")]
pub fn peer_cred(s: &UnixStream) -> Option<(u32, u32)> {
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
    (rc == 0 && cred.pid > 0).then_some((cred.pid as u32, cred.uid))
}

/// 非 Linux 宿主(只为在宿主上编出门禁用的 mock-openai-upstream):没有 SO_PEERCRED,一律当作取不到身份。
#[cfg(not(target_os = "linux"))]
pub fn peer_cred(_s: &UnixStream) -> Option<(u32, u32)> {
    None
}

/// SO_PEERCRED 取对端 pid
pub fn peer_pid(s: &UnixStream) -> Option<u32> {
    peer_cred(s).map(|(pid, _)| pid)
}

/// pid → aid;找不到返回 None(调用方拒绝)。aid 取目录名,匹配取 pid= 行值。
/// 忽略 .tmp 临时文件(配合 procexport 原子 rename)。
pub fn aid_for_pid(proc_dir: &Path, pid: u32) -> Option<Aid> {
    registration_for_pid(proc_dir, pid).map(|(aid, _)| aid)
}

// A process that launched offline remains managed for administrative checks,
// but cannot consume an account with the same number. Read both facts from
// one atomic proc record; older writers have no offline marker.
pub(crate) fn registration_for_pid(proc_dir: &Path, pid: u32) -> Option<(Aid, bool)> {
    let pid_s = pid.to_string();
    for e in std::fs::read_dir(proc_dir).ok()?.flatten() {
        let name = e.file_name();
        let name_s = name.to_string_lossy();
        if name_s.starts_with('.') {
            continue;
        }
        let aid = name_s.parse::<Aid>().ok();
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        for line in text.lines() {
            if let Some(p) = line.strip_prefix("pid=") {
                if p == pid_s {
                    return aid.map(|aid| (aid, !text.lines().any(|line| line == "gateway=offline")));
                }
            }
        }
    }
    None
}

/// 带短暂退避重试的 pid→aid 反查:消除子进程 fork_exec 后抢先于 agentd publish() 到达
/// gateway 的微秒级启动竞态(最多等 50ms;伪造 aid 仍会在超时后被 EPERM 拒绝)。
pub fn aid_for_pid_retry(proc_dir: &Path, pid: u32, expected_aid: Aid) -> bool {
    for attempt in 0..6 {
        if let Some((aid, registered)) = registration_for_pid(proc_dir, pid) {
            if aid == expected_aid { return registered; }
        }
        if attempt < 5 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aid_for_pid_maps_procexport_layout() {
        let dir = std::env::temp_dir().join(format!("gw-cred-{}", std::process::id()));
        // procexport 形态 fixture:<aid> 是文件不是目录(procexport::sync 同布局)
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("7"), "aid=7\nparent=0\nname=x\nstate=Running\npid=4242\n").unwrap();
        std::fs::write(dir.join("12"), "aid=12\nparent=0\nname=y\nstate=SUSPENDED deep=1\npid=none\n").unwrap();
        assert_eq!(aid_for_pid(&dir, 4242), Some(7));
        assert_eq!(aid_for_pid(&dir, 99), None, "无此 pid 必须拒绝");
        std::fs::remove_dir_all(&dir).ok();
    }
}
