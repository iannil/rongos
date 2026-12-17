//! Linux SO_PEERCRED 身份提取与 /proc/fs/agents/<aid> PID→AID 防伪反查（P1）
//! 与 gateway/src/cred.rs 同构：杜绝沙箱内 Agent 谎报 aid 盗用他人工具槽位。

use abi::Aid;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// UDS 对端身份：内核给出的 uid/gid，Linux 上还有 pid。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdsCaller {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
}

impl UdsCaller {
    /// root 身份，供测试与本地工具显式使用。
    pub const fn root(pid: Option<u32>) -> Self {
        Self { uid: 0, gid: 0, pid }
    }
}

#[cfg(target_os = "linux")]
pub fn peer_caller(stream: &UnixStream) -> Option<UdsCaller> {
    use std::os::unix::io::AsRawFd;
    let mut ucred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0 && ucred.pid > 0).then_some(UdsCaller {
        uid: ucred.uid,
        gid: ucred.gid,
        pid: Some(ucred.pid as u32),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn peer_caller(stream: &UnixStream) -> Option<UdsCaller> {
    use std::os::unix::io::AsRawFd;
    let (mut uid, mut gid) = (0u32, 0u32);
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    (rc == 0).then_some(UdsCaller { uid, gid, pid: None })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(target_os = "linux")]
pub fn peer_cred(stream: &UnixStream) -> Option<PeerCred> {
    use std::os::unix::io::AsRawFd;
    let mut ucred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 && ucred.pid > 0 {
        Some(PeerCred {
            pid: ucred.pid as u32,
            uid: ucred.uid,
            gid: ucred.gid,
        })
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub fn peer_cred(_stream: &UnixStream) -> Option<PeerCred> {
    None
}

/// 校验给定 pid 是否属于 /proc/fs/agents/<aid> 中的目标 aid
pub fn verify_pid_owns_aid(proc_dir: &Path, pid: u32, expected_aid: Aid) -> bool {
    let path = proc_dir.join(expected_aid.to_string());
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("pid=") {
            if let Ok(p) = rest.trim().parse::<u32>() {
                return p == pid;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_pid_owns_aid_matches_procexport_and_blocks_spoof() {
        let dir = std::env::temp_dir().join(format!("rongos-fcred-p1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("7"), "aid=7\nparent=0\npid=4242\n").unwrap();

        assert!(verify_pid_owns_aid(&dir, 4242, 7));
        assert!(!verify_pid_owns_aid(&dir, 9999, 7));
        assert!(!verify_pid_owns_aid(&dir, 4242, 8));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_caller_reads_kernel_identity() {
        let (a, _b) = UnixStream::pair().unwrap();
        let caller = peer_caller(&a).expect("应取到对端身份");
        // SAFETY: geteuid 无副作用。
        let me = unsafe { libc::geteuid() };
        assert_eq!(caller.uid, me);
        if cfg!(target_os = "linux") {
            assert!(caller.pid.is_some_and(|p| p > 0));
        } else {
            assert_eq!(caller.pid, None);
        }
    }
}
