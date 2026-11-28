//! SO_PEERCRED 身份校验(spec M3b §3.4):对端 pid → procexport pid= 行反查 aid,
//! 与消息 aid 比对。零 agentd 改动(proc 文件即事实源);v0 单用户 root,uid 不比。
//! 扫描代价 O(agent 数),原型可接受。

use abi::Aid;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// SO_PEERCRED 取对端 (pid, uid)(M7 扩展:供 Register/Unregister 鉴权)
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

/// SO_PEERCRED 取对端 pid
pub fn peer_pid(s: &UnixStream) -> Option<u32> {
    peer_cred(s).map(|(pid, _)| pid)
}

/// pid → aid;找不到返回 None(调用方拒绝)。aid 取目录名,匹配取 pid= 行值。
pub fn aid_for_pid(proc_dir: &Path, pid: u32) -> Option<Aid> {
    for e in std::fs::read_dir(proc_dir).ok()?.flatten() {
        let aid = e.file_name().to_string_lossy().parse::<Aid>().ok();
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        for line in text.lines() {
            if let Some(p) = line.strip_prefix("pid=") {
                if p == pid.to_string() {
                    return aid;
                }
            }
        }
    }
    None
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
