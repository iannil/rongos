use abi::{read_msg, write_msg};
use factory_core::runtime::LocalLibrongosClient;
use factoryd::limits::{ConnSlots, DeadlineReader, MAX_UDS_CONNECTIONS, REQUEST_READ_BUDGET, RESPONSE_WRITE_TIMEOUT};
use factoryd::{
    cred::peer_caller, factory_sock_path, FactoryRequest, FactoryResponse, FactoryService,
    DEFAULT_ACTORS_PATH, DEFAULT_MEMBERSHIPS_PATH, DEFAULT_MEMORY_ROOT,
    DEFAULT_SCHEDULER_HEARTBEAT_TIMEOUT_MS, DEFAULT_SCHEDULER_LEASE_TTL_MS, DEFAULT_SHARED_ROOT,
    DEFAULT_STATE_PATH, DEFAULT_TOKENS_PATH, DEFAULT_TOOLS_DIR, DEFAULT_WORKSPACES_ROOT,
};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn resolve_path(value: Option<&str>, default: &str) -> PathBuf {
    value
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

/// 部署 env `RONGOS_MEMORY_ROOT` 的纯函数解析：缺省/空串回落到默认记忆根，否则按给定路径。
fn resolve_memory_root(value: Option<&str>) -> PathBuf {
    resolve_path(value, DEFAULT_MEMORY_ROOT)
}

fn env_path(key: &str, default: &str) -> PathBuf {
    resolve_path(std::env::var(key).ok().as_deref(), default)
}

fn lookup_gid(name: &str) -> Option<u32> {
    // 最小 initramfs 里可能没有 /etc/group,getgrnam("root") 会返回空;POSIX 下 root 组恒为 GID 0。
    if name == "root" {
        return Some(0);
    }
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: getgrnam 返回的指针只在本次调用期间使用，这里只读取 gr_gid。
    unsafe {
        let g = libc::getgrnam(c.as_ptr());
        if g.is_null() {
            None
        } else {
            Some((*g).gr_gid)
        }
    }
}

/// 套接字 0660 + 指定属组；属组不可用时退回 0600（Agent 连不上 Tool Proxy，但控制面不对其他用户敞开）。
fn secure_socket(path: &std::path::Path) {
    use std::os::unix::fs::{chown, PermissionsExt};
    let group = std::env::var("RONGOS_FACTORY_SOCK_GROUP").unwrap_or_else(|_| "rongos-agent".into());
    let set_mode = |mode: u32| {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    };
    match lookup_gid(&group) {
        Some(gid) => {
            set_mode(0o660);
            if let Err(e) = chown(path, None, Some(gid)) {
                eprintln!("factoryd: 设置套接字属组 {group} 失败: {e}，改为仅属主可连");
                set_mode(0o600);
            }
        }
        None => {
            eprintln!("factoryd: 属组 {group} 不存在，套接字仅属主可连，Agent 将无法使用 Tool Proxy");
            set_mode(0o600);
        }
    }
}

mod scoped_check;

fn main() {
    // A diagnostic invocation must never reach state recovery or the legacy client.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.iter().any(|arg| arg.as_encoded_bytes().starts_with(b"--check-scoped-runtime")) {
        scoped_check::run(&args);
    }
    let sock = factory_sock_path();
    let sock_path = PathBuf::from(&sock);

    // 先加载状态与身份表：加载失败时不得留下套接字，也不得改动任何状态文件。
    let actors_path = env_path("RONGOS_FACTORY_ACTORS", DEFAULT_ACTORS_PATH);
    let tokens_path = env_path("RONGOS_FACTORY_TOKENS", DEFAULT_TOKENS_PATH);
    let memberships_path = env_path("RONGOS_FACTORY_MEMBERSHIPS", DEFAULT_MEMBERSHIPS_PATH);
    let svc = FactoryService::new(
        LocalLibrongosClient,
        env_path("RONGOS_FACTORY_STATE", DEFAULT_STATE_PATH),
        env_path("RONGOS_TOOLS_DIR", DEFAULT_TOOLS_DIR),
        env_path("RONGOS_SHARED_ROOT", DEFAULT_SHARED_ROOT),
        env_path("RONGOS_WORKSPACES_ROOT", DEFAULT_WORKSPACES_ROOT),
    )
    // 14.2 调度域：心跳超时默认 60_000、租约 TTL 走构造字段（不加环境变量）
    .map(|svc| {
        svc.with_scheduler_timeouts(
            DEFAULT_SCHEDULER_HEARTBEAT_TIMEOUT_MS,
            DEFAULT_SCHEDULER_LEASE_TTL_MS,
        )
    })
    // 14.3 个人记忆：部署路径接线 `RONGOS_MEMORY_ROOT`（缺省 /var/lib/rongos/memory）；
    // 构造器不打开默认根，这里显式打开，打开失败即启动失败（fail-closed）。
    .and_then(|svc| {
        let memory_root =
            resolve_memory_root(std::env::var("RONGOS_MEMORY_ROOT").ok().as_deref());
        svc.with_memory_root(&memory_root)
    })
    .unwrap_or_else(|e| {
        eprintln!("factoryd: 加载状态失败: {e}");
        std::process::exit(1);
    });
    let svc = svc.with_auth(&actors_path, Some(&tokens_path)).unwrap_or_else(|e| {
        eprintln!("factoryd: 加载身份表失败: {e}");
        std::process::exit(1);
    });
    // 05.1 成员关系表：文件不存在视为空表；解析失败或权限不对则拒绝启动
    let mut svc = svc.with_memberships(&memberships_path).unwrap_or_else(|e| {
        eprintln!("factoryd: 加载成员关系表失败: {e}");
        std::process::exit(1);
    });
    svc.arm_fail_stop();

    if let Some(dir) = sock_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::remove_file(&sock_path);

    // 绑定期间收紧 umask，避免套接字在改权限之前对其他用户可写。
    // SAFETY: umask 只影响本进程后续创建文件的权限位，调用时还没有其他线程。
    let old_umask = unsafe { libc::umask(0o077) };
    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| {
        unsafe { libc::umask(old_umask) };
        eprintln!("factoryd: 绑定 {sock} 失败: {e}");
        std::process::exit(1);
    });
    unsafe { libc::umask(old_umask) };
    secure_socket(&sock_path);
    // 受控模式以实际绑定值为准，避免默认路径探测在启动过程中发生变化。
    if svc.tool_proxy_sock.is_some() {
        svc.tool_proxy_sock = Some(sock.clone());
    }

    let svc = Arc::new(Mutex::new(svc));
    {
        let mut g = svc.lock().unwrap();
        g.attach_watcher(&svc);
        g.resume_watchers();
    }
    if let Ok(addr) = std::env::var("RONGOS_FACTORY_METRICS_ADDR") {
        if !addr.is_empty() {
            if let Err(e) = factoryd::http::spawn_portal_server(addr, svc.clone()) {
                eprintln!("factoryd: {e}");
                std::process::exit(1);
            }
        }
    }
    eprintln!("factoryd: listening on {sock}");

    let slots = ConnSlots::new(MAX_UDS_CONNECTIONS);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let Some(slot) = slots.acquire() else {
            drop(s); // 满额：直接关闭，不起线程
            continue;
        };
        let svc = svc.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            let Some(caller) = peer_caller(&s) else {
                let _ = write_msg(
                    &mut s,
                    &FactoryResponse::Err {
                        code: abi::EPERM,
                        message: "无法取得对端身份".into(),
                    },
                );
                return;
            };
            let _ = s.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT));
            let Ok(req) = read_msg::<FactoryRequest>(&mut DeadlineReader::new(&mut s, REQUEST_READ_BUDGET)) else {
                return;
            };
            let resp = factoryd::handle_uds_unlocked(&svc, caller, req);
            let halted = svc.lock().unwrap().is_halted();
            let _ = write_msg(&mut s, &resp);
            if halted {
                eprintln!("factoryd: 持久化失败，停止服务");
                std::process::exit(1);
            }
        });
        if let Err(e) = spawned {
            eprintln!("factoryd: UDS 起线程失败: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_root_env_resolution_defaults_and_honors_override() {
        assert_eq!(
            resolve_memory_root(None),
            PathBuf::from(DEFAULT_MEMORY_ROOT),
            "未设置 RONGOS_MEMORY_ROOT 时回落到默认记忆根"
        );
        assert_eq!(
            resolve_memory_root(Some("")),
            PathBuf::from(DEFAULT_MEMORY_ROOT),
            "空串等同未设置"
        );
        assert_eq!(
            resolve_memory_root(Some("/var/lib/rongos/apps/org.rongos.factory/memory")),
            PathBuf::from("/var/lib/rongos/apps/org.rongos.factory/memory")
        );
        assert_eq!(
            resolve_path(Some(""), "/fallback"),
            PathBuf::from("/fallback")
        );
        assert_eq!(resolve_path(None, "/fallback"), PathBuf::from("/fallback"));
    }
}
