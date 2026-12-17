use abi::{read_msg, write_msg};
use factory_core::runtime::LocalLibrongosClient;
use factoryd::{
    cred::peer_cred, factory_sock_path, AuthenticatedRequest, FactoryService, DEFAULT_SHARED_ROOT,
    DEFAULT_STATE_PATH, DEFAULT_TOOLS_DIR, DEFAULT_WORKSPACES_ROOT,
};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn env_path(key: &str, default: &str) -> PathBuf {
    std::env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn main() {
    let sock = factory_sock_path();
    let sock_path = PathBuf::from(&sock);
    if let Some(dir) = sock_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::remove_file(&sock_path);

    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| {
        eprintln!("factoryd: 绑定 {sock} 失败: {e}");
        std::process::exit(1);
    });

    let svc = Arc::new(Mutex::new(FactoryService::new(
        LocalLibrongosClient,
        env_path("RONGOS_FACTORY_STATE", DEFAULT_STATE_PATH),
        env_path("RONGOS_TOOLS_DIR", DEFAULT_TOOLS_DIR),
        env_path("RONGOS_SHARED_ROOT", DEFAULT_SHARED_ROOT),
        env_path("RONGOS_WORKSPACES_ROOT", DEFAULT_WORKSPACES_ROOT),
    )));
    if let Ok(addr) = std::env::var("RONGOS_FACTORY_METRICS_ADDR") {
        if !addr.is_empty() {
            factoryd::http::spawn_portal_server(addr, svc.clone());
        }
    }
    eprintln!("factoryd: listening on {sock}");

    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let svc = svc.clone();
        std::thread::spawn(move || {
            let pid = peer_cred(&s).map(|c| c.pid);
            let Ok(req) = read_msg::<AuthenticatedRequest>(&mut s) else { return };
            let resp = svc.lock().unwrap().handle_authenticated(pid, req);
            let _ = write_msg(&mut s, &resp);
        });
    }
}
