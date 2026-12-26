//! Exercise the ordinary wait path with a real child and an isolated gateway socket.
mod common;

use std::{fs, os::unix::net::UnixListener, sync::mpsc, time::Duration};

#[test]
fn wait_reports_each_reaped_child_once_to_the_gateway() {
    let dir = std::env::temp_dir().join(format!(
        "exit-meter-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    std::env::set_var("RONGOS_SOCK", dir.join("agentd.sock"));
    std::env::set_var("RONGOS_RUNTIME_STATE", dir.join("runtime.json"));
    let gw = dir.join("gw.sock");
    std::env::set_var("RONGOS_GATEWAY_SOCK", &gw);
    let listener = UnixListener::bind(gw).unwrap();
    let (tx, rx) = mpsc::channel();
    let peer = std::thread::spawn(move || {
        for (i, conn) in listener.incoming().take(4).enumerate() {
            let mut s = conn.unwrap();
            tx.send(abi::read_msg::<serde_json::Value>(&mut s).unwrap())
                .unwrap();
            // This reply crosses the ten-second zombie grace boundary.
            if i == 3 {
                std::thread::sleep(Duration::from_millis(1700));
            }
            abi::write_msg(&mut s, &abi::GatewayResponse::Ok).unwrap();
        }
    });
    common::boot_server(&dir);
    let bundle = dir.join("bundle");
    fs::create_dir(&bundle).unwrap();
    common::copy_shell_fixture(&bundle.join("sh"));
    fs::write(
        bundle.join("manifest.toml"),
        "name = \"meter-test\"\nentry = \"sh\"\n",
    )
    .unwrap();
    for code in [0, 17] {
        let aid = librongos::spawn(&abi::AgentSpec {
            bundle_path: bundle.to_string_lossy().into_owned(),
            args: vec!["-c".into(), format!("exit {code}")],
            quota: abi::Quota {
                tokens: 50,
                ..abi::Quota::unspecified()
            },
            ..Default::default()
        })
        .unwrap();
        let register = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(register["Register"]["aid"], aid);
        if code == 17 {
            let limit = std::time::Instant::now() + Duration::from_secs(3);
            while librongos::info(aid).unwrap().state != abi::AgentState::Zombie {
                assert!(std::time::Instant::now() < limit);
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(agentd::table::ZOMBIE_GRACE - Duration::from_secs(1));
        }
        assert_eq!(librongos::wait(aid).unwrap().code, Some(code));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(3))
                .expect("missing gateway exit evidence"),
            serde_json::json!({"AgentExited": {"aid": aid}})
        );
        assert!(matches!(
            librongos::wait(aid),
            Err(librongos::AbiError::NoSuchAgent)
        ));
    }
    peer.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
