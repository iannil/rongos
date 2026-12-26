use std::io::Write;
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

#[test]
fn control_deadline_is_shared_by_rpc_frames_but_wait_is_unchanged() {
    let path = format!(
        "/tmp/rg-control-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let server = UnixListener::bind(&path).unwrap();
    std::env::set_var("RONGOS_SOCK", &path);
    let peer = std::thread::spawn(move || {
        let (mut hold, _) = server.accept().unwrap();
        assert!(matches!(
            abi::read_msg(&mut hold).unwrap(),
            abi::Request::List
        ));
        std::thread::sleep(Duration::from_millis(60));
        abi::write_msg(&mut hold, &abi::Response::List(vec![])).unwrap();
        let (mut slow, _) = server.accept().unwrap();
        assert!(matches!(
            abi::read_msg(&mut slow).unwrap(),
            abi::Request::Logs { .. }
        ));
        for b in [20, 0, 0, 0] {
            std::thread::sleep(Duration::from_millis(80));
            if slow.write_all(&[b]).is_err() {
                break;
            }
        }
        let (mut wait, _) = server.accept().unwrap();
        assert!(matches!(
            abi::read_msg(&mut wait).unwrap(),
            abi::Request::Wait { .. }
        ));
        abi::write_msg(
            &mut wait,
            &abi::Response::Status(abi::ExitStatus {
                code: Some(0),
                signal: None,
                reason: abi::ExitReason::Normal,
            }),
        )
        .unwrap();
        let (_blocked, _) = server.accept().unwrap();
        std::thread::sleep(Duration::from_millis(600));
    });
    let start = Instant::now();
    librongos::with_control_deadline(start + Duration::from_millis(200), || {
        assert!(librongos::list().unwrap().is_empty());
        assert!(matches!(
            librongos::logs(1, 2),
            Err(librongos::AbiError::Io(_))
        ));
        assert!(start.elapsed() < Duration::from_millis(350));
        assert!(librongos::info(1).is_err());
        assert_eq!(librongos::wait(1).unwrap().code, Some(0));
    });
    let spec = abi::AgentSpec {
        args: vec!["x".repeat(4 * 1024 * 1024)],
        ..Default::default()
    };
    let start = Instant::now();
    librongos::with_control_deadline(start + Duration::from_millis(250), || {
        assert!(matches!(
            librongos::spawn(&spec),
            Err(librongos::AbiError::Io(_))
        ));
    });
    assert!(start.elapsed() < Duration::from_millis(550));
    peer.join().unwrap();
    std::fs::remove_file(path).unwrap();
}
