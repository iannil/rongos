//! 线 2:SIGHUP 热重载的集成测试(规格 §6.5)。
//! 起真实的 gateway 二进制,改 env 文件,发 SIGHUP,核对先后两行 `gateway: route=`。

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn wait_for(path: &std::path::Path, what: &str) {
    let start = Instant::now();
    while !path.exists() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what} 10 秒内没出现");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn sighup_reloads_route_from_the_env_file() {
    let dir = std::env::temp_dir().join(format!("gw-reload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("gateway.sock");
    let env_file = dir.join("gateway.env");
    let pid_file = dir.join("gateway.pid");
    let proc_dir = dir.join("agents");
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(&env_file, "# 空配置:远端未配置,也没有本地\n").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_gateway"))
        .env_remove("RONGOS_LLM_ROUTE")
        .env_remove("RONGOS_LLM_LOCAL_UPSTREAM")
        .env_remove("RONGOS_LLM_LOCAL_MODEL")
        .env_remove("RONGOS_LLM_UPSTREAM")
        .env_remove("RONGOS_LLM_PROVIDER")
        .env_remove("RONGOS_LLM_MODEL")
        .env_remove("RONGOS_LLM_KEY_FILE")
        .env_remove("RONGOS_LLM_API_KEY")
        .env_remove("RONGOS_ANTHROPIC_KEY")
        .env_remove("RONGOS_ANTHROPIC_KEY_FILE")
        .env_remove("RONGOS_LLM_PROBE")
        .env_remove("RONGOS_GATEWAY_METRICS_ADDR")
        .env("RONGOS_GATEWAY_SOCK", &sock)
        .env("RONGOS_PROC_DIR", &proc_dir)
        .env("RONGOS_LEDGER_PATH", dir.join("ledger.json"))
        .env("RONGOS_LLM_ENV_FILE", &env_file)
        .env("RONGOS_LLM_PID_FILE", &pid_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // stdout 与 stderr 各一个读线程,只把 route 行送进同一个通道(两行都在 stderr,先后不乱)
    let (tx, rx) = mpsc::channel::<String>();
    let mut readers = Vec::new();
    for s in [
        Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().unwrap()) as Box<dyn Read + Send>,
    ] {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for line in BufReader::new(s).lines().map_while(Result::ok) {
                if line.starts_with("gateway: route=") {
                    let _ = tx.send(line);
                }
            }
        }));
    }
    drop(tx);

    wait_for(&sock, "gateway.sock");
    wait_for(&pid_file, "gateway.pid");
    let pid: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    assert_eq!(pid, child.id() as i32, "pid 文件里应是网关自己的 pid");

    let first = rx.recv_timeout(Duration::from_secs(10)).expect("启动后应打一行 route=");
    assert_eq!(first, "gateway: route=remote-only local=none local_model=none");

    std::fs::write(
        &env_file,
        "RONGOS_LLM_ROUTE=local-only\nRONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\nRONGOS_LLM_LOCAL_MODEL=test\n",
    )
    .unwrap();
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);

    let second = rx.recv_timeout(Duration::from_secs(10)).expect("SIGHUP 后应再打一行 route=");
    assert_eq!(second, "gateway: route=local-only local=http://127.0.0.1:8902/v1/chat/completions local_model=test");

    // SIGHUP 的默认动作是终止进程:能走到这里说明处理函数装上了
    assert!(child.try_wait().unwrap().is_none(), "SIGHUP 不应终止网关");

    let _ = child.kill();
    let _ = child.wait();
    for r in readers {
        let _ = r.join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
