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

/// M-3:启动与每次重载后,上游是 https 却没有 key 就打这一行(逐字取自 gateway/src/lib.rs)。
const NO_KEY_WARNING: &str = "gateway: 未配置上游 API Key(RONGOS_LLM_KEY_FILE/RONGOS_ANTHROPIC_KEY_FILE),外网 LLM 调用不可用";

fn recv_line(rx: &mpsc::Receiver<String>) -> String {
    rx.recv_timeout(Duration::from_secs(10)).expect("10 秒内应有一行 gateway: ")
}

/// 收到下一行 route= 为止;顺带数这一批里的警告行,返回这一批是否出现过警告。
fn recv_until_route(rx: &mpsc::Receiver<String>, warnings: &mut usize) -> bool {
    let mut saw = false;
    for _ in 0..20 {
        let line = recv_line(rx);
        if line == NO_KEY_WARNING {
            *warnings += 1;
            saw = true;
            continue;
        }
        if line.starts_with("gateway: route=") {
            return saw;
        }
    }
    panic!("20 行内没等到 route= 行");
}

#[test]
fn sighup_warns_again_when_the_key_is_missing() {
    let dir = std::env::temp_dir().join(format!("gw-reload-nokey-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("gateway.sock");
    let env_file = dir.join("gateway.env");
    let pid_file = dir.join("gateway.pid");
    let proc_dir = dir.join("agents");
    let key_file = dir.join("key");
    std::fs::create_dir_all(&proc_dir).unwrap();
    // key 文件一开始不存在:上游是 https 却没有 key
    std::fs::write(
        &env_file,
        format!(
            "RONGOS_LLM_UPSTREAM=https://api.example.com/v1/chat/completions\nRONGOS_LLM_KEY_FILE={}\n",
            key_file.display()
        ),
    )
    .unwrap();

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

    // 只把 stderr 里以 "gateway: " 开头的行送进通道;stdout 另起线程读掉,不进通道(免得跨流乱序)
    let stderr = child.stderr.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    let err_reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if line.starts_with("gateway: ") {
                let _ = tx.send(line);
            }
        }
    });
    let out_reader = std::thread::spawn(move || {
        for _ in BufReader::new(stdout).lines().map_while(Result::ok) {}
    });

    wait_for(&sock, "gateway.sock");
    wait_for(&pid_file, "gateway.pid");
    let pid: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    assert_eq!(pid, child.id() as i32, "pid 文件里应是网关自己的 pid");

    // 启动:先警告,再 route 行
    assert_eq!(recv_line(&rx), NO_KEY_WARNING, "启动时没 key 应先打警告");
    let route = recv_line(&rx);
    assert!(route.starts_with("gateway: route="), "警告之后应是 route 行,实际:{route}");
    let mut warnings = 1;

    // 写上 key:重载只打 route 行,不再警告
    std::fs::write(&key_file, "sk-test\n").unwrap();
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    let saw = recv_until_route(&rx, &mut warnings);
    assert!(!saw, "有 key 时重载不该再打警告");
    assert_eq!(warnings, 1, "到此为止警告行总数仍是 1");

    // 删掉 key:重载应先警告,再打 route 行
    std::fs::remove_file(&key_file).unwrap();
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    let saw = recv_until_route(&rx, &mut warnings);
    assert!(saw, "key 文件删掉后重载应先打警告");
    assert_eq!(warnings, 2, "警告行总数应为 2");

    assert!(child.try_wait().unwrap().is_none(), "SIGHUP 不应终止网关");

    let _ = child.kill();
    let _ = child.wait();
    let _ = err_reader.join();
    let _ = out_reader.join();
    let _ = std::fs::remove_dir_all(&dir);
}
