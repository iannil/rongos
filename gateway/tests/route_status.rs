//! 15.3 / 8.09:RouteStatus 的真实 UDS 集成测试。
//! 起真实 gateway 二进制,核验无密钥快照、SIGHUP 重载后的实时状态与托管 agent 门禁。

use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const FAKE_KEY: &str = "sk-test-no-secret";

fn wait_for(path: &std::path::Path, what: &str) {
    let start = Instant::now();
    while !path.exists() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what} 10 秒内没出现");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn query_route_status() -> Result<abi::GatewayResponse, String> {
    let sock = abi::gateway_sock_path();
    let mut s = UnixStream::connect(&sock).map_err(|e| format!("{e}"))?;
    abi::write_msg(&mut s, &abi::GatewayRequest::RouteStatus).map_err(|e| format!("{e}"))?;
    abi::read_msg::<abi::GatewayResponse>(&mut s).map_err(|e| format!("{e}"))
}

#[test]
fn route_status_reports_live_config_reloads_and_denies_managed_agent() {
    let dir = std::env::temp_dir().join(format!("gw-route-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("gateway.sock");
    let env_file = dir.join("gateway.env");
    let pid_file = dir.join("gateway.pid");
    let proc_dir = dir.join("agents");
    let key_file = dir.join("key");
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(&key_file, format!("{FAKE_KEY}\n")).unwrap();
    std::fs::write(
        &env_file,
        format!(
            "RONGOS_LLM_ROUTE=remote-only\n\
             RONGOS_LLM_PROVIDER=openai\n\
             RONGOS_LLM_UPSTREAM=http://127.0.0.1:9/v1/chat/completions\n\
             RONGOS_LLM_MODEL=glm\n\
             RONGOS_LLM_MODEL_ALIASES=glm=glm-4.5\n\
             RONGOS_LLM_KEY_FILE={}\n\
             RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\n\
             RONGOS_LLM_LOCAL_MODEL=8b\n\
             RONGOS_EMBEDDING_UPSTREAM=http://127.0.0.1:9/v1/embeddings\n\
             RONGOS_EMBEDDING_MODEL=emb\n",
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
        .env_remove("RONGOS_LLM_MODEL_ALIASES")
        .env_remove("RONGOS_LLM_KEY_FILE")
        .env_remove("RONGOS_LLM_API_KEY")
        .env_remove("RONGOS_ANTHROPIC_KEY")
        .env_remove("RONGOS_ANTHROPIC_KEY_FILE")
        .env_remove("RONGOS_LLM_PROBE")
        .env_remove("RONGOS_GATEWAY_METRICS_ADDR")
        .env_remove("RONGOS_EMBEDDING_UPSTREAM")
        .env_remove("RONGOS_EMBEDDING_MODEL")
        .env("RONGOS_GATEWAY_SOCK", &sock)
        .env("RONGOS_PROC_DIR", &proc_dir)
        .env("RONGOS_LEDGER_PATH", dir.join("ledger.json"))
        .env("RONGOS_LLM_ENV_FILE", &env_file)
        .env("RONGOS_LLM_PID_FILE", &pid_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    wait_for(&sock, "gateway.sock");
    wait_for(&pid_file, "gateway.pid");
    let pid: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    assert_eq!(pid, child.id() as i32, "pid 文件里应是网关自己的 pid");

    std::env::set_var("RONGOS_GATEWAY_SOCK", &sock);

    // 启动后:无密钥快照字段正确,且序列化文本不泄露 key/上游 URL
    let resp = query_route_status().unwrap();
    let text = serde_json::to_string(&resp).unwrap();
    assert!(!text.contains(FAKE_KEY), "响应不得含 key 值: {text}");
    assert!(!text.contains("127.0.0.1:9"), "响应不得含上游 URL: {text}");
    match resp {
        abi::GatewayResponse::RouteStatus {
            route,
            provider,
            model,
            remote_configured,
            api_key_present,
            local_configured,
            embedding_configured,
            model_aliased,
        } => {
            assert_eq!(route, "remote-only");
            assert_eq!(provider, "openai");
            assert_eq!(model, "glm-4.5", "模型别名解析后的目标");
            assert!(remote_configured);
            assert!(api_key_present);
            assert!(local_configured);
            assert!(embedding_configured);
            assert!(model_aliased);
        }
        other => panic!("期望 RouteStatus,得到 {other:?}"),
    }

    // 改 env 文件并 SIGHUP:轮询看到新路由与新字段
    std::fs::write(
        &env_file,
        "RONGOS_LLM_ROUTE=local-only\n\
         RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\n\
         RONGOS_LLM_LOCAL_MODEL=8b\n",
    )
    .unwrap();
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0, "发 SIGHUP 失败");

    let start = Instant::now();
    let mut reloaded_ok = false;
    let mut last = None;
    while start.elapsed() < Duration::from_secs(10) {
        match query_route_status() {
            Ok(abi::GatewayResponse::RouteStatus { route, .. }) if route == "local-only" => {
                reloaded_ok = true;
                break;
            }
            other => {
                last = Some(other);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    assert!(reloaded_ok, "SIGHUP 后 10 秒内没看到新路由 local-only: {last:?}");

    match query_route_status().unwrap() {
        abi::GatewayResponse::RouteStatus {
            route,
            provider,
            model,
            remote_configured,
            api_key_present,
            local_configured,
            embedding_configured,
            model_aliased,
        } => {
            assert_eq!(route, "local-only");
            assert_eq!(provider, "anthropic", "未配 provider 回默认 Anthropic");
            assert_eq!(model, "claude-sonnet-5-5");
            assert!(!remote_configured, "新配置没有 key 也没有自定义上游");
            assert!(!api_key_present);
            assert!(local_configured);
            assert!(!embedding_configured);
            assert!(!model_aliased, "新配置没有别名表");
        }
        other => panic!("期望 RouteStatus,得到 {other:?}"),
    }

    #[cfg(target_os = "linux")]
    {
        // 托管 agent(本测试进程的 pid 被 procexport 映射到 aid=7)不得读取网关配置状态
        std::fs::write(
            proc_dir.join("7"),
            format!("aid=7\nparent=0\nname=x\nstate=Running\npid={}\n", std::process::id()),
        )
        .unwrap();
        match query_route_status() {
            Ok(abi::GatewayResponse::Err { code, message }) => {
                assert_eq!(code, abi::EPERM);
                assert!(message.contains("托管 agent"), "{message}");
                assert!(!message.contains(FAKE_KEY));
            }
            other => panic!("期望托管 agent 被 EPERM 拒绝,得到 {other:?}"),
        }
    }

    assert!(child.try_wait().unwrap().is_none(), "SIGHUP 不应终止网关");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
