//! P5 双特色分厂全真集成测试（零 Mock）：
//! 1. 特色分厂 (A) 嵌入式生产线：
//!    - 加载真实 Embedded LinePack，ToolHealthCheck 全部通过真实 MCP initialize 探活
//!    - 对真实交叉编译的 Linux musl ELF 二进制（worker）执行 emb_package_firmware
//!    - 校验 ELF 架构头识别准确（aarch64/x86_64），产出真实 SHA256SUMS 与 ab-slot.json（A/B 回滚配置）
//! 2. 特色分厂 (B) 构件式生产线 + 总厂公共资产复用：
//!    - 在共享资源库物理目录创建 2 个真实可执行构件（biz-sensor + integ-mqtt）
//!    - 注册资产并经总厂 AssetPromote 晋升（未晋升前正式组装被拒绝）
//!    - 在另一项目空间下执行 AssemblyExecute -> 产出真实 run.sh + deployment.manifest.json
//!      （宿主不执行产物；健康检查由受管 Agent 在沙箱内完成）

mod common;

use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::lines::{AssemblyPlan, DeployTarget, LineKind};
use factory_core::space::{Space, SpaceKind};
use factory_core::runtime::LocalLibrongosClient;
use factory_toolbus::{ToolProxyRequest, ToolProxyResponse};
use factoryd::{cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};
use std::path::PathBuf;

fn target_debug_dir() -> PathBuf {
    #[cfg(target_arch = "aarch64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/aarch64-unknown-linux-musl/debug");
    #[cfg(target_arch = "x86_64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug");
    PathBuf::from(dir)
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux musl worker artifacts and runtime Tool Proxy")]
fn p5_real_embedded_firmware_packager_and_component_assembly_e2e() {
    let bin_dir = target_debug_dir();
    let worker_elf = bin_dir.join("worker");
    assert!(worker_elf.is_file(), "缺少真实交叉编译 ELF 产物: {}", worker_elf.display());

    let dir = std::env::temp_dir().join(format!("rongos-p5-bf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let shared_root = dir.join("shared");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&shared_root).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    // 指向真实编译目录，确保 LinePack 零占位路径
    std::env::set_var("RONGOS_BIN_DIR", &bin_dir);

    let mut svc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        shared_root.clone(),
        dir.clone(),
    )
    .expect("测试目录状态可加载");
    // Tool Proxy 需要对端 pid 与 aid 吻合：把 aid=1 映射到测试进程自身
    let proc_dir = dir.join("proc");
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(
        proc_dir.join("1"),
        format!("aid=1\nparent=0\npid={}\n", std::process::id()),
    )
    .unwrap();
    svc.proc_dir = proc_dir;

    // —— 1. 特色分厂 (A) 嵌入式生产线 ——
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::LineLoadPack { kind: LineKind::Embedded }),
        FactoryResponse::LineLoaded { kind: LineKind::Embedded, loaded_plugins: 2 }
    ));
    match svc.handle_uds(UdsCaller::root(None), FactoryRequest::ToolHealthCheck) {
        FactoryResponse::ToolHealth(reports) => {
            assert_eq!(reports.len(), 2);
            for r in &reports {
                assert!(r.healthy, "嵌入式插件 {} 探活失败: {}", r.id, r.detail);
            }
        }
        other => panic!("预期 ToolHealth: {other:?}"),
    }

    // 执行真实 ELF 架构校验 + A/B 固件打包（SHA256SUMS + ab-slot.json）
    std::fs::copy(&worker_elf, ws.join("worker")).unwrap();
    svc.proxy.grant(1, ["emb.sim".to_string()], ws.clone());
    let fw_out = match svc.handle_uds(
        UdsCaller::root(Some(std::process::id())),
        FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
        aid: 1,
        slot: "emb.sim".into(),
        method: "emb_package_firmware".into(),
        arguments: serde_json::json!({
            "binary_path": "worker",
            "output_dir": "fw-rel-v1"
        }),
    })) {
        FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => output,
        other => panic!("嵌入式固件打包失败: {other:?}"),
    };
    assert_eq!(fw_out["ok"], serde_json::json!(true), "fw_out: {fw_out}");
    #[cfg(target_arch = "aarch64")]
    assert_eq!(fw_out["arch"], serde_json::json!("aarch64"));
    #[cfg(target_arch = "x86_64")]
    assert_eq!(fw_out["arch"], serde_json::json!("x86_64"));
    let fw_dir = ws.join("fw-rel-v1");
    assert!(fw_dir.join("SHA256SUMS").is_file());
    let ab_json = std::fs::read_to_string(fw_dir.join("ab-slot.json")).unwrap();
    assert!(ab_json.contains("\"rollback_max_failures\": 3"), "ab-slot.json:\n{ab_json}");

    // —— 2. 特色分厂 (B) 构件式生产线 + 公共资产跨项目复用 ——
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::LineLoadPack { kind: LineKind::Component }),
        FactoryResponse::LineLoaded { kind: LineKind::Component, loaded_plugins: 2 }
    ));

    // 在物理共享资源库创建 2 个真实可执行构件
    let c1_dir = shared_root.join("components/biz-sensor");
    let c2_dir = shared_root.join("components/integ-mqtt");
    std::fs::create_dir_all(&c1_dir).unwrap();
    std::fs::create_dir_all(&c2_dir).unwrap();
    let marker = dir.join("host-executed.marker");
    std::fs::write(
        c1_dir.join("hook.sh"),
        format!("#!/bin/sh\necho \"BIZ_SENSOR_OK:$1\"\ntouch \"{}\"\n", marker.display()),
    )
    .unwrap();
    std::fs::write(
        c2_dir.join("hook.sh"),
        format!("#!/bin/sh\necho \"INTEG_MQTT_OK:$1\"\ntouch \"{}\"\n", marker.display()),
    )
    .unwrap();

    svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetRegister(AssetRecord {
        id: "biz-sensor".into(),
        kind: AssetKind::Component,
        name: "业务传感器构件".into(),
        version: "1.0.0".into(),
        rel_path: "components/biz-sensor".into(),
        source_line: "component".into(),
        space_id: String::new(),
        shared_verified: false,
        tags: vec!["edge".into()],
    }));
    svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetRegister(AssetRecord {
        id: "integ-mqtt".into(),
        kind: AssetKind::Component,
        name: "MQTT 集成构件".into(),
        version: "1.0.0".into(),
        rel_path: "components/integ-mqtt".into(),
        source_line: "component".into(),
        space_id: String::new(),
        shared_verified: false,
        tags: vec!["mqtt".into()],
    }));

    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
            id: "dept-reuse".into(),
            name: "复用部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: abi::Quota { tokens: 100_000, ..abi::Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        })),
        FactoryResponse::Ok
    ));
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
            id: "proj-reuse-b".into(),
            name: "复用项目 B".into(),
            parent_id: Some("dept-reuse".into()),
            kind: SpaceKind::Project,
            quota: abi::Quota { tokens: 50_000, ..abi::Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        })),
        FactoryResponse::Ok
    ));

    let plan = AssemblyPlan {
        app_id: "edge-iot-hub".into(),
        space_id: "proj-reuse-b".into(),
        line: LineKind::Component,
        component_asset_ids: vec!["biz-sensor".into(), "integ-mqtt".into()],
        target: DeployTarget::EdgeArm64,
    };

    // 未晋升前禁止正式组装
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssemblyExecute { plan: plan.clone() }),
        FactoryResponse::Err { code, .. } if code == abi::EINVAL
    ));

    // 经总厂晋升为公共资产后，在另一项目空间复用并真实组装（宿主不执行产物）
    svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetPromote { id: "biz-sensor".into() });
    svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetPromote { id: "integ-mqtt".into() });
    match svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssemblyExecute { plan }) {
        FactoryResponse::Assembled(res) => {
            assert!(res.manifest.ab_rollback);
            assert_eq!(res.manifest.components.len(), 2);
            assert_eq!(res.manifest.components[0].id, "biz-sensor");
            assert_eq!(res.manifest.components[0].files, 1);
            assert_eq!(res.manifest.components[1].id, "integ-mqtt");
            let out = PathBuf::from(&res.output_dir);
            let run = std::fs::read_to_string(out.join("run.sh")).unwrap();
            assert!(run.contains("sh \"$DIR/components/biz-sensor/hook.sh\" \"$MODE\""), "{run}");
            assert!(run.contains("sh \"$DIR/components/integ-mqtt/hook.sh\" \"$MODE\""), "{run}");
            assert!(run.contains("app_healthy=edge-iot-hub target=EdgeArm64 ab_rollback=true"), "{run}");
            assert!(out.join("deployment.manifest.json").is_file());
            assert!(!marker.exists(), "宿主不得执行构件脚本");

            // P5 闭环补齐:拼装器本身不执行脚本,改由 agentd 托管的沙箱 Agent 执行 run.sh --healthcheck 并断言 exit 0。
            let agentd_sock = dir.join("agentd.sock");
            let agentd_proc = dir.join("proc");
            let agentd_state = dir.join("runtime.json");
            let agentd_logs = dir.join("logs");
            let mut agentd = std::process::Command::new(env!("CARGO_BIN_EXE_agentd"))
                .env("RONGOS_SOCK", &agentd_sock)
                .env("RONGOS_PROC_DIR", &agentd_proc)
                .env("RONGOS_RUNTIME_STATE", &agentd_state)
                .env("RONGOS_AGENT_LOG_DIR", &agentd_logs)
                .env("RONGOS_GATEWAY_SOCK", dir.join("no-gw.sock"))
                .env("RONGOS_SANDBOX", "0")
                .env("RONGOS_CGROUP", "off")
                .stdin(std::process::Stdio::null())
                .spawn()
                .expect("拉起 agentd 执行分厂 B 健康检查");
            for _ in 0..100 {
                if std::os::unix::net::UnixStream::connect(&agentd_sock).is_ok() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let prev_sock = std::env::var_os("RONGOS_SOCK");
            std::env::set_var("RONGOS_SOCK", &agentd_sock);
            let bundle = dir.join("branch-b-bundle");
            std::fs::create_dir_all(&bundle).unwrap();
            let entry = bundle.join("sh");
            common::copy_shell_fixture(&entry);
            std::fs::write(
                bundle.join("manifest.toml"),
                "name = \"branch-b-hc\"\nversion = \"1.0.0\"\nentry = \"sh\"\n",
            )
            .unwrap();
            let spec = abi::AgentSpec {
                bundle_path: bundle.to_string_lossy().into_owned(),
                args: vec![
                    out.join("run.sh").to_string_lossy().into_owned(),
                    "--healthcheck".into(),
                ],
                parent: 0,
                quota: abi::Quota::default(),
                inherit: false,
                labels: Default::default(),
                ro_mounts: vec![],
                priority: 0,
            };
            let aid = librongos::spawn(&spec).expect("spawn branch-b healthcheck agent");
            let st = librongos::wait(aid).expect("wait branch-b healthcheck agent");
            let hc_log = std::fs::read_to_string(agentd_logs.join(format!("{aid}.log"))).unwrap_or_default();
            assert_eq!(st.code, Some(0), "run.sh --healthcheck 应退出 0,实际: {st:?}\nlog:\n{hc_log}");
            assert!(hc_log.contains("BIZ_SENSOR_OK:--healthcheck"), "缺构件1执行日志: {hc_log}");
            assert!(hc_log.contains("INTEG_MQTT_OK:--healthcheck"), "缺构件2执行日志: {hc_log}");
            assert!(
                hc_log.contains("app_healthy=edge-iot-hub target=EdgeArm64 ab_rollback=true"),
                "健康检查日志缺预期标记: {hc_log}"
            );
            assert!(marker.exists(), "受管 Agent 执行 run.sh --healthcheck 后应写入标记");
            let _ = agentd.kill();
            let _ = agentd.wait();
            if let Some(v) = prev_sock {
                std::env::set_var("RONGOS_SOCK", v);
            } else {
                std::env::remove_var("RONGOS_SOCK");
            }
        }
        other => panic!("真实构件组装失败: {other:?}"),
    }

    std::env::remove_var("RONGOS_BIN_DIR");
    let _ = std::fs::remove_dir_all(&dir);
}
