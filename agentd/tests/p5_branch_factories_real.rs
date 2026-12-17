//! P5 双特色分厂全真集成测试（零 Mock）：
//! 1. 特色分厂 (A) 嵌入式生产线：
//!    - 加载真实 Embedded LinePack，ToolHealthCheck 全部通过真实 MCP initialize 探活
//!    - 对真实交叉编译的 Linux musl ELF 二进制（worker）执行 emb_package_firmware
//!    - 校验 ELF 架构头识别准确（aarch64/x86_64），产出真实 SHA256SUMS 与 ab-slot.json（A/B 回滚配置）
//! 2. 特色分厂 (B) 构件式生产线 + 总厂公共资产复用：
//!    - 在共享资源库物理目录创建 2 个真实可执行构件（biz-sensor + integ-mqtt）
//!    - 注册资产并经总厂 AssetPromote 晋升（未晋升前正式组装被拒绝）
//!    - 在另一项目空间下执行 AssemblyExecuteAndVerify -> 产出真实 run.sh + deployment.manifest.json
//!      并真实执行 run.sh --healthcheck 返回 exit=0 与两构件签名输出

use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::lines::{AssemblyPlan, DeployTarget, LineKind};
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
    );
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
    std::fs::write(c1_dir.join("hook.sh"), "#!/bin/sh\necho \"BIZ_SENSOR_OK:$1\"\n").unwrap();
    std::fs::write(c2_dir.join("hook.sh"), "#!/bin/sh\necho \"INTEG_MQTT_OK:$1\"\n").unwrap();

    svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetRegister(AssetRecord {
        id: "biz-sensor".into(),
        kind: AssetKind::Component,
        name: "业务传感器构件".into(),
        version: "1.0.0".into(),
        rel_path: "components/biz-sensor".into(),
        source_line: "component".into(),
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
        shared_verified: false,
        tags: vec!["mqtt".into()],
    }));

    let plan = AssemblyPlan {
        app_id: "edge-iot-hub".into(),
        space_id: "proj-reuse-b".into(),
        line: LineKind::Component,
        component_asset_ids: vec!["biz-sensor".into(), "integ-mqtt".into()],
        target: DeployTarget::EdgeArm64,
    };

    // 未晋升前禁止正式组装
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssemblyExecuteAndVerify {
            plan: plan.clone(),
            require_verified: true,
        }),
        FactoryResponse::Err { code, .. } if code == abi::EINVAL
    ));

    // 经总厂晋升为公共资产后，在另一项目空间复用并真实组装 + 运行健康检查
    svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetPromote { id: "biz-sensor".into() });
    svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetPromote { id: "integ-mqtt".into() });
    match svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssemblyExecuteAndVerify {
        plan,
        require_verified: true,
    }) {
        FactoryResponse::Assembled(res) => {
            assert!(res.healthcheck_passed);
            assert!(res.manifest.ab_rollback);
            assert!(res.healthcheck_output.contains("BIZ_SENSOR_OK:--healthcheck"));
            assert!(res.healthcheck_output.contains("INTEG_MQTT_OK:--healthcheck"));
            assert!(res.healthcheck_output.contains("app_healthy=edge-iot-hub"));
            assert!(PathBuf::from(&res.output_dir).join("deployment.manifest.json").is_file());
        }
        other => panic!("真实构件组装失败: {other:?}"),
    }

    std::env::remove_var("RONGOS_BIN_DIR");
    let _ = std::fs::remove_dir_all(&dir);
}
