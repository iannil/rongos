//! P3 真实四态工具链与零停机热插拔集成测试（零 Mock）：
//! 1. 加载 4 份指向真实编译产物 `rongos-mcp-tools` 的 tools.d/*.toml
//! 2. 执行 ToolHealthCheck：全部 4 个插件通过真实 MCP initialize 探活
//! 3. 逐态执行真实 MCP 工具调用：
//!    - kb.docs:       kb_search 命中真实知识库文档
//!    - arch.model:    arch_validate 拦截未闭合 Mermaid、放行合规 4A 文档
//!    - sec.scan:      secret_scan 真实检出硬编码 sk- 密钥
//!    - obs.telemetry: health_probe 真实探测 factoryd HTTP /healthz 返回 200
//! 4. 零停机热替换：修改 stage1-kb.toml 版本至 0.2.0 并调用 ToolReload，无需重启服务立即生效

use factory_core::runtime::LocalLibrongosClient;
use factory_toolbus::{ToolProxyRequest, ToolProxyResponse};
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::net::TcpListener;
use std::time::Duration;

fn mcp_tools_bin() -> String {
    #[cfg(target_arch = "aarch64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/aarch64-unknown-linux-musl/debug/");
    #[cfg(target_arch = "x86_64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/");
    format!("{dir}rongos-mcp-tools")
}

#[test]
fn p3_real_toolchain_healthcheck_and_hot_swap() {
    let bin = mcp_tools_bin();
    assert!(std::path::Path::new(&bin).is_file(), "缺少真实二进制: {bin}");

    let dir = std::env::temp_dir().join(format!("rongos-p3-tc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tools_dir = dir.join("tools.d");
    let ws = dir.join("workspace");
    std::fs::create_dir_all(&tools_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    // 准备真实测试工件
    std::fs::write(ws.join("kb_guide.md"), "# RongOS 规范\n所有业务 Agent 必须零外网。\n").unwrap();
    std::fs::write(
        ws.join("arch_good.md"),
        "# 4A 架构\n## 边界\n微内核边界。\n## 接口\n```mermaid\nflowchart LR\nA-->B\n```\n",
    )
    .unwrap();
    std::fs::write(ws.join("arch_bad.md"), "# 草稿\n```mermaid\nflowchart LR\n").unwrap();
    std::fs::write(ws.join("leak.env"), "API_KEY=sk-live-secret-99999\n").unwrap();

    // health_probe 的 URL 白名单要写进清单，端口必须先定
    let probe_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    // 写入覆盖四态的 4 份 tools.d/*.toml
    let write_toml = |file: &str, id: &str, stage: &str, slot: &str, ver: &str, method: &str, extra: &str| {
        let body = format!(
            "id = \"{id}\"\nname = \"{id}\"\nstage = \"{stage}\"\nslot = \"{slot}\"\nversion = \"{ver}\"\n\n[transport]\nkind = \"mcp_stdio\"\ncommand = \"{bin}\"\nargs = [\"--root\", \"{}\"]\nroot = \"{}\"\n\n[policy]\nread_only = true\ndefault_wall_ms = 15000\n\n[[methods]]\nname = \"{method}\"\nkind = \"read\"\n{extra}\n",
            ws.display(),
            ws.display()
        );
        std::fs::write(tools_dir.join(file), body).unwrap();
    };
    let kb_extra = "url_args = []\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"query\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.query]\ntype = \"string\"\n";
    let arch_extra = "path_args = [\"path\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"path\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.path]\ntype = \"string\"\n";
    let sec_extra = "[methods.args_schema]\ntype = \"object\"\nadditionalProperties = false\n";
    let obs_extra = format!("url_args = [\"url\"]\nurl_allowlist = [\"http://127.0.0.1:{probe_port}/\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"url\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.url]\ntype = \"string\"\n");

    write_toml("stage1-kb.toml", "kb-v1", "project_mgmt", "kb.docs", "0.1.0", "kb_search", kb_extra);
    write_toml("stage2-arch.toml", "arch-v1", "arch_design", "arch.model", "0.1.0", "arch_validate", arch_extra);
    write_toml("stage3-sec.toml", "sec-v1", "dev_build", "sec.scan", "0.1.0", "secret_scan", sec_extra);
    write_toml("stage5-obs.toml", "obs-v1", "ops_maintain", "obs.telemetry", "0.1.0", "health_probe", &obs_extra);

    let mut svc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        tools_dir.clone(),
        dir.join("shared"),
    );

    // 1. 真实健康检查：全部 4 个插件必须 healthy=true
    match svc.handle(FactoryRequest::ToolHealthCheck) {
        FactoryResponse::ToolHealth(reports) => {
            assert_eq!(reports.len(), 4);
            for r in &reports {
                assert!(r.healthy, "插件 {} 不健康: {}", r.id, r.detail);
            }
        }
        other => panic!("预期 ToolHealth: {other:?}"),
    }

    // 授予测试 aid=1 全部槽位
    svc.proxy.grant(
        1,
        [
            "kb.docs".to_string(),
            "arch.model".to_string(),
            "sec.scan".to_string(),
            "obs.telemetry".to_string(),
        ],
    );

    let snap = svc.efficiency_snapshot();
    let mut invoke = |slot: &str, method: &str, arguments: serde_json::Value| -> serde_json::Value {
        match svc.handle(FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
            aid: 1,
            slot: slot.into(),
            method: method.into(),
            arguments,
        })) {
            FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => output,
            other => panic!("工具 {slot}/{method} 调用失败: {other:?}"),
        }
    };

    // kb_search
    let r1 = invoke("kb.docs", "kb_search", serde_json::json!({ "query": "零外网" }));
    assert!(r1["count"].as_u64().unwrap_or(0) >= 1, "kb_search: {r1}");

    // arch_validate (合规通过 + 未闭合 Mermaid 拦截)
    let r2_ok = invoke("arch.model", "arch_validate", serde_json::json!({ "path": "arch_good.md" }));
    assert_eq!(r2_ok["passed"], serde_json::json!(true), "arch_good: {r2_ok}");
    let r2_bad = invoke("arch.model", "arch_validate", serde_json::json!({ "path": "arch_bad.md" }));
    assert_eq!(r2_bad["passed"], serde_json::json!(false), "arch_bad: {r2_bad}");

    // secret_scan 真实检出 sk- 泄露
    let r3 = invoke("sec.scan", "secret_scan", serde_json::json!({}));
    assert_eq!(r3["clean"], serde_json::json!(false), "应检出 leak.env 密钥: {r3}");
    assert!(r3["findings_count"].as_u64().unwrap_or(0) >= 1);

    // health_probe：启动真实 factoryd HTTP /healthz 并探测
    factoryd::http::spawn_http_server(format!("127.0.0.1:{probe_port}"), move || snap.clone());
    std::thread::sleep(Duration::from_millis(50));
    let r5 = invoke(
        "obs.telemetry",
        "health_probe",
        serde_json::json!({ "url": format!("http://127.0.0.1:{probe_port}/healthz") }),
    );
    assert_eq!(r5["healthy"], serde_json::json!(true), "health_probe: {r5}");
    assert_eq!(r5["status"], serde_json::json!(200));

    // 4. 零停机热替换：更新 stage1-kb.toml 至 0.2.0 并 ToolReload，不重启服务立即生效
    write_toml("stage1-kb.toml", "kb-v2-hotswap", "project_mgmt", "kb.docs", "0.2.0", "kb_search", kb_extra);
    assert!(matches!(svc.handle(FactoryRequest::ToolReload), FactoryResponse::Ok));
    let active_kb = svc.tools.get_slot("kb.docs").unwrap();
    assert_eq!(active_kb.id, "kb-v2-hotswap");
    assert_eq!(active_kb.version, "0.2.0");

    let _ = std::fs::remove_dir_all(&dir);
}
