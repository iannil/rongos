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
use factory_core::blueprint::BlueprintSource;
use factory_core::build::{CaseResult, ContextSource, PerfMetric, RunKind, RunOutcome, WorkRef};
use factory_core::design::{InterfaceDirection, InterfaceRef, Tradeoff, ViewKind};
use factory_core::dsl::DslInterfaces;
use factory_core::firmware::FirmwareArch;
use factory_core::lines::{AssemblyPlan, DeployTarget, LineKind};
use factory_core::market::{ComponentCategory, LicenseRef, QualityRef, SourceRef};
use factory_core::provenance::ToolIdentity;
use factory_core::requirements::ItemPlan;
use factory_core::space::{Space, SpaceKind};
use factory_core::runtime::LocalLibrongosClient;
use factory_toolbus::proxy::LocalToolExecutor;
use factory_toolbus::{ToolProxyRequest, ToolProxyResponse};
use factoryd::{cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};
use std::path::PathBuf;

type P5Service = FactoryService<LocalLibrongosClient, LocalToolExecutor>;

/// 身份源：两个不同主体（人审确认不得自审），角色均为 admin（测试只验证流程，不验证岗位分离）
const P5_ACTORS_TOML: &str = r#"[[actor]]
uid = 1001
name = "alice"
role = "admin"
[[actor]]
uid = 1002
name = "carol"
role = "admin"
"#;

fn p5_caller(uid: u32) -> UdsCaller {
    UdsCaller { uid, gid: uid, pid: None }
}

fn p5_license() -> LicenseRef {
    LicenseRef { license_id: "apache-2.0".into(), text_ref: "licenses/apache-2.0.txt".into() }
}

fn p5_source() -> SourceRef {
    SourceRef {
        source_commit: "c0".into(),
        tool: ToolIdentity { vendor: "rongos".into(), tool_id: "cargo".into(), version: "1.85".into() },
        source_ref: "src/comp".into(),
    }
}

fn p5_reports(tag: &str) -> Vec<String> {
    (0..4).map(|i| format!("{tag}-rep-{i}")).collect()
}

fn p5_ifref(candidate_id: &str, interface_id: &str, version: &str) -> InterfaceRef {
    InterfaceRef {
        candidate_id: candidate_id.into(),
        interface_id: interface_id.into(),
        version: version.into(),
    }
}

/// 10.1 报告闸门前置链（与 daemon 10.1 测试夹具的等价请求）：在 `space` 内为制品摘要
/// `digest` 登记一条当前有效通过构建 `bld-{tag}`——需求条目 → 候选 / 受控接口 → 上下文 /
/// 变更 / 差异 / 人审确认 / 项目 / 用例 → 隔离构建 → 四类通过运行 → `BuildPass`。
/// `author` 与 `reviewer` 须为不同主体。
fn promotion_gate_build_in(
    svc: &mut P5Service,
    author: UdsCaller,
    reviewer: UdsCaller,
    space: &str,
    digest: &str,
    tag: &str,
) {
    let item = format!("set-{tag}-0001");
    let cand = format!("cand-{tag}");
    let ifc = format!("ifc-{tag}");
    let elem = format!("elem-{tag}");
    let ctx = format!("ctx-{tag}");
    let chg = format!("chg-{tag}");
    let diff = format!("diff-{tag}");
    let cfm = format!("cfm-{tag}");
    let proj = format!("proj-{tag}");
    let case = format!("case-{tag}");
    let build = format!("bld-{tag}");

    let r = svc.handle_uds(
        author,
        FactoryRequest::RequirementImport {
            organization: "alpha".into(),
            space_id: space.into(),
            set_id: format!("set-{tag}"),
            rev: 1,
            source_id: "src-1".into(),
            source_anchor: "p3#7".into(),
            source_text: "1. 支持离线推理；断网冷启成功率不低于 95%\n2. 审计日志留存 180 天\n（3）密钥文件权限 0600\n(4) 禁止明文回显密钥".into(),
            items: vec![
                ItemPlan { acceptance: vec!["支持离线推理".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["断网冷启成功率不低于 95%".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["审计留存 180 天".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 3 },
                ItemPlan { acceptance: vec!["密钥文件权限 0600".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
                ItemPlan { acceptance: vec!["不回显明文密钥".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
            ],
        },
    );
    assert!(matches!(r, FactoryResponse::Requirement(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::DesignCandidateRegister {
            organization: "alpha".into(),
            space_id: space.into(),
            candidate_id: cand.clone(),
            requirement_items: vec![item.clone()],
            summary: format!("候选 {cand} 方案摘要"),
            tradeoffs: vec![Tradeoff {
                option: "本地推理".into(),
                cost: "内存占用".into(),
                rationale: "断网可用".into(),
            }],
            requires_external_receipt: false,
        },
    );
    assert!(matches!(r, FactoryResponse::DesignCandidate(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::DesignElementRegister {
            organization: "alpha".into(),
            space_id: space.into(),
            element_id: elem.clone(),
            view: ViewKind::Application,
            element_type: "ApplicationComponent".into(),
            anchor: format!("arch#{tag}"),
        },
    );
    assert!(matches!(r, FactoryResponse::DesignElement(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::DesignInterfaceRegister {
            organization: "alpha".into(),
            space_id: space.into(),
            candidate_id: cand.clone(),
            interface_id: ifc.clone(),
            version: "v1".into(),
            direction: InterfaceDirection::Inbound,
            protocol: "grpc".into(),
            endpoint_element_id: elem,
            contract_digest: format!("dg-{ifc}-v1"),
            requires_external_receipt: false,
        },
    );
    assert!(matches!(r, FactoryResponse::DesignInterface(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::DesignInterfaceControl {
            organization: "alpha".into(),
            candidate_id: cand.clone(),
            interface_id: ifc.clone(),
            version: "v1".into(),
        },
    );
    assert!(matches!(r, FactoryResponse::DesignInterfaceControl(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::BuildContextRegister {
            organization: "alpha".into(),
            space_id: space.into(),
            context_id: ctx.clone(),
            work: WorkRef::RequirementItem { item_id: item.clone() },
            source_commit: "c0".into(),
            commit_digest: format!("dg-c0-{tag}"),
            source: ContextSource::Ide,
        },
    );
    assert!(matches!(r, FactoryResponse::BuildContext(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::BuildChangeRegister {
            organization: "alpha".into(),
            space_id: space.into(),
            change_id: chg.clone(),
            context_id: ctx,
            context_version: 1,
            requirement_items: vec![item.clone()],
            candidate_id: Some(cand.clone()),
            baseline_commit: "b0".into(),
            proposed_commit: "p0".into(),
            commit_digest: format!("dg-p0-{tag}"),
            patch_digest: format!("dg-patch-{tag}"),
            patch: "diff --git a/x b/x".into(),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildChange(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::BuildDiffRegister {
            organization: "alpha".into(),
            diff_id: diff.clone(),
            change_id: chg.clone(),
            context_version: 1,
            files: vec!["src/a.rs".into()],
            summary: format!("首版差异 {tag}"),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildDiff(_)), "{r:?}");
    let r = svc.handle_uds(
        reviewer,
        FactoryRequest::BuildConfirmationSubmit {
            organization: "alpha".into(),
            confirmation_id: cfm.clone(),
            change_id: chg.clone(),
            diff_id: diff.clone(),
            context_version: 1,
            accept: true,
            reason: "人审通过".into(),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildConfirmation(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::BuildProjectRegister {
            organization: "alpha".into(),
            space_id: space.into(),
            project_id: proj.clone(),
            owner: "alice".into(),
            name: format!("应用 {tag}"),
            binding: format!("repo#{tag}"),
        },
    );
    assert!(matches!(r, FactoryResponse::BuildProject(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::BuildCaseRegister {
            organization: "alpha".into(),
            space_id: space.into(),
            case_id: case.clone(),
            project_id: Some(proj.clone()),
            candidate_id: Some(cand.clone()),
            requirement_item_id: item,
            acceptance: Some("支持离线推理".into()),
            expected: "冷启成功".into(),
            steps: "启动后离线推理".into(),
            interfaces: vec![p5_ifref(&cand, &ifc, "v1")],
        },
    );
    assert!(matches!(r, FactoryResponse::BuildCase(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::BuildIsolatedCreate {
            organization: "alpha".into(),
            build_id: build.clone(),
            project_id: proj,
            change_id: chg,
            diff_id: diff,
            confirmation_id: cfm,
            context_version: 1,
            isolation_id: format!("iso-{tag}"),
            isolation_digest: format!("dg-iso-{tag}"),
            commit_id: "p0".into(),
            artifact_digest: digest.into(),
            interfaces: vec![p5_ifref(&cand, &ifc, "v1")],
        },
    );
    assert!(matches!(r, FactoryResponse::BuildIsolated(_)), "{r:?}");
    let r = svc.handle_uds(
        author,
        FactoryRequest::BuildExecute { organization: "alpha".into(), build_id: build.clone() },
    );
    assert!(matches!(r, FactoryResponse::BuildIsolated(_)), "{r:?}");
    for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest, RunKind::PerformanceTest]
        .into_iter()
        .enumerate()
    {
        let case_results = if kind == RunKind::UnitTest {
            vec![CaseResult { case_id: case.clone(), passed: true, reason: String::new() }]
        } else {
            vec![]
        };
        let metrics = if kind == RunKind::PerformanceTest {
            vec![PerfMetric { name: "latency_p95".into(), value: 100, unit: "ms".into() }]
        } else {
            vec![]
        };
        let r = svc.handle_uds(
            author,
            FactoryRequest::BuildRunRecord {
                organization: "alpha".into(),
                run_id: format!("{tag}-run-{idx}"),
                build_id: build.clone(),
                kind,
                outcome: RunOutcome::Passed,
                report_id: format!("{tag}-rep-{idx}"),
                report_digest: format!("dg-{tag}-rep-{idx}"),
                report_summary: "报告摘要".into(),
                case_results,
                metrics,
            },
        );
        assert!(matches!(r, FactoryResponse::BuildRun(_)), "{r:?}");
    }
    let r = svc.handle_uds(author, FactoryRequest::BuildPass { organization: "alpha".into(), build_id: build });
    assert!(matches!(r, FactoryResponse::BuildGate(_)), "{r:?}");
}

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
    exercise_branches(false);
}

// Run alone in an isolated Linux guest with the shipped /agents/preview,
// /bin/busybox, writable cgroup v2 and the kernel namespace features enabled.
#[test]
#[cfg(target_os="linux")]
#[ignore = "requires the installed agent bundle and isolated Linux guest"]
fn p5_isolated_preview() {
    assert!(std::path::Path::new("/agents/preview/agent").is_file());
    exercise_branches(true);
}

fn exercise_branches(isolated:bool) {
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

    let actors_path = dir.join("actors.toml");
    std::fs::write(&actors_path, P5_ACTORS_TOML).unwrap();
    let mut svc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        shared_root.clone(),
        dir.clone(),
    )
    .expect("测试目录状态可加载")
    .with_auth(&actors_path, None)
    .expect("身份源可加载");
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
        FactoryResponse::LineLoaded { kind: LineKind::Embedded, loaded_plugins: 6 }
    ));
    match svc.handle_uds(UdsCaller::root(None), FactoryRequest::ToolHealthCheck) {
        FactoryResponse::ToolHealth(reports) => {
            assert_eq!(reports.len(), 6);
            for r in &reports {
                assert!(r.healthy, "嵌入式插件 {} 探活失败: {}", r.id, r.detail);
            }
        }
        other => panic!("预期 ToolHealth: {other:?}"),
    }

    // 执行真实 ELF 架构校验 + A/B 固件打包（SHA256SUMS + ab-slot.json）
    std::fs::copy(&worker_elf, ws.join("worker")).unwrap();
    svc.proxy.grant(
        1,
        ["emb.sim", "emb.model", "emb.cross_compile", "emb.simulate", "emb.hil"]
            .map(String::from)
            .to_vec(),
        ws.clone(),
    );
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

    // —— 1b. 11.2 嵌入式真实全链：模型生成 → 交叉编译 → ELF 架构检查 → 仿真 →
    // 授权试验板单元/集成验收 → daemon 登记与资格判定（先待验、后通过）——
    assert!(matches!(
        svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceCreate(Space {
                id: "dept-emb".into(),
                name: "嵌入式部门".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: abi::Quota { tokens: 100_000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            }),
        ),
        FactoryResponse::Ok
    ));
    assert!(matches!(
        svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceCreate(Space {
                id: "proj-emb".into(),
                name: "嵌入式项目".into(),
                parent_id: Some("dept-emb".into()),
                kind: SpaceKind::Project,
                quota: abi::Quota { tokens: 50_000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            }),
        ),
        FactoryResponse::Ok
    ));

    let invoke_tool = |svc: &mut P5Service,
                       slot: &str,
                       method: &str,
                       arguments: serde_json::Value|
     -> serde_json::Value {
        match svc.handle_uds(
            UdsCaller::root(Some(std::process::id())),
            FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
                aid: 1,
                slot: slot.into(),
                method: method.into(),
                arguments,
            }),
        ) {
            FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => output,
            other => panic!("嵌入式工具调用 {slot}/{method} 失败: {other:?}"),
        }
    };

    // (1) 模型生成：产出 blink.rs / uart.rs / model-map.json，再调一次验证增量更新
    std::fs::write(
        ws.join("model.json"),
        r#"{"elements":[{"id":"blink","kind":"gpio"},{"id":"uart","kind":"serial"}]}"#,
    )
    .unwrap();
    let model_out = invoke_tool(
        &mut svc,
        "emb.model",
        "emb_model_codegen",
        serde_json::json!({ "model_path": "model.json", "output_dir": "model-out" }),
    );
    assert_eq!(model_out["ok"], serde_json::json!(true), "model_out: {model_out}");
    assert!(ws.join("model-out/blink.rs").is_file());
    assert!(ws.join("model-out/uart.rs").is_file());
    let map_path = ws.join("model-out/model-map.json");
    assert!(map_path.is_file());
    let model_map: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&map_path).unwrap()).unwrap();
    let model_digest = model_map["model_digest"].as_str().expect("model_digest").to_string();
    assert!(!model_digest.is_empty(), "model_map: {model_map}");
    let elements = model_map["elements"].as_object().expect("elements 须为对象");
    assert!(
        elements.contains_key("blink") && elements.contains_key("uart"),
        "model_map: {model_map}"
    );
    let model_out2 = invoke_tool(
        &mut svc,
        "emb.model",
        "emb_model_codegen",
        serde_json::json!({ "model_path": "model.json", "output_dir": "model-out" }),
    );
    assert_eq!(model_out2["ok"], serde_json::json!(true), "model_out2: {model_out2}");
    assert_eq!(
        model_out2["written"],
        serde_json::json!([]),
        "增量重跑不应重写: {model_out2}"
    );
    let unchanged: Vec<&str> = model_out2["unchanged"]
        .as_array()
        .expect("unchanged 须为数组")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        unchanged.contains(&"blink") && unchanged.contains(&"uart"),
        "model_out2: {model_out2}"
    );
    // 生成器身份取自工具回传（crate 版本与插件声明版本不同源，不硬编码）
    let generator = ToolIdentity {
        vendor: model_out["generator"]["vendor"].as_str().expect("generator.vendor").into(),
        tool_id: model_out["generator"]["tool_id"].as_str().expect("generator.tool_id").into(),
        version: model_out["generator"]["version"].as_str().expect("generator.version").into(),
    };

    // (2) 交叉编译记录：目标架构取宿主；错架构在 ELF 检查处拒绝且无写入
    #[cfg(target_arch = "aarch64")]
    let (arch, other_arch, fw_arch, other_fw_arch) = (
        "aarch64",
        "x86_64",
        FirmwareArch::Aarch64,
        FirmwareArch::X86_64,
    );
    #[cfg(target_arch = "x86_64")]
    let (arch, other_arch, fw_arch, other_fw_arch) = (
        "x86_64",
        "aarch64",
        FirmwareArch::X86_64,
        FirmwareArch::Aarch64,
    );
    let toolchain = ToolIdentity {
        vendor: "rongos".into(),
        tool_id: "rustc".into(),
        version: "1.80.0".into(),
    };
    let build_out = invoke_tool(
        &mut svc,
        "emb.cross_compile",
        "emb_cross_compile_record",
        serde_json::json!({
            "binary_path": "worker",
            "output_dir": "build-rec",
            "source_commit": "abc123",
            "toolchain_vendor": "rongos",
            "toolchain_tool_id": "rustc",
            "toolchain_version": "1.80.0",
            "target_arch": arch,
            "compile_args": ["--release"]
        }),
    );
    assert_eq!(build_out["ok"], serde_json::json!(true), "build_out: {build_out}");
    assert_eq!(build_out["arch"], serde_json::json!(arch), "build_out: {build_out}");
    let image_digest = build_out["image_digest"].as_str().expect("image_digest").to_string();
    assert!(image_digest.starts_with("sha256:"), "image_digest: {image_digest}");
    assert!(ws.join("build-rec/build-record.json").is_file());
    let wrong_out = invoke_tool(
        &mut svc,
        "emb.cross_compile",
        "emb_cross_compile_record",
        serde_json::json!({
            "binary_path": "worker",
            "output_dir": "build-wrong",
            "source_commit": "abc123",
            "toolchain_vendor": "rongos",
            "toolchain_tool_id": "rustc",
            "toolchain_version": "1.80.0",
            "target_arch": other_arch,
            "compile_args": ["--release"]
        }),
    );
    assert_eq!(wrong_out["ok"], serde_json::json!(false), "wrong_out: {wrong_out}");
    assert!(
        wrong_out["error"].as_str().unwrap_or("").contains("wrong-target"),
        "wrong_out: {wrong_out}"
    );
    assert!(!ws.join("build-wrong").exists(), "错架构不得写入任何产物");

    // (3) 仿真记录
    let sim_out = invoke_tool(
        &mut svc,
        "emb.simulate",
        "emb_simulate_record",
        serde_json::json!({
            "firmware_path": "worker",
            "output_dir": "sim-rec",
            "firmware_digest": image_digest.clone(),
            "emulator_vendor": "rongos",
            "emulator_tool_id": "qemu",
            "emulator_version": "8.2.0",
            "scenario": "boot-smoke",
            "passed": true,
            "evidence_digest": "sha256:sim-report-1"
        }),
    );
    assert_eq!(sim_out["ok"], serde_json::json!(true), "sim_out: {sim_out}");
    assert!(ws.join("sim-rec/sim-record.json").is_file());

    // (4) 实板记录（授权试验板单元 + 集成验收）
    let hil_out = invoke_tool(
        &mut svc,
        "emb.hil",
        "emb_board_test_record",
        serde_json::json!({
            "firmware_path": "worker",
            "output_dir": "hil-rec",
            "firmware_digest": image_digest.clone(),
            "board_serial": "board-test-1",
            "unit_passed": true,
            "integration_passed": true,
            "device_receipt": "sha256:board-receipt-1"
        }),
    );
    assert_eq!(hil_out["ok"], serde_json::json!(true), "hil_out: {hil_out}");
    assert!(ws.join("hil-rec/board-record.json").is_file());

    // (5) daemon 登记与资格判定（先待验、后通过）
    let emulator = ToolIdentity {
        vendor: "rongos".into(),
        tool_id: "qemu".into(),
        version: "8.2.0".into(),
    };
    assert!(matches!(
        svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::FirmwareTestBoardRegister {
                organization: "alpha".into(),
                space_id: "proj-emb".into(),
                board_serial: "board-test-1".into(),
                model: "rongos-board".into(),
            },
        ),
        FactoryResponse::FirmwareTestBoard(_)
    ));
    let build_reg = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareBuildRegister {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            build_id: "fw-build-1".into(),
            model_digest: model_digest.clone(),
            generator: generator.clone(),
            source_commit: "abc123".into(),
            toolchain: toolchain.clone(),
            compile_args: vec!["--release".into()],
            target_arch: fw_arch,
            elf_arch: fw_arch,
            image_digest: image_digest.clone(),
        },
    );
    let FactoryResponse::FirmwareBuild(built) = build_reg else {
        panic!("{build_reg:?}")
    };
    assert_eq!(built.build_id, "fw-build-1");
    assert_eq!(built.image_digest, image_digest);
    assert_eq!(built.model_digest, model_digest);
    assert_eq!(built.target_arch, fw_arch);
    assert_eq!(built.elf_arch, fw_arch);
    let sim_reg = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareSimRecord {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            sim_id: "sim-1".into(),
            image_digest: image_digest.clone(),
            emulator: emulator.clone(),
            scenario: "boot-smoke".into(),
            passed: true,
            evidence_digest: "sha256:sim-report-1".into(),
        },
    );
    let FactoryResponse::FirmwareSim(sim) = sim_reg else {
        panic!("{sim_reg:?}")
    };
    assert_eq!(sim.sim_id, "sim-1");
    assert_eq!(sim.image_digest, image_digest);

    // 缺实板设备：任一设备缺席保持待验
    let pending = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareQualify {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            image_digest: image_digest.clone(),
            board_serial: "board-test-1".into(),
        },
    );
    let FactoryResponse::FirmwareQualification(v) = pending else {
        panic!("{pending:?}")
    };
    assert!(!v.qualified && v.pending && v.fault.is_none(), "待验判定应为 pending: {v:?}");

    let board_reg = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareBoardRecord {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            record_id: "hil-1".into(),
            image_digest: image_digest.clone(),
            board_serial: "board-test-1".into(),
            unit_passed: true,
            integration_passed: true,
            device_receipt: "sha256:board-receipt-1".into(),
        },
    );
    let FactoryResponse::FirmwareBoard(board_rec) = board_reg else {
        panic!("{board_reg:?}")
    };
    assert_eq!(board_rec.record_id, "hil-1");
    assert_eq!(board_rec.image_digest, image_digest);

    let qualified = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareQualify {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            image_digest: image_digest.clone(),
            board_serial: "board-test-1".into(),
        },
    );
    let FactoryResponse::FirmwareQualification(v) = qualified else {
        panic!("{qualified:?}")
    };
    assert!(v.qualified && !v.pending && v.fault.is_none(), "资格判定应通过: {v:?}");
    assert_eq!(v.sim_evidence_id.as_deref(), Some("sim-1"));
    assert_eq!(v.board_evidence_id.as_deref(), Some("hil-1"));

    // 错架构拒绝无写入且不占位：同一 build_id 随后合法提交成功
    let wrong_build = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareBuildRegister {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            build_id: "fw-wrong".into(),
            model_digest: model_digest.clone(),
            generator: generator.clone(),
            source_commit: "abc123".into(),
            toolchain: toolchain.clone(),
            compile_args: vec!["--release".into()],
            target_arch: other_fw_arch,
            elf_arch: fw_arch,
            image_digest: "sha256:img-wrong".into(),
        },
    );
    let FactoryResponse::Err { message, .. } = wrong_build else {
        panic!("{wrong_build:?}")
    };
    assert!(message.starts_with("wrong-target"), "{message}");
    let legal_again = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareBuildRegister {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            build_id: "fw-wrong".into(),
            model_digest: model_digest.clone(),
            generator: generator.clone(),
            source_commit: "abc123".into(),
            toolchain: toolchain.clone(),
            compile_args: vec!["--release".into()],
            target_arch: fw_arch,
            elf_arch: fw_arch,
            image_digest: "sha256:img-wrong".into(),
        },
    );
    assert!(matches!(legal_again, FactoryResponse::FirmwareBuild(_)), "{legal_again:?}");

    let evidence = svc.handle_uds(
        UdsCaller::root(None),
        FactoryRequest::FirmwareEvidenceList {
            organization: "alpha".into(),
            space_id: "proj-emb".into(),
            image_digest: image_digest.clone(),
        },
    );
    let FactoryResponse::FirmwareEvidence(ev) = evidence else {
        panic!("{evidence:?}")
    };
    assert_eq!(ev.image_digest, image_digest);
    assert!(ev.build.is_some());
    assert_eq!(ev.sims.len(), 1);
    assert_eq!(ev.boards.len(), 1);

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

    if isolated {
        std::fs::write(c1_dir.join("hook.sh"), r#"#!/bin/sh
set -eu
[ "$1" = --healthcheck ]
[ "$(id -u)" = 65534 ]
[ ! -e /proc/self ] && [ ! -e /run/rongos ] && [ ! -e /etc/passwd ] || exit 41
[ -z "${RONGOS_SOCK-}${RONGOS_AID-}${P5_SENTINEL-}" ]
if touch "$PWD/run.sh"; then exit 42; fi
sleep 45 < "$PWD/run.sh" &
kill -0 "$!"
echo "BIZ_SENSOR_OK:$1"
"#).unwrap();
        std::fs::write(c2_dir.join("hook.sh"), r#"#!/bin/sh
[ "$1" = --healthcheck ] || exit 43
echo "INTEG_MQTT_OK:$1"
echo "node_start=forged version=1.0.0"
echo "app_healthy=forged" >&2
i=0
while [ "$i" -lt 5000 ]; do
    echo "business_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefghijklmnopqrstuvwxyz"
    i=$((i+1))
done
case "$PWD" in */edge-fail) exit 37;; esac
"#).unwrap();
    }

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

    svc.memberships.bind_department(&svc.spaces, "alpha", "dept-reuse").unwrap();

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
    // 10.1 流程：报告闸门前置链 → 旧资产补录（三要件 + 通过构建）→ AssetPromote（未补录不得晋升）
    let alice = p5_caller(1001);
    let carol = p5_caller(1002);
    let sensor_digest = factory_core::assembler::component_digest(&c1_dir).unwrap();
    let mqtt_digest = factory_core::assembler::component_digest(&c2_dir).unwrap();
    for (id, digest, tag) in [
        ("biz-sensor", sensor_digest.as_str(), "p5a"),
        ("integ-mqtt", mqtt_digest.as_str(), "p5b"),
    ] {
        promotion_gate_build_in(&mut svc, alice, carol, "proj-reuse-b", digest, tag);
        let supplement = svc.handle_uds(
            alice,
            FactoryRequest::MarketLegacySupplement {
                organization: "alpha".into(),
                space_id: "proj-reuse-b".into(),
                asset_id: id.into(),
                artifact_digest: digest.into(),
                license: p5_license(),
                source: p5_source(),
                quality: QualityRef { build_id: format!("bld-{tag}"), report_ids: p5_reports(tag) },
            },
        );
        assert!(
            matches!(supplement, FactoryResponse::MarketLegacySupplement(_)),
            "旧资产补录失败: {supplement:?}"
        );
        let promoted = svc.handle_uds(alice, FactoryRequest::AssetPromote { id: id.into() });
        assert!(
            matches!(&promoted, FactoryResponse::Asset(r) if r.shared_verified),
            "遗留资产晋升失败: {promoted:?}"
        );
    }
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

            // —— 3. 10.3 沙箱预览前置：两个构件登记市场版本 → 补录三要件 → 报告闸门晋升；
            // 再建蓝图、锁定两个节点并通过拓扑验证（预览只读按锁物化的结果）——
            for (id, digest, tag) in [
                ("biz-sensor", sensor_digest.as_str(), "p5a"),
                ("integ-mqtt", mqtt_digest.as_str(), "p5b"),
            ] {
                let registered = svc.handle_uds(
                    alice,
                    FactoryRequest::MarketVersionRegister {
                        organization: "alpha".into(),
                        space_id: "proj-reuse-b".into(),
                        component_id: id.into(),
                        version: "1.0.0".into(),
                        category: ComponentCategory::Business,
                        name: format!("构件 {id}"),
                        artifact_digest: digest.into(),
                        interfaces: DslInterfaces {
                            provides: vec![format!("{id}.iface@1")],
                            requires: vec![],
                        },
                        inputs: vec!["sensor.in@1".into()],
                        outputs: vec!["sensor.out@1".into()],
                        properties: vec!["props/config.toml".into()],
                        entrypoint: Some("hook.sh".into()),
                        dependencies: vec![],
                    },
                );
                assert!(matches!(registered, FactoryResponse::MarketVersion(_)), "市场版本登记失败: {registered:?}");
                let supplemented = svc.handle_uds(
                    alice,
                    FactoryRequest::MarketVersionSupplement {
                        component_id: id.into(),
                        version: "1.0.0".into(),
                        license: p5_license(),
                        source: p5_source(),
                        quality: QualityRef { build_id: format!("bld-{tag}"), report_ids: p5_reports(tag) },
                    },
                );
                assert!(matches!(supplemented, FactoryResponse::MarketVersion(_)), "市场版本补录失败: {supplemented:?}");
                let promoted = svc.handle_uds(
                    alice,
                    FactoryRequest::MarketVersionPromote { component_id: id.into(), version: "1.0.0".into() },
                );
                assert!(matches!(promoted, FactoryResponse::MarketPromotion(_)), "市场版本晋升失败: {promoted:?}");
            }
            let build_blueprint = |svc:&mut P5Service, bp:&str, app:&str| {
                let created = svc.handle_uds(
                    alice,
                    FactoryRequest::BlueprintCreate {
                        organization: "alpha".into(),
                        space_id: "proj-reuse-b".into(),
                        blueprint_id: bp.into(),
                        app_id: app.into(),
                        line: LineKind::Component,
                        target: DeployTarget::EdgeArm64,
                        source: BlueprintSource::Cli,
                    },
                );
                assert!(matches!(created, FactoryResponse::Blueprint(_)), "蓝图创建失败: {created:?}");
                for id in ["biz-sensor", "integ-mqtt"] {
                    let added = svc.handle_uds(
                        alice,
                        FactoryRequest::BlueprintNodeAdd {
                            blueprint_id: bp.into(),
                            node_id: id.into(),
                            component_id: id.into(),
                            version: "1.0.0".into(),
                            layout: String::new(),
                            source: BlueprintSource::Cli,
                        },
                    );
                    assert!(matches!(added, FactoryResponse::Blueprint(_)), "蓝图加节点失败: {added:?}");
                    let locked = svc.handle_uds(
                        alice,
                        FactoryRequest::BlueprintLock { blueprint_id: bp.into(), node_id: id.into() },
                    );
                    assert!(matches!(locked, FactoryResponse::Blueprint(_)), "蓝图锁定失败: {locked:?}");
                }
                let validated = svc.handle_uds(alice, FactoryRequest::BlueprintValidate { blueprint_id: bp.into() });
                let FactoryResponse::BlueprintValidation(report) = validated else {
                    panic!("蓝图验证失败: {validated:?}")
                };
                assert!(report.ok, "蓝图拓扑验证未通过: {report:?}");

            };
            build_blueprint(&mut svc,"bp-edge-hub","edge-iot-hub");
            if isolated {build_blueprint(&mut svc,"bp-edge-fail","edge-fail");}

            // P5 闭环补齐:拼装器本身不执行脚本,改由 agentd 托管的沙箱 Agent 执行 run.sh --healthcheck 并断言 exit 0。
            let agentd_sock = dir.join("agentd.sock");
            let agentd_proc = dir.join("proc");
            let agentd_state = dir.join("runtime.json");
            let agentd_logs = dir.join("logs");
            let mut launch = std::process::Command::new(env!("CARGO_BIN_EXE_agentd"));
            launch
                .env("RONGOS_SOCK", &agentd_sock)
                .env("RONGOS_PROC_DIR", &agentd_proc)
                .env("RONGOS_RUNTIME_STATE", &agentd_state)
                .env("RONGOS_AGENT_LOG_DIR", &agentd_logs)
                .env("RONGOS_GATEWAY_SOCK", dir.join("no-gw.sock"))
                .env("P5_SENTINEL", "must-not-leak")
                .env("RONGOS_SHARED_ROOT", &shared_root)
                .stdin(std::process::Stdio::null());
            if isolated {
                launch.env("RONGOS_SANDBOX", "1").env("RONGOS_CGROUP", "on");
            } else {
                // Existing ordinary assembly fixture, not evidence of sandbox execution.
                launch.env("RONGOS_SANDBOX", "0").env("RONGOS_CGROUP", "off");
            }
            struct Managed(std::process::Child);
            impl Drop for Managed {
                fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}
            }
            let agentd = Managed(launch.spawn()
                .expect("拉起 agentd 执行分厂 B 健康检查"));
            for _ in 0..100 {
                if std::os::unix::net::UnixStream::connect(&agentd_sock).is_ok() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let prev_sock = std::env::var_os("RONGOS_SOCK");
            std::env::set_var("RONGOS_SOCK", &agentd_sock);
            if !isolated {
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

                // A worker override is NOT authority to use the shell for a preview.
                svc.worker_bundle_override = Some(bundle.to_string_lossy().into_owned());
                let denied = svc.handle_uds(alice, FactoryRequest::PreviewRun {
                    organization: "alpha".into(), space_id: "proj-reuse-b".into(),
                    blueprint_id: "bp-edge-hub".into(), preview_id: "pv-denied".into(),
                });
                assert!(matches!(&denied, FactoryResponse::Err {..}) || matches!(&denied, FactoryResponse::Preview(r) if !r.healthy && r.fault.is_some()), "{denied:?}");
                assert!(svc.audits.iter().any(|a|!a.allowed && a.target=="blueprint-preview:pv-denied"));
            } else {
                // —— 4. 10.3 沙箱预览：经 RuntimeClient 在 agentd 沙箱里试跑预览产物，
                // 断言健康、退出码 0、资源已回收，以及 agentd 日志里的三条标记 ——
                assert!(svc.worker_bundle_override.is_none());
                let preview = svc.handle_uds(
                    alice,
                    FactoryRequest::PreviewRun {
                        organization: "alpha".into(),
                        space_id: "proj-reuse-b".into(),
                        blueprint_id: "bp-edge-hub".into(),
                        preview_id: "pv-edge-hub".into(),
                    },
                );
                let FactoryResponse::Preview(record) = preview else {
                    panic!("沙箱预览未返回记录: {preview:?}")
                };
                assert!(record.healthy, "预览应通过健康检查: {record:?}");
                assert_eq!(record.exit_code, Some(0), "预览退出码应为 0: {record:?}");
                assert!(record.reclaimed, "预览 Agent 应已回收: {record:?}");
                assert!(record.fault.is_none(), "健康预览不应有故障定位: {record:?}");
                assert_eq!(record.nodes.len(), 2, "预览应覆盖两个节点: {record:?}");
                assert!(record.nodes.iter().all(|node| node.started), "两个节点都应开始过: {record:?}");
                // 预览产物在 <空间>/preview/<预览 ID>/ 下，与生产 dist 是两棵树
                assert!(record.output_dir.contains("preview/pv-edge-hub"), "{}", record.output_dir);
                assert!(std::path::Path::new(&record.output_dir).join("run.sh").is_file());
                // 三条标记：两个 node_start + 一条 app_healthy
                for marker_line in [
                    "node_start=biz-sensor version=1.0.0",
                    "node_start=integ-mqtt version=1.0.0",
                    "app_healthy=edge-iot-hub",
                ] {
                    assert!(record.log_tail.contains(marker_line), "预览日志缺 {marker_line}: {}", record.log_tail);
                }
                let mut markers_in_agentd_log = false;
                for entry in std::fs::read_dir(&agentd_logs).expect("agentd 日志目录可读") {
                    let path = entry.expect("日志目录项可读").path();
                    let Ok(text) = std::fs::read_to_string(&path) else { continue };
                    if text.contains("node_start=biz-sensor version=1.0.0")
                        && text.contains("node_start=integ-mqtt version=1.0.0")
                        && text.contains("app_healthy=edge-iot-hub")
                    {
                        markers_in_agentd_log = true;
                    }
                }
                assert!(markers_in_agentd_log, "agentd 日志文件里应出现三条标记");
                assert_eq!(record.isolation.ro_mounts, 1);
                assert!(record.log_tail.contains("business_output truncated=true"));
                assert!(record.isolation.business_truncated);
                assert_eq!(record.isolation.receipts.len(),4);
                assert_eq!(record.isolation.receipts.last().map(String::as_str), Some("preview_exit=0"));
                assert!(record.isolation.receipts.iter().all(|l| !l.contains("forged")));
                assert_eq!(record.log_tail.lines().filter(|l|l.starts_with("node_start=")).count(),2);
                assert!(record.log_tail.contains("BIZ_SENSOR_OK:--healthcheck"));
                assert!(record.log_tail.contains("INTEG_MQTT_OK:--healthcheck"));
                let failed = svc.handle_uds(alice, FactoryRequest::PreviewRun {
                    organization: "alpha".into(), space_id: "proj-reuse-b".into(),
                    blueprint_id: "bp-edge-fail".into(), preview_id: "pv-edge-fail".into(),
                });
                let FactoryResponse::Preview(failed)=failed else {panic!("{failed:?}")};
                assert_eq!(failed.exit_code, Some(37), "{failed:?}");
                assert!(!failed.healthy && failed.reclaimed);
                let fault=failed.fault.as_ref().unwrap();
                assert_eq!(fault.component_id,"integ-mqtt");
                assert_eq!(fault.rule.as_label(),"exit-nonzero");
                assert!(!marker.exists());
                assert!(librongos::list().unwrap().is_empty());
                let mut count=0;
                for entry in std::fs::read_dir(&agentd_logs).unwrap() {
                    let path=entry.unwrap().path();
                    let aid = path.file_stem().unwrap().to_str().unwrap().parse::<abi::Aid>().unwrap();
                    let cg=PathBuf::from("/sys/fs/cgroup/agents").join(aid.to_string());
                    assert_eq!(std::fs::symlink_metadata(&cg).unwrap_err().kind(),std::io::ErrorKind::NotFound);
                    count+=1;
                    eprintln!("preview aid={aid} cgroup=reclaimed log={:?}",std::fs::read_to_string(path).unwrap());
                }
                assert_eq!(count,2);
                assert!(!std::fs::read_dir(&shared_root).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".pv-")));
            }
            drop(agentd);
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
