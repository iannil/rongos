use super::*;
use identity::{GrantRecord, Policy};
use serde_json::json;
use wire::{Limits, Request};

const ENTRY: &str = "b8af7f3e0b0e7089c453cce3fe7dd2dd07d69f8ac4d6a9b4b6f26ff5c705128c";
const ASSET: &str = "7b29d47d3b3188b2d62ad7858e0889278e133330a8417e22aeafb0b014b341bc";
const RAW: &[u8] = br#"{"version":1,"kind":"probe","template_id":"probe","workspace_id":"ws","entry":{"name":"scoped-probe","sha256":"b8af7f3e0b0e7089c453cce3fe7dd2dd07d69f8ac4d6a9b4b6f26ff5c705128c"},"limits":{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}}"#;

fn record() -> GrantRecord {
    GrantRecord {
        principal: "svc".into(),
        uid: 1001,
        epoch: 7,
        expires_ms: 5000,
        scope: "area".into(),
        service_instance: ProcessIdentity {
            boot_id: "boot".into(),
            pid: 23,
            start_ticks: 9,
            unit_instance: "unit".into(),
            cgroup: "/svc".into(),
        },
        actions: vec!["spawn".into()],
        template_ids: vec!["probe".into()],
        limits: Limits {
            cpu_ms: 40,
            mem_bytes: 134217728,
            pids_max: 2,
            wall_ms: 900,
        },
    }
}

fn current(r: GrantRecord) -> Grant {
    Policy::new(0, 2001, &[], &["probe", "other"])
        .unwrap()
        .validate_current(&[r], Some(90))
        .unwrap()
        .remove(0)
}

fn context(g: &Grant) -> Context<'_> {
    Context {
        grant: g,
        peer: &g.service_instance,
        cred: PeerCred {
            pid: 23,
            uid: 1001,
            gid: 1002,
        },
        revoked_through: 6,
        now_ms: 100,
        boot_ms: 50,
        grant_boot_deadline_ms: 4800,
    }
}

fn approval() -> Approval {
    Approval {
        principal: "svc".into(),
        scope: "area".into(),
        epoch: 7,
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        manifest_sha256: "8a6787523533928a2514c46a0c617d65ecbd8fc4c534fbd0bfd947f8bcc87a1f".into(),
        worker_uid: 2001,
        worker_gid: 2002,
    }
}

fn spawn(run_ms: u64, limits: Option<Limits>) -> Request {
    Request::Spawn {
        version: 1,
        request_id: "req".into(),
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        run_ms,
        limits,
    }
}

fn check(ctx: &Context<'_>, req: &Request) -> Result<Plan, Error> {
    preflight(ctx, &approval(), req, RAW)
}

#[test]
fn default_caps_and_original_deadlines_are_bound_to_approval() {
    let g = current(record());
    let p = check(&context(&g), &spawn(900, None)).unwrap();
    assert_eq!(p.approval, approval());
    assert_eq!(p.entry_sha256, ENTRY);
    assert_eq!(p.asset_sha256, None);
    assert_eq!(p.request_id, "req");
    assert_eq!(p.run_ms, 900);
    assert_eq!(
        p.limits,
        Limits {
            cpu_ms: 40,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 900
        }
    );
    assert_eq!((p.now_ms, p.boot_ms), (100, 50));
    assert_eq!((p.wall_deadline_ms, p.boot_deadline_ms), (1000, 950));
    assert_eq!((p.grant_expires_ms, p.grant_boot_deadline_ms), (5000, 4800));

    // 交换两方更严格的维度，避免固定取某一方也能通过。
    let mut r = record();
    r.limits = Limits {
        cpu_ms: 60,
        mem_bytes: 4096,
        pids_max: 1,
        wall_ms: 1100,
    };
    let p = check(&context(&current(r)), &spawn(1, None)).unwrap();
    assert_eq!(
        (p.limits.cpu_ms, p.limits.mem_bytes, p.limits.wall_ms),
        (50, 4096, 1000)
    );
}

#[test]
fn explicit_caps_are_never_clamped_or_expanded() {
    let g = current(record());
    let ctx = context(&g);
    let min = Limits {
        cpu_ms: 1,
        mem_bytes: 1,
        pids_max: 1,
        wall_ms: 1,
    };
    let cap = Limits {
        cpu_ms: 40,
        mem_bytes: 67108864,
        pids_max: 1,
        wall_ms: 900,
    };
    for q in [min.clone(), cap.clone()] {
        let p = check(&ctx, &spawn(1, Some(q.clone()))).unwrap();
        assert_eq!(p.limits, q);
        assert_eq!(p.wall_deadline_ms, 100 + q.wall_ms);
    }
    for (key, over) in [
        ("cpu_ms", 41),
        ("mem_bytes", 67108865),
        ("pids_max", 2),
        ("wall_ms", 901),
    ] {
        for n in [0, over] {
            let mut q = json!(cap);
            q[key] = json!(n);
            let req = spawn(1, Some(serde_json::from_value(q).unwrap()));
            assert!(check(&ctx, &req).is_err(), "{key}={n}");
        }
    }
    for req in [spawn(0, None), spawn(901, None), spawn(2, Some(min))] {
        assert!(check(&ctx, &req).is_err());
    }
}

#[test]
fn stale_or_different_peer_and_history_are_denied() {
    let g = current(record());
    let history: Grant = serde_json::from_value(json!(g)).unwrap();
    let mut peer = g.service_instance.clone();
    peer.start_ticks += 1;
    let ctx = context(&g);
    let req = spawn(1, None);
    check(&ctx, &req).unwrap();
    for c in [
        context(&history),
        Context { peer: &peer, ..ctx },
        Context {
            cred: PeerCred {
                uid: 1003,
                ..ctx.cred
            },
            ..ctx
        },
        Context {
            cred: PeerCred {
                pid: 24,
                ..ctx.cred
            },
            ..ctx
        },
        Context { now_ms: 89, ..ctx },
        Context {
            now_ms: 5000,
            ..ctx
        },
        Context {
            boot_ms: 4800,
            ..ctx
        },
        Context {
            revoked_through: 7,
            ..ctx
        },
    ] {
        assert!(matches!(check(&c, &req), Err(Error::Denied)));
    }
    for r in [
        GrantRecord {
            actions: vec!["list".into()],
            ..record()
        },
        GrantRecord {
            template_ids: vec!["other".into()],
            ..record()
        },
    ] {
        assert!(matches!(
            check(&context(&current(r)), &req),
            Err(Error::Denied)
        ));
    }
}

#[test]
fn deadlines_cannot_wrap_on_either_clock() {
    let g = current(GrantRecord {
        expires_ms: u64::MAX - 1,
        ..record()
    });
    let mut ctx = context(&g);
    ctx.grant_boot_deadline_ms = u64::MAX - 1;
    let req = spawn(1, None);
    ctx.now_ms = u64::MAX - 899;
    assert!(matches!(check(&ctx, &req), Err(Error::Overflow)));
    ctx.now_ms = 100;
    ctx.boot_ms = u64::MAX - 899;
    assert!(matches!(check(&ctx, &req), Err(Error::Overflow)));
}

#[test]
fn approval_binds_owner_template_workspace_raw_bytes_and_worker() {
    let g = current(record());
    let ctx = context(&g);
    let req = spawn(1, None);
    check(&ctx, &req).unwrap();
    let mutations: &[fn(&mut Approval)] = &[
        |a| a.principal = "other".into(),
        |a| a.epoch = 6,
        |a| a.scope = "other".into(),
        |a| a.template_id = "other".into(),
        |a| a.workspace_id = "other".into(),
        |a| a.manifest_sha256 = ENTRY.into(),
        |a| a.worker_uid = 0,
        |a| a.worker_uid = u32::MAX,
        |a| a.worker_uid = 1001,
        |a| a.worker_gid = 0,
        |a| a.worker_gid = u32::MAX,
        |a| a.worker_gid = 1002,
    ];
    for mutate in mutations {
        let mut a = approval();
        mutate(&mut a);
        assert!(matches!(preflight(&ctx, &a, &req, RAW), Err(Error::Denied)));
    }
    let mut raw = RAW.to_vec();
    raw.push(b' ');
    assert!(preflight(&ctx, &approval(), &req, &raw).is_err());
}

#[test]
fn manual_requests_cannot_bypass_spawn_checks() {
    let mut r = record();
    r.template_ids.push("other".into());
    let g = current(r);
    let ctx = context(&g);
    check(&ctx, &spawn(1, None)).unwrap();
    let list = Request::List {
        version: 1,
        request_id: "req".into(),
    };
    assert!(check(&ctx, &list).is_err());
    for (key, value) in [
        ("version", json!(2)),
        ("request_id", json!("..")),
        ("template_id", json!("other")),
        ("workspace_id", json!("other")),
    ] {
        let mut r = json!(spawn(1, None));
        r[key] = value;
        let req = serde_json::from_value(r).unwrap();
        assert!(check(&ctx, &req).is_err(), "{key}");
    }
    let mut a = approval();
    a.workspace_id = "../ws".into();
    let mut raw: serde_json::Value = serde_json::from_slice(RAW).unwrap();
    raw["workspace_id"] = json!("../ws");
    let bytes = serde_json::to_vec(&raw).unwrap();
    a.manifest_sha256 = abi::sha256::sha256_hex(&bytes);
    let mut req = spawn(1, None);
    if let Request::Spawn { workspace_id, .. } = &mut req {
        *workspace_id = a.workspace_id.clone();
    }
    assert!(preflight(&ctx, &a, &req, &bytes).is_err());
}

// 仅测试夹具为每个变体重新签批，避免清单摘要不符遮住格式校验。
fn with_manifest(raw: &[u8]) -> Result<Plan, Error> {
    let a = Approval {
        manifest_sha256: abi::sha256::sha256_hex(raw),
        ..approval()
    };
    preflight(&context(&current(record())), &a, &spawn(1, None), raw)
}

#[test]
fn only_a_single_pinned_asset_and_closed_probe_are_accepted() {
    let mut base: serde_json::Value = serde_json::from_slice(RAW).unwrap();
    base["asset"] = json!({"name":"asset","sha256":ASSET});
    let p = with_manifest(&serde_json::to_vec(&base).unwrap()).unwrap();
    assert_eq!(p.asset_sha256.as_deref(), Some(ASSET));
    for (path, bad) in [
        ("/version", json!(2)),
        ("/kind", json!("shell")),
        ("/template_id", json!("other")),
        ("/workspace_id", json!("other")),
        ("/entry/name", json!("../scoped-probe")),
        ("/entry/sha256", json!(ENTRY.to_uppercase())),
        ("/entry/sha256", json!("g".repeat(64))),
        ("/asset", json!(null)),
        ("/asset", json!(["asset", ASSET])),
        ("/asset/name", json!("root/asset")),
        ("/asset/sha256", json!("a")),
        ("/limits/pids_max", json!(2)),
        ("/limits/cpu_ms", json!(4294967296u64)),
        ("/limits/mem_bytes", json!(0)),
        ("/limits/wall_ms", json!(-1)),
    ] {
        let mut m = base.clone();
        *m.pointer_mut(path).unwrap() = bad;
        assert!(
            with_manifest(&serde_json::to_vec(&m).unwrap()).is_err(),
            "{path}"
        );
    }
    for path in ["", "/entry", "/asset", "/limits"] {
        let mut m = base.clone();
        m.pointer_mut(path).unwrap()["network"] = json!(true);
        assert!(
            with_manifest(&serde_json::to_vec(&m).unwrap()).is_err(),
            "{path}"
        );
    }
}

#[test]
fn manifest_is_one_bounded_utf8_object_without_duplicate_keys() {
    let mut bytes = RAW.to_vec();
    bytes.resize(65536, b' ');
    with_manifest(&bytes).unwrap();
    bytes.push(b' ');
    assert!(with_manifest(&bytes).is_err());
    let text = std::str::from_utf8(RAW).unwrap();
    for bad in [
        text.replace("\"version\":1", "\"version\":1,\"version\":1"),
        text.replace("\"name\":", "\"name\":\"scoped-probe\",\"name\":"),
        text.replace("\"cpu_ms\":50", "\"cpu_ms\":50,\"cpu_ms\":50"),
        text.replace("\"kind\":\"probe\",", ""),
        format!("{text}{{}}"),
        format!(
            r#"[1,"probe","probe","ws",{{"name":"scoped-probe","sha256":"{ENTRY}"}},{{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}}]"#
        ),
    ] {
        assert!(with_manifest(bad.as_bytes()).is_err());
    }
    let mut invalid_utf8 = RAW.to_vec();
    invalid_utf8[text.find("scoped-probe").unwrap()] = 0xff;
    // Decode the concrete schema before entry-name validation. Replacement
    // decoding accepts exactly this input, strict UTF-8 must reject it.
    let lossy = String::from_utf8_lossy(&invalid_utf8);
    assert!(serde_json::from_str::<manifest::Probe>(&lossy).is_ok());
    let err = serde_json::from_slice::<manifest::Probe>(&invalid_utf8)
        .err()
        .unwrap();
    assert!(
        err.is_syntax() && err.to_string().contains("unicode"),
        "{err}"
    );
    assert!(matches!(
        with_manifest(&invalid_utf8),
        Err(Error::InvalidManifest)
    ));
}

#[test]
fn zero_is_not_a_scoped_cap() {
    let cap = wire::Limits {
        cpu_ms: 50,
        mem_bytes: 67108864,
        pids_max: 1,
        wall_ms: 1000,
    };
    assert!(bounded(&cap, &cap));
    let mut q = cap.clone();
    q.wall_ms = 0;
    assert!(!bounded(&q, &cap));
    q.wall_ms = 1001;
    assert!(!bounded(&q, &cap));
}
