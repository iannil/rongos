//! Real toolsvc process + MCP HTTP + framed ABI. Only the gateway is a local double.
use super::*;
use abi::{GatewayRequest, GatewayResponse};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::{Duration, Instant};

fn setup(aid: bool) -> (Fixture, UnixListener) {
    let mut f = Fixture::new();
    let listener = UnixListener::bind(f.base.join("gw")).unwrap();
    listener.set_nonblocking(true).unwrap();
    f.catalog["embedding"] =
        json!({"allow":true,"model":"fixture","version":"v1","dimensions":2,"max_tokens":1024});
    f.publish();
    let mut cmd = f.command();
    if aid {
        cmd.env(abi::ENV_AID, "71");
    }
    f.launch(cmd);
    (f, listener)
}

fn receive(listener: &UnixListener) -> (UnixStream, Vec<String>) {
    let start = Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < TIMEOUT => {
                thread::sleep(Duration::from_millis(2))
            }
            Err(e) => panic!("missing embedding request: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let GatewayRequest::Embedding {
        aid,
        model,
        inputs,
        dimensions,
        max_tokens,
    } = abi::read_msg(&mut stream).unwrap()
    else {
        panic!()
    };
    assert_eq!(aid, 71);
    assert_eq!(model.as_deref(), Some("fixture"));
    assert_eq!(dimensions, Some(2));
    assert_eq!(max_tokens, 1024);
    (stream, inputs)
}

fn idle(listener: &UnixListener) {
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn reply(inputs: &[String]) -> GatewayResponse {
    let vectors = inputs
        .iter()
        .map(|s| match s.as_str() {
            "needle" | "meaning" | "intro" => vec![1., 0.],
            "needle old" => vec![3., 4.],
            _ => vec![0., 1.],
        })
        .collect();
    GatewayResponse::EmbeddingResult {
        ok: true,
        vectors,
        dimensions: 2,
        input_tokens: 13,
        reconciliation_id: None,
    }
}

fn search(f: &Fixture, listener: &UnixListener, token: &str, args: Value, want: &[&str]) -> Value {
    thread::scope(|threads| {
        let call = threads.spawn(|| f.search(token, args));
        let (mut stream, inputs) = receive(listener);
        assert_eq!(inputs, want);
        abi::write_msg(&mut stream, &reply(&inputs)).unwrap();
        let v = call.join().unwrap().unwrap();
        assert_eq!(v["retrieval"]["mode"], "hybrid");
        assert_eq!(v["retrieval"]["usage"]["input_tokens"], 13);
        assert_eq!(v["retrieval"]["usage"]["status"], "settled");
        idle(listener);
        v
    })
}

#[test]
fn hybrid_recalls_semantic_hits_and_isolates_cache_and_gateway_inputs() {
    let (mut f, l) = setup(true);
    for key in [
        "aid",
        "model",
        "vectors",
        "api_key",
        "path",
        "acl",
        "embedding",
    ] {
        let mut args = query();
        args[key] = json!("forged");
        assert!(f.search(&f.alice, args).is_err());
    }
    idle(&l);
    let cold = [
        "needle",
        "needle media",
        "first",
        "intro",
        "needle old",
        "needle media",
        "needle media",
    ];
    let a = search(&f, &l, &f.alice, query(), &cold);
    assert_eq!(a["retrieval"]["cache"], "miss");
    assert_eq!(a["retrieval"]["candidates"], 6);
    assert_eq!(a["retrieval"]["model_version"], "v1");
    assert_eq!(a["hits"][0]["snippet"], "needle old");
    assert_eq!(a["hits"][0]["matched_terms"], 1);
    assert!(a["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["snippet"] == "intro" && h["matched_terms"] == 0));
    assert!(!a.to_string().contains("HIDDEN"));
    let hot = search(
        &f,
        &l,
        &f.alice,
        json!({"query":"meaning","top_k":1}),
        &["meaning"],
    );
    assert_eq!(hot["retrieval"]["cache"], "hit");
    assert_eq!(hot["hits"][0]["location"], json!({"page":2,"paragraph":1}));
    assert_eq!(hot["hits"].as_array().unwrap().len(), 1);
    let guide = ["needle", "first", "intro", "needle old"];
    let prefix = json!({"query":"needle","path_prefix":"guide"});
    let p = search(&f, &l, &f.alice, prefix, &guide);
    assert!(p["hits"]
        .as_array()
        .unwrap()
        .iter()
        .all(|h| h["id"] == "guide.txt"));
    assert_eq!(
        search(
            &f,
            &l,
            &f.bob,
            query(),
            &["needle", "needle needle needle HIDDEN"]
        )["total_docs"],
        1
    );
    f.catalog["grants"][1]["readable"] = f.catalog["grants"][0]["readable"].clone();
    f.publish();
    search(&f, &l, &f.bob, query(), &cold);
    f.catalog["documents"].as_array_mut().unwrap().reverse();
    f.publish();
    assert_eq!(
        search(&f, &l, &f.alice, query(), &["needle"])["hits"],
        a["hits"]
    );
    f.catalog["embedding"]["version"] = json!("v2");
    f.publish();
    let model = search(&f, &l, &f.alice, query(), &cold);
    assert_eq!(model["retrieval"]["model_version"], "v2");
    f.catalog["documents"][4]["version"] = json!(2);
    f.publish();
    let corpus = search(&f, &l, &f.alice, query(), &cold);
    assert_ne!(corpus["index_revision"], a["index_revision"]);
    assert_eq!(corpus["hits"][0]["version"], 2);
    f.catalog["documents"][3]["sidecar"]["extractor_version"] = json!("external/3");
    f.publish();
    search(&f, &l, &f.alice, query(), &cold);
    f.catalog["grants"][0]["readable"] = json!(["guide.txt"]);
    f.publish();
    search(&f, &l, &f.alice, query(), &guide);
    f.catalog["grants"][0]["readable"] = json!([]);
    f.publish();
    assert_eq!(f.search(&f.alice, query()).unwrap()["hits"], json!([]));
    idle(&l);
}

#[test]
fn no_permission_or_budget_never_sends_anything() {
    let (mut f, l) = setup(true);
    for (field, value, reason) in [
        ("allow", json!(false), "disabled"),
        ("max_tokens", json!(1), "input_limit"),
    ] {
        f.catalog["embedding"]["allow"] = json!(true);
        f.catalog["embedding"][field] = value;
        f.publish();
        let r = f.search(&f.alice, query()).unwrap();
        assert_eq!(r["retrieval"]["reason"], reason);
        assert_eq!(r["retrieval"]["usage"]["status"], "not_requested");
        idle(&l);
    }
    let (f, l) = setup(false);
    let v = f.search(&f.alice, query()).unwrap();
    assert_eq!(v["retrieval"]["reason"], "missing_aid");
    assert_eq!(v["retrieval"]["mode"], "bm25");
    assert_eq!(v["hits"].as_array().unwrap().len(), 4);
    idle(&l);
}

#[test]
fn invalid_vectors_unknown_usage_and_timeout_degrade_once_without_polluting_cache() {
    let (mut f, l) = setup(true);
    for case in [
        "dimension",
        "count",
        "zero",
        "unknown",
        "absent",
        "error",
        "oversize",
        "timeout",
    ] {
        let v = thread::scope(|threads| {
            let call = threads.spawn(|| f.search(&f.alice, query()));
            let (mut stream, inputs) = receive(&l);
            assert_eq!(inputs.len(), 7);
            let mut response = reply(&inputs);
            let GatewayResponse::EmbeddingResult {
                vectors,
                input_tokens,
                reconciliation_id,
                ..
            } = &mut response
            else {
                panic!()
            };
            match case {
                "dimension" => vectors[1].push(5.),
                "count" => {
                    vectors.pop();
                }
                "zero" => vectors[0] = vec![0., 0.],
                "unknown" => {
                    *input_tokens = 0;
                    *reconciliation_id = Some(42);
                }
                "absent" => {
                    let mut frame = serde_json::to_value(&response).unwrap();
                    frame["EmbeddingResult"]
                        .as_object_mut()
                        .unwrap()
                        .remove("input_tokens");
                    abi::write_msg(&mut stream, &frame).unwrap();
                }
                "error" => {
                    response = GatewayResponse::Err {
                        code: abi::EINVAL,
                        message: "HIDDEN; 已登记对账 #42".into(),
                    }
                }
                "oversize" => {
                    std::io::Write::write_all(&mut stream, &u32::MAX.to_le_bytes()).unwrap()
                }
                "timeout" => (),
                _ => unreachable!(),
            }
            if !matches!(case, "timeout" | "oversize" | "absent") {
                abi::write_msg(&mut stream, &response).unwrap();
            }
            call.join().unwrap().unwrap()
        });
        idle(&l);
        assert!(!v.to_string().contains("HIDDEN"));
        assert_eq!(v["hits"].as_array().unwrap().len(), 4);
        let r = &v["retrieval"];
        assert_eq!(r["mode"], "bm25");
        assert!(r["reason"].is_string());
        if matches!(case, "dimension" | "count" | "zero") {
            assert_eq!(r["usage"]["input_tokens"], 13);
        } else {
            assert_eq!(r["usage"]["status"], "unknown");
            assert!(r["usage"]["input_tokens"].is_null());
        }
        if matches!(case, "unknown" | "error") {
            assert_eq!(r["usage"]["reconciliation_id"], 42);
        }
        if case == "timeout" {
            assert_eq!(r["reason"], "timeout");
        }
    }
    let log = f.audit();
    assert!(!log.contains("HIDDEN"));
    assert!(log.contains("\"reconciliation_id\":42"));
}

#[test]
fn in_flight_version_change_discards_the_entire_response() {
    for revoke in [true, false] {
        let (mut f, l) = setup(true);
        let init = rpc(&f, &f.alice, "", "initialize");
        let sid = &init
            .headers
            .iter()
            .find(|(k, _)| k == "mcp-session-id")
            .unwrap()
            .1;
        let mut next = f.catalog.clone();
        if revoke {
            next["grants"][0]["readable"] = json!([]);
        } else {
            next["documents"][0]["version"] = json!(2);
        }
        let response = thread::scope(|threads| {
            let call = threads.spawn(|| rpc(&f, &f.alice, sid, "tools/call"));
            let (mut stream, inputs) = receive(&l);
            f.publish_value(&next);
            abi::write_msg(&mut stream, &reply(&inputs)).unwrap();
            call.join().unwrap()
        });
        assert_eq!(response.status, 200);
        let reply: Value = serde_json::from_reader(response.body).unwrap();
        assert_eq!(reply["result"]["isError"], true);
        assert!(!reply.to_string().contains("needle"));
        let discarded = &reply["result"]["_meta"]["discarded"];
        assert_eq!(discarded.as_object().map(|d| d.len()), Some(2));
        assert_eq!(
            discarded["usage"],
            json!({"status":"settled","input_tokens":13})
        );
        next["embedding"]["allow"] = json!(false);
        f.publish_value(&next);
        let current = f.search(&f.alice, query()).unwrap();
        if revoke {
            assert_eq!(current["hits"], json!([]));
        } else {
            assert!(current["hits"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["id"] == "guide.txt" && h["version"] == 2));
        }
        let log = f.audit();
        assert!(log.contains(discarded["receipt"].as_str().unwrap()));
        assert!(log.contains("\"input_tokens\":13") && log.contains("discarded"));
        for secret in ["alice", "needle", "guide.txt", &f.alice] {
            assert!(!log.contains(secret));
        }
    }
}

#[test]
fn concurrent_calls_have_opaque_receipts_and_independent_gateway_io() {
    let (mut f, l) = setup(true);
    let (a, b) = thread::scope(|threads| {
        let first = threads.spawn(|| f.search(&f.alice, query()).unwrap());
        let (mut sa, ia) = receive(&l);
        let second = threads.spawn(|| f.search(&f.bob, query()).unwrap());
        let (mut sb, ib) = receive(&l);
        assert_eq!(ib, ["needle", "needle needle needle HIDDEN"]);
        assert!(!ia.iter().any(|s| s.contains("HIDDEN")));
        abi::write_msg(&mut sb, &reply(&ib)).unwrap();
        let b = second.join().unwrap();
        abi::write_msg(&mut sa, &reply(&ia)).unwrap();
        (first.join().unwrap(), b)
    });
    let log = f.audit();
    assert_ne!(a["retrieval"]["receipt"], b["retrieval"]["receipt"]);
    for result in [a, b] {
        let r = &result["retrieval"];
        assert_eq!(r["mode"], "hybrid");
        let id = r["receipt"].as_str().unwrap();
        assert!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(log.matches(id).count(), 1);
    }
    assert!(!log.contains("HIDDEN"));
}

#[test]
fn capacity_evicts_old_snapshots_and_source_changes_invalidate_even_hot_queries() {
    let (f, l) = setup(true);
    let cold = ["needle", "first", "intro", "needle old"];
    for prefix in [
        "g",
        "gu",
        "gui",
        "guid",
        "guide",
        "guide.",
        "guide.t",
        "guide.tx",
        "guide.txt",
        "g",
    ] {
        let result = search(
            &f,
            &l,
            &f.alice,
            json!({"query":"needle","path_prefix":prefix}),
            &cold,
        );
        assert_eq!(result["retrieval"]["cache"], "miss");
    }
    let path = f.base.join("originals/guide.txt");
    let args = json!({"query":"needle","path_prefix":"g"});
    thread::scope(|threads| {
        let call = threads.spawn(|| f.search(&f.alice, args.clone()));
        let (mut stream, inputs) = receive(&l);
        assert_eq!(inputs, ["needle"]);
        support::original(path, "different");
        abi::write_msg(&mut stream, &reply(&inputs)).unwrap();
        assert!(call.join().unwrap().is_err());
    });
    assert!(f.search(&f.alice, args).is_err());
    idle(&l);
}

#[test]
fn gateway_denials_and_explicit_zero_are_distinct() {
    let (mut f, l) = setup(true);
    for (code, suffix, reason, usage) in [
        (
            abi::EPERM,
            "",
            "auth_denied",
            json!({"status":"not_requested"}),
        ),
        (
            abi::EAGAIN,
            "",
            "quota_denied",
            json!({"status":"not_requested"}),
        ),
        (
            abi::EINVAL,
            "",
            "gateway_error",
            json!({"status":"unknown","reconciliation_id":null}),
        ),
        (
            abi::EINVAL,
            "; 已登记对账 #+42",
            "gateway_error",
            json!({"status":"unknown","reconciliation_id":null}),
        ),
        (
            abi::EINVAL,
            "; 已登记对账 #42",
            "gateway_error",
            json!({"status":"unknown","reconciliation_id":42}),
        ),
    ] {
        let v = thread::scope(|threads| {
            let call = threads.spawn(|| f.search(&f.alice, query()));
            let (mut stream, inputs) = receive(&l);
            assert_eq!(inputs.len(), 7);
            abi::write_msg(
                &mut stream,
                &GatewayResponse::Err {
                    code,
                    message: format!("HIDDEN{suffix}"),
                },
            )
            .unwrap();
            call.join().unwrap().unwrap()
        });
        idle(&l);
        assert!(!v.to_string().contains("HIDDEN"));
        assert_eq!(v["retrieval"]["mode"], "bm25");
        assert_eq!(v["retrieval"]["reason"], reason);
        assert_eq!(v["retrieval"]["usage"], usage);
    }
    assert!(!f.audit().contains("HIDDEN"));
}
#[test]
fn explicit_zero_is_settled_and_switch_drains_before_cold_build() {
    let (mut f, l) = setup(true);
    for (i, version) in ["v1", "v2", "rollback-3"].into_iter().enumerate() {
        if i > 0 {
            f.catalog["embedding"]["allow"] = json!(false);
            f.publish();
            let disabled = f.search(&f.alice, query()).unwrap();
            assert_eq!(disabled["retrieval"]["mode"], "bm25");
            assert_eq!(disabled["retrieval"]["reason"], "disabled");
            idle(&l);
            f.catalog["embedding"]["version"] = json!(version);
            f.catalog["embedding"]["allow"] = json!(true);
            f.publish();
        }
        let v = thread::scope(|threads| {
            let call = threads.spawn(|| f.search(&f.alice, json!({"query":"meaning","top_k":1})));
            let (mut stream, inputs) = receive(&l);
            assert_eq!(inputs.len(), 7);
            let mut result = reply(&inputs);
            if let GatewayResponse::EmbeddingResult {
                input_tokens,
                vectors,
                ..
            } = &mut result
            {
                *input_tokens = 0;
                if i == 1 {
                    for vector in vectors {
                        vector.swap(0, 1);
                    }
                }
            }
            abi::write_msg(&mut stream, &result).unwrap();
            call.join().unwrap().unwrap()
        });
        idle(&l);
        assert_eq!(
            v["retrieval"]["usage"],
            json!({"status":"settled","input_tokens":0})
        );
        assert_eq!(v["retrieval"]["mode"], "hybrid");
        assert_eq!(v["retrieval"]["cache"], "miss");
        assert_eq!(v["retrieval"]["model_version"], version);
        assert_eq!(v["hits"][0]["snippet"], "intro");
    }
}
