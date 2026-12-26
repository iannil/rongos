#[path = "support/hybrid.rs"]
mod hybrid;
mod support;
use abi::sha256::sha256_hex;
use factory_toolbus::mcp_http::{
    HttpRequest, HttpResponse, HttpTransport, McpHttpClient, UreqTransport,
};
use rongos_toolsvc::citation_access::visible;
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use support::{Fixture, TIMEOUT};

#[test]
fn citation_requires_exact_nonempty_id_and_positive_version() {
    assert!(!visible("d", 3, Some(3), &["other"]));
    assert!(!visible("", 3, Some(3), &[""]));
    assert!(!visible("d", 0, Some(0), &["d"]));
}

fn query() -> Value {
    json!({"query":"needle"})
}

#[test]
fn only_authorized_fragments_affect_rank_revision_and_citations() {
    let mut f = Fixture::new();
    support::original(f.base.join("originals/unlisted.txt"), "needle HIDDEN");
    f.start();
    let client = McpHttpClient::new(UreqTransport);
    assert!(client
        .probe(&f.url, Some(&f.discovery), TIMEOUT)
        .unwrap()
        .1
        .contains("kb_search"));
    assert!(f.search(&f.discovery, query()).is_err());
    assert!(f
        .search(
            &f.bob,
            json!({"query":"needle","subject":"alice","readable":["guide.txt"]})
        )
        .is_err());
    let a = f.search(&f.alice, query()).unwrap();
    assert_eq!(a["query"], "needle");
    assert_eq!(a["retrieval"]["mode"], "bm25");
    assert_eq!(a["retrieval"]["candidates"], 6);
    assert_eq!(a["retrieval"]["usage"]["status"], "not_requested");
    assert_eq!(a["total_docs"], 4);
    assert_eq!(a["index_revision"].as_str().unwrap().len(), 64);
    assert_eq!(a["hits"].as_array().unwrap().len(), 4);
    assert!(!a.to_string().contains("HIDDEN"));
    for (i, loc) in [
        json!({"page":2,"paragraph":2}),
        json!({"x":1,"y":2,"width":30,"height":40}),
        json!({"start_ms":100,"end_ms":2500}),
        json!({"start_ms":100,"end_ms":2500}),
    ]
    .iter()
    .enumerate()
    {
        let doc = &f.catalog["documents"][i];
        let hit = a["hits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["path"] == doc["path"])
            .unwrap();
        for key in ["kind", "id", "version", "sha256"] {
            assert_eq!(hit[key], doc[key]);
        }
        assert_eq!(&hit["location"], loc);
        assert!(hit["fragment_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(hit["extractor_version"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert_eq!(hit["matched_terms"], 1);
        assert!(hit["score"].as_f64().unwrap() > 0.0);
        assert_eq!(
            hit["snippet"],
            if i == 0 { "needle old" } else { "needle media" }
        );
    }
    println!("retrieved {a}");
    let b = f.search(&f.bob, query()).unwrap();
    assert_eq!(b["total_docs"], 1);
    assert_eq!(b["hits"][0]["path"], "private.txt");
    assert_eq!(
        f.search(&f.alice, json!({"query":"needle","path_prefix":"private"}))
            .unwrap()["hits"],
        json!([])
    );
    let top = json!({"query":"needle","top_k":1});
    assert_eq!(
        f.search(&f.alice, top.clone()).unwrap()["hits"],
        json!([a["hits"][0]])
    );
    f.catalog["documents"][4]["version"] = json!(2);
    f.publish();
    fs::remove_file(f.base.join("originals/private.txt")).unwrap();
    assert_eq!(f.search(&f.alice, query()).unwrap(), a);
    assert!(f.search(&f.bob, query()).is_err());
    assert_eq!(fs::read_dir(f.base.join("index")).unwrap().count(), 0);
}

fn rpc(f: &Fixture, token: &str, session: &str, method: &str) -> HttpResponse {
    let mut headers = vec![
        ("Authorization".into(), format!("Bearer {token}")),
        ("Content-Type".into(), "application/json".into()),
    ];
    if !session.is_empty() {
        headers.push(("Mcp-Session-Id".into(), session.into()));
    }
    let params = if method == "initialize" {
        json!({"protocolVersion":"2025-03-26"})
    } else {
        json!({"name":"kb_search","arguments":query()})
    };
    UreqTransport
        .send(
            HttpRequest {
                method: if method == "DELETE" { "DELETE" } else { "POST" },
                url: f.url.clone(),
                headers,
                body: json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})
                    .to_string()
                    .into_bytes(),
            },
            TIMEOUT,
        )
        .unwrap()
}

#[test]
fn same_session_revocation_and_reindex_never_return_stale_hits() {
    let mut f = Fixture::new();
    f.start();
    let init = rpc(&f, &f.alice, "", "initialize");
    let sid = &init
        .headers
        .iter()
        .find(|(k, _)| k == "mcp-session-id")
        .unwrap()
        .1;
    let call = |f: &Fixture| {
        let resp = rpc(f, &f.alice, sid, "tools/call");
        assert_eq!(resp.status, 200);
        let value: Value = serde_json::from_reader(resp.body).unwrap();
        serde_json::from_str::<Value>(value["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap()
    };
    let old = call(&f);
    assert_eq!(old["hits"].as_array().unwrap().len(), 4);
    for token in [&f.bob, &f.discovery] {
        assert_eq!(rpc(&f, token, sid, "tools/call").status, 400);
        assert_eq!(rpc(&f, token, sid, "DELETE").status, 404);
    }
    f.catalog["grants"][0]["readable"] = json!([]);
    f.publish();
    let revoked = call(&f);
    assert_eq!(revoked["hits"], json!([]));
    assert_eq!(revoked["total_docs"], 0);
    println!("revoked {revoked}");
    let data = "needle new";
    fs::write(f.base.join("originals/guide.txt"), data).unwrap();
    f.catalog["documents"][0]["version"] = json!(2);
    f.catalog["documents"][0]["sha256"] = json!(sha256_hex(data.as_bytes()));
    f.catalog["grants"][0]["readable"] = json!(["guide.txt"]);
    f.publish();
    let new = call(&f);
    assert_ne!(old["index_revision"], new["index_revision"]);
    assert_eq!(new["hits"].as_array().unwrap().len(), 1);
    assert_eq!(new["hits"][0]["version"], 2);
    assert_eq!(new["hits"][0]["snippet"], data);
    println!("reindexed {new}");
    f.catalog["grants"][0]["subject"] = json!("replacement");
    f.publish();
    assert_eq!(rpc(&f, &f.alice, sid, "tools/call").status, 400);
    f.catalog["grants"].as_array_mut().unwrap().remove(0);
    f.publish();
    assert_eq!(rpc(&f, &f.alice, sid, "tools/call").status, 401);
}

#[test]
fn catalog_and_source_fail_closed_without_leaking_or_falling_back() {
    let mut f = Fixture::new();
    f.start();
    let original = f.catalog.clone();
    let deny = |f: &Fixture| {
        let err = f.search(&f.alice, query()).unwrap_err();
        for secret in [
            &f.alice[..],
            "private.txt",
            "guide.txt",
            "needle old",
            "HIDDEN",
            original["grants"][0]["token_sha256"].as_str().unwrap(),
        ] {
            assert!(!err.contains(secret));
        }
    };
    for (pointer, value) in [
        ("/grants/0/readable", json!(["guide.txt", "guide.txt"])),
        ("/grants/0/readable", json!(["missing"])),
        (
            "/grants/1/token_sha256",
            original["grants"][0]["token_sha256"].clone(),
        ),
        ("/grants/1/subject", json!("alice")),
        (
            "/grants/1/token_sha256",
            json!(sha256_hex(f.discovery.as_bytes())),
        ),
        ("/documents/0/id", json!("")),
        ("/documents/0/version", json!(0)),
        ("/documents/0/path", json!("../token")),
        ("/documents/1/version", json!(2)),
        ("/documents/1/sidecar/extractor_version", json!("  ")),
        ("/documents/1/sidecar/segments/0/location/x", json!(99)),
        ("/documents/1/sidecar/segments/0/location/width", json!(0)),
        (
            "/documents/2/sidecar/segments/0/location/end_ms",
            json!(3001),
        ),
        (
            "/documents/3/sidecar/segments/0/location/start_ms",
            json!(2500),
        ),
        (
            "/documents/2/sidecar/sha256",
            original["documents"][0]["sha256"].clone(),
        ),
        ("/documents/3/sidecar/source", json!("")),
    ] {
        f.catalog = original.clone();
        *f.catalog.pointer_mut(pointer).unwrap() = value;
        f.publish();
        deny(&f);
    }
    f.catalog = original.clone();
    f.publish();
    let file = f.base.join("catalog.json");
    fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
    deny(&f);
    f.publish();
    fs::write(&file, "{").unwrap();
    deny(&f);
    fs::remove_file(&file).unwrap();
    deny(&f);
    symlink(f.base.join("token"), &file).unwrap();
    deny(&f);
    f.publish();
    assert!(f.search(&f.alice, query()).is_ok());
    let path = f.base.join("originals/guide.txt");
    fs::write(&path, "first\x0cintro\n\nneedle new").unwrap();
    deny(&f);
    fs::remove_file(&path).unwrap();
    deny(&f);
    support::original(f.base.join("copy"), "first\x0cintro\n\nneedle old");
    symlink(f.base.join("copy"), path).unwrap();
    deny(&f);
}

#[test]
fn concurrent_publication_never_mixes_versions() {
    let mut f = Fixture::new();
    let text = ("needle ".repeat(7000) + "\n\n").repeat(5);
    fs::write(f.base.join("originals/guide.txt"), &text).unwrap();
    f.catalog["documents"][0]["sha256"] = json!(sha256_hex(text.as_bytes()));
    f.publish();
    f.start();
    let init = rpc(&f, &f.alice, "", "initialize");
    let sid = &init
        .headers
        .iter()
        .find(|(k, _)| k == "mcp-session-id")
        .unwrap()
        .1;
    let old = f.search(&f.alice, query()).unwrap();
    let mut next = f.catalog.clone();
    next["documents"][0]["version"] = json!(2);
    let response = std::thread::scope(|threads| {
        let call = threads.spawn(|| rpc(&f, &f.alice, sid, "tools/call"));
        f.publish_value(&next);
        call.join().unwrap()
    });
    let latest = f.search(&f.alice, query()).unwrap();
    assert!(latest["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["id"] == "guide.txt" && h["version"] == 2));
    assert!(!latest["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["id"] == "guide.txt" && h["version"] != 2));
    if response.status == 401 {
        // manifest unlinked before authentication
        let denied: Value = serde_json::from_reader(response.body).unwrap();
        assert!(!denied.to_string().contains("needle"));
        return;
    }
    assert_eq!(response.status, 200);
    let reply: Value = serde_json::from_reader(response.body).unwrap();
    if reply["result"]["isError"] == true {
        assert!(!reply.to_string().contains("needle"));
    } else {
        let v: Value =
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(v == old || v == latest);
    }
}

#[test]
fn unsafe_intermediate_directory_cannot_supply_originals() {
    let mut f = Fixture::new();
    let parent = f.base.join("originals/nested");
    fs::create_dir_all(parent.join("inner")).unwrap();
    fs::set_permissions(&parent, Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(parent.join("inner"), Permissions::from_mode(0o700)).unwrap();
    fs::rename(f.base.join("originals/guide.txt"), parent.join("inner/a")).unwrap();
    f.catalog["documents"][0]["path"] = json!("nested/inner/a");
    f.publish();
    f.start();
    assert!(f.search(&f.alice, query()).is_ok());
    fs::set_permissions(&parent, Permissions::from_mode(0o777)).unwrap();
    assert!(f.search(&f.alice, query()).is_err());
    fs::rename(&parent, f.base.join("redirect")).unwrap();
    symlink(f.base.join("redirect"), parent).unwrap();
    assert!(f.search(&f.alice, query()).is_err());
}

#[test]
fn offline_check_validates_all_originals_and_layout() {
    let f = Fixture::new();
    let check = || {
        f.command()
            .arg("--check-kb-catalog")
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(check());
    let path = f.base.join("originals/private.txt");
    fs::File::create(&path)
        .unwrap()
        .set_len(128 * 1024 * 1024)
        .unwrap();
    assert!(!check());
    fs::write(path, "needle needle needle HIDDEN").unwrap();
    fs::rename(f.base.join("index"), f.base.join("originals/index")).unwrap();
    symlink(f.base.join("originals/index"), f.base.join("index")).unwrap();
    assert!(!check());
}

#[test]
fn existing_public_index_cannot_supply_revoked_or_obsolete_hits() {
    use rongos_toolsvc::kb::{Kb, Limits};
    let mut f = Fixture::new();
    let dir = f.base.join("index");
    let kb = Kb::open(&f.base.join("originals"), &dir, Limits::default()).unwrap();
    assert!(kb
        .search("needle", 5, None)
        .unwrap()
        .hits
        .iter()
        .any(|h| h.snippet.contains("needle old")));
    let file = dir.join("kb-index.json");
    let bytes = fs::read(&file).unwrap();
    f.catalog["grants"][0]["readable"] = json!([]);
    f.publish();
    f.start();
    assert_eq!(f.search(&f.alice, query()).unwrap()["hits"], json!([]));
    support::original(f.base.join("originals/guide.txt"), "needle current");
    f.catalog["documents"][0]["sha256"] = json!(sha256_hex(b"needle current"));
    f.catalog["documents"][0]["version"] = json!(2);
    f.catalog["grants"][0]["readable"] = json!(["guide.txt"]);
    f.publish();
    let result = f.search(&f.alice, query()).unwrap();
    assert_eq!(result["hits"].as_array().unwrap().len(), 1);
    assert_eq!(result["hits"][0]["snippet"], "needle current");
    assert_eq!(result["hits"][0]["version"], 2);
    assert_eq!(fs::read(file).unwrap(), bytes);
}
