//! 15.2 Embedding 网关:真实 HTTP 集成测试(最小 TCP HTTP 服务,127.0.0.1:0 唯一端口)。
//! 覆盖 upstream::call_embedding 的请求体/鉴权/用量解析/失败分类,以及 config::load_from 的装配。

use gateway::upstream::{call_embedding, EmbeddingFailure, EmbeddingReply};
use gateway::{Config, Provider};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

/// 起一个只应答一次的 HTTP 服务,返回 (url, 读到的请求原文)。
fn serve_once(status: &str, body: &str) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let status = status.to_string();
    let body = body.to_string();
    let handle = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());
        let mut head = String::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            head.push_str(&line);
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                break;
            }
            if let Some(v) = trimmed.to_ascii_lowercase().strip_prefix("content-length:") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut req_body = vec![0u8; content_len];
        reader.read_exact(&mut req_body).unwrap();
        let captured = format!("{head}\r\n{}", String::from_utf8_lossy(&req_body));
        let mut sock = sock;
        let _ = write!(
            sock,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        captured
    });
    (format!("http://127.0.0.1:{port}/v1/embeddings"), handle)
}

fn emb_cfg(url: Option<String>) -> Config {
    Config {
        provider: Provider::OpenAi,
        upstream_url: "http://127.0.0.1:1/v1/chat/completions".into(),
        api_key: Some("test-key".into()),
        model: "m".into(),
        probe: false,
        local_url: None,
        local_model: None,
        route: gateway::route::Route::RemoteOnly,
        remote_configured: true,
        embedding_url: url,
        embedding_model: Some("emb/model".into()),
        model_aliased: false,
    }
}

fn request_json(req: &str) -> serde_json::Value {
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    serde_json::from_str(body.trim()).unwrap()
}

#[test]
fn call_embedding_posts_json_and_parses_vectors_and_total_tokens() {
    let body = r#"{"data":[{"embedding":[0.5,0.25]},{"embedding":[-1.0,2.0]}],"usage":{"prompt_tokens":3,"total_tokens":7}}"#;
    let (url, handle) = serve_once("200 OK", body);
    let out = call_embedding(&emb_cfg(Some(url)), "emb-model", &["hello".into(), "world".into()], Some(2)).unwrap();
    assert_eq!(
        out,
        EmbeddingReply { vectors: vec![vec![0.5, 0.25], vec![-1.0, 2.0]], usage_tokens: Some(7) },
        "优先取 usage.total_tokens"
    );
    let req = handle.join().unwrap();
    let lower = req.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/json"), "{req}");
    let expect_auth = format!("authorization: bearer {}", emb_cfg(None).api_key.as_deref().unwrap());
    assert!(lower.contains(&expect_auth), "{req}");
    let v = request_json(&req);
    assert_eq!(v["model"], "emb-model");
    assert_eq!(v["input"], serde_json::json!(["hello", "world"]));
    assert_eq!(v["dimensions"], 2);
}

#[test]
fn call_embedding_falls_back_to_prompt_tokens_and_handles_missing_usage() {
    let (url, handle) = serve_once("200 OK", r#"{"data":[{"embedding":[1.0]}],"usage":{"prompt_tokens":4}}"#);
    let out = call_embedding(&emb_cfg(Some(url)), "m", &["x".into()], None).unwrap();
    assert_eq!(out.usage_tokens, Some(4), "无 total_tokens 时回退 prompt_tokens");
    let req = handle.join().unwrap();
    let v = request_json(&req);
    assert!(v.get("dimensions").is_none(), "未给 dimensions 时请求体不应带该字段: {v}");
    assert_eq!(v["input"], serde_json::json!(["x"]));

    let (url, _h) = serve_once("200 OK", r#"{"data":[{"embedding":[1.0]}]}"#);
    let out = call_embedding(&emb_cfg(Some(url)), "m", &["x".into()], None).unwrap();
    assert_eq!(out.usage_tokens, None, "缺 usage → 用量未知");
    assert_eq!(out.vectors, vec![vec![1.0]]);

    // 缺项 embedding 按空向量处理(维度校验交给网关)
    let (url, _h) = serve_once("200 OK", r#"{"data":[{},{"embedding":[1.0,"x"]}],"usage":{"total_tokens":1}}"#);
    let out = call_embedding(&emb_cfg(Some(url)), "m", &["x".into(), "y".into()], None).unwrap();
    assert_eq!(out.vectors, vec![Vec::<f32>::new(), Vec::<f32>::new()]);
}

#[test]
fn call_embedding_classifies_http_failures() {
    let (url, _h) = serve_once("400 Bad Request", r#"{"error":"bad request"}"#);
    match call_embedding(&emb_cfg(Some(url)), "m", &["x".into()], None) {
        Err(EmbeddingFailure::Unconsumed(e)) => assert_eq!(e, "http 400"),
        other => panic!("4xx 应为 Unconsumed, 得到 {other:?}"),
    }

    let (url, _h) = serve_once("500 Internal Server Error", "boom");
    match call_embedding(&emb_cfg(Some(url)), "m", &["x".into()], None) {
        Err(EmbeddingFailure::Unknown(e)) => assert_eq!(e, "http 500"),
        other => panic!("5xx 应为 Unknown, 得到 {other:?}"),
    }
}

#[test]
fn call_embedding_treats_non_json_body_and_missing_url_as_failures() {
    let (url, _h) = serve_once("200 OK", "not-json");
    match call_embedding(&emb_cfg(Some(url)), "m", &["x".into()], None) {
        Err(EmbeddingFailure::Unknown(e)) => assert!(e.contains("响应非 JSON"), "{e}"),
        other => panic!("非 JSON 应为 Unknown, 得到 {other:?}"),
    }

    match call_embedding(&emb_cfg(None), "m", &["x".into()], None) {
        Err(EmbeddingFailure::Unconsumed(e)) => assert_eq!(e, "embedding 上游未配置"),
        other => panic!("缺 URL 应为 Unconsumed, 得到 {other:?}"),
    }
}

#[test]
fn config_load_from_resolves_embedding_url_and_model_env_first() {
    let file = gateway::config::FileConfig::parse(
        "RONGOS_EMBEDDING_UPSTREAM=http://file/v1/embeddings\nRONGOS_EMBEDDING_MODEL=file-emb\n",
    );
    let env = |k: &str| match k {
        "RONGOS_EMBEDDING_UPSTREAM" => Some("http://env/v1/embeddings".to_string()),
        "RONGOS_EMBEDDING_MODEL" => Some("env-emb".to_string()),
        _ => None,
    };
    let c = gateway::config::load_from(&file, &env);
    assert_eq!(c.embedding_url.as_deref(), Some("http://env/v1/embeddings"), "env 优先于文件");
    assert_eq!(c.embedding_model.as_deref(), Some("env-emb"), "env 优先于文件");

    let c = gateway::config::load_from(&file, &|_: &str| None);
    assert_eq!(c.embedding_url.as_deref(), Some("http://file/v1/embeddings"));
    assert_eq!(c.embedding_model.as_deref(), Some("file-emb"));

    let c = gateway::config::load_from(&gateway::config::FileConfig::default(), &|_: &str| None);
    assert_eq!(c.embedding_url, None);
    assert_eq!(c.embedding_model, None);

    assert_eq!(
        gateway::config::resolve_embedding_model(&file, &|_: &str| None).as_deref(),
        Some("file-emb")
    );
    assert_eq!(
        gateway::config::resolve_embedding_model(&file, &|k: &str| {
            (k == "RONGOS_EMBEDDING_MODEL").then(|| "env-emb".to_string())
        })
        .as_deref(),
        Some("env-emb")
    );
}
