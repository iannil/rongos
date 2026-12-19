//! gateway M8 可观测性:Prometheus /metrics、/healthz 探针与 token 审计日志。

use abi::Aid;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Default)]
pub struct GatewayMetrics {
    pub llm_calls: AtomicU64,
    pub llm_stream_calls: AtomicU64,
    pub llm_cancelled: AtomicU64,
    pub llm_errors: AtomicU64,
    pub quota_denied: AtomicU64,
    pub auth_denied: AtomicU64,
    pub fallback_local: AtomicU64,
    /// 线 2:local-first 路由下由本地模型成功完成的调用
    pub local_first: AtomicU64,
    /// 线 2:local-only 路由下由本地模型成功完成的调用
    pub local_only: AtomicU64,
    pub tokens_in: AtomicU64,
    pub tokens_out: AtomicU64,
}

pub fn render_prometheus(m: &GatewayMetrics) -> String {
    format!(
        "# HELP rongos_gateway_llm_calls_total Total successful LLM calls\n\
         # TYPE rongos_gateway_llm_calls_total counter\n\
         rongos_gateway_llm_calls_total {}\n\
         # HELP rongos_gateway_llm_stream_calls_total Total successful streaming LLM calls\n\
         # TYPE rongos_gateway_llm_stream_calls_total counter\n\
         rongos_gateway_llm_stream_calls_total {}\n\
         # HELP rongos_gateway_llm_cancelled_total Total cancelled LLM calls\n\
         # TYPE rongos_gateway_llm_cancelled_total counter\n\
         rongos_gateway_llm_cancelled_total {}\n\
         # HELP rongos_gateway_llm_errors_total Total failed LLM calls\n\
         # TYPE rongos_gateway_llm_errors_total counter\n\
         rongos_gateway_llm_errors_total {}\n\
         # HELP rongos_gateway_quota_denied_total Total EAGAIN quota denials\n\
         # TYPE rongos_gateway_quota_denied_total counter\n\
         rongos_gateway_quota_denied_total {}\n\
         # HELP rongos_gateway_auth_denied_total Total EPERM auth denials\n\
         # TYPE rongos_gateway_auth_denied_total counter\n\
         rongos_gateway_auth_denied_total {}\n\
         # HELP rongos_gateway_fallback_local_total Total opt-in local fallbacks\n\
         # TYPE rongos_gateway_fallback_local_total counter\n\
         rongos_gateway_fallback_local_total {}\n\
         # HELP rongos_gateway_local_first_total Successful calls served by the local model on the local-first route\n\
         # TYPE rongos_gateway_local_first_total counter\n\
         rongos_gateway_local_first_total {}\n\
         # HELP rongos_gateway_local_only_total Successful calls served by the local model on the local-only route\n\
         # TYPE rongos_gateway_local_only_total counter\n\
         rongos_gateway_local_only_total {}\n\
         # HELP rongos_gateway_tokens_total Total tokens consumed by direction\n\
         # TYPE rongos_gateway_tokens_total counter\n\
         rongos_gateway_tokens_total{{dir=\"input\"}} {}\n\
         rongos_gateway_tokens_total{{dir=\"output\"}} {}\n",
        m.llm_calls.load(Ordering::Relaxed),
        m.llm_stream_calls.load(Ordering::Relaxed),
        m.llm_cancelled.load(Ordering::Relaxed),
        m.llm_errors.load(Ordering::Relaxed),
        m.quota_denied.load(Ordering::Relaxed),
        m.auth_denied.load(Ordering::Relaxed),
        m.fallback_local.load(Ordering::Relaxed),
        m.local_first.load(Ordering::Relaxed),
        m.local_only.load(Ordering::Relaxed),
        m.tokens_in.load(Ordering::Relaxed),
        m.tokens_out.load(Ordering::Relaxed),
    )
}

pub struct AuditLogger {
    path: PathBuf,
    max_bytes: u64,
    lock: Mutex<()>,
}

impl AuditLogger {
    pub fn from_env() -> Option<Self> {
        std::env::var("RONGOS_GATEWAY_AUDIT_LOG")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|p| Self { path: PathBuf::from(p), max_bytes: DEFAULT_AUDIT_MAX_BYTES, lock: Mutex::new(()) })
    }

    /// 线 2:多记一个「上游」(remote / local / none)
    pub fn record(&self, aid: Aid, status: &str, input_tokens: u64, output_tokens: u64, upstream: &str) {
        let _g = self.lock.lock().unwrap();
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        rotate_if_needed(&self.path, self.max_bytes);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let line = serde_json::json!({
            "ts": ts,
            "component": "gateway",
            "aid": aid,
            "status": status,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "upstream": upstream,
        })
        .to_string();
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

fn rotate_if_needed(path: &Path, max_bytes: u64) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() >= max_bytes {
            let rotated = PathBuf::from(format!("{}.1", path.display()));
            let _ = std::fs::rename(path, rotated);
        }
    }
}

pub fn spawn_http_server(addr: String, metrics: Arc<GatewayMetrics>) {
    std::thread::spawn(move || {
        let listener = match TcpListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("gateway: metrics 监听 {addr} 失败: {e}");
                return;
            }
        };
        eprintln!("gateway: metrics/healthz ready on http://{addr}");
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let (status, ctype, body) = if first_line.starts_with("GET /healthz") {
                ("200 OK", "text/plain", "ok\n".to_string())
            } else if first_line.starts_with("GET /metrics") {
                ("200 OK", "text/plain; version=0.0.4", render_prometheus(&metrics))
            } else {
                ("404 Not Found", "text/plain", "not found\n".to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_gateway_prometheus_metrics() {
        let m = GatewayMetrics::default();
        m.llm_calls.fetch_add(4, Ordering::Relaxed);
        m.llm_stream_calls.fetch_add(2, Ordering::Relaxed);
        m.llm_cancelled.fetch_add(1, Ordering::Relaxed);
        m.local_first.fetch_add(3, Ordering::Relaxed);
        m.local_only.fetch_add(5, Ordering::Relaxed);
        m.tokens_in.fetch_add(400, Ordering::Relaxed);
        m.tokens_out.fetch_add(80, Ordering::Relaxed);
        let out = render_prometheus(&m);
        assert!(out.contains("rongos_gateway_llm_calls_total 4"));
        assert!(out.contains("rongos_gateway_llm_stream_calls_total 2"));
        assert!(out.contains("rongos_gateway_llm_cancelled_total 1"));
        assert!(out.contains("rongos_gateway_local_first_total 3"));
        assert!(out.contains("rongos_gateway_local_only_total 5"));
        assert!(out.contains("rongos_gateway_tokens_total{dir=\"input\"} 400"));
        assert!(out.contains("rongos_gateway_tokens_total{dir=\"output\"} 80"));
    }
}
