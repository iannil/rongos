//! M8 可观测性:结构化 JSONL 审计日志(带大小轮转) + Prometheus /metrics & /healthz HTTP 端点。
//! 零外部依赖(纯 std::net::TcpListener),与 musl 全静态构建完全兼容。

use abi::{Aid, AgentState};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// 审计日志单文件轮转上限(10 MiB;测试可注入小阈值)
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Default)]
pub struct AgentdMetrics {
    pub spawns: AtomicU64,
    pub kills: AtomicU64,
    pub checkpoints: AtomicU64,
    pub auth_denied: AtomicU64,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct StateCounts {
    pub running: usize,
    pub suspended_light: usize,
    pub suspended_deep: usize,
    pub zombie: usize,
}

impl StateCounts {
    pub fn from_states<'a>(states: impl IntoIterator<Item = &'a AgentState>) -> Self {
        let mut c = Self::default();
        for s in states {
            match s {
                AgentState::Running => c.running += 1,
                AgentState::Suspended { deep: false } => c.suspended_light += 1,
                AgentState::Suspended { deep: true } => c.suspended_deep += 1,
                AgentState::Zombie => c.zombie += 1,
                _ => {}
            }
        }
        c
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlertLevel {
    Info,
    Warning,
    Critical,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TelemetryAlert {
    pub level: AlertLevel,
    pub kind: String,
    /// 聚合告警暂无单 aid，写 ""（泊车：真实 per-aid 告警）
    pub aid: String,
    pub detail: String,
    pub trace_id: String,
    pub at_ms: u64,
}

/// 调用链关联键：agentd 审计条目按 (aid, event) 关联同一 trace
pub fn trace_id_for(aid: Aid, event: &str) -> String {
    format!("trace:agentd:{aid}:{event}")
}

/// 由指标/状态派生告警（确定性顺序：critical → warning → info）
pub fn evaluate_alerts(counts: StateCounts, m: &AgentdMetrics, at_ms: u64) -> Vec<TelemetryAlert> {
    let mut alerts = Vec::new();
    if counts.zombie > 0 {
        alerts.push(TelemetryAlert {
            level: AlertLevel::Critical,
            kind: "zombie-agents".into(),
            aid: String::new(),
            detail: format!("zombie_agents={}", counts.zombie),
            trace_id: "trace:agentd:alert:zombie-agents".into(),
            at_ms,
        });
    }
    let auth_denied = m.auth_denied.load(Ordering::Relaxed);
    if auth_denied > 0 {
        alerts.push(TelemetryAlert {
            level: AlertLevel::Warning,
            kind: "auth-denied".into(),
            aid: String::new(),
            detail: format!("auth_denied={auth_denied}"),
            trace_id: "trace:agentd:alert:auth-denied".into(),
            at_ms,
        });
    }
    if counts.suspended_deep > 0 {
        alerts.push(TelemetryAlert {
            level: AlertLevel::Info,
            kind: "deep-suspended".into(),
            aid: String::new(),
            detail: format!("suspended_deep={}", counts.suspended_deep),
            trace_id: "trace:agentd:alert:deep-suspended".into(),
            at_ms,
        });
    }
    alerts
}

fn now_ms_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn render_prometheus(counts: StateCounts, m: &AgentdMetrics) -> String {
    let mut out = format!(
        "# HELP rongos_agents_total Current number of managed agents by state\n\
         # TYPE rongos_agents_total gauge\n\
         rongos_agents_total{{state=\"running\"}} {}\n\
         rongos_agents_total{{state=\"suspended_light\"}} {}\n\
         rongos_agents_total{{state=\"suspended_deep\"}} {}\n\
         rongos_agents_total{{state=\"zombie\"}} {}\n\
         # HELP rongos_agent_spawns_total Total agent spawns\n\
         # TYPE rongos_agent_spawns_total counter\n\
         rongos_agent_spawns_total {}\n\
         # HELP rongos_agent_kills_total Total agent kills\n\
         # TYPE rongos_agent_kills_total counter\n\
         rongos_agent_kills_total {}\n\
         # HELP rongos_agent_checkpoints_total Total agent checkpoints\n\
         # TYPE rongos_agent_checkpoints_total counter\n\
         rongos_agent_checkpoints_total {}\n\
         # HELP rongos_agent_auth_denied_total Total SO_PEERCRED authorization denials\n\
         # TYPE rongos_agent_auth_denied_total counter\n\
         rongos_agent_auth_denied_total {}\n",
        counts.running,
        counts.suspended_light,
        counts.suspended_deep,
        counts.zombie,
        m.spawns.load(Ordering::Relaxed),
        m.kills.load(Ordering::Relaxed),
        m.checkpoints.load(Ordering::Relaxed),
        m.auth_denied.load(Ordering::Relaxed),
    );
    let alerts = evaluate_alerts(counts, m, 0);
    let count_level = |level: AlertLevel| alerts.iter().filter(|a| a.level == level).count();
    out.push_str(&format!(
        "# HELP rongos_alerts_active Current active alerts derived from agent metrics and state\n\
         # TYPE rongos_alerts_active gauge\n\
         rongos_alerts_active{{level=\"info\"}} {}\n\
         rongos_alerts_active{{level=\"warning\"}} {}\n\
         rongos_alerts_active{{level=\"critical\"}} {}\n",
        count_level(AlertLevel::Info),
        count_level(AlertLevel::Warning),
        count_level(AlertLevel::Critical),
    ));
    out
}

/// 带大小轮转的结构化 JSONL 审计日志
pub struct AuditLogger {
    path: PathBuf,
    max_bytes: u64,
    lock: Mutex<()>,
}

impl AuditLogger {
    pub fn new(path: PathBuf, max_bytes: u64) -> Self {
        Self { path, max_bytes, lock: Mutex::new(()) }
    }

    pub fn from_env() -> Option<Self> {
        std::env::var("RONGOS_AUDIT_LOG")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|p| Self::new(PathBuf::from(p), DEFAULT_AUDIT_MAX_BYTES))
    }

    pub fn record(&self, event: &str, aid: Aid, actor_pid: Option<u32>, detail: &str) {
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
            "component": "agentd",
            "event": event,
            "aid": aid,
            "actor_pid": actor_pid,
            "detail": detail,
        })
        .to_string();
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

fn rotate_if_needed(path: &Path, max_bytes: u64) {
    if max_bytes == 0 {
        return;
    }
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() >= max_bytes {
            let rotated = PathBuf::from(format!("{}.1", path.display()));
            let _ = std::fs::rename(path, rotated);
        }
    }
}

/// 后台拉起轻量 HTTP 监控服务(/healthz 与 /metrics),绑定失败仅打印警告不阻断主服务
pub fn spawn_http_server<F>(addr: String, counts_fn: F, metrics: Arc<AgentdMetrics>)
where
    F: Fn() -> StateCounts + Send + Sync + 'static,
{
    std::thread::spawn(move || {
        let listener = match TcpListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("agentd: metrics 监听 {addr} 失败: {e}");
                return;
            }
        };
        eprintln!("agentd: metrics/healthz ready on http://{addr}");
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let (status, ctype, body) = if first_line.starts_with("GET /healthz") {
                ("200 OK", "text/plain", "ok\n".to_string())
            } else if first_line.starts_with("GET /metrics") {
                ("200 OK", "text/plain; version=0.0.4", render_prometheus(counts_fn(), &metrics))
            } else if first_line.starts_with("GET /alerts") {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_string(&evaluate_alerts(counts_fn(), &metrics, now_ms_millis()))
                        .unwrap_or_else(|_| "[]".to_string()),
                )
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
    fn prometheus_format_and_audit_rotation() {
        let m = AgentdMetrics::default();
        m.spawns.fetch_add(3, Ordering::Relaxed);
        m.auth_denied.fetch_add(1, Ordering::Relaxed);
        let counts = StateCounts { running: 2, suspended_light: 1, suspended_deep: 1, zombie: 0 };
        let text = render_prometheus(counts, &m);
        assert!(text.contains("rongos_agents_total{state=\"running\"} 2"));
        assert!(text.contains("rongos_agent_spawns_total 3"));
        assert!(text.contains("rongos_agent_auth_denied_total 1"));

        let dir = std::env::temp_dir().join(format!("rongos-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_path = dir.join("audit.jsonl");
        let logger = AuditLogger::new(log_path.clone(), 80); // 80B 触发轮转
        logger.record("spawn", 1, Some(100), "ok");
        logger.record("kill", 1, Some(100), "tree");
        let rotated = PathBuf::from(format!("{}.1", log_path.display()));
        assert!(rotated.exists(), "超过阈值必须轮转出 .1 文件");
        assert!(std::fs::read_to_string(&log_path).unwrap().contains("\"event\":\"kill\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn alerts_derived_from_metrics_and_state() {
        let m = AgentdMetrics::default();
        assert!(evaluate_alerts(StateCounts::default(), &m, 42).is_empty());

        m.auth_denied.fetch_add(2, Ordering::Relaxed);
        let counts = StateCounts { running: 0, suspended_light: 0, suspended_deep: 1, zombie: 1 };
        let alerts = evaluate_alerts(counts, &m, 42);
        assert_eq!(alerts.len(), 3, "按 critical → warning → info 确定性顺序");
        assert_eq!(
            alerts[0],
            TelemetryAlert {
                level: AlertLevel::Critical,
                kind: "zombie-agents".into(),
                aid: String::new(),
                detail: "zombie_agents=1".into(),
                trace_id: "trace:agentd:alert:zombie-agents".into(),
                at_ms: 42,
            }
        );
        assert_eq!(
            alerts[1],
            TelemetryAlert {
                level: AlertLevel::Warning,
                kind: "auth-denied".into(),
                aid: String::new(),
                detail: "auth_denied=2".into(),
                trace_id: "trace:agentd:alert:auth-denied".into(),
                at_ms: 42,
            }
        );
        assert_eq!(
            alerts[2],
            TelemetryAlert {
                level: AlertLevel::Info,
                kind: "deep-suspended".into(),
                aid: String::new(),
                detail: "suspended_deep=1".into(),
                trace_id: "trace:agentd:alert:deep-suspended".into(),
                at_ms: 42,
            }
        );
        let json = serde_json::to_string(&alerts).unwrap();
        assert!(json.contains("\"level\":\"critical\""), "{json}");
        assert!(json.contains("\"level\":\"warning\""), "{json}");
        assert!(json.contains("\"level\":\"info\""), "{json}");
        assert!(json.contains("\"trace_id\":\"trace:agentd:alert:zombie-agents\""), "{json}");

        let text = render_prometheus(counts, &m);
        assert!(text.contains("# HELP rongos_alerts_active Current active alerts derived from agent metrics and state"));
        assert!(text.contains("# TYPE rongos_alerts_active gauge"));
        assert!(text.contains("rongos_alerts_active{level=\"info\"} 1"));
        assert!(text.contains("rongos_alerts_active{level=\"warning\"} 1"));
        assert!(text.contains("rongos_alerts_active{level=\"critical\"} 1"));

        let zero_counts = StateCounts { running: 1, suspended_light: 1, suspended_deep: 0, zombie: 0 };
        let clean_metrics = AgentdMetrics::default();
        let clean = render_prometheus(zero_counts, &clean_metrics);
        assert!(clean.contains("rongos_alerts_active{level=\"info\"} 0"));
        assert!(clean.contains("rongos_alerts_active{level=\"warning\"} 0"));
        assert!(clean.contains("rongos_alerts_active{level=\"critical\"} 0"));

        assert_eq!(trace_id_for(7, "spawn"), "trace:agentd:7:spawn");
        assert_eq!(trace_id_for(7, "spawn"), trace_id_for(7, "spawn"));
    }
}
