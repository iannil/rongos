//! 线 2:四条路由与回落判定(规格 §6.2、§6.3)。纯函数:不碰 I/O、不打日志,便于单测。
//! 15.3:候选模型逐项核对与待验口径(同样保持纯函数,便于单测)。

use std::collections::BTreeMap;

/// 路由。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    RemoteFirst,
    RemoteOnly,
    LocalFirst,
    LocalOnly,
}

impl Route {
    pub fn parse(s: &str) -> Option<Route> {
        match s.trim() {
            "remote-first" => Some(Route::RemoteFirst),
            "remote-only" => Some(Route::RemoteOnly),
            "local-first" => Some(Route::LocalFirst),
            "local-only" => Some(Route::LocalOnly),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Route::RemoteFirst => "remote-first",
            Route::RemoteOnly => "remote-only",
            Route::LocalFirst => "local-first",
            Route::LocalOnly => "local-only",
        }
    }

    /// 没写 RONGOS_LLM_ROUTE 时的兼容规则(规格 §6.7):配了本地就是 remote-first,否则 remote-only。
    pub fn compat(local_configured: bool) -> Route {
        if local_configured {
            Route::RemoteFirst
        } else {
            Route::RemoteOnly
        }
    }
}

/// 一次调用实际打到的上游。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    Remote,
    Local,
}

impl Upstream {
    pub fn as_str(&self) -> &'static str {
        match self {
            Upstream::Remote => "remote",
            Upstream::Local => "local",
        }
    }
}

/// 失败分类:只有 Eligible 能换边(规格 §6.2)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Auth,
    Request,
    Eligible,
}

/// 错误串 → 分类。`http <code>`:401/403 鉴权,5xx 可回落,其余 4xx 请求错误;
/// 熔断器打开可回落;`响应…` 是请求/解析错误;其余(连不上、超时、连接被重置)可回落。
pub fn classify(err: &str) -> Failure {
    if let Some(rest) = err.strip_prefix("http ") {
        if let Ok(code) = rest.trim().parse::<u16>() {
            return match code {
                401 | 403 => Failure::Auth,
                500..=599 => Failure::Eligible,
                _ => Failure::Request,
            };
        }
    }
    if err == "circuit open" {
        return Failure::Eligible;
    }
    if err.starts_with("响应") {
        return Failure::Request;
    }
    Failure::Eligible
}

/// 两边各自是否可用。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sides {
    pub remote: bool,
    pub local: bool,
}

/// 先试哪一边。路由点名的那一边不可用时,*-first 退到另一边;都没有就返回原因。
pub fn first_attempt(route: Route, sides: Sides) -> Result<Upstream, &'static str> {
    match route {
        Route::RemoteOnly => {
            if sides.remote {
                Ok(Upstream::Remote)
            } else {
                Err("远端未配置")
            }
        }
        Route::LocalOnly => {
            if sides.local {
                Ok(Upstream::Local)
            } else {
                Err("本地未配置")
            }
        }
        Route::RemoteFirst => {
            if sides.remote {
                Ok(Upstream::Remote)
            } else if sides.local {
                Ok(Upstream::Local)
            } else {
                Err("远端未配置,本地也未配置")
            }
        }
        Route::LocalFirst => {
            if sides.local {
                Ok(Upstream::Local)
            } else if sides.remote {
                Ok(Upstream::Remote)
            } else {
                Err("本地未配置,远端也未配置")
            }
        }
    }
}

/// 失败后能不能换到另一边:只有 Eligible 失败、还没给调用方发出任何内容、路由是 *-first、且另一边已配置。
pub fn second_attempt(route: Route, sides: Sides, first: Upstream, failure: Failure, nothing_sent: bool) -> Option<Upstream> {
    if failure != Failure::Eligible || !nothing_sent {
        return None;
    }
    let (other, allowed, configured) = match (route, first) {
        (Route::RemoteFirst, Upstream::Remote) => (Upstream::Local, true, sides.local),
        (Route::LocalFirst, Upstream::Local) => (Upstream::Remote, true, sides.remote),
        _ => (Upstream::Remote, false, false),
    };
    if allowed && configured {
        Some(other)
    } else {
        None
    }
}

/// 一次调用的出参:实际用到的上游与是否发生过换边。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallMeta {
    pub upstream: Option<Upstream>,
    pub fell_back: bool,
}

/// 15.3 / 8.19:计划册里沿用的截图候选标签,仅作候选标签,不是官方模型 ID。
pub const CANDIDATE_LABELS: [&str; 3] = ["GLM 5.2", "MiniMax M3", "Kimi k2.7"];

/// 15.3:候选模型必须逐一核对的 8 项(官方 ID、版本、计量、流式、工具、错误、限额、切换)。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckKind {
    OfficialId,
    Version,
    Metering,
    Streaming,
    Tools,
    Errors,
    Limits,
    Switching,
}

impl CheckKind {
    pub const ALL: [CheckKind; 8] = [
        CheckKind::OfficialId,
        CheckKind::Version,
        CheckKind::Metering,
        CheckKind::Streaming,
        CheckKind::Tools,
        CheckKind::Errors,
        CheckKind::Limits,
        CheckKind::Switching,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CheckKind::OfficialId => "official-id",
            CheckKind::Version => "version",
            CheckKind::Metering => "metering",
            CheckKind::Streaming => "streaming",
            CheckKind::Tools => "tools",
            CheckKind::Errors => "errors",
            CheckKind::Limits => "limits",
            CheckKind::Switching => "switching",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CheckKind::OfficialId => "官方 ID",
            CheckKind::Version => "版本",
            CheckKind::Metering => "计量",
            CheckKind::Streaming => "流式",
            CheckKind::Tools => "工具",
            CheckKind::Errors => "错误",
            CheckKind::Limits => "限额",
            CheckKind::Switching => "切换",
        }
    }
}

/// 15.3:核对证据来源。模型别名与本地替身不能证明商业模型已通过,只有外部实测可以。
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceSource {
    ExternalLive,
    ModelAlias,
    LocalStandIn,
}

impl EvidenceSource {
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceSource::ExternalLive => "external-live",
            EvidenceSource::ModelAlias => "model-alias",
            EvidenceSource::LocalStandIn => "local-stand-in",
        }
    }

    /// 只有外部实测能证明商业模型通过;别名与本地替身不能。
    pub fn qualifies(self) -> bool {
        matches!(self, EvidenceSource::ExternalLive)
    }
}

/// 一条核对项记录。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckRecord {
    pub kind: CheckKind,
    pub passed: bool,
    pub source: EvidenceSource,
    pub detail: String,
    pub evidence_digest: String,
    pub at_ms: u64,
}

/// 候选模型整体状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CandidateStatus {
    Pending,
    Verified,
    Failed,
}

impl CandidateStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CandidateStatus::Pending => "pending",
            CandidateStatus::Verified => "verified",
            CandidateStatus::Failed => "failed",
        }
    }
}

/// 一个候选模型的核对记录。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModelCandidate {
    pub label: String,
    #[serde(default)]
    pub official_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub checks: BTreeMap<CheckKind, CheckRecord>,
    #[serde(default)]
    pub pending_reason: Option<String>,
}

impl ModelCandidate {
    /// Failed:任一「外部实测」项 passed=false。
    /// Verified:8 项齐全、全部 passed 且 source.qualifies()、official_id 与 version 均 Some 非空。
    /// 其余一律 Pending。
    pub fn status(&self) -> CandidateStatus {
        let mut all_present = true;
        let mut all_passed = true;
        let mut all_qualify = true;
        for kind in CheckKind::ALL {
            match self.checks.get(&kind) {
                None => {
                    all_present = false;
                    all_passed = false;
                    all_qualify = false;
                }
                Some(r) => {
                    if !r.passed {
                        all_passed = false;
                    }
                    if !r.source.qualifies() {
                        all_qualify = false;
                    }
                    if r.source.qualifies() && !r.passed {
                        return CandidateStatus::Failed;
                    }
                }
            }
        }
        let has_official = self.official_id.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_version = self.version.as_deref().is_some_and(|s| !s.trim().is_empty());
        if all_present && all_passed && all_qualify && has_official && has_version {
            CandidateStatus::Verified
        } else {
            CandidateStatus::Pending
        }
    }

    pub fn verified(&self) -> bool {
        self.status() == CandidateStatus::Verified
    }
}

/// 外部服务可用性(授权 + 可用)。无外部授权或服务不可用一律待验。
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExternalAvailability {
    pub authorized: bool,
    pub available: bool,
}

/// 一次核对观测;由核对执行方或 --observations 证据文件给出。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProbeObservation {
    pub kind: CheckKind,
    pub passed: bool,
    pub source: EvidenceSource,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub evidence_digest: String,
    #[serde(default)]
    pub official_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub at_ms: u64,
}

/// 三个候选标签的初始状态:待验,无官方 ID/版本,无核对项。
pub fn default_candidates() -> Vec<ModelCandidate> {
    CANDIDATE_LABELS
        .iter()
        .map(|&label| ModelCandidate {
            label: label.to_string(),
            official_id: None,
            version: None,
            checks: BTreeMap::new(),
            pending_reason: Some("待验: 尚未核对".into()),
        })
        .collect()
}

/// 把一批核对记录归并成候选记录。
pub fn assess_candidate(
    label: &str,
    availability: ExternalAvailability,
    observations: &[ProbeObservation],
    at_ms: u64,
) -> ModelCandidate {
    let mut candidate = ModelCandidate {
        label: label.to_string(),
        official_id: None,
        version: None,
        checks: BTreeMap::new(),
        pending_reason: None,
    };
    if !availability.authorized {
        candidate.pending_reason = Some("待验: 无外部授权".into());
        return candidate;
    }
    if !availability.available {
        candidate.pending_reason = Some("待验: 服务不可用".into());
        return candidate;
    }
    for obs in observations {
        let qualifying_pass = obs.source.qualifies() && obs.passed;
        if qualifying_pass && obs.kind == CheckKind::OfficialId {
            if let Some(id) = obs.official_id.as_deref().filter(|s| !s.trim().is_empty()) {
                candidate.official_id = Some(id.to_string());
            }
        }
        if qualifying_pass && obs.kind == CheckKind::Version {
            if let Some(v) = obs.version.as_deref().filter(|s| !s.trim().is_empty()) {
                candidate.version = Some(v.to_string());
            }
        }
        candidate.checks.insert(
            obs.kind,
            CheckRecord {
                kind: obs.kind,
                passed: obs.passed,
                source: obs.source,
                detail: obs.detail.clone(),
                evidence_digest: obs.evidence_digest.clone(),
                at_ms: if obs.at_ms != 0 { obs.at_ms } else { at_ms },
            },
        );
    }
    let status = candidate.status();
    candidate.pending_reason = match status {
        CandidateStatus::Verified => None,
        CandidateStatus::Failed => {
            let kinds: Vec<&str> = CheckKind::ALL
                .iter()
                .filter(|k| candidate.checks.get(k).is_some_and(|r| r.source.qualifies() && !r.passed))
                .map(|k| k.as_str())
                .collect();
            Some(format!("外部实测失败: {}", kinds.join(", ")))
        }
        CandidateStatus::Pending => {
            let all_passed = CheckKind::ALL
                .iter()
                .all(|k| candidate.checks.get(k).is_some_and(|r| r.passed));
            if all_passed {
                let any_non_qualifying = CheckKind::ALL
                    .iter()
                    .any(|k| candidate.checks.get(k).is_some_and(|r| !r.source.qualifies()));
                if any_non_qualifying {
                    Some("待验: 证据来源非外部实测（模型别名/本地替身不能证明商业模型已通过）".into())
                } else {
                    Some("待验: 缺少官方 ID或版本".into())
                }
            } else {
                let missing: Vec<&str> = CheckKind::ALL
                    .iter()
                    .filter(|k| candidate.checks.get(k).map_or(true, |r| !r.passed))
                    .map(|k| k.as_str())
                    .collect();
                Some(format!("待验: 缺少实测项 {}", missing.join(",")))
            }
        }
    };
    candidate
}

/// 8.09 切换前判定:目标路由在给定两边可用性下能否首试(委托 first_attempt,用于配置核验)。
pub fn route_switch_ready(route: Route, sides: Sides) -> Result<Upstream, &'static str> {
    first_attempt(route, sides)
}

/// 候选核对证据来源判定:配置了模型别名(Config.model_aliased)→ ModelAlias;
/// 否则路由 LocalOnly → LocalStandIn(本地替身);否则 ExternalLive。
pub fn config_evidence_source(cfg: &crate::Config) -> EvidenceSource {
    if cfg.model_aliased {
        EvidenceSource::ModelAlias
    } else if cfg.route == Route::LocalOnly {
        EvidenceSource::LocalStandIn
    } else {
        EvidenceSource::ExternalLive
    }
}

/// 网关当前生效配置的无密钥快照(供 RouteStatus 响应/核验;不含 api_key 内容,upstream URL 不出现)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveRouteState {
    pub route: Route,
    pub provider: &'static str,
    pub model: String,
    pub remote_configured: bool,
    pub api_key_present: bool,
    pub local_configured: bool,
    pub embedding_configured: bool,
    pub model_aliased: bool,
}

pub fn live_route_state(cfg: &crate::Config) -> LiveRouteState {
    LiveRouteState {
        route: cfg.route,
        provider: match cfg.provider {
            crate::Provider::Anthropic => "anthropic",
            crate::Provider::OpenAi => "openai",
        },
        model: cfg.model.clone(),
        remote_configured: cfg.remote_configured,
        api_key_present: cfg.api_key.is_some(),
        local_configured: cfg.local_url.is_some() && cfg.local_model.is_some(),
        embedding_configured: cfg.embedding_url.is_some(),
        model_aliased: cfg.model_aliased,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH: Sides = Sides { remote: true, local: true };
    const REMOTE: Sides = Sides { remote: true, local: false };
    const LOCAL: Sides = Sides { remote: false, local: true };
    const NONE: Sides = Sides { remote: false, local: false };

    #[test]
    fn parses_and_prints_the_four_route_names() {
        for (name, r) in [
            ("remote-first", Route::RemoteFirst),
            ("remote-only", Route::RemoteOnly),
            ("local-first", Route::LocalFirst),
            ("local-only", Route::LocalOnly),
        ] {
            assert_eq!(Route::parse(name), Some(r));
            assert_eq!(r.as_str(), name);
        }
        assert_eq!(Route::parse(" local-only "), Some(Route::LocalOnly));
        assert_eq!(Route::parse("Local-Only"), None);
        assert_eq!(Route::parse(""), None);
        assert_eq!(Route::compat(true), Route::RemoteFirst);
        assert_eq!(Route::compat(false), Route::RemoteOnly);
    }

    #[test]
    fn classifies_failures_by_the_spec_table() {
        for e in ["http 401", "http 403"] {
            assert_eq!(classify(e), Failure::Auth, "{e}");
        }
        for e in ["http 400", "http 404", "http 422", "http 429", "响应非 JSON: x", "响应缺 usage.input_tokens"] {
            assert_eq!(classify(e), Failure::Request, "{e}");
        }
        for e in ["http 500", "http 502", "http 503", "http 599", "circuit open", "connection refused", "timeout", "connection reset"] {
            assert_eq!(classify(e), Failure::Eligible, "{e}");
        }
        assert_eq!(classify("http abc"), Failure::Eligible);
    }

    #[test]
    fn first_attempt_follows_the_matrix() {
        assert_eq!(first_attempt(Route::RemoteOnly, BOTH), Ok(Upstream::Remote));
        assert_eq!(first_attempt(Route::RemoteOnly, LOCAL), Err("远端未配置"));
        assert_eq!(first_attempt(Route::LocalOnly, BOTH), Ok(Upstream::Local));
        assert_eq!(first_attempt(Route::LocalOnly, REMOTE), Err("本地未配置"));
        assert_eq!(first_attempt(Route::RemoteFirst, BOTH), Ok(Upstream::Remote));
        assert_eq!(first_attempt(Route::RemoteFirst, REMOTE), Ok(Upstream::Remote));
        assert_eq!(first_attempt(Route::RemoteFirst, LOCAL), Ok(Upstream::Local));
        assert!(first_attempt(Route::RemoteFirst, NONE).is_err());
        assert_eq!(first_attempt(Route::LocalFirst, BOTH), Ok(Upstream::Local));
        assert_eq!(first_attempt(Route::LocalFirst, LOCAL), Ok(Upstream::Local));
        assert_eq!(first_attempt(Route::LocalFirst, REMOTE), Ok(Upstream::Remote));
        assert!(first_attempt(Route::LocalFirst, NONE).is_err());
    }

    #[test]
    fn second_attempt_only_for_eligible_failures_on_first_routes() {
        // 可回落:远端失败 → 本地,本地失败 → 远端
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Eligible, true), Some(Upstream::Local));
        assert_eq!(second_attempt(Route::LocalFirst, BOTH, Upstream::Local, Failure::Eligible, true), Some(Upstream::Remote));
        // 不回落:鉴权、请求错误、已发出内容、*-only、另一边没配
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Auth, true), None);
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Request, true), None);
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Eligible, false), None);
        assert_eq!(second_attempt(Route::RemoteOnly, BOTH, Upstream::Remote, Failure::Eligible, true), None);
        assert_eq!(second_attempt(Route::LocalOnly, BOTH, Upstream::Local, Failure::Eligible, true), None);
        assert_eq!(second_attempt(Route::RemoteFirst, REMOTE, Upstream::Remote, Failure::Eligible, true), None);
        assert_eq!(second_attempt(Route::LocalFirst, LOCAL, Upstream::Local, Failure::Eligible, true), None);
        // 路由与首试不一致的组合(不会发生)一律不换
        assert_eq!(second_attempt(Route::LocalFirst, BOTH, Upstream::Remote, Failure::Eligible, true), None);
    }
}

#[cfg(test)]
mod candidate_tests {
    use super::*;
    use std::collections::BTreeMap;

    const BOTH: Sides = Sides { remote: true, local: true };
    const REMOTE: Sides = Sides { remote: true, local: false };
    const LOCAL: Sides = Sides { remote: false, local: true };
    const NONE: Sides = Sides { remote: false, local: false };

    fn cfg_for_tests() -> crate::Config {
        crate::Config {
            provider: crate::Provider::Anthropic,
            upstream_url: "https://secret-upstream.example/v1/messages".into(),
            api_key: Some("sk-live-secret".into()),
            model: "claude-test".into(),
            probe: false,
            local_url: None,
            local_model: None,
            route: Route::RemoteOnly,
            remote_configured: true,
            embedding_url: None,
            embedding_model: None,
            model_aliased: false,
        }
    }

    fn all_observations(source: EvidenceSource, passed: bool) -> Vec<ProbeObservation> {
        CheckKind::ALL
            .iter()
            .map(|&kind| ProbeObservation {
                kind,
                passed,
                source,
                detail: format!("detail-{}", kind.as_str()),
                evidence_digest: format!("digest-{}", kind.as_str()),
                official_id: (kind == CheckKind::OfficialId).then(|| "glm-official".to_string()),
                version: (kind == CheckKind::Version).then(|| "v1.0".to_string()),
                at_ms: 100,
            })
            .collect()
    }

    fn available() -> ExternalAvailability {
        ExternalAvailability { authorized: true, available: true }
    }

    #[test]
    fn default_candidates_are_three_pending_labels() {
        assert_eq!(CANDIDATE_LABELS, ["GLM 5.2", "MiniMax M3", "Kimi k2.7"]);
        let cs = default_candidates();
        assert_eq!(cs.len(), 3);
        for (c, label) in cs.iter().zip(CANDIDATE_LABELS) {
            assert_eq!(c.label, label);
            assert_eq!(c.status(), CandidateStatus::Pending);
            assert!(!c.verified());
            assert_eq!(c.official_id, None);
            assert_eq!(c.version, None);
            assert!(c.checks.is_empty());
            assert!(c.pending_reason.as_deref().is_some_and(|r| r.contains("待验")));
        }
    }

    #[test]
    fn check_kind_names_and_labels_cover_all_eight() {
        assert_eq!(
            CheckKind::ALL.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
            ["official-id", "version", "metering", "streaming", "tools", "errors", "limits", "switching"]
        );
        assert_eq!(
            CheckKind::ALL.iter().map(|k| k.label()).collect::<Vec<_>>(),
            ["官方 ID", "版本", "计量", "流式", "工具", "错误", "限额", "切换"]
        );
        // 序列化按 kebab-case
        let v = serde_json::to_value(CheckKind::OfficialId).unwrap();
        assert_eq!(v, serde_json::json!("official-id"));
        let v = serde_json::to_value(EvidenceSource::ModelAlias).unwrap();
        assert_eq!(v, serde_json::json!("model-alias"));
        assert_eq!(CandidateStatus::Pending.as_str(), "pending");
        assert_eq!(CandidateStatus::Verified.as_str(), "verified");
        assert_eq!(CandidateStatus::Failed.as_str(), "failed");
        assert!(EvidenceSource::ExternalLive.qualifies());
        assert!(!EvidenceSource::ModelAlias.qualifies());
        assert!(!EvidenceSource::LocalStandIn.qualifies());
        let _: BTreeMap<CheckKind, CheckRecord> = BTreeMap::new();
    }

    #[test]
    fn assess_candidate_unauthorized_or_unavailable_stays_pending() {
        // 未授权:即使给 8 项 ExternalLive passed 和官方 ID/版本,也必须待验
        let obs = all_observations(EvidenceSource::ExternalLive, true);
        let c = assess_candidate("GLM 5.2", ExternalAvailability { authorized: false, available: true }, &obs, 42);
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(c.checks.is_empty(), "未授权不得把观测写成核对项");
        assert_eq!(c.official_id, None);
        assert_eq!(c.version, None);
        assert!(c.pending_reason.as_deref().unwrap().contains("无外部授权"));

        // 服务不可用
        let c = assess_candidate("Kimi k2.7", ExternalAvailability { authorized: true, available: false }, &obs, 42);
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(c.checks.is_empty());
        assert_eq!(c.official_id, None);
        assert!(c.pending_reason.as_deref().unwrap().contains("服务不可用"));
    }

    #[test]
    fn assess_candidate_verifies_only_complete_external_passing_checks() {
        let obs = all_observations(EvidenceSource::ExternalLive, true);
        let c = assess_candidate("MiniMax M3", available(), &obs, 999);
        assert_eq!(c.status(), CandidateStatus::Verified);
        assert!(c.verified());
        assert_eq!(c.official_id.as_deref(), Some("glm-official"));
        assert_eq!(c.version.as_deref(), Some("v1.0"));
        assert_eq!(c.checks.len(), 8);
        assert_eq!(c.pending_reason, None);
        // 时间戳:obs.at_ms 非 0 用 obs 的;0 则用参数 at_ms
        assert_eq!(c.checks[&CheckKind::Tools].at_ms, 100);
        let mut zero_obs = obs.clone();
        for o in &mut zero_obs {
            o.at_ms = 0;
        }
        let c2 = assess_candidate("MiniMax M3", available(), &zero_obs, 999);
        assert_eq!(c2.checks[&CheckKind::Tools].at_ms, 999);
        assert_eq!(c2.status(), CandidateStatus::Verified);

        // 少一项 → Pending,reason 提到缺失项
        let mut missing = obs.clone();
        missing.retain(|o| o.kind != CheckKind::Limits);
        let c = assess_candidate("MiniMax M3", available(), &missing, 1);
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(c.pending_reason.as_deref().unwrap().contains("limits"), "{:?}", c.pending_reason);

        // 官方 ID/版本缺失 → 不算 Verified
        let mut no_id = obs.clone();
        for o in &mut no_id {
            o.official_id = None;
        }
        assert_eq!(assess_candidate("MiniMax M3", available(), &no_id, 1).status(), CandidateStatus::Pending);
        let mut empty_ver = obs.clone();
        for o in &mut empty_ver {
            if o.kind == CheckKind::Version {
                o.version = Some("  ".into());
            }
        }
        assert_eq!(assess_candidate("MiniMax M3", available(), &empty_ver, 1).status(), CandidateStatus::Pending);

        // 同 kind 后者覆盖
        let mut dup = obs.clone();
        dup.push(ProbeObservation {
            kind: CheckKind::Tools,
            passed: false,
            source: EvidenceSource::ExternalLive,
            detail: "later".into(),
            evidence_digest: "d".into(),
            official_id: None,
            version: None,
            at_ms: 5,
        });
        let c = assess_candidate("MiniMax M3", available(), &dup, 1);
        assert_eq!(c.checks.len(), 8);
        assert_eq!(c.status(), CandidateStatus::Failed, "同 kind 后者失败覆盖前者的通过");
    }

    #[test]
    fn assess_candidate_non_external_sources_cannot_verify() {
        for source in [EvidenceSource::ModelAlias, EvidenceSource::LocalStandIn] {
            let obs = all_observations(source, true);
            let c = assess_candidate("GLM 5.2", available(), &obs, 1);
            assert_eq!(c.status(), CandidateStatus::Pending, "{source:?} 不得 Verified");
            assert!(!c.verified());
            assert_eq!(c.official_id, None, "别名/本地替身不得设定官方 ID");
            assert_eq!(c.version, None, "别名/本地替身不得设定官方版本");
            let reason = c.pending_reason.as_deref().unwrap();
            assert!(reason.contains("待验"), "{reason}");
            assert!(reason.contains("非外部实测"), "{reason}");
        }
    }

    #[test]
    fn assess_candidate_failed_only_from_external_checks() {
        let mut obs = all_observations(EvidenceSource::ExternalLive, true);
        for o in &mut obs {
            if o.kind == CheckKind::Streaming {
                o.passed = false;
            }
        }
        let c = assess_candidate("Kimi k2.7", available(), &obs, 1);
        assert_eq!(c.status(), CandidateStatus::Failed);
        assert!(!c.verified());
        assert!(c.pending_reason.as_deref().unwrap().contains("streaming"), "{:?}", c.pending_reason);

        // 仅别名失败 → 仍 Pending,不置 Failed
        let obs = all_observations(EvidenceSource::ModelAlias, false);
        let c = assess_candidate("Kimi k2.7", available(), &obs, 1);
        assert_eq!(c.status(), CandidateStatus::Pending);
    }

    #[test]
    fn config_evidence_source_and_live_route_state() {
        let mut cfg = cfg_for_tests();
        assert_eq!(config_evidence_source(&cfg), EvidenceSource::ExternalLive);
        cfg.route = Route::LocalOnly;
        assert_eq!(config_evidence_source(&cfg), EvidenceSource::LocalStandIn);
        cfg.model_aliased = true;
        assert_eq!(config_evidence_source(&cfg), EvidenceSource::ModelAlias, "别名优先于本地替身");

        let mut cfg = cfg_for_tests();
        cfg.local_url = Some("http://127.0.0.1:1/v1/chat/completions".into());
        cfg.local_model = Some("8b".into());
        cfg.embedding_url = Some("http://127.0.0.1:2/v1/embeddings".into());
        cfg.model_aliased = true;
        cfg.route = Route::LocalFirst;
        let st = live_route_state(&cfg);
        assert_eq!(st.route, Route::LocalFirst);
        assert_eq!(st.provider, "anthropic");
        assert_eq!(st.model, "claude-test");
        assert!(st.remote_configured);
        assert!(st.api_key_present);
        assert!(st.local_configured);
        assert!(st.embedding_configured);
        assert!(st.model_aliased);
        assert!(!format!("{st:?}").contains("sk-live-secret"), "快照不得含 key 文本");

        let mut cfg2 = cfg_for_tests();
        cfg2.provider = crate::Provider::OpenAi;
        cfg2.api_key = None;
        cfg2.remote_configured = false;
        cfg2.local_url = Some("http://127.0.0.1:1/v1/chat/completions".into());
        cfg2.local_model = None;
        cfg2.embedding_url = None;
        let st = live_route_state(&cfg2);
        assert_eq!(st.provider, "openai");
        assert!(!st.remote_configured);
        assert!(!st.api_key_present);
        assert!(!st.local_configured, "只有 local_url 没有 local_model 不算本地已配置");
        assert!(!st.embedding_configured);
        assert!(!st.model_aliased);
    }

    #[test]
    fn route_switch_ready_follows_first_attempt() {
        assert_eq!(route_switch_ready(Route::RemoteOnly, BOTH), Ok(Upstream::Remote));
        assert_eq!(route_switch_ready(Route::RemoteOnly, LOCAL), Err("远端未配置"));
        assert_eq!(route_switch_ready(Route::LocalOnly, BOTH), Ok(Upstream::Local));
        assert_eq!(route_switch_ready(Route::LocalOnly, REMOTE), Err("本地未配置"));
        assert_eq!(route_switch_ready(Route::RemoteFirst, BOTH), Ok(Upstream::Remote));
        assert_eq!(route_switch_ready(Route::RemoteFirst, LOCAL), Ok(Upstream::Local));
        assert!(route_switch_ready(Route::RemoteFirst, NONE).is_err());
        assert_eq!(route_switch_ready(Route::LocalFirst, BOTH), Ok(Upstream::Local));
        assert_eq!(route_switch_ready(Route::LocalFirst, REMOTE), Ok(Upstream::Remote));
        assert!(route_switch_ready(Route::LocalFirst, NONE).is_err());
    }
}
