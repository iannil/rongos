//! 15.3:候选模型核对记录存储与入库门禁。
//! 别名/本地替身不能证明商业模型已通过;未授权或服务不可用一律保持待验。

use crate::route::{
    CANDIDATE_LABELS, EvidenceSource, ExternalAvailability, ModelCandidate, ProbeObservation,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_CANDIDATES_PATH: &str = "/var/lib/rongos/gateway/model-candidates.json";

/// 候选记录文件路径:`RONGOS_MODEL_CANDIDATES_FILE` 非空则用之,否则 `DEFAULT_CANDIDATES_PATH`。
pub fn candidates_path() -> PathBuf {
    match std::env::var("RONGOS_MODEL_CANDIDATES_FILE") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(DEFAULT_CANDIDATES_PATH),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CandidateStore {
    #[serde(default)]
    pub candidates: Vec<ModelCandidate>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

pub fn default_store() -> CandidateStore {
    CandidateStore {
        candidates: crate::route::default_candidates(),
        updated_at_ms: 0,
    }
}

fn default_for_label(label: &str) -> ModelCandidate {
    ModelCandidate {
        label: label.to_string(),
        official_id: None,
        version: None,
        checks: BTreeMap::new(),
        pending_reason: Some("待验: 尚未核对".into()),
    }
}

/// 读候选记录;文件不存在视为默认(三个候选待验);解析失败报错;
/// 缺失的候选标签补为默认待验(按 CANDIDATE_LABELS 顺序),已有标签保留原记录。
pub fn load_store(path: &Path) -> Result<CandidateStore, String> {
    if !path.exists() {
        return Ok(default_store());
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("读不了 {}: {e}", path.display()))?;
    let store: CandidateStore =
        serde_json::from_str(&text).map_err(|e| format!("解析候选记录 {} 失败: {e}", path.display()))?;
    let mut candidates = Vec::new();
    for label in CANDIDATE_LABELS {
        match store.candidates.iter().find(|c| c.label == label) {
            Some(existing) => candidates.push(existing.clone()),
            None => candidates.push(default_for_label(label)),
        }
    }
    for c in store.candidates {
        if !CANDIDATE_LABELS.contains(&c.label.as_str()) {
            candidates.push(c);
        }
    }
    Ok(CandidateStore {
        candidates,
        updated_at_ms: store.updated_at_ms,
    })
}

/// 原子落盘:建父目录、写 `<path>.tmp` 再 rename。
pub fn save_store(path: &Path, store: &CandidateStore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("建不了目录 {}: {e}", parent.display()))?;
        }
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let body = serde_json::to_vec_pretty(store).map_err(|e| format!("序列化候选记录失败: {e}"))?;
    std::fs::write(&tmp, body).map_err(|e| format!("写不了 {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("落盘 {} 失败: {e}", path.display())
    })
}

pub fn list_candidates(path: &Path) -> Result<Vec<ModelCandidate>, String> {
    Ok(load_store(path)?.candidates)
}

/// 校验标签 ∈ CANDIDATE_LABELS → 读记录 → 归并 → 替换该标签记录 → 落盘 → 返回该记录。
pub fn record_assessment(
    path: &Path,
    label: &str,
    availability: ExternalAvailability,
    observations: &[ProbeObservation],
    at_ms: u64,
) -> Result<ModelCandidate, String> {
    if !CANDIDATE_LABELS.contains(&label) {
        return Err(format!("未知候选标签: {label}"));
    }
    let mut store = load_store(path)?;
    let candidate = crate::route::assess_candidate(label, availability, observations, at_ms);
    match store.candidates.iter_mut().find(|c| c.label == label) {
        Some(slot) => *slot = candidate.clone(),
        None => store.candidates.push(candidate.clone()),
    }
    store.updated_at_ms = at_ms;
    save_store(path, &store)?;
    Ok(candidate)
}

#[derive(serde::Deserialize, Default)]
struct DeclaredAvailability {
    #[serde(default)]
    authorized: bool,
    #[serde(default)]
    available: bool,
}

#[derive(serde::Deserialize)]
struct ObservationsFile {
    #[serde(default)]
    availability: DeclaredAvailability,
    #[serde(default)]
    observations: Vec<ProbeObservation>,
}

/// CLI 入库入口(`--observations` 文件内容)。门禁:
/// - 配置未授权时,证据文件自称 authorized 无效;
/// - 配置为别名或本地替身时,所有观测来源被强制改写成该来源(文件自称 external-live 也无效)。
pub fn record_from_json(
    path: &Path,
    label: &str,
    observations_json: &str,
    cfg: &crate::Config,
    at_ms: u64,
) -> Result<ModelCandidate, String> {
    let file: ObservationsFile =
        serde_json::from_str(observations_json).map_err(|e| format!("观测证据 JSON 非法: {e}"))?;
    let cfg_authorized = cfg.remote_configured && cfg.api_key.is_some();
    let availability = ExternalAvailability {
        authorized: cfg_authorized && file.availability.authorized,
        available: file.availability.available,
    };
    let source = crate::route::config_evidence_source(cfg);
    let mut observations = file.observations;
    if source != EvidenceSource::ExternalLive {
        for obs in &mut observations {
            obs.source = source;
        }
    }
    record_assessment(path, label, availability, &observations, at_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{
        default_candidates, CandidateStatus, CheckKind, EvidenceSource, ExternalAvailability,
        ProbeObservation,
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("gw-models-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn cfg() -> crate::Config {
        crate::Config {
            provider: crate::Provider::OpenAi,
            upstream_url: "http://127.0.0.1:9/v1/chat/completions".into(),
            api_key: Some("secret-key-value".into()),
            model: "m".into(),
            probe: false,
            local_url: None,
            local_model: None,
            route: crate::route::Route::RemoteOnly,
            remote_configured: true,
            embedding_url: None,
            embedding_model: None,
            model_aliased: false,
        }
    }

    fn observations(source: EvidenceSource, passed: bool) -> Vec<ProbeObservation> {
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
                at_ms: 50,
            })
            .collect()
    }

    fn external_json() -> String {
        json!({
            "availability": {"authorized": true, "available": true},
            "observations": observations(EvidenceSource::ExternalLive, true),
        })
        .to_string()
    }

    #[test]
    fn load_store_missing_file_returns_three_pending() {
        let d = tmp_dir("missing");
        let path = d.join("model-candidates.json");
        let store = load_store(&path).unwrap();
        assert_eq!(store.updated_at_ms, 0);
        assert_eq!(store.candidates.len(), 3);
        assert_eq!(
            store.candidates.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(),
            ["GLM 5.2", "MiniMax M3", "Kimi k2.7"]
        );
        assert!(store.candidates.iter().all(|c| c.status() == CandidateStatus::Pending));
        assert_eq!(candidates_path().file_name().unwrap(), "model-candidates.json");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn save_and_load_store_roundtrip_and_corrupt_json_errors() {
        let d = tmp_dir("roundtrip");
        let path = d.join("sub").join("model-candidates.json");
        let store = CandidateStore { candidates: default_candidates(), updated_at_ms: 1234 };
        save_store(&path, &store).unwrap();
        assert!(path.exists(), "应建父目录并落盘");
        let back = load_store(&path).unwrap();
        assert_eq!(back, store);
        assert_eq!(list_candidates(&path).unwrap(), store.candidates);

        let bad = d.join("bad.json");
        std::fs::write(&bad, "{not json").unwrap();
        assert!(load_store(&bad).is_err(), "损坏 JSON 必须 Err");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn load_store_fills_missing_labels_and_keeps_existing() {
        let d = tmp_dir("fill");
        let path = d.join("model-candidates.json");
        let mut kept = default_candidates().remove(2);
        kept.pending_reason = Some("待验: 自定义".into());
        let raw = json!({"candidates": [kept], "updated_at_ms": 77}).to_string();
        std::fs::write(&path, raw).unwrap();
        let store = load_store(&path).unwrap();
        assert_eq!(store.updated_at_ms, 77);
        assert_eq!(store.candidates.len(), 3);
        assert_eq!(
            store.candidates.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(),
            ["GLM 5.2", "MiniMax M3", "Kimi k2.7"]
        );
        assert_eq!(store.candidates[2].pending_reason.as_deref(), Some("待验: 自定义"));
        assert_eq!(store.candidates[0].status(), CandidateStatus::Pending);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn record_assessment_validates_label_and_persists() {
        let d = tmp_dir("assess");
        let path = d.join("model-candidates.json");

        let err = record_assessment(&path, "未知模型", ExternalAvailability { authorized: true, available: true }, &[], 1)
            .unwrap_err();
        assert!(err.contains("未知候选标签"), "{err}");

        // 未授权 → 存 pending
        let c = record_assessment(&path, "GLM 5.2", ExternalAvailability { authorized: false, available: true }, &[], 10).unwrap();
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(c.pending_reason.as_deref().unwrap().contains("无外部授权"));
        let disk = load_store(&path).unwrap();
        assert_eq!(disk.updated_at_ms, 10);
        assert_eq!(disk.candidates[0], c);
        assert_eq!(disk.candidates[1].status(), CandidateStatus::Pending, "其它标签保持默认待验");

        // 完整 ExternalLive → Verified 且持久化
        let c = record_assessment(
            &path,
            "MiniMax M3",
            ExternalAvailability { authorized: true, available: true },
            &observations(EvidenceSource::ExternalLive, true),
            20,
        )
        .unwrap();
        assert_eq!(c.status(), CandidateStatus::Verified);
        let disk = load_store(&path).unwrap();
        assert_eq!(disk.updated_at_ms, 20);
        assert_eq!(disk.candidates[1], c);
        assert_eq!(disk.candidates[1].status(), CandidateStatus::Verified);

        // alias 全过 → Pending 且持久化
        let c = record_assessment(
            &path,
            "Kimi k2.7",
            ExternalAvailability { authorized: true, available: true },
            &observations(EvidenceSource::ModelAlias, true),
            30,
        )
        .unwrap();
        assert_eq!(c.status(), CandidateStatus::Pending);
        let disk = load_store(&path).unwrap();
        assert_eq!(disk.candidates[2], c);
        assert_eq!(disk.candidates[1].status(), CandidateStatus::Verified, "替换只动标签自身");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn record_from_json_blocks_unauthorized_and_non_external_claims() {
        let d = tmp_dir("from-json");
        let path = d.join("model-candidates.json");

        // 1) 配置文件未授权,证据文件自称 authorized=true + external-live 全过 → 仍 Pending「无外部授权」
        let mut unauth = cfg();
        unauth.remote_configured = false;
        unauth.api_key = None;
        let c = record_from_json(&path, "GLM 5.2", &external_json(), &unauth, 100).unwrap();
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(c.pending_reason.as_deref().unwrap().contains("无外部授权"));
        assert!(c.checks.is_empty());
        assert_eq!(c.official_id, None);

        // 2) 配置已授权但配了别名表 + 文件自称 external-live 全过 → 强制 ModelAlias → Pending 非 Verified
        let mut aliased = cfg();
        aliased.model_aliased = true;
        let c = record_from_json(&path, "GLM 5.2", &external_json(), &aliased, 101).unwrap();
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(!c.verified());
        assert!(c.pending_reason.as_deref().unwrap().contains("非外部实测"));
        assert_eq!(c.official_id, None, "别名不得设置官方 ID");
        assert_eq!(c.version, None, "别名不得设置官方版本");
        assert_eq!(c.checks.len(), 8, "8 项仍写入,但来源被改写");
        assert!(c.checks.values().all(|r| r.source == EvidenceSource::ModelAlias), "文件自称 external-live 无效");

        // 3) 配置 route=LocalOnly → 强制 LocalStandIn → Pending
        let mut local = cfg();
        local.route = crate::route::Route::LocalOnly;
        let c = record_from_json(&path, "GLM 5.2", &external_json(), &local, 102).unwrap();
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(c.pending_reason.as_deref().unwrap().contains("非外部实测"));
        assert!(c.checks.values().all(|r| r.source == EvidenceSource::LocalStandIn));

        // 4) 已授权 + 无别名 + 非 local-only + external-live 全过 → Verified
        let c = record_from_json(&path, "GLM 5.2", &external_json(), &cfg(), 103).unwrap();
        assert_eq!(c.status(), CandidateStatus::Verified);
        assert!(c.verified());
        let disk = load_store(&path).unwrap();
        assert_eq!(disk.updated_at_ms, 103);
        assert_eq!(disk.candidates[0], c);

        // 5) 无效 JSON → Err
        assert!(record_from_json(&path, "GLM 5.2", "{nope", &cfg(), 104).is_err());

        // 6) 配置已授权但文件声明 authorized=false → 有效授权为 false
        let decl_unauth = json!({"availability": {"authorized": false, "available": true}, "observations": []}).to_string();
        let c = record_from_json(&path, "GLM 5.2", &decl_unauth, &cfg(), 105).unwrap();
        assert_eq!(c.status(), CandidateStatus::Pending);
        assert!(c.pending_reason.as_deref().unwrap().contains("无外部授权"));

        std::fs::remove_dir_all(&d).ok();
    }
}
