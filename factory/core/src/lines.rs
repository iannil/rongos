//! 特色分厂（A4）：
//! - 特色分厂 (A) — ② 嵌入式生产线（设计 / 编译 / 部署 / 测试）
//! - 特色分厂 (B) — ③ 构件式生产线 + 构件库（构件开发 / 应用组装 / 运行管理）
//! - 双向机制：个性化扩展 ↔ 公共资产复用；组装式开发 ↔ 云边端部署

use crate::assets::{AssetCatalog, AssetKind};
use crate::ids::is_safe_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LineKind {
    Main,
    Embedded,
    Component,
}

impl LineKind {
    pub fn as_label(self) -> &'static str {
        match self {
            LineKind::Main => "main",
            LineKind::Embedded => "embedded",
            LineKind::Component => "component",
        }
    }
}

/// 云边端统一部署目标（自然衔接 rongos v0.3.0 的多形态交付能力）
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeployTarget {
    /// 云端标准 Linux 服务器（systemd + cgroup v2）
    CloudLinux,
    /// 边缘 ARM64 板卡（RPi5 / RK3588，RO rootfs + GPT A/B 回滚）
    EdgeArm64,
    /// 终端 x86_64 PC（UEFI 单文件镜像直启）
    TerminalPcUefi,
}

impl DeployTarget {
    pub fn supports_ab_rollback(self) -> bool {
        matches!(self, DeployTarget::EdgeArm64 | DeployTarget::TerminalPcUefi)
    }
}

/// 组装蓝图与组装的错误：构件资产不存在是 NotFound，其余是 Invalid
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssemblyError {
    NotFound(String),
    Invalid(String),
}

impl std::fmt::Display for AssemblyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssemblyError::NotFound(m) | AssemblyError::Invalid(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AssemblyError {}

/// 组装时实际复制进产物的构件摘要
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ComponentSummary {
    pub id: String,
    pub version: String,
    pub files: u64,
    pub bytes: u64,
}

/// 特色分厂 (B) 应用组装蓝图：从构件库选择业务构件/集成构件/数据集拼装目标应用
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssemblyPlan {
    pub app_id: String,
    pub space_id: String,
    pub line: LineKind,
    pub component_asset_ids: Vec<String>,
    pub target: DeployTarget,
}

/// 云边端统一部署描述符
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeploymentManifest {
    pub app_id: String,
    pub space_id: String,
    pub line: LineKind,
    pub target: DeployTarget,
    pub ab_rollback: bool,
    pub resolved_assets: Vec<String>,
    pub metrics_endpoint: String,
    /// 落盘组装时填入每个构件的版本、文件数与字节数；草稿预览为空
    #[serde(default)]
    pub components: Vec<ComponentSummary>,
}

impl AssemblyPlan {
    /// 校验组装蓝图引用的全部构件在共享资源库中存在，且按需检查是否已通过总厂质量验证
    pub fn build_deployment(
        &self,
        catalog: &AssetCatalog,
        require_verified: bool,
    ) -> Result<DeploymentManifest, AssemblyError> {
        if !is_safe_id(&self.app_id, 64) {
            return Err(AssemblyError::Invalid(format!("非法 app_id: {:?}", self.app_id)));
        }
        if !is_safe_id(&self.space_id, 48) {
            return Err(AssemblyError::Invalid(format!("非法 space_id: {:?}", self.space_id)));
        }
        if self.component_asset_ids.is_empty() {
            return Err(AssemblyError::Invalid("组装蓝图至少需要引用一个构件资产".into()));
        }
        let mut resolved = Vec::with_capacity(self.component_asset_ids.len());
        let mut seen = BTreeSet::new();
        for id in &self.component_asset_ids {
            let rec = catalog
                .assets
                .get(id)
                .ok_or_else(|| AssemblyError::NotFound(format!("构件资产不存在: {id}")))?;
            if !seen.insert(id.as_str()) {
                return Err(AssemblyError::Invalid(format!("构件资产重复引用: {id}")));
            }
            if rec.kind != AssetKind::Component {
                return Err(AssemblyError::Invalid(format!("资产 {id} 不是构件，不能用于组装")));
            }
            if require_verified && !rec.shared_verified {
                return Err(AssemblyError::Invalid(format!(
                    "构件资产 {id} 尚未通过总厂「组件集成及共享」验证，禁止用于正式组装发布"
                )));
            }
            resolved.push(format!("{}@{} ({})", rec.id, rec.version, rec.rel_path));
        }
        Ok(DeploymentManifest {
            app_id: self.app_id.clone(),
            space_id: self.space_id.clone(),
            line: self.line,
            target: self.target,
            ab_rollback: self.target.supports_ab_rollback(),
            resolved_assets: resolved,
            metrics_endpoint: "/metrics".into(),
            components: Vec::new(),
        })
    }

    /// 10.1 构件市场感知的组装校验（加性扩展）：在既有 `build_deployment` 之上，
    /// 按市场版本记录拒绝不可执行类别（数据集 / 解决方案）、已撤回版本，以及跨空间
    /// 组装时没有有效授权的构件（逐项点名）。
    pub fn build_deployment_in_market(
        &self,
        catalog: &AssetCatalog,
        market: &crate::market::MarketStore,
        require_verified: bool,
        now_ms: u64,
    ) -> Result<DeploymentManifest, AssemblyError> {
        use crate::market::{
            VersionStatus, AUDIT_LABEL_MARKET_GRANT, AUDIT_LABEL_MARKET_GRANT_EXPIRED,
            AUDIT_LABEL_MARKET_NON_EXECUTABLE, AUDIT_LABEL_MARKET_REVOKED,
            AUDIT_LABEL_MARKET_UNVERIFIED,
        };
        let manifest = self.build_deployment(catalog, require_verified)?;
        for id in &self.component_asset_ids {
            let Some(asset) = catalog.assets.get(id) else {
                // build_deployment 已确认存在；防御式跳过（不静默：下面照常无版本可查）
                continue;
            };
            let versions = market.versions_of(id);
            // 按资产自身版本匹配市场版本记录（同 ID 可多版本并存：数据集版本不得拖累业务版本组装）
            let Some(version) = versions.iter().find(|v| v.version == asset.version) else {
                continue;
            };
            if !version.category.executable() {
                return Err(AssemblyError::Invalid(format!(
                    "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: 构件 {id}@{} 类别为{}，不得作为可执行构件进入组装（仅可作为数据依赖被引用）",
                    version.version,
                    version.category.name()
                )));
            }
            if version.status == VersionStatus::Revoked {
                return Err(AssemblyError::Invalid(format!(
                    "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {id}@{} 已撤回，阻止新组装",
                    version.version
                )));
            }
            // 正式产线只接受已验证（受控）版本；草稿版本不得进入正式组装
            if require_verified && version.status != VersionStatus::Controlled {
                return Err(AssemblyError::Invalid(format!(
                    "{AUDIT_LABEL_MARKET_UNVERIFIED}: 构件 {id}@{} 尚未受控（未验证），正式产线组装只接受已验证版本",
                    version.version
                )));
            }
            if self.space_id != version.space_id {
                let matching: Vec<&crate::market::GrantRecord> = market
                    .grants
                    .values()
                    .filter(|g| {
                        g.organization == version.organization
                            && g.grantee_spaces.iter().any(|s| *s == self.space_id)
                            && g.covers(id, &version.version, &version.artifact_digest)
                    })
                    .collect();
                if matching.iter().any(|g| g.valid_until_ms >= now_ms) {
                    continue;
                }
                if let Some(expired) = matching
                    .iter()
                    .filter(|g| g.valid_until_ms < now_ms)
                    .max_by_key(|g| g.valid_until_ms)
                {
                    return Err(AssemblyError::Invalid(format!(
                        "{AUDIT_LABEL_MARKET_GRANT_EXPIRED}: 授权 {} 已于 {} 过期（当前 {now_ms}），空间 {} 不得新组装构件 {id}@{}",
                        expired.grant_id, expired.valid_until_ms, self.space_id, version.version
                    )));
                }
                return Err(AssemblyError::Invalid(format!(
                    "{AUDIT_LABEL_MARKET_GRANT}: 空间 {} 组装构件 {id}@{} 须有有效授权（属主空间 {}，组织 {}）",
                    self.space_id, version.version, version.space_id, version.organization
                )));
            }
        }
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::{AssetKind, AssetRecord};

    #[test]
    fn assembly_plan_enforces_verified_assets_and_edge_ab_rollback() {
        let mut cat = AssetCatalog::default();
        cat.register(AssetRecord {
            id: "biz-telemetry".into(),
            kind: AssetKind::Component,
            name: "业务遥测构件".into(),
            version: "1.2.0".into(),
            rel_path: "components/biz-telemetry".into(),
            source_line: "component".into(),
            space_id: String::new(),
            shared_verified: false,
            tags: vec!["biz".into()],
        })
        .unwrap();

        let plan = AssemblyPlan {
            app_id: "edge-gateway-app".into(),
            space_id: "rel-v0.4".into(),
            line: LineKind::Component,
            component_asset_ids: vec!["biz-telemetry".into()],
            target: DeployTarget::EdgeArm64,
        };
        assert!(plan.build_deployment(&cat, true).is_err());

        cat.promote("biz-telemetry").unwrap();
        let manifest = plan.build_deployment(&cat, true).unwrap();
        assert!(manifest.ab_rollback, "边缘 ARM64 默认启用 A/B 回滚");
        assert_eq!(manifest.resolved_assets.len(), 1);
    }

    #[test]
    fn build_deployment_rejects_unsafe_ids_wrong_kind_duplicates_and_reports_not_found() {
        let mut cat = AssetCatalog::default();
        let comp = |id: &str| AssetRecord {
            id: id.into(),
            kind: AssetKind::Component,
            name: id.into(),
            version: "1.0.0".into(),
            rel_path: format!("components/{id}"),
            source_line: "component".into(),
            space_id: String::new(),
            shared_verified: false,
            tags: vec![],
        };
        cat.register(comp("biz-a")).unwrap();
        cat.register(comp("biz-b")).unwrap();
        let mut doc = comp("doc-1");
        doc.kind = AssetKind::Dataset;
        cat.register(doc).unwrap();

        let plan = |app_id: &str, space_id: &str, ids: &[&str]| AssemblyPlan {
            app_id: app_id.into(),
            space_id: space_id.into(),
            line: LineKind::Component,
            component_asset_ids: ids.iter().map(|s| s.to_string()).collect(),
            target: DeployTarget::EdgeArm64,
        };

        let invalid = |r: Result<DeploymentManifest, AssemblyError>| {
            matches!(r, Err(AssemblyError::Invalid(_)))
        };
        let not_found = |r: Result<DeploymentManifest, AssemblyError>| {
            matches!(r, Err(AssemblyError::NotFound(_)))
        };

        assert!(invalid(plan("../../evil", "rel-v0.4", &["biz-a"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "..", &["biz-a"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &[]).build_deployment(&cat, false)));
        assert!(not_found(plan("app", "rel-v0.4", &["nope"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &["doc-1"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &["biz-a", "biz-a"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &["biz-a"]).build_deployment(&cat, true)));

        let m = plan("app", "rel-v0.4", &["biz-a", "biz-b"]).build_deployment(&cat, false).unwrap();
        assert!(m.components.is_empty());
        assert_eq!(m.resolved_assets.len(), 2);
    }
}
