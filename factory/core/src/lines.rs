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
    /// 裸 ID 固定首版，id@version 精确指定已登记版本。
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
    /// 组装蓝图的前置检查（**唯一实现**）：至少引用一个构件，逐个校验资产存在、不重复引用、
    /// 是构件、按需已通过总厂质量验证；返回按蓝图顺序的资产描述（`id@version (rel_path)`）。
    ///
    /// `build_deployment` 与 `MarketStore::assembly_consumption`（10.1 组装使用记录）共用这一份，
    /// 避免两份拷贝漂移；市场四道闸门（非可执行 / 已撤回 / 受控 / 跨空间授权）仍只在
    /// `MarketStore::resolve_component` 一处。
    pub fn precheck_components(
        catalog: &AssetCatalog,
        component_asset_ids: &[String],
        require_verified: bool,
    ) -> Result<Vec<String>, AssemblyError> {
        if component_asset_ids.is_empty() {
            return Err(AssemblyError::Invalid("组装蓝图至少需要引用一个构件资产".into()));
        }
        let mut resolved = Vec::with_capacity(component_asset_ids.len());
        let mut seen = BTreeSet::new();
        for id in component_asset_ids {
            let rec = catalog
                .selected(id)
                .ok_or_else(|| AssemblyError::NotFound(format!("构件资产不存在: {id}")))?;
            if !seen.insert(rec.id.as_str()) {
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
        Ok(resolved)
    }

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
        let resolved = Self::precheck_components(catalog, &self.component_asset_ids, require_verified)?;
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

    /// 10.1 构件市场感知的组装校验（加性扩展）：在既有 `build_deployment` 之上，按市场记录
    /// fail-closed 地判定每个构件——非可执行类别（数据集 / 解决方案）、已撤回版本、正式产线的
    /// 受控（已验证）要求、跨空间有效授权；资产版本串在市场里没有对应版本记录时**拒绝并点名**
    /// （不得静默跳过）；纯遗留资产须有补录，跨空间须有覆盖补录摘要的未过期授权。
    ///
    /// F-1：「已验证」只由 `MarketStore::resolve_component` 一处判定——版本分支看版本是否受控，
    /// 遗留分支看资产记录是否已晋升。蓝图前置（至少一个构件 / 资产存在 / 不重复引用 / 是构件）
    /// 仍走 `precheck_components` 这一份实现，但固定传 `require_verified = false`（资产记录的
    /// `shared_verified` 全仓只有 `promote_legacy_asset` 置真，而 daemon 又拒绝为已有市场版本的
    /// ID 做旧资产补录；再要求它就等于任何有市场版本的构件 ID 都无法正式组装）。
    ///
    /// 判定只有一处实现：`MarketStore::resolve_component`（组装使用记录 `assembly_consumption`
    /// 也只调它）。
    pub fn build_deployment_in_market(
        &self,
        catalog: &AssetCatalog,
        market: &crate::market::MarketStore,
        require_verified: bool,
        now_ms: u64,
    ) -> Result<DeploymentManifest, AssemblyError> {
        // 蓝图自身校验（标识 / 资产存在 / 不重复 / 是构件）：`require_verified` 固定为 false，
        // 「已验证」交由下面的 `resolve_component` 判定。
        let manifest = self.build_deployment(catalog, false)?;
        for id in &self.component_asset_ids {
            market
                .resolve_component(catalog, id, &self.space_id, require_verified, now_ms)
                .map_err(AssemblyError::Invalid)?;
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
