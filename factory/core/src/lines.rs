//! 特色分厂（A4）：
//! - 特色分厂 (A) — ② 嵌入式生产线（设计 / 编译 / 部署 / 测试）
//! - 特色分厂 (B) — ③ 构件式生产线 + 构件库（构件开发 / 应用组装 / 运行管理）
//! - 双向机制：个性化扩展 ↔ 公共资产复用；组装式开发 ↔ 云边端部署

use crate::assets::AssetCatalog;
use serde::{Deserialize, Serialize};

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
}

impl AssemblyPlan {
    /// 校验组装蓝图引用的全部构件在共享资源库中存在，且按需检查是否已通过总厂质量验证
    pub fn build_deployment(
        &self,
        catalog: &AssetCatalog,
        require_verified: bool,
    ) -> Result<DeploymentManifest, String> {
        if self.app_id.is_empty() {
            return Err("app_id 不能为空".into());
        }
        if self.component_asset_ids.is_empty() {
            return Err("组装蓝图至少需要引用一个构件资产".into());
        }
        let mut resolved = Vec::with_capacity(self.component_asset_ids.len());
        for id in &self.component_asset_ids {
            let rec = catalog
                .assets
                .get(id)
                .ok_or_else(|| format!("构件资产不存在: {id}"))?;
            if require_verified && !rec.shared_verified {
                return Err(format!(
                    "构件资产 {id} 尚未通过总厂「组件集成及共享」验证，禁止用于正式组装发布"
                ));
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
        })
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
}
