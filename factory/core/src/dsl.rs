//! 统一构件标准 DSL（`component-dsl.toml`）解析与强校验。
//!
//! 对应全蓝图规格 §2.2：规范分厂 B 构件的元数据、接口契约、配置属性、行为入口与依赖资产，
//! 拒绝路径逃逸、非法版本/ID 与 shell 元字符；纯解析校验，绝不执行任何脚本。

use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ComponentDsl {
    pub metadata: DslMetadata,
    #[serde(default)]
    pub interfaces: DslInterfaces,
    #[serde(default)]
    pub properties: DslProperties,
    pub behaviors: DslBehaviors,
    #[serde(default)]
    pub dependencies: DslDependencies,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DslMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default = "default_source_line")]
    pub source_line: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_source_line() -> String {
    "component".into()
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DslInterfaces {
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub requires: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DslProperties {
    pub config_schema: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DslBehaviors {
    pub entrypoint: String,
    #[serde(default = "default_healthcheck_arg")]
    pub healthcheck_arg: String,
}

fn default_healthcheck_arg() -> String {
    "--healthcheck".into()
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DslDependencies {
    #[serde(default)]
    pub assets: Vec<String>,
}

/// 接口标识格式：`<name>@<major>`（如 `sensor.read@1`），仅限安全字符。
/// 10.1 构件市场复用同一校验（加性暴露，不改判定）。
pub fn is_valid_interface(s: &str) -> bool {
    let Some((name, ver)) = s.split_once('@') else {
        return false;
    };
    if name.is_empty() || name.len() > 64 || ver.is_empty() || ver.len() > 8 {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        && ver.bytes().all(|b| b.is_ascii_digit())
}

fn is_safe_arg(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
}

impl ComponentDsl {
    pub fn parse_toml(input: &str) -> Result<Self, String> {
        let dsl: Self =
            toml::from_str(input).map_err(|e| format!("component-dsl.toml 解析失败: {e}"))?;
        dsl.validate()?;
        Ok(dsl)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !is_safe_id(&self.metadata.id, 64) {
            return Err(format!("非法构件 ID: {:?}", self.metadata.id));
        }
        if self.metadata.name.trim().is_empty() || self.metadata.name.len() > 128 {
            return Err("构件名称不能为空且不得超过 128 字节".into());
        }
        if !is_safe_version(&self.metadata.version, 32) {
            return Err(format!("非法构件版本: {:?}", self.metadata.version));
        }
        if !is_safe_id(&self.metadata.source_line, 32) {
            return Err(format!("非法来源产线: {:?}", self.metadata.source_line));
        }
        for tag in &self.metadata.tags {
            if !is_safe_id(tag, 32) {
                return Err(format!("非法构件标签: {tag:?}"));
            }
        }
        for iface in self.interfaces.provides.iter().chain(&self.interfaces.requires) {
            if !is_valid_interface(iface) {
                return Err(format!("非法接口标识(应为 name@major): {iface:?}"));
            }
        }
        if let Some(schema) = &self.properties.config_schema {
            if !is_safe_rel_path(schema, 6) {
                return Err(format!("非法 config_schema 相对路径: {schema:?}"));
            }
        }
        if !is_safe_rel_path(&self.behaviors.entrypoint, 4) {
            return Err(format!("非法 entrypoint 相对路径: {:?}", self.behaviors.entrypoint));
        }
        if !is_safe_arg(&self.behaviors.healthcheck_arg) {
            return Err(format!(
                "非法 healthcheck_arg(禁含空白与 shell 元字符): {:?}",
                self.behaviors.healthcheck_arg
            ));
        }
        for dep in &self.dependencies.assets {
            if !is_safe_id(dep, 64) {
                return Err(format!("非法依赖资产 ID: {dep:?}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ComponentDsl;

    const VALID: &str = r#"
[metadata]
id = "biz-sensor"
name = "传感器业务构件"
version = "1.0.0"
source_line = "component"
tags = ["sensor", "iot"]

[interfaces]
provides = ["sensor.read@1"]
requires = ["transport.mqtt@1"]

[properties]
config_schema = "schema/config.json"

[behaviors]
entrypoint = "hook.sh"
healthcheck_arg = "--healthcheck"

[dependencies]
assets = ["integ-mqtt"]
"#;

    #[test]
    fn parses_valid_component_dsl() {
        let dsl = ComponentDsl::parse_toml(VALID).expect("应解析成功");
        assert_eq!(dsl.metadata.id, "biz-sensor");
        assert_eq!(dsl.interfaces.provides, vec!["sensor.read@1"]);
        assert_eq!(dsl.behaviors.entrypoint, "hook.sh");
        assert_eq!(dsl.behaviors.healthcheck_arg, "--healthcheck");
        assert_eq!(dsl.dependencies.assets, vec!["integ-mqtt"]);
    }

    #[test]
    fn rejects_traversal_bad_interface_and_shell_chars() {
        let bad_entry = VALID.replace("hook.sh", "../evil.sh");
        assert!(ComponentDsl::parse_toml(&bad_entry).is_err());

        let bad_schema = VALID.replace("schema/config.json", "/etc/passwd");
        assert!(ComponentDsl::parse_toml(&bad_schema).is_err());

        let bad_iface = VALID.replace("sensor.read@1", "sensor.read");
        assert!(ComponentDsl::parse_toml(&bad_iface).is_err());

        let bad_arg = VALID.replace("--healthcheck", "--ok;rm -rf /");
        assert!(ComponentDsl::parse_toml(&bad_arg).is_err());

        let bad_ver = VALID.replace("1.0.0", "1.0;bad");
        assert!(ComponentDsl::parse_toml(&bad_ver).is_err());
    }
}
