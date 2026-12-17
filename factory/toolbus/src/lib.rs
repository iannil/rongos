//! ① 智能热插拔工具链协议与注册表（A1）：
//! - 以 MCP（stdio / HTTP）为主 + 本地 RongOS Bundle CLI 双适配
//! - 按五态与能力槽位（slot）注册、热替换与空间/角色白名单裁剪
//! - 定义沙箱内 Agent 经 UDS 调用托管 MCP 工具的 Tool Proxy 帧协议

use factory_core::roles::{RoleProfile, Stage};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub mod lines;
pub mod pathconf;
pub mod proxy;
pub mod schema;
pub mod sha256;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolTransport {
    McpStdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    McpHttp {
        url: String,
        #[serde(default)]
        auth_header_env: Option<String>,
    },
    RongosBundle {
        bundle_path: String,
        #[serde(default)]
        default_args: Vec<String>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolPolicy {
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default)]
    pub default_tokens: u64,
    #[serde(default)]
    pub default_wall_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolPlugin {
    pub id: String,
    pub name: String,
    pub stage: Stage,
    /// 能力槽位（如 scm.git / ci.build / kb.docs / qa.test），同槽位支持热替换
    pub slot: String,
    pub version: String,
    pub transport: ToolTransport,
    #[serde(default)]
    pub policy: ToolPolicy,
}

impl ToolPlugin {
    pub fn from_toml_str(text: &str) -> Result<Self, String> {
        let p: Self = toml::from_str(text).map_err(|e| format!("解析 tool-plugin.toml 失败: {e}"))?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty() || self.id.len() > 64 {
            return Err(format!("非法工具 ID: {:?}", self.id));
        }
        if self.slot.is_empty() || !self.slot.contains('.') {
            return Err(format!("槽位格式应为 <domain>.<name>: {:?}", self.slot));
        }
        match &self.transport {
            ToolTransport::McpStdio { command, .. } if command.is_empty() => {
                return Err("mcp_stdio 必须指定 command".into());
            }
            ToolTransport::McpHttp { url, .. }
                if !url.starts_with("http://") && !url.starts_with("https://") =>
            {
                return Err(format!("mcp_http URL 非法: {url}"));
            }
            ToolTransport::RongosBundle { bundle_path, .. } if bundle_path.is_empty() => {
                return Err("rongos_bundle 必须指定 bundle_path".into());
            }
            _ => {}
        }
        Ok(())
    }
}

/// 热插拔工具注册表：按 slot 索引当前生效插件，支持同槽位无缝热替换
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolRegistry {
    /// slot -> active ToolPlugin
    pub active_by_slot: BTreeMap<String, ToolPlugin>,
}

impl ToolRegistry {
    /// 注册或热替换某槽位上的插件实现
    pub fn register(&mut self, plugin: ToolPlugin) -> Result<Option<ToolPlugin>, String> {
        plugin.validate()?;
        Ok(self.active_by_slot.insert(plugin.slot.clone(), plugin))
    }

    pub fn get_slot(&self, slot: &str) -> Option<&ToolPlugin> {
        self.active_by_slot.get(slot)
    }

    pub fn list(&self) -> Vec<&ToolPlugin> {
        self.active_by_slot.values().collect()
    }

    /// 扫描目录内所有 *.toml 工具声明并原子替换当前注册表（支持热重载）
    pub fn load_dir(dir: &Path) -> Result<Self, String> {
        let mut reg = Self::default();
        if !dir.exists() {
            return Ok(reg);
        }
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("读取工具目录失败 ({}): {e}", dir.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        entries.sort();
        for path in entries {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
            let plugin = ToolPlugin::from_toml_str(&text)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            reg.register(plugin)?;
        }
        Ok(reg)
    }

    /// 按角色模板 + 空间白名单交集裁剪可用工具列表
    pub fn resolve_for_role<'a>(
        &'a self,
        role: &RoleProfile,
        space_allowed: Option<&BTreeSet<String>>,
    ) -> Vec<&'a ToolPlugin> {
        let mut out = Vec::new();
        for slot in &role.allowed_slots {
            if let Some(allowed) = space_allowed {
                if !allowed.contains(slot) {
                    continue;
                }
            }
            if let Some(plugin) = self.active_by_slot.get(slot) {
                out.push(plugin);
            }
        }
        out
    }
}

/// P3: 工具插件真实健康检查报告
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolHealthReport {
    pub id: String,
    pub slot: String,
    pub healthy: bool,
    pub detail: String,
}

impl ToolPlugin {
    /// 执行真实健康检查：McpStdio 验证二进制存在并完成真实 MCP initialize 握手；
    /// RongosBundle 验证 manifest.toml 存在；McpHttp 验证 URL 格式。
    pub fn health_check(&self) -> ToolHealthReport {
        match &self.transport {
            ToolTransport::McpStdio { command, args, env } => {
                if !Path::new(command).is_file() {
                    return ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: false,
                        detail: format!("二进制不存在: {command}"),
                    };
                }
                match proxy::probe_mcp_stdio(command, args, env) {
                    Ok(server_name) => ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: true,
                        detail: format!("mcp_stdio ok ({server_name})"),
                    },
                    Err(e) => ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: false,
                        detail: e,
                    },
                }
            }
            ToolTransport::RongosBundle { bundle_path, .. } => {
                let mf = Path::new(bundle_path).join("manifest.toml");
                if mf.is_file() {
                    ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: true,
                        detail: format!("bundle ok ({bundle_path})"),
                    }
                } else {
                    ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: false,
                        detail: format!("缺少 bundle manifest.toml: {}", mf.display()),
                    }
                }
            }
            ToolTransport::McpHttp { url, .. } => ToolHealthReport {
                id: self.id.clone(),
                slot: self.slot.clone(),
                healthy: url.starts_with("http://") || url.starts_with("https://"),
                detail: format!("mcp_http configured ({url})"),
            },
        }
    }
}

impl ToolRegistry {
    pub fn health_check_all(&self) -> Vec<ToolHealthReport> {
        self.active_by_slot
            .values()
            .map(ToolPlugin::health_check)
            .collect()
    }
}

/// 沙箱内 Agent 经 UDS 调用 factoryd 托管 MCP 工具的请求帧（保持 Agent 默认零外网）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum ToolProxyRequest {
    ListTools {
        aid: abi::Aid,
    },
    Invoke {
        aid: abi::Aid,
        slot: String,
        method: String,
        arguments: serde_json::Value,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum ToolProxyResponse {
    Tools(Vec<ToolPlugin>),
    Result {
        ok: bool,
        output: serde_json::Value,
    },
    Err {
        code: u16,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::roles::{profile_for, RoleKind};

    #[test]
    fn parse_hot_swap_and_prune_by_role_and_space() {
        let git_v1 = r#"
id = "scm-git-mcp"
name = "Git MCP v1"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "/usr/local/bin/mcp-server-git"
args = ["--repo", "{workspace}"]

[policy]
read_only = false
default_wall_ms = 30000
"#;
        let git_v2 = r#"
id = "scm-gitlab-http"
name = "GitLab MCP v2"
stage = "dev_build"
slot = "scm.git"
version = "0.2.0"

[transport]
kind = "mcp_http"
url = "https://mcp.internal.local/gitlab"
auth_header_env = "GITLAB_MCP_TOKEN"

[policy]
read_only = false
"#;
        let kb = r#"
id = "kb-docs-bundle"
name = "知识库检索"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "rongos_bundle"
bundle_path = "/var/lib/rongos/bundles/kb-search"

[policy]
read_only = true
"#;

        let mut reg = ToolRegistry::default();
        assert!(reg.register(ToolPlugin::from_toml_str(git_v1).unwrap()).unwrap().is_none());
        // 同槽位热替换返回旧插件
        let replaced = reg.register(ToolPlugin::from_toml_str(git_v2).unwrap()).unwrap();
        assert_eq!(replaced.unwrap().id, "scm-git-mcp");
        assert_eq!(reg.get_slot("scm.git").unwrap().id, "scm-gitlab-http");
        reg.register(ToolPlugin::from_toml_str(kb).unwrap()).unwrap();

        // ai-req 不得看到 dev_build 的 scm.git，只能看到 kb.docs
        let req_tools = reg.resolve_for_role(&profile_for(RoleKind::AiReq), None);
        assert_eq!(req_tools.len(), 1);
        assert_eq!(req_tools[0].slot, "kb.docs");

        // ai-code 若受限于仅允许 kb.docs 的空间白名单，则 scm.git 也被裁剪
        let space_only_kb: BTreeSet<String> = ["kb.docs".to_string()].into_iter().collect();
        let code_tools = reg.resolve_for_role(&profile_for(RoleKind::AiCode), Some(&space_only_kb));
        assert!(code_tools.is_empty());

        // 开放 scm.git 后 ai-code 获得热替换后的 v2 实现
        let space_git: BTreeSet<String> = ["scm.git".to_string()].into_iter().collect();
        let code_tools = reg.resolve_for_role(&profile_for(RoleKind::AiCode), Some(&space_git));
        assert_eq!(code_tools.len(), 1);
        assert_eq!(code_tools[0].id, "scm-gitlab-http");
    }
}
