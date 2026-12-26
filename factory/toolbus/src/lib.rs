//! ① 智能热插拔工具链协议与注册表（A1）：
//! - 以 MCP（stdio / HTTP）为主 + 本地 RongOS Bundle CLI 双适配
//! - 按五态与能力槽位（slot）注册、热替换与空间/角色白名单裁剪
//! - 定义沙箱内 Agent 经 UDS 调用托管 MCP 工具的 Tool Proxy 帧协议

use factory_core::roles::{RoleProfile, Stage};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub mod adapters;
pub mod apps;
pub use apps::{AppPluginMetadata, EnabledApp, ToolError};
pub mod baseline;
pub mod lines;
pub mod method_binding;
pub mod mcp_http;
pub mod openapi;
pub mod pathconf;
pub mod proxy;
pub mod schema;
pub use abi::sha256;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolTransport {
    McpStdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        /// `workspace` 或绝对路径
        root: ToolRoot,
    },
    McpHttp {
        url: String,
        #[serde(default)]
        auth_token_file: Option<String>,
    },
    RongosBundle {
        bundle_path: String,
        #[serde(default)]
        default_args: Vec<String>,
    },
}

/// mcp_stdio 的根目录：`workspace` 按 Agent 解析，固定路径对所有 Agent 相同。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolRoot {
    Workspace,
    Fixed(String),
}

impl Serialize for ToolRoot {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ToolRoot::Workspace => s.serialize_str("workspace"),
            ToolRoot::Fixed(p) => s.serialize_str(p),
        }
    }
}

impl<'de> Deserialize<'de> for ToolRoot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(if s == "workspace" {
            ToolRoot::Workspace
        } else {
            ToolRoot::Fixed(s)
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MethodKind {
    #[default]
    Read,
    Write,
}

/// 插件允许的一个方法。代理只放行这里声明的方法。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolMethod {
    pub name: String,
    #[serde(default)]
    pub kind: MethodKind,
    #[serde(default)]
    pub path_args: Vec<String>,
    #[serde(default)]
    pub url_args: Vec<String>,
    #[serde(default)]
    pub url_allowlist: Vec<String>,
    pub args_schema: serde_json::Value,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolPolicy {
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub requires_approval: bool,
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
    /// 允许的方法；不能为空
    #[serde(default)]
    pub methods: Vec<ToolMethod>,
}

impl ToolPlugin {
    pub fn from_toml_str(text: &str) -> Result<Self, String> {
        let value: toml::Value = toml::from_str(text).map_err(|e| format!("解析 tool-plugin.toml 失败: {e}"))?;
        // 旧清单里的 auth_header_env 会被静默忽略，插件变成匿名调用——这里显式报迁移错误。
        if value.get("transport").and_then(|t| t.get("auth_header_env")).is_some() {
            return Err(
                "清单仍使用已下线的 auth_header_env；mcp_http 的令牌请改用 auth_token_file（root:root 的密钥文件）"
                    .into(),
            );
        }
        let p: Self = value
            .try_into()
            .map_err(|e: toml::de::Error| format!("解析 tool-plugin.toml 失败: {e}"))?;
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
            ToolTransport::McpHttp { url, auth_token_file } => {
                let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"));
                if rest.is_none_or(|r| r.is_empty() || r.starts_with('/')) {
                    return Err(format!("mcp_http URL 非法: {url}"));
                }
                if let Some(p) = auth_token_file {
                    if mcp_http::reserved_kb_file(Path::new(p)) {
                        return Err("受控目录不允许用作插件凭据".into());
                    }
                    if p.is_empty() || !Path::new(p).is_absolute() {
                        return Err(format!("插件 {} 的 auth_token_file 必须是绝对路径: {p:?}", self.id));
                    }
                }
            }
            ToolTransport::RongosBundle { bundle_path, .. } if bundle_path.is_empty() => {
                return Err("rongos_bundle 必须指定 bundle_path".into());
            }
            _ => {}
        }
        if self.methods.is_empty() {
            return Err(format!("插件 {} 未声明任何 methods", self.id));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for m in &self.methods {
            if m.name.is_empty() || !seen.insert(m.name.as_str()) {
                return Err(format!("插件 {} 的方法名非法或重复: {:?}", self.id, m.name));
            }
            if self.policy.read_only && m.kind == MethodKind::Write {
                return Err(format!("只读插件 {} 不得声明 write 方法 {}", self.id, m.name));
            }
            crate::schema::validate_schema(&m.args_schema)
                .map_err(|e| format!("插件 {} 方法 {}: {e}", self.id, m.name))?;
            let props = m.args_schema.get("properties").and_then(|p| p.as_object());
            for name in m.path_args.iter().chain(m.url_args.iter()) {
                let is_string = props
                    .and_then(|p| p.get(name))
                    .and_then(|s| s.get("type"))
                    .and_then(|t| t.as_str())
                    == Some("string");
                if !is_string {
                    return Err(format!(
                        "插件 {} 方法 {}: path_args/url_args 的 {name} 必须在 args_schema.properties 中声明为 string",
                        self.id, m.name
                    ));
                }
            }
            if !m.path_args.is_empty() && !matches!(self.transport, ToolTransport::McpStdio { .. }) {
                return Err(format!("插件 {} 方法 {}: path_args 只能用于 mcp_stdio", self.id, m.name));
            }
            if !m.url_args.is_empty() && m.url_allowlist.is_empty() {
                return Err(format!("插件 {} 方法 {}: url_args 非空时必须给 url_allowlist", self.id, m.name));
            }
        }
        if let ToolTransport::McpStdio { root, .. } = &self.transport {
            match root {
                ToolRoot::Workspace => {}
                ToolRoot::Fixed(p) if Path::new(p).is_absolute() => {}
                ToolRoot::Fixed(p) => {
                    return Err(format!("插件 {} 的 root 必须是 workspace 或绝对路径: {p:?}", self.id));
                }
            }
        }
        Ok(())
    }
}

/// 热插拔工具注册表：按 slot 索引当前生效插件，支持同槽位无缝热替换
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolRegistry {
    /// slot -> active ToolPlugin
    pub active_by_slot: BTreeMap<String, ToolPlugin>,
    /// Slots currently supplied by enabled App Bundles.
    #[serde(default)]
    pub(crate) app_slots: BTreeSet<String>,
    /// App identity for each active App-supplied slot, used by audit records.
    #[serde(default)]
    pub(crate) app_metadata: BTreeMap<String, apps::AppPluginMetadata>,
    /// OpenAPI 契约：slot -> 已批准契约版本。
    #[serde(default)]
    pub openapi: BTreeMap<String, crate::openapi::OpenApiContract>,
}

impl ToolRegistry {
    /// 注册或热替换某槽位上的插件实现
    pub fn register(&mut self, plugin: ToolPlugin) -> Result<Option<ToolPlugin>, String> {
        plugin.validate()?;
        self.app_slots.remove(&plugin.slot);
        self.app_metadata.remove(&plugin.slot);
        self.openapi.remove(&plugin.slot);
        Ok(self.active_by_slot.insert(plugin.slot.clone(), plugin))
    }

    pub fn get_slot(&self, slot: &str) -> Option<&ToolPlugin> {
        self.active_by_slot.get(slot)
    }

    pub fn contract_for_slot(&self, slot: &str) -> Option<&crate::openapi::OpenApiContract> {
        self.openapi.get(slot)
    }

    pub fn list(&self) -> Vec<&ToolPlugin> {
        self.active_by_slot.values().collect()
    }

    pub fn app_metadata_for_slot(&self, slot: &str) -> Option<&apps::AppPluginMetadata> {
        self.app_metadata.get(slot)
    }

    pub fn app_plugin_count(&self) -> usize {
        self.app_slots.len()
    }

    pub(crate) fn app_metadata_snapshot(&self) -> BTreeMap<String, apps::AppPluginMetadata> {
        self.app_metadata.clone()
    }

    /// 扫描目录内所有 *.toml 工具声明并原子替换当前注册表（支持热重载）
    pub fn load_dir(dir: &Path) -> Result<Self, String> {
        Self::load_sources(dir, false)
    }

    pub fn load_sources(dir: &Path, managed: bool) -> Result<Self, String> {
        let mut reg = Self::default();
        if !managed && !dir.exists() {
            return Ok(reg);
        }
        let dir_error = |e: std::io::Error| format!("读取工具目录失败 ({}): {e}", dir.display());
        let source = match std::fs::read_dir(dir) {
            Ok(source) => source,
            Err(e) if managed && e.kind() == std::io::ErrorKind::NotFound => return Ok(reg),
            Err(e) => return Err(dir_error(e)),
        };
        let mut entries = Vec::new();
        for entry in source {
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(e) if managed => return Err(dir_error(e)),
                Err(_) => continue,
            };
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                entries.push(path);
            }
        }
        entries.sort();
        for path in entries {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
            let plugin = ToolPlugin::from_toml_str(&text)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if managed && plugin.slot == "kb.docs" {
                // Compare the entire TOML before slot replacement. ToolPlugin drops unknown fields.
                let raw = include_str!("../../../deploy/tools.d/stage1-kb-docs.toml");
                let old = "/etc/rongos/toolsvc.token";
                let new = "/var/lib/rongos/apps/org.rongos.factory/toolsvc.token";
                let parse = |s: &str| toml::from_str::<toml::Value>(s)
                    .map_err(|e| format!("{}: {e}", path.display()));
                let candidate = parse(&text)?;
                if candidate == parse(raw)? || candidate == parse(&raw.replace(old, new))? {
                    continue;
                }
                return Err(format!("kb.docs conflict in {}", path.display()));
            }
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
    /// RongosBundle 验证 manifest.toml 存在；McpHttp 发起一次真实的 MCP 探活。
    pub fn health_check(&self) -> ToolHealthReport {
        match &self.transport {
            ToolTransport::McpStdio { command, args, env, .. } => {
                if !Path::new(command).is_file() {
                    return ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: false,
                        detail: format!("二进制不存在: {command}"),
                    };
                }
                match proxy::probe_mcp_stdio(
                    command,
                    args,
                    env,
                    std::time::Duration::from_millis(proxy::wall_limit_ms(self)),
                ) {
                    Ok((server_name, server_tools)) => {
                        let missing: Vec<&str> = self
                            .methods
                            .iter()
                            .map(|m| m.name.as_str())
                            .filter(|n| !server_tools.contains(*n))
                            .collect();
                        if missing.is_empty() {
                            ToolHealthReport {
                                id: self.id.clone(),
                                slot: self.slot.clone(),
                                healthy: true,
                                detail: format!("mcp_stdio ok ({server_name}, {} 个方法)", self.methods.len()),
                            }
                        } else {
                            ToolHealthReport {
                                id: self.id.clone(),
                                slot: self.slot.clone(),
                                healthy: false,
                                detail: format!("服务端缺少已声明方法: {missing:?}"),
                            }
                        }
                    }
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
            ToolTransport::McpHttp { url, auth_token_file } => {
                let bearer = match auth_token_file {
                    Some(p) => match mcp_http::load_bearer_token(Path::new(p)) {
                        Ok(t) => Some(t),
                        Err(e) => {
                            return ToolHealthReport {
                                id: self.id.clone(),
                                slot: self.slot.clone(),
                                healthy: false,
                                detail: e,
                            };
                        }
                    },
                    None => None,
                };
                match mcp_http::McpHttpClient::new(mcp_http::UreqTransport).probe(
                    url,
                    bearer.as_deref(),
                    std::time::Duration::from_millis(proxy::wall_limit_ms(self)),
                ) {
                    Ok((server_name, server_tools)) => {
                        let missing: Vec<&str> = self
                            .methods
                            .iter()
                            .map(|m| m.name.as_str())
                            .filter(|n| !server_tools.contains(*n))
                            .collect();
                        if missing.is_empty() {
                            ToolHealthReport {
                                id: self.id.clone(),
                                slot: self.slot.clone(),
                                healthy: true,
                                detail: format!("mcp_http ok ({server_name}, {} 个方法)", self.methods.len()),
                            }
                        } else {
                            ToolHealthReport {
                                id: self.id.clone(),
                                slot: self.slot.clone(),
                                healthy: false,
                                detail: format!("服务端缺少已声明方法: {missing:?}"),
                            }
                        }
                    }
                    Err(e) => ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: false,
                        detail: e,
                    },
                }
            }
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
    fn managed_kb_source() {
        let dir = std::env::temp_dir().join(format!("kb-src-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let legacy = dir.join("legacy.toml");
        let raw = include_str!("../../../deploy/tools.d/stage1-kb-docs.toml");
        std::fs::write(&legacy, raw).unwrap();
        assert!(ToolRegistry::load_dir(&dir).unwrap().get_slot("kb.docs").is_some());
        assert!(ToolRegistry::load_sources(&dir, true).unwrap().get_slot("kb.docs").is_none());

        let migrated = raw.replace(
            "/etc/rongos/toolsvc.token",
            "/var/lib/rongos/apps/org.rongos.factory/toolsvc.token",
        );
        std::fs::write(&legacy, format!("# migrated\n{migrated}")).unwrap();
        assert!(ToolRegistry::load_sources(&dir, true).unwrap().get_slot("kb.docs").is_none());
        let admin = dir.join("admin.toml");
        for custom in [
            raw.replace("rongos-kb-docs", "local-kb"),
            format!("local_setting = true\n{raw}"),
            migrated.replace("[policy]", "[policy]\nlocal_setting = true"),
        ] {
            std::fs::write(&admin, &custom).unwrap();
            let err = ToolRegistry::load_sources(&dir, true).unwrap_err();
            assert_eq!(err, format!("kb.docs conflict in {}", admin.display()));
            assert_eq!(std::fs::read_to_string(&admin).unwrap(), custom);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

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
root = "workspace"

[policy]
read_only = false
default_wall_ms = 30000

[[methods]]
name = "status"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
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
auth_token_file = "/etc/rongos/secrets/gitlab_mcp_token"

[policy]
read_only = false

[[methods]]
name = "status"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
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

[[methods]]
name = "status"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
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

    #[test]
    fn registration_rejects_unsafe_manifests() {
        let manifest = |transport_extra: &str, policy: &str, methods: &str| {
            format!(
                r#"
id = "x"
name = "x"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "/bin/true"
{transport_extra}

[policy]
{policy}

{methods}
"#
            )
        };
        let read_method = "[[methods]]\nname = \"status\"\nkind = \"read\"\n\n[methods.args_schema]\ntype = \"object\"\nadditionalProperties = false\n";
        let url_method = "[[methods]]\nname = \"probe\"\nkind = \"read\"\nurl_args = [\"url\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"url\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.url]\ntype = \"string\"\n";

        // 合法
        ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", read_method)).unwrap();
        ToolPlugin::from_toml_str(&manifest("root = \"/var/lib/rongos/shared/kb\"", "read_only = true", read_method)).unwrap();
        // 缺 methods
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", "")).is_err());
        // 缺 root
        assert!(ToolPlugin::from_toml_str(&manifest("", "read_only = true", read_method)).is_err());
        // root 既不是 workspace 也不是绝对路径
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"relative/dir\"", "read_only = true", read_method)).is_err());
        // 只读插件声明 write 方法
        let write_method = read_method.replace("kind = \"read\"", "kind = \"write\"");
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &write_method)).is_err());
        // schema 含不支持的关键字
        let bad_schema = read_method.replace("additionalProperties = false", "additionalProperties = false\npattern = \"^a\"");
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &bad_schema)).is_err());
        // path_args 指向未声明为 string 的参数
        let bad_path = read_method.replace("kind = \"read\"", "kind = \"read\"\npath_args = [\"missing\"]");
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &bad_path)).is_err());
        // url_args 非空但没有白名单
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", url_method)).is_err());
        // 带白名单后合法
        let ok_url = url_method.replace("url_args = [\"url\"]", "url_args = [\"url\"]\nurl_allowlist = [\"http://127.0.0.1:9108/\"]");
        ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &ok_url)).unwrap();
        // mcp_http 不允许 path_args
        let http = r#"
id = "h"
name = "h"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "https://mcp.internal.local/x"

[[methods]]
name = "status"
path_args = ["p"]

[methods.args_schema]
type = "object"
additionalProperties = false
"#;
        assert!(ToolPlugin::from_toml_str(http).is_err());
        // mcp_http 的 auth_token_file 必须是绝对路径
        let relative_token = r#"
id = "h"
name = "h"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "https://mcp.internal.local/x"
auth_token_file = "secrets/gitlab_mcp_token"

[[methods]]
name = "status"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
"#;
        assert!(ToolPlugin::from_toml_str(relative_token).is_err());
        // mcp_http URL 必须带主机名
        let no_host = r#"
id = "h"
name = "h"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http:///x"

[[methods]]
name = "status"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
"#;
        assert!(ToolPlugin::from_toml_str(no_host).is_err());
    }

    #[test]
    fn legacy_auth_header_env_manifest_is_rejected() {
        let legacy = r#"
id = "h"
name = "h"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "https://mcp.internal.local/x"
auth_header_env = "GITLAB_MCP_TOKEN"

[[methods]]
name = "status"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
"#;
        let err = ToolPlugin::from_toml_str(legacy).unwrap_err();
        assert!(err.contains("auth_header_env"), "{err}");
        assert!(err.contains("auth_token_file"), "{err}");

        let migrated = legacy.replace(
            "auth_header_env = \"GITLAB_MCP_TOKEN\"",
            "auth_token_file = \"/etc/rongos/x.token\"",
        );
        let plugin = ToolPlugin::from_toml_str(&migrated).expect("改用 auth_token_file 后应能正常解析");
        assert_eq!(
            plugin.transport,
            ToolTransport::McpHttp {
                url: "https://mcp.internal.local/x".into(),
                auth_token_file: Some("/etc/rongos/x.token".into()),
            }
        );
    }
}
