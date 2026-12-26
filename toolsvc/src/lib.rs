//! rongos-toolsvc：给 factoryd 调用的本地 MCP 工具服务。
//!
//! `auth` 解析 Bearer，`http` 处理 HTTP/1.1，`mcp` 绑定会话并分派工具。
//! `kb` 提供全文检索，`kb::catalog` 负责受管原件、许可和片段，
//! `citation_access` 在返回引用前核对可读 ID 和当前版本。

pub mod auth;
pub mod citation_access;
pub mod http;
pub mod kb;
pub mod mcp;

/// 本服务的版本号。
pub const VERSION: &str = "0.3.0";

/// 服务状态：令牌、已注册的工具与会话表。
pub struct App {
    pub token: String,
    pub catalog: Option<kb::catalog::Catalog>,
    pub tools: Vec<Box<dyn mcp::Tool>>,
    pub sessions: mcp::SessionStore,
}

impl App {
    /// 建一个不注册任何工具的服务。
    pub fn new(token: String) -> Self {
        Self {
            token,
            catalog: None,
            tools: Vec::new(),
            sessions: mcp::SessionStore::new(),
        }
    }

    /// 追加一个工具。
    pub fn with_tool(mut self, tool: Box<dyn mcp::Tool>) -> Self {
        self.tools.push(tool);
        self
    }
}
