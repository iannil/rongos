//! rongos-toolsvc：给 factoryd 调用的本地 MCP 工具服务。
//!
//! 四个模块各管一件事：`auth` 负责 Bearer 令牌，`http` 是手写的最小 HTTP/1.1
//! 服务端，`mcp` 负责 JSON-RPC 会话与工具调用，`kb` 是知识库全文检索后端。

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
    pub tools: Vec<Box<dyn mcp::Tool>>,
    pub sessions: mcp::SessionStore,
}

impl App {
    /// 建一个不注册任何工具的服务。
    pub fn new(token: String) -> Self {
        Self {
            token,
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
