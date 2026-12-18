# P3-a 工具服务层 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 factoryd 经真实 MCP Streamable HTTP 调用独立运行的工具服务 `rongos-toolsvc`，交付第一个真实后端（BM25 全文检索知识库），并让槽位热替换对在跑 Agent 零中断。

**Architecture:** factoryd 不拉起任何工具进程：随包清单全部是 `mcp_http`，指向独立进程 `rongos-toolsvc`（systemd 单元运行）。toolbus 的 HTTP 客户端升级为真实 MCP 握手（`initialize` → `notifications/initialized` → `tools/call`），支持 `Mcp-Session-Id` 与 SSE 响应，令牌只从 root:root 0600 文件读取。`rongos-toolsvc` 是仓库内新 crate：手写最小 HTTP/1.1 服务器 + MCP 会话 + 工具。热替换改为派发时把"槽位 → 插件"快照绑进授权。

**Tech Stack:** Rust（std + serde + serde_json + ureq 3.5 + libc），不新增第三方依赖；musl 静态目标 x86_64 / aarch64。

**Spec:** 无独立规格文件。设计于 2026-12-18 在对话中由用户预批准（"都按你的推荐来。"），据此做出的裁定见下，均为暂定。

## Global Constraints

- 宿主侧不得新增任何执行命令的路径。测试用的工具插件一律 `mcp_http` + 不可达 URL（`http://127.0.0.1:1/`），不允许 `mcp_stdio`。本计划新增或改写的测试不注册任何 `mcp_stdio` 插件，也不注册 URL 可达的 `mcp_http` 插件；`rongos-toolsvc` 的服务端逻辑一律用内存流测试，不开监听端口。
- 不改动任何现有测试文件，除了：`agentd/tests/p3_toolchain_hotswap.rs`（Task 4 删除）、`factory/daemon/tests/h2_tool_call_real_process.rs`（Task 1 只改测试内的慢端点，断言不变）、因 `ToolTransport::McpHttp` 字段改名而必须做的机械修改。`agentd/tests/p2_factory_real_mcp.rs`、`factory/daemon/tests/c1_tool_proxy_capability.rs`、`c2_control_plane_auth.rs`、`factory/toolbus/tests/health_check.rs`、`tool_binaries.rs`，以及 `factory/toolbus/src/proxy.rs` 里用 `mcp_stdio` 清单的单元测试，一律不动。
- 不新增任何第三方依赖（`Cargo.toml` / `Cargo.lock` 里不出现新包）。
- 编译零警告（CI 用 `RUSTFLAGS="-D warnings"`）。
- 不联网、不调用任何付费接口；容器内一律加 `--offline`。
- 注释、文档、错误信息用中文，标识符用英文；任何错误信息、审计、日志里都不得出现令牌原文。
- 提交信息只写主题行，不加署名行；每个任务单独提交；只 `git add` 本任务列出的文件。工作树里的 `.gitignore` 改动与 `.agents/`、`.DS_Store` 不属于本分支，不许提交。
- 不 `git push`、不合并、不切回 `master`。分支 `feat/p3-tool-service-layer`，基线本地 `master` `8541e16`。

## 背景事实（2026-12-18 只读调查）

- `factory/toolbus/src/lib.rs`：`ToolTransport::McpHttp { url, auth_header_env }`；`validate()` 对 URL 只查 `http://` / `https://` 前缀；`health_check()` 的 McpHttp 分支只看 URL 前缀，不发请求。
- `factory/toolbus/src/proxy.rs`：`LocalToolExecutor::execute` 的 McpHttp 分支只 POST 一个 `tools/call`（id=1），没有 `initialize` / `notifications/initialized` / `tools/list`，不支持 SSE 与会话；令牌取 factoryd 进程的环境变量，变量缺失或为空时静默不带头发请求。`mcp_stdio` 分支每次调用现起一个子进程（宿主侧唯一的工具进程拉起点）。
- `deploy/tools.d/` 四份清单全是 `mcp_stdio`，指向 `/usr/local/bin/rongos-mcp-tools`；该二进制没有任何安装脚本、systemd 单元或 CI 步骤。四个后端是子串检索、关键词存在性检查、4 条规则的密钥扫描、HTTP GET。
- `factory/daemon/src/lib.rs`：`ToolReload` = 重新 `ToolRegistry::load_dir(tools_dir)` 并整体替换 `self.tools`，失败返回 `EINVAL` 且保留旧表；`dispatch_task` 把 `resolve_for_role` 得到的槽位名交给 `grant_tools`；`ToolProxyEngine::prepare(&self.tools, …)` 每次按槽位名查当前注册表——所以在跑 Agent 的下一次调用会立刻指向新插件。
- `factory/toolbus/src/sha256.rs`：纯 Rust SHA-256，`pub fn sha256(data: &[u8]) -> [u8; 32]`、`pub fn sha256_hex(data: &[u8]) -> String`，有单元测试。
- 现有测试与约束的冲突（**本轮不动**，只在文档里登记）：`agentd/tests/p2_factory_real_mcp.rs`、`factory/toolbus/tests/health_check.rs`、`tool_binaries.rs`、`factory/daemon/tests/c1_tool_proxy_capability.rs`、`c2_control_plane_auth.rs`、`factory/toolbus/src/proxy.rs` 的单元测试用 `mcp_stdio` 插件；`factory/daemon/tests/h2_tool_call_real_process.rs` 用测试内可达的 `mcp_http` 端点（H2 轮引入，只回固定 JSON，不执行命令）。
- 容器里没有 `curl` / `wget` / `python3`；x86_64 用镜像 `rongos/build`（`--platform linux/amd64`），aarch64 用 `rongos/build-arm64`（`--platform linux/arm64`），都挂 `~/.cargo/registry` 到 `/usr/local/cargo/registry`。

## 裁定（设计决定）

- **R-1 真实后端的接法**：工具服务是独立进程，factoryd 只发 HTTP。执行类能力（构建、测试、发布、Git 写操作）不进工具插件，由 worker 沙箱内 `run_cmd` 或后续沙箱化 runner 承担。
- **R-2 客户端协议**：`mcp_http` 升级为真实 MCP Streamable HTTP。每次调用一个独立会话：`initialize` → `notifications/initialized` → `tools/call`，结束时若服务端给过 `Mcp-Session-Id` 就尽力 `DELETE` 终止会话。不重试。
- **R-3 令牌**：只从 root:root 0600 密钥文件读取（路线图 P2 工程项 1）。清单字段从 `auth_header_env` 改为 `auth_token_file`；文件不合规时调用失败，不降级为匿名。
- **R-4 健康检查**：`ToolHealthCheck` 对 `mcp_http` 做真探活（`initialize` + `tools/list`，核对声明的方法齐全）。`ToolReload` 仍只校验并整体换表，不因某个服务暂时不可达而拒绝重载。
- **R-5 热替换语义**：派发时把"槽位 → 插件"快照绑进授权。在跑 Agent 之后一直用快照里的插件，新派发用新注册表；重启后从 WAL 恢复的授权没有快照，用当前注册表。
- **R-6 随包清单**：只保留真实后端。删除 stage2 / stage3 / stage5 三份玩具清单；stage1 改为 `mcp_http`。
- **R-7 端到端验收**：真实模型 → 阶段 Agent → Tool Proxy → 真实工具服务这一段受"测试用的工具插件一律不可达 URL"约束阻塞，本轮不做。客户端与服务端的协议对接用内存流测试覆盖；真实 TCP 上的对接由控制者用 `mcp_http_smoke` 示例手工冒烟。
- **R-8 `mcp_stdio`**：传输代码与其余测试本轮不动。

## File Structure

| 文件 | 责任 |
|---|---|
| `factory/toolbus/src/mcp_http.rs`（新） | MCP Streamable HTTP 客户端：请求构造、JSON / SSE 响应解析、会话、令牌文件、探活 |
| `factory/toolbus/examples/mcp_http_smoke.rs`（新） | 手工冒烟用的命令行：经真实 TCP 探活或调用一次 |
| `factory/toolbus/src/lib.rs`（改） | 清单模型字段、校验、HTTP 健康检查 |
| `factory/toolbus/src/proxy.rs`（改） | 执行器改走新客户端；`ToolGrant` 增加快照；`prepare` 按快照解析插件 |
| `factory/daemon/src/lib.rs`（改） | 派发时把快照交给授权 |
| `toolsvc/`（新 crate `rongos-toolsvc`） | 工具服务：`http.rs` 最小 HTTP/1.1 服务器、`mcp.rs` JSON-RPC 与会话、`auth.rs` 鉴权、`kb.rs` 全文检索、`main.rs` 入口 |
| `toolsvc/tests/mcp_wire.rs`（新） | 客户端核心 ↔ 服务端处理器的内存对接测试 |
| `abi/src/sha256.rs`（新，原样移入） | 纯 Rust SHA-256，供工具服务算索引版本 |
| `agentd/tests/p3_hotswap_running_agent.rs`（新） | 在跑 Agent 跨热替换的全链路测试 |
| `deploy/tools.d/stage1-kb-docs.toml`（改） | 知识库清单改为 `mcp_http` |
| `deploy/systemd/rongos-toolsvc.service`（新） | 工具服务的 systemd 单元 |
| `deploy/install-toolsvc.sh`（新） | 安装工具服务、令牌与清单 |
| `factory/toolbus/tests/deploy_manifests.rs`（新） | 随包清单的静态校验 |

---

### Task 1: toolbus 的真实 MCP HTTP 客户端

**Files:**
- Create: `factory/toolbus/src/mcp_http.rs`
- Create: `factory/toolbus/examples/mcp_http_smoke.rs`
- Modify: `factory/toolbus/src/lib.rs`
- Modify: `factory/toolbus/src/proxy.rs`
- Modify: `factory/daemon/src/lib.rs`（约 2363 行的单元测试夹具）
- Modify: `factory/daemon/tests/h2_tool_call_real_process.rs`
- Test: `factory/toolbus/src/mcp_http.rs` 内的 `#[cfg(test)] mod tests`

**Interfaces:**
- Consumes: `crate::proxy::{ToolExecError, wall_limit_ms}`、`ToolPlugin`。
- Produces（Task 2 的内存对接测试依赖这里的公开类型）：

```rust
// factory/toolbus/src/mcp_http.rs
pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: &'static str, // "POST" 或 "DELETE"
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>, // 名字一律转小写
    pub body: Box<dyn std::io::Read + Send>,
}

#[derive(Debug)]
pub enum TransportError {
    Timeout(String),
    Other(String),
}

pub trait HttpTransport: Send + Sync {
    fn send(&self, req: HttpRequest, timeout: std::time::Duration) -> Result<HttpResponse, TransportError>;
}

pub struct UreqTransport;

pub struct McpHttpClient<T: HttpTransport> { /* transport */ }

impl<T: HttpTransport> McpHttpClient<T> {
    pub fn new(transport: T) -> Self;
    /// 一次完整会话，返回 tools/call 的 `result`（原样，不拆 content）。
    pub fn call_tool(
        &self,
        url: &str,
        bearer: Option<&str>,
        method: &str,
        arguments: &serde_json::Value,
        limit: std::time::Duration,
    ) -> Result<serde_json::Value, crate::proxy::ToolExecError>;
    /// 探活：initialize → notifications/initialized → tools/list。返回 (serverInfo.name, 工具名集合)。
    pub fn probe(
        &self,
        url: &str,
        bearer: Option<&str>,
        limit: std::time::Duration,
    ) -> Result<(String, std::collections::BTreeSet<String>), String>;
}

pub fn load_bearer_token(path: &std::path::Path) -> Result<String, String>;
```

- [ ] **Step 1: 写 `factory/toolbus/src/mcp_http.rs`**

模块文档一句话说明它是 MCP Streamable HTTP 客户端。行为规定如下，逐条照做：

1. **请求构造**。请求体是 JSON-RPC 2.0：`{"jsonrpc":"2.0","id":<n>,"method":<m>,"params":<p>}`；通知没有 `id`。每个 POST 都带 `Content-Type: application/json` 与 `Accept: application/json, text/event-stream`。`initialize` 之后的每个请求再带 `MCP-Protocol-Version: 2025-03-26`。有会话号就带 `Mcp-Session-Id: <值>`。`bearer` 非空时带 `Authorization: Bearer <值>`。
2. **会话流程**（`call_tool`）：
   - `initialize`，id=1，params `{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"rongos-factoryd","version":"0.1.0"}}`。响应的 `result.protocolVersion` 必须等于 `2025-03-26`，否则报错 `MCP 服务端协议版本不支持: {v}`。从响应头 `mcp-session-id`（不区分大小写）取会话号；值必须是 1..=256 个可见 ASCII 字符，否则报错 `MCP 服务端返回的 Mcp-Session-Id 非法`。
   - `notifications/initialized`，无 id。响应状态码必须 2xx，响应体不看；否则报错 `MCP notifications/initialized 被拒绝: HTTP {status}`。
   - `tools/call`，id=2，params `{"name":<method>,"arguments":<arguments>}`。
   - 成功拿到响应后，如果有过会话号，发一个 `DELETE`（带会话号、协议版本头，`bearer` 非空时同样带 `Authorization: Bearer <值>`；不带 `Content-Type` 与 `Accept`），超时取"剩余时间与 2 秒里较小的那个"；它的任何错误都忽略。
   - `probe` 走同样的握手，第二步换成 `tools/list`（id=2，params `{}`），返回 `serverInfo.name`（缺失时用 `"mcp-server"`）与 `result.tools[].name` 的集合。
   - 整个会话共用一个 `limit`：每次 `transport.send` 前算剩余时间，剩余 ≤ 0 时直接返回 `ToolExecError::Timeout("MCP HTTP 调用超时 ({url})")`。
3. **响应解析**。按响应头 `content-type`（值转小写后）分流：
   - 含 `text/event-stream`：按 SSE 解析。逐行读（`\n` 结尾，行尾的 `\r` 去掉）。以 `:` 开头的行是注释，忽略；`event:` 记事件名（缺省 `message`）；`data:` 累积（多个 `data:` 行用 `\n` 连接）；空行派发事件；`id:` 与 `retry:` 忽略。派发时事件名必须是 `message`，`data` 必须是合法 JSON 对象且 `id` 等于期望值，否则继续读下一个事件；`data` 不是合法 JSON 时报错 `MCP SSE data 不是合法 JSON`。流结束前没拿到期望响应时报错 `MCP SSE 流在收到响应前结束`。
   - 其他：整读响应体后按 JSON 解析，必须是对象且 `id` 等于期望值。
   - 两种情况下累计读取都不得超过 `MAX_RESPONSE_BYTES`，超过报错 `MCP 响应超过 4 MiB`。
   - 拿到对象后：有 `error` 字段 → `ToolExecError::Tool("MCP 返回错误 {code}: {message}")`；没有 `result` → `MCP 响应缺少 result`；`id` 不等 → `MCP 响应 id 不匹配: 期望 {want}，实际 {got}`。
   - `call_tool` 的 `result` 原样返回，但 `result.isError == true` 时改为 `ToolExecError::Tool("MCP 工具返回错误: {text}")`，`text` 取 `result.content` 里第一个 `type == "text"` 项的 `text`，截到 200 个字符。
4. **状态码**。POST 的响应状态码不是 2xx 时报错 `MCP HTTP 状态码 {status} ({url}): {片段}`，片段是响应体前 200 个字节（按 UTF-8 有损转换）。状态码要先于 JSON / SSE 解析判断。
5. **`UreqTransport`**。用 `ureq::Agent::config_builder()`，设置 `timeout_global(Some(timeout))`、`http_status_as_error(false)`、`max_redirects(0)`（不跟随重定向，避免令牌被带到别处），`build().new_agent()`。POST 用 `agent.post(url)` + `.header(k, v)` 逐个加头 + `.send(body.as_slice())`；DELETE 用 `agent.delete(url)` + `.send_empty()`。`ureq::Error::Timeout(_)` 映射为 `TransportError::Timeout("MCP HTTP 调用超时 ({url})")`，其余映射为 `TransportError::Other("MCP HTTP 调用失败 ({url}): {e}")`。响应的状态码、头（名字转小写，值按 `to_str`）、`into_body().into_reader()` 装进 `HttpResponse`。先读 ureq 3.5.2 的源码确认 `timeout_global` 覆盖响应体读取；若 `BodyReader` 不是 `Send`，把 `HttpResponse.body` 的 `+ Send` 去掉。
6. **令牌文件** `load_bearer_token`：用 `std::fs::metadata`（跟随符号链接）与 `std::os::unix::fs::MetadataExt`。依次检查，不合规一律 `Err`：
   - 读不到 → `读取令牌文件失败 ({path}): {e}`
   - 不是普通文件 → `令牌文件不是普通文件: {path}`
   - `mode & 0o077 != 0` → `令牌文件权限必须是 0600: {path}（当前 {mode:04o}）`
   - `uid != 0 || gid != 0` → `令牌文件必须属于 root:root: {path}（当前 uid={uid} gid={gid}）`
   - 长度为 0 或超过 4096 → `令牌文件为空或超过 4096 字节: {path}`
   - 读出后去掉首尾空白；为空或含控制字符 → `令牌文件内容非法: {path}`

- [ ] **Step 2: 单元测试（与 Step 1 同一个文件）**

测试用一个 `FixtureTransport`：内部 `Mutex<VecDeque<(u16, Vec<(String, String)>, Vec<u8>)>>` 存预设响应，`Mutex<Vec<HttpRequest>>` 记收到的请求。至少覆盖下列用例，断言写实（不要恒真断言）：

- `call_tool_sends_handshake_then_tools_call_and_returns_result`：预设 initialize（200，带 `Mcp-Session-Id: S1`）、通知（202，空体）、tools/call（200，`result` 为 `{"ok":true}`）。断言收到 3 个 POST，body 的 `method` 依次是 `initialize` / `notifications/initialized` / `tools/call`；第 1 个没有 `Mcp-Session-Id` 与 `MCP-Protocol-Version`，第 2、3 个都有且会话号是 `S1`；带 bearer 时三个请求都有 `Authorization: Bearer tok`，不带时都没有；返回值等于 `{"ok":true}`。
- `call_tool_reads_sse_response`：tools/call 的响应是 `text/event-stream`，内容含注释行、一个 id=99 的无关事件、一个由两行 `data:` 拼成且 id=2 的事件，行尾用 `\r\n`。断言返回值等于该事件的 `result`。
- `call_tool_deletes_the_session_when_the_server_gave_one` / `call_tool_skips_delete_without_session`：有会话号时成功后收到第 4 个请求，方法是 `DELETE` 且带会话号与 `Authorization: Bearer tok`；DELETE 预设成传输错误时调用仍然成功。没有会话号时只有 3 个请求。
- `jsonrpc_error_response_is_a_tool_error`（断言错误信息含错误码）、`mismatched_id_is_rejected`（含"id 不匹配"）、`missing_result_is_rejected`。
- `non_2xx_status_is_a_tool_error_with_status_and_snippet`（401，信息里含 `401` 与响应体片段）。
- `notification_rejected_status_fails_the_call`。
- `transport_timeout_maps_to_timeout_error`（`TransportError::Timeout` → `ToolExecError::Timeout`）。
- `unsupported_protocol_version_is_rejected`、`tool_result_with_is_error_is_a_tool_error`。
- `response_larger_than_limit_is_rejected`（响应体 `MAX_RESPONSE_BYTES + 1` 字节）。
- `load_bearer_token_enforces_mode_and_owner`：临时文件先设 0644 → 报错含 `0600`；改 0600 后，进程有效 uid 是 0 时读出 `tok`，不是 0 时报错含 `root:root`；空文件报错；内容含换行报错。
- `unreachable_url_fails_cleanly_through_the_executor`：`LocalToolExecutor.execute` 配 `mcp_http` + `http://127.0.0.1:1/`，断言 5 秒内返回 `ToolExecError::Tool`，信息含 `MCP HTTP 调用失败`。

- [ ] **Step 3: 接进 `lib.rs` 与 `proxy.rs`**

- `lib.rs`：加 `pub mod mcp_http;`。`ToolTransport::McpHttp` 的字段 `auth_header_env: Option<String>` 改为 `auth_token_file: Option<String>`。`validate()` 的 McpHttp 分支：URL 除了 `http://` / `https://` 前缀，还要求 `://` 后面不是空、也不以 `/` 开头（否则报 `mcp_http URL 非法: {url}`）；`auth_token_file` 给了就必须是非空绝对路径（否则报 `插件 {id} 的 auth_token_file 必须是绝对路径: {p:?}`）。
- `lib.rs` 的 `health_check()` McpHttp 分支：先按 `auth_token_file` 读令牌（失败则 `healthy: false`，detail 是令牌错误）；再用 `McpHttpClient::new(UreqTransport).probe(url, bearer, Duration::from_millis(proxy::wall_limit_ms(self)))`。成功时核对声明的方法是否都在服务端工具集合里：齐全 → `healthy: true`，detail `mcp_http ok ({server_name}, {n} 个方法)`；缺方法 → `healthy: false`，detail `服务端缺少已声明方法: {missing:?}`；探测失败 → `healthy: false`，detail 是错误信息。
- `proxy.rs`：`LocalToolExecutor::execute` 的 McpHttp 分支改为：按 `auth_token_file` 读令牌（失败 → `ToolExecError::Tool`），然后 `McpHttpClient::new(UreqTransport).call_tool(url, bearer.as_deref(), method, arguments, Duration::from_millis(wall_limit_ms(plugin)))`。删掉旧的裸 POST 代码与 `ureq` 在该文件里的直接用法。
- `lib.rs` 单元测试里用 `auth_header_env = "GITLAB_MCP_TOKEN"` 的那段 TOML 改成 `auth_token_file = "/etc/rongos/secrets/gitlab_mcp_token"`；`registration_rejects_unsafe_manifests` 补两条：相对路径的 `auth_token_file` 被拒、`http:///x` 被拒。
- `proxy.rs` 测试夹具 `http_plugin` 的字段跟着改名。`factory/daemon/src/lib.rs` 约 2363 行单元测试里的 `auth_header_env: None` 跟着改名。全仓 `grep -rn "auth_header_env"` 确认没有遗漏。

- [ ] **Step 4: 让 h2 真实进程测试的慢端点说新协议**

`factory/daemon/tests/h2_tool_call_real_process.rs` 里 `start_slow_endpoint` 的每连接线程：读完请求后把请求体解析成 JSON，按 `method` 分流——

- `initialize`：立刻回 200，body `{"jsonrpc":"2.0","id":<id>,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"slow-endpoint","version":"0.1.0"}}}`。不发通知，不睡眠。
- `notifications/initialized`：立刻回 `202 Accepted`，`Content-Length: 0`。不发通知，不睡眠。
- `tools/call`：`tx.send(())` 通知测试线程，睡眠 2 秒，回 200，body `{"jsonrpc":"2.0","id":<id>,"result":{"ok":true}}`。
- 其他：回 404。

测试函数里的断言一个字都不改。

- [ ] **Step 5: 写 `factory/toolbus/examples/mcp_http_smoke.rs`**

```rust
//! 手工冒烟：经真实 TCP 对一个 MCP HTTP 服务做一次探活或一次工具调用。
//! 用法：
//!   mcp_http_smoke probe <url> <令牌文件或 ->
//!   mcp_http_smoke call  <url> <令牌文件或 -> <方法> <参数 JSON>
//! 退出码：0 成功，1 失败，2 用法错误。
use factory_toolbus::mcp_http::{load_bearer_token, McpHttpClient, UreqTransport};
use std::time::Duration;

fn usage() -> ! {
    eprintln!("用法: mcp_http_smoke probe <url> <令牌文件或 ->\n      mcp_http_smoke call  <url> <令牌文件或 -> <方法> <参数 JSON>");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        usage();
    }
    let (mode, url, token_arg) = (args[0].as_str(), args[1].as_str(), args[2].as_str());
    let bearer = if token_arg == "-" {
        None
    } else {
        match load_bearer_token(std::path::Path::new(token_arg)) {
            Ok(t) => Some(t),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    };
    let client = McpHttpClient::new(UreqTransport);
    let limit = Duration::from_secs(15);
    match mode {
        "probe" => match client.probe(url, bearer.as_deref(), limit) {
            Ok((name, tools)) => println!("server={name} tools={}", tools.into_iter().collect::<Vec<_>>().join(",")),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        "call" => {
            if args.len() != 5 {
                usage();
            }
            let arguments: serde_json::Value = match serde_json::from_str(&args[4]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("参数不是合法 JSON: {e}");
                    std::process::exit(2);
                }
            };
            match client.call_tool(url, bearer.as_deref(), &args[3], &arguments, limit) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}
```

- [ ] **Step 6: 容器内验证（x86_64，零警告）**

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w rongos/build sh -c '
  export RUSTFLAGS="-D warnings" &&
  cargo test -p factory-toolbus --target x86_64-unknown-linux-musl --offline &&
  cargo test -p factoryd --target x86_64-unknown-linux-musl --offline --test h2_tool_call_real_process'
```

预期：全部通过，无警告。再做一次 aarch64 编译检查：

```bash
docker run --rm --platform linux/arm64 -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w rongos/build-arm64 sh -c '
  export RUSTFLAGS="-D warnings" &&
  rustup target add aarch64-unknown-linux-musl &&
  cargo build -p factory-toolbus -p factoryd --target aarch64-unknown-linux-musl --offline'
```

- [ ] **Step 7: 提交**

```bash
git add factory/toolbus/src/mcp_http.rs factory/toolbus/examples/mcp_http_smoke.rs \
  factory/toolbus/src/lib.rs factory/toolbus/src/proxy.rs factory/daemon/src/lib.rs \
  factory/daemon/tests/h2_tool_call_real_process.rs
git commit -m "feat(toolbus): speak real MCP over HTTP with a key-file token"
```

---

### Task 2: `rongos-toolsvc` 骨架（HTTP + MCP 会话 + 鉴权）

**Files:**
- Create: `toolsvc/Cargo.toml`
- Create: `toolsvc/src/lib.rs`
- Create: `toolsvc/src/main.rs`
- Create: `toolsvc/src/auth.rs`
- Create: `toolsvc/src/http.rs`
- Create: `toolsvc/src/mcp.rs`
- Create: `toolsvc/tests/mcp_wire.rs`
- Modify: `Cargo.toml`（`members` 加 `"toolsvc"`）

**Interfaces:**
- Consumes: Task 1 的 `factory_toolbus::mcp_http::{HttpRequest, HttpResponse, HttpTransport, McpHttpClient, TransportError}`（只在 `tests/mcp_wire.rs` 里用）。
- Produces（Task 3 在此之上加 `kb`）：

```rust
// toolsvc/src/lib.rs
pub mod auth;
pub mod http;
pub mod mcp;

pub const VERSION: &str = "0.3.0";

pub struct App {
    pub token: String,
    pub tools: Vec<Box<dyn mcp::Tool>>,
    pub sessions: mcp::SessionStore,
}
impl App {
    pub fn new(token: String) -> Self;
    pub fn with_tool(self, tool: Box<dyn mcp::Tool>) -> Self;
}

// toolsvc/src/mcp.rs
pub const SERVER_NAME: &str = "rongos-toolsvc";
pub const SERVER_VERSION: &str = "0.3.0";
pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const MAX_SESSIONS: usize = 64;
pub const SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: serde_json::Value,
}

pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;
    /// 成功返回要放进 content 的 JSON；失败返回给模型看的错误文字。
    fn call(&self, arguments: &serde_json::Value) -> Result<serde_json::Value, String>;
}

pub struct SessionStore { /* Mutex<HashMap<String, Instant>> */ }
impl SessionStore {
    pub fn new() -> Self;
    pub fn with_limits(ttl: std::time::Duration, cap: usize) -> Self;
    /// 先清过期，仍满则 Err("too many sessions")。
    pub fn create(&self, now: std::time::Instant) -> Result<String, String>;
    /// 存在且未过期：刷新并返回 true。
    pub fn touch(&self, id: &str, now: std::time::Instant) -> bool;
    pub fn remove(&self, id: &str) -> bool;
    pub fn len(&self) -> usize;
}

/// 处理一次 POST /mcp。`session` 是请求头 Mcp-Session-Id 的值。
pub fn handle_post(app: &App, session: Option<&str>, body: &[u8], now: std::time::Instant) -> http::Response;
pub fn handle_delete(app: &App, session: Option<&str>) -> http::Response;

// toolsvc/src/http.rs
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_HEADER_COUNT: usize = 64;
pub const MAX_CONNECTIONS: usize = 32;
pub const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub struct Request { pub method: String, pub target: String, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
impl Request { pub fn header(&self, name: &str) -> Option<&str>; } // 名字不区分大小写

pub struct Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
impl Response {
    pub fn json(status: u16, value: &serde_json::Value) -> Self;
    pub fn empty(status: u16) -> Self;
    pub fn write_to(&self, w: &mut impl std::io::Write) -> std::io::Result<()>;
}

pub enum ReadError { BadRequest, LengthRequired, PayloadTooLarge, HeadersTooLarge, Io(std::io::Error) }

pub fn read_request(r: &mut impl std::io::BufRead) -> Result<Request, ReadError>;
pub fn handle_connection<R: std::io::BufRead, W: std::io::Write>(r: &mut R, w: &mut W, app: &App) -> std::io::Result<()>;
pub fn serve(listener: std::net::TcpListener, app: std::sync::Arc<App>) -> std::io::Result<()>;

// toolsvc/src/auth.rs
pub fn constant_time_eq(a: &str, b: &str) -> bool;
pub fn bearer_token(header: Option<&str>) -> Option<&str>;
pub fn load_token_file(path: &std::path::Path) -> Result<String, String>;
```

- [ ] **Step 1: 建 crate 与 `auth.rs`**

`toolsvc/Cargo.toml` 逐字如下：

```toml
[package]
name = "rongos-toolsvc"
version = "0.3.0"
edition = "2021"
license.workspace = true

[dependencies]
libc.workspace = true
serde.workspace = true
serde_json.workspace = true

[dev-dependencies]
factory-toolbus = { path = "../factory/toolbus" }
```

工作区 `Cargo.toml` 的 `members` 末尾加 `"toolsvc"`。

`auth.rs`：
- `constant_time_eq`：长度不同直接 false；否则逐字节异或累加，最后判 0。
- `bearer_token`：头值去掉首尾空白后必须以 `Bearer `（不区分大小写）开头，取后面的部分，非空才返回。
- `load_token_file`：与客户端同类的检查，但属主要求是**本进程的有效 uid**（`libc::geteuid()`），这样容器里以 root 运行时与 `root:root 0600` 一致，非 root 运行时要求文件属于自己。错误信息：读不到、不是普通文件、权限不是 0600、属主不是本进程、长度为 0 或超过 4096、内容为空或含控制字符。

- [ ] **Step 2: 写 `http.rs`**

- `read_request`：
  - 请求行 `METHOD SP target SP HTTP/1.1 CRLF`。方法只能是大写 ASCII 字母；target 必须以 `/` 开头、长度 ≤ 2048、不含空白与控制字符；版本是 `HTTP/1.1` 或 `HTTP/1.0`。不满足 → `ReadError::BadRequest`。
  - 头逐行读到空行为止：每行 `Name: value`，名字只能含字母数字与 `-`，值去掉首尾空白。累计字节超过 `MAX_HEADER_BYTES` 或条数超过 `MAX_HEADER_COUNT` → `HeadersTooLarge`。
  - 出现 `Transfer-Encoding` → `LengthRequired`。`Content-Length` 出现两次或解析失败 → `BadRequest`。
  - POST 没有 `Content-Length` → `LengthRequired`；GET / DELETE 没有就当 0。长度超过 `MAX_BODY_BYTES` → `PayloadTooLarge`。按长度 `read_exact` 读体。
  - 头里有 `Expect: 100-continue` 时，`read_request` 没法先回 interim 响应：把它当 `BadRequest` 拒绝（客户端带 `Expect` 的请求一律不接）。
  - 用 `BufRead::read_line` 逐行读；为防无界行，先用 `std::io::Read::take(MAX_HEADER_BYTES as u64 + 1)` 包一层再套 `BufReader`。
- `Response::write_to`：写 `HTTP/1.1 {status} {reason}\r\n`、每个头一行、`Content-Length: {n}\r\n`、`Connection: close\r\n`、空行、体，然后 flush。204 与 202 的空响应体长度为 0。
- `handle_connection`：读请求 → 路由 → 写响应。读错误映射为状态码：`BadRequest` → 400，`LengthRequired` → 411，`PayloadTooLarge` → 413，`HeadersTooLarge` → 431，`Io` → 直接返回错误。错误体是 `{"error":"<code>"}`，code 取 `bad_request` / `length_required` / `payload_too_large` / `request_header_fields_too_large`。
  - `GET /healthz`（免令牌）→ 200 `{"status":"ok","service":"rongos-toolsvc","version":"0.3.0"}`。
  - target 恰为 `/mcp` 时：先鉴权——`auth::bearer_token(req.header("authorization"))` 与 `app.token` 做 `constant_time_eq`；缺头或不等 → 401 `{"error":"unauthorized"}`。通过后：`POST` → `mcp::handle_post(app, req.header("mcp-session-id"), &req.body, Instant::now())`；`DELETE` → `mcp::handle_delete(app, req.header("mcp-session-id"))`；`GET` → 405 `{"error":"method_not_allowed"}` 并带 `Allow: POST, DELETE`。
  - 其他 target → 404 `{"error":"not_found"}`。
- `serve`：accept 循环，每个连接一个线程。活跃连接数用 `Arc<AtomicUsize>` 记；达到 `MAX_CONNECTIONS` 时直接写 `503` `{"error":"busy"}` 并关闭。套接字设 `set_read_timeout` / `set_write_timeout` 为 `IO_TIMEOUT`。每个连接线程拿一份 `Arc::clone(&app)`，不要 `try_unwrap`（`serve` 自己还持有一份）。

- [ ] **Step 3: 写 `mcp.rs`**

- `SessionStore`：`HashMap<String, Instant>`（值是最后一次使用时刻）。`create` 先删掉过期的，容量仍满则 `Err("too many sessions")`，否则生成会话号——32 个十六进制字符，来自 `/dev/urandom` 的 16 字节（读失败返回 `Err("urandom unavailable: {e}")`）。
- `handle_post`：
  - 请求体不是 JSON 对象 → HTTP 400，body `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}`。
  - 是数组（批量）→ HTTP 400，`-32600` `Invalid Request`。
  - 取 `method`（字符串）与 `id`（有则保留原值；没有就是通知）。
  - `initialize`（必须是请求）：`params.protocolVersion` 不是字符串或不等于 `2025-03-26` → 200 + `-32602` `Unsupported protocol version`。否则 `sessions.create(now)`：失败 → 503 + `-32000` 带上错误文字。成功 → 200，`result` 为 `{"protocolVersion":"2025-03-26","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"rongos-toolsvc","version":"0.3.0"}}`，响应头带 `Mcp-Session-Id: <会话号>`。
  - 通知（无 id）：会话号必须有效（`sessions.touch` 为 true），否则 HTTP 400 + `-32000` `Bad Request: no valid session ID`；有效 → 202 空响应。
  - 其他请求：同样要求会话有效，否则 HTTP 400 + `-32000` `Bad Request: no valid session ID`。然后按 `method`：
    - `ping` → `result: {}`
    - `tools/list` → `result: {"tools":[{"name","description","inputSchema"}]}`，顺序与 `app.tools` 一致
    - `tools/call`：`params.name` 不是已知工具 → `-32602` `Unknown tool: {name}`；`params.arguments` 缺省当 `{}`，不是对象 → `-32602` `Invalid arguments`。调用成功 → `result: {"content":[{"type":"text","text":<payload 序列化成的紧凑 JSON 字符串>}],"isError":false}`；工具返回 `Err(msg)` → `result: {"content":[{"type":"text","text":msg}],"isError":true}`（HTTP 仍是 200）。
    - 其他 → `-32601` `Method not found: {method}`。
  - JSON-RPC 响应体统一是 `{"jsonrpc":"2.0","id":<id>,"result":…}` 或 `{"jsonrpc":"2.0","id":<id>,"error":{"code":…,"message":…}}`。除上面点名的 400 / 503 外，HTTP 状态码一律 200。
- `handle_delete`：没有会话号 → 400；`remove` 成功 → 204；否则 404。两者都带 JSON 体 `{"error":"bad_request"}` / `{"error":"not_found"}`（204 无体）。

- [ ] **Step 4: 写 `main.rs`**

参数（缺一个就打印用法到 stderr 并 `exit(2)`）：

```
rongos-toolsvc --listen 127.0.0.1:9200 --token-file /etc/rongos/toolsvc.token --kb-root /var/lib/rongos/shared/kb --kb-index /var/lib/rongos/toolsvc/kb-index
```

- 不认识的参数 → 用法错误。
- `auth::load_token_file` 失败 → 打印错误（不含令牌）并 `exit(1)`。
- `--kb-root` 必须是已存在的目录，否则 `exit(1)`。`--kb-index` 不存在就 `create_dir_all`，失败 `exit(1)`。
- 绑定失败 → `exit(1)`。
- 启动后在 stderr 打印一行 `rongos-toolsvc: listening on {addr}`。
- 本任务里 `App::new(token)` 不注册任何工具（Task 3 注册 KB 工具）。

- [ ] **Step 5: 测试**

`http.rs` 单元测试（用 `Cursor<Vec<u8>>` 作读端、`Vec<u8>` 作写端）：
- `parses_post_with_body_and_headers`
- `rejects_duplicate_content_length` / `rejects_transfer_encoding_with_411` / `rejects_oversized_body_with_413` / `rejects_oversized_headers_with_431` / `rejects_bad_request_line_with_400` / `post_without_content_length_is_411` / `expect_100_continue_is_rejected`
- `healthz_needs_no_token` / `mcp_requires_bearer`（无头 401、错令牌 401、对令牌进到 MCP 层）/ `unknown_path_is_404` / `get_mcp_is_405`
- `response_has_content_length_and_close`

`mcp.rs` 单元测试：
- `initialize_returns_session_and_server_info`
- `requests_without_session_are_400` / `unknown_session_is_400`
- `tools_list_matches_registered_specs`
- `tools_call_unknown_tool_is_32602` / `tools_call_tool_error_is_is_error_result` / `unknown_method_is_32601` / `invalid_json_is_parse_error_400`
- `delete_removes_session_then_404`
- `sessions_expire_after_ttl`（`with_limits(Duration::from_millis(1), 64)`，用 `Instant::now() + 1s` 作 `now`）
- `session_capacity_is_bounded`（`with_limits(60s, 2)`：第三次 `create` 报错）

`toolsvc/tests/mcp_wire.rs`（不开任何监听端口）：文件头注释写明"本测试把客户端核心发出的请求字节直接喂给服务端处理器，再把服务端写出的响应字节喂回客户端解析器；不建立 TCP 连接"。定义一个测试内的 `EchoTool`（`Tool` 实现：spec 名 `echo`，schema `{"type":"object","required":["text"],"additionalProperties":false,"properties":{"text":{"type":"string"}}}`；`text == "boom"` 时返回 `Err("echo failed")`，否则返回 `{"echo": text}`）和 `LoopbackTransport`：

```rust
struct LoopbackTransport { app: Arc<App> }
impl HttpTransport for LoopbackTransport {
    fn send(&self, req: HttpRequest, _timeout: Duration) -> Result<HttpResponse, TransportError> {
        // 把 req 拼成原始 HTTP/1.1 请求字节（请求行用 req.url 的路径部分），喂给 handle_connection，
        // 再把写出的字节解析成 status / headers / body（体是空行之后的全部字节）。
    }
}
```

用例：
- `client_and_server_complete_a_full_session_in_memory`：`call_tool("http://toolsvc.invalid/mcp", Some("tok"), "echo", &json!({"text":"hi"}), 5s)` 返回的 `result.content[0].text` 反序列化后等于 `{"echo":"hi"}`，`result.isError == false`；调用结束后 `app.sessions.len() == 0`（DELETE 生效）。
- `client_sees_tool_errors_as_tool_errors`：`text == "boom"` → `Err(ToolExecError::Tool(_))`，信息含 `echo failed`。
- `probe_lists_registered_tools`：`probe` 返回 `("rongos-toolsvc", {"echo"})`。
- `client_without_bearer_is_rejected`：不带 bearer → 错误信息含 `401`。

- [ ] **Step 6: 容器内验证（x86_64，零警告）**

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w rongos/build sh -c '
  export RUSTFLAGS="-D warnings" &&
  cargo test -p rongos-toolsvc --target x86_64-unknown-linux-musl --offline'
```

- [ ] **Step 7: 提交**

```bash
git add Cargo.toml toolsvc
git commit -m "feat(toolsvc): add the HTTP MCP tool service skeleton"
```

---

### Task 3: 知识库全文检索后端

**Files:**
- Create: `abi/src/sha256.rs`（由 `factory/toolbus/src/sha256.rs` 原样移入）
- Delete: `factory/toolbus/src/sha256.rs`
- Modify: `abi/src/lib.rs`（加 `pub mod sha256;`）
- Modify: `factory/toolbus/src/lib.rs`（`pub mod sha256;` 改为 `pub use abi::sha256;`）
- Create: `toolsvc/src/kb.rs`
- Modify: `toolsvc/src/lib.rs`（加 `pub mod kb;`）
- Modify: `toolsvc/src/main.rs`（注册 KB 工具）
- Modify: `toolsvc/tests/mcp_wire.rs`（加一条走真实 KB 的用例）
- Test: `toolsvc/src/kb.rs` 内的单元测试

**Interfaces:**
- Consumes: Task 2 的 `App`、`mcp::{Tool, ToolSpec}`；`abi::sha256::sha256_hex`。
- Produces:

```rust
// toolsvc/src/kb.rs
pub const INDEX_FORMAT: u32 = 1;
pub const TOKENIZER_VERSION: u32 = 1;

pub struct Limits { pub max_files: usize, pub max_total_bytes: u64, pub max_file_bytes: u64 }
impl Default for Limits; // 20_000 / 256 MiB / 1 MiB

#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct Hit { pub path: String, pub score: f64, pub matched_terms: usize, pub snippet: String }

#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct SearchResult { pub query: String, pub index_revision: String, pub total_docs: usize, pub hits: Vec<Hit> }

pub struct Kb { /* root, index_path, limits, Mutex<State> */ }
impl Kb {
    pub fn open(root: &std::path::Path, index_dir: &std::path::Path, limits: Limits) -> Result<Self, String>;
    pub fn search(&self, query: &str, top_k: usize, path_prefix: Option<&str>) -> Result<SearchResult, String>;
    /// 累计建索引次数（测试用）。
    pub fn build_count(&self) -> u64;
}

pub struct KbTool { /* Arc<Kb> */ }
impl KbTool { pub fn new(kb: std::sync::Arc<Kb>) -> Self; }
impl crate::mcp::Tool for KbTool { /* spec().name = "kb_search" */ }
```

- [ ] **Step 1: 把 SHA-256 移到 `abi`**

`git mv factory/toolbus/src/sha256.rs abi/src/sha256.rs`，内容一个字节不改；`abi/src/lib.rs` 加 `pub mod sha256;`；`factory/toolbus/src/lib.rs` 里 `pub mod sha256;` 改为 `pub use abi::sha256;`。这样 `factory_toolbus::sha256::sha256_hex` 的现有调用方不受影响，`abi` 不新增依赖。

- [ ] **Step 2: 写 `kb.rs`**

- **语料**：从 `root` 递归遍历（自己用 `read_dir` 实现，按文件名排序以保证确定性）。跳过：名字以 `.` 开头的文件与目录；符号链接（用 `symlink_metadata` 判断，文件和目录都不跟随）；非普通文件；扩展名不在 `md / txt / rst / adoc / json / yaml / yml / toml` 里的文件；超过 `max_file_bytes` 的文件。文件数超过 `max_files` 或总字节超过 `max_total_bytes` 时返回 `Err`（不静默截断）。文档路径是相对 `root` 的 `/` 分隔路径。
- **分词**：文本转小写。连续的字母数字（Unicode 字母数字）算一个词；连续的 CJK 字符（汉字、假名、谚文）算一段，段内同时产出单字和相邻二元组（二元组只在段长 ≥ 2 时产出）。词长超过 64 个字符时截断。`TOKENIZER_VERSION` 变化即视为索引失效。
- **索引**：倒排表 `term -> Vec<(doc_id, tf)>`，文档表 `Vec<DocMeta { path, size, mtime_ns, sha256, len_terms }>`。`index_revision` = 对按路径排序后的 `"{path}\t{size}\t{sha256}\n"` 逐行拼接做 SHA-256 的十六进制（**不含** mtime，所以内容相同则版本相同）。`avgdl` = 总词数 / 文档数。
- **持久化**：`{index_dir}/kb-index.json`，内容 `{format, tokenizer, revision, docs, postings}`。先写 `{index_dir}/kb-index.json.tmp.{pid}`，再 `rename` 覆盖；新建文件的权限设为 0600。读回来时 `format` 或 `tokenizer` 不符、或解析失败，就丢弃重建。
- **复用与重建**：`search` 时先只做一次元数据遍历（不读文件内容），得到当前的 `(path, size, mtime_ns)` 列表；与索引里的完全一致就复用索引（`build_count` 不变），否则读全部文件内容重建（`build_count` 加一）并落盘。锁是 `Mutex<State>`，查询期间持锁。
- **打分**：BM25，`k1 = 1.2`，`b = 0.75`，`idf(t) = ln(1 + (N - df + 0.5) / (df + 0.5))`，`score = Σ idf(t) · tf·(k1+1) / (tf + k1·(1 - b + b·len/avgdl))`。查询词去重后求和；候选是至少含一个查询词的文档。分数四舍五入到 4 位小数；同分按路径升序。
- **片段**：在原文里找第一个查询词出现的位置（对每个查询词在转小写的原文里做子串查找，取最靠前的），从该位置前 40 个字符处起取最多 120 个字符（按字符边界，不切半个字符），首尾被截断时加 `…`，空白折叠成单个空格。找不到时取开头 120 个字符。
- **查询校验**：`query` 去首尾空白后必须 1..=512 个字符；`top_k` 必须 1..=50；`path_prefix` 最长 256、不以 `/` 开头、不含 `..` 段。违反返回 `Err`（由 `KbTool` 转成 `isError`）。
- **`KbTool`**：`spec().name = "kb_search"`；`description` 用英文一句：`"BM25 full-text search over the local knowledge-base documents; returns ranked paths with snippets."`；`input_schema`：

```json
{"type":"object","required":["query"],"additionalProperties":false,
 "properties":{"query":{"type":"string","minLength":1,"maxLength":512},
               "top_k":{"type":"integer","minimum":1,"maximum":50},
               "path_prefix":{"type":"string"}}}
```

  `call`：参数必须是对象；`query` 必须是字符串；`top_k` 缺省 10，给了必须是 1..=50 的整数（JSON 数字若带小数部分按整数取整前先判是否为整数）；`path_prefix` 缺省无；出现其他键 → `Err("unknown argument: {k}")`。返回 `SearchResult` 的 JSON。
- `main.rs`：`let kb = Arc::new(Kb::open(&kb_root, &kb_index, Limits::default())?)`，`App::new(token).with_tool(Box::new(KbTool::new(kb)))`。启动失败时打印错误并 `exit(1)`。

- [ ] **Step 3: 单元测试（`kb.rs` 内）**

测试夹具：在 `std::env::temp_dir().join(format!("rongos-kb-{tag}-{}", std::process::id()))` 下建 `root/` 与 `index/`，用 `write(root, "a/b.md", "…")` 写文档。至少覆盖：

- `ranks_by_bm25_and_is_deterministic`：三篇文档，同一个词在短文档里出现多次时排在长文档之前；同一查询两次结果（顺序、分数）完全相同。
- `cjk_query_matches_chinese_text`：文档含 `所有业务 Agent 必须零外网。`，查询 `零外网` 与 `外网` 都命中。
- `path_prefix_filters_results`；`path_prefix_rejects_dotdot_and_absolute`。
- `snippet_contains_the_matched_term_and_is_bounded`：片段含查询词、长度不超过 130 个字符、空白已折叠。
- `skips_hidden_symlinks_and_unsupported_files`：`.hidden/x.md`、指向 root 外文件的符号链接、`a.bin`、超过 `max_file_bytes` 的文件都不进索引；`total_docs` 只数被索引的。
- `index_is_reused_until_the_corpus_changes`：首次 `search` 后 `build_count() == 1` 且索引文件存在；语料不变再查，`build_count()` 仍是 1、`index_revision` 不变；新增一篇文档后 `build_count() == 2`、版本变化、新文档可被查到。
- `revision_depends_on_content_not_location`：两个 `Kb`（不同目录）装内容相同的语料，`index_revision` 相同。
- `corrupt_index_file_is_rebuilt`：往索引文件写垃圾后 `search` 仍成功，`build_count()` 增加。
- `rejects_empty_and_overlong_queries` / `rejects_top_k_out_of_range` / `rejects_unknown_arguments` / `rejects_non_object_arguments`。
- `empty_corpus_returns_no_hits`：`total_docs == 0`，`hits` 为空。
- `open_rejects_missing_root`；`file_count_over_limit_is_an_error`（`Limits { max_files: 2, .. }` 配三篇文档）。

- [ ] **Step 4: 在 `tests/mcp_wire.rs` 加一条走真实 KB 的用例**

`kb_search_over_the_wire_returns_ranked_hits`：临时语料两篇（一篇含 `zero egress`，一篇不含），经 `LoopbackTransport` 调 `call_tool(..., "kb_search", &json!({"query":"zero egress","top_k":5}), 5s)`；断言 `result.content[0].text` 反序列化出的 `hits[0].path` 是含该词的那篇，`total_docs == 2`，`index_revision` 是 64 位十六进制。

- [ ] **Step 5: 容器内验证（x86_64，零警告）**

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w rongos/build sh -c '
  export RUSTFLAGS="-D warnings" &&
  cargo test -p abi -p factory-toolbus -p rongos-toolsvc --target x86_64-unknown-linux-musl --offline'
```

- [ ] **Step 6: 提交**

```bash
git add abi/src/sha256.rs abi/src/lib.rs factory/toolbus/src/sha256.rs factory/toolbus/src/lib.rs toolsvc
git commit -m "feat(toolsvc): add the BM25 knowledge-base search backend"
```

---

### Task 4: 热替换绑定在跑 Agent

**Files:**
- Modify: `factory/toolbus/src/proxy.rs`
- Modify: `factory/daemon/src/lib.rs`
- Create: `agentd/tests/p3_hotswap_running_agent.rs`
- Delete: `agentd/tests/p3_toolchain_hotswap.rs`
- Test: `factory/toolbus/src/proxy.rs` 单元测试；`agentd/tests/p3_hotswap_running_agent.rs`

**Interfaces:**
- Consumes: Task 1 的 `ToolTransport::McpHttp { url, auth_token_file }`。
- Produces:

```rust
// factory/toolbus/src/proxy.rs
pub struct ToolGrant {
    pub slots: BTreeSet<String>,
    pub workspace: PathBuf,
    /// 派发时绑定的"槽位 → 插件"快照。空表示重启后从 WAL 恢复的授权，按当前注册表解析。
    pub bound: BTreeMap<String, ToolPlugin>,
}

impl<E: ToolExecutor> ToolProxyEngine<E> {
    pub fn grant(&mut self, aid: Aid, slots: impl IntoIterator<Item = String>, workspace: impl Into<PathBuf>); // 不变：bound 为空
    pub fn grant_bound(
        &mut self,
        aid: Aid,
        slots: impl IntoIterator<Item = String>,
        workspace: impl Into<PathBuf>,
        bound: BTreeMap<String, ToolPlugin>,
    );
}
```

- [ ] **Step 1: 引擎按快照解析插件**

- `ToolGrant` 加 `bound` 字段；`grant` 填空的 `BTreeMap`；新增 `grant_bound`（整体替换该 aid 的授权）。
- `prepare`：
  - `ListTools`：授权的 `bound` 非空时，按槽位顺序返回 `bound` 里的插件（`bound` 里没有的槽位不返回）；`bound` 为空时保持现状（查传入的注册表）。
  - `Invoke`：第 1 步（槽位授权）之后，第 2 步改为——`bound` 非空时插件只从 `bound` 取（取不到就是 `no_plugin`，**不**回退到注册表）；`bound` 为空时查注册表。其余各步（审批门禁、方法、schema、路径、URL）一字不动，仍然针对取到的那个插件。
- 加三个单元测试（都用 `http_plugin` 夹具 + `MockExec`，`MockExec` 的返回值里有 `plugin.id`）：
  - `running_agent_keeps_the_plugin_bound_at_dispatch_after_registry_swap`：`grant_bound(1, ["kb.docs"], ws, {kb.docs: kb-v1})`；把注册表里的 `kb.docs` 换成 `kb-v2`；aid=1 调用返回的 `plugin` 是 `kb-v1`，审计 `plugin_id` 是 `kb-v1`，`ListTools` 返回 `kb-v1`；`grant_bound(2, …, {kb.docs: kb-v2})` 后 aid=2 得到 `kb-v2`。
  - `grant_restored_without_snapshot_follows_the_current_registry`：`grant(1, …)`（无快照）先得 `kb-v1`，换表后得 `kb-v2`。
  - `snapshot_grant_does_not_fall_back_to_registry_for_unbound_slot`：快照只含 `kb.docs`，授权槽位含 `sec.scan`，注册表里有 `sec.scan` 插件；调用 `sec.scan` 得到 `ESRCH`、审计 `deny_reason` 是 `no_plugin`。

- [ ] **Step 2: 派发时传快照**

`factory/daemon/src/lib.rs`：
- `grant_tools` 多一个参数 `bound: BTreeMap<String, ToolPlugin>`，函数体最后一行改成 `self.proxy.grant_bound(aid, slots, workspace, bound)`。
- `dispatch_task` 在算 `resolved_tools` 之前加一行：`let bound: BTreeMap<String, ToolPlugin> = resolved.iter().map(|p| (p.slot.clone(), (*p).clone())).collect();`，调用处改成 `self.grant_tools(aid, resolved_slots, workspace_canon, bound)`。
- 重启恢复路径（`with_executor` 里的 `proxy.grant(aid, rec.slots, rec.workspace)`）不变。

- [ ] **Step 3: 写 `agentd/tests/p3_hotswap_running_agent.rs`**

照 `agentd/tests/p2_factory_real_mcp.rs` 的骨架搭：真实 agentd（`common::boot_server`）+ 真实 gateway（`gateway::run`，OpenAi provider 指向测试内的脚本 SSE 上游）+ 进程内 `FactoryService`（`LocalLibrongosClient` + `LocalToolExecutor`，UDS 监听线程用 `factoryd::cred::peer_caller`）+ 真实 worker bundle。`mod common;`。本文件只放一个 `#[test]`。

- 工具清单目录 `dir/tools.d/stage1-kb.toml`，v1 内容：

```toml
id = "kb-v1"
name = "kb-v1"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:1/v1"

[policy]
read_only = true
default_wall_ms = 2000

[[methods]]
name = "kb_search"
kind = "read"

[methods.args_schema]
type = "object"
required = ["query"]
additionalProperties = false

[methods.args_schema.properties.query]
type = "string"
```

  v2 只把 `id` 改成 `kb-v2`、`version` 改成 `0.2.0`、`url` 改成 `http://127.0.0.1:1/v2`。非法清单把 `slot` 写成 `kbdocs`（没有点）。
- 空间：`dept-p3`（`allowed_slots: ["kb.docs"]`）→ `proj-p3` → `rel-p3`，与 p2 测试同构。
- 脚本上游：每个请求断言 `tools` 里有 `mcp_call`；用 `serde_json::to_string(&v["messages"])` 里是否含 `AGENT-A` 区分两个 Agent；`tool` 角色消息数决定第几轮：
  - AGENT-A：0 个 → 返回 `mcp_call(slot=kb.docs, method=kb_search, arguments={query:"alpha"})`；1 个 → **阻塞等测试线程放行**（`mpsc::Receiver::recv_timeout(30s)`，超时则返回一句结束文本 `A gate timeout.`），放行后返回 `mcp_call(…{query:"beta"})`；≥2 个 → 返回文本 `A done.`。
  - AGENT-B：0 个 → `mcp_call(…{query:"gamma"})`；≥1 个 → 文本 `B done.`。
  - 工具调用轮与文本轮的 SSE 片段格式照 p2 测试（`tool_calls` delta + `finish_reason` + `usage` + `[DONE]`）。
- 主线程：
  1. 派发 A（`RoleKind::AiReq`，workspace `dir/ws-a`，prompt 含 `AGENT-A`），断言 `Dispatched.resolved_tools` 含 `kb.docs@kb-v1`。
  2. 轮询 `dir/audit.jsonl`（每 20 ms，最长 15 秒；逐行解析 JSON，取 `kind == "tool_proxy"` 的 `record`），直到出现 aid 为 A 且 `plugin_id == "kb-v1"` 的一条；超时则 panic 并打印审计内容与 `librongos::logs`。记下此刻 `librongos::info(aid_a).pid`（必须是 `Some`）。
  3. 写非法清单 → `ToolReload` → 断言 `FactoryResponse::Err { code: abi::EINVAL, .. }`，且 `svc.tools.get_slot("kb.docs").id == "kb-v1"`。
  4. 写 v2 清单 → `ToolReload` → 断言 `FactoryResponse::Ok`，`svc.tools.get_slot("kb.docs").id == "kb-v2"`；再断言 `librongos::info(aid_a).pid` 与第 2 步记下的相同、状态是 `Running`。
  5. 放行（`gate_tx.send(())`）。
  6. 等 A 退出（把 `librongos::wait(aid_a)` 放到线程里，主线程 `recv_timeout(60s)`，超时 panic 并打印日志）。断言退出码 0；日志含 `[worker step=0 tool=mcp_call]` 与 `[worker step=1 tool=mcp_call]`。
  7. 审计里 aid 为 A 的条目恰好 2 条，`plugin_id` 都是 `kb-v1`，`allowed` 都是 true，`deny_reason` 都是 `tool_error`；没有 `plugin_id == "kb-v2"` 的条目。
  8. 派发 B（workspace `dir/ws-b`，prompt 含 `AGENT-B`），断言 `resolved_tools` 含 `kb.docs@kb-v2`；等 B 退出码 0；审计里 aid 为 B 的条目恰好 1 条且 `plugin_id == "kb-v2"`。
  9. 收尾：清掉本测试设的 `RONGOS_*` 环境变量，删临时目录。
- 文件头注释写清它证明什么：在跑 Agent 跨过一次失败重载和一次成功重载后仍用派发时绑定的插件并正常跑完；新派发立即用新插件；agentd 与 factoryd 都没有重启。

- [ ] **Step 4: 删掉 `agentd/tests/p3_toolchain_hotswap.rs`**（它测的是已下线的玩具后端经 stdio 的行为）。

- [ ] **Step 5: 容器内验证（x86_64，零警告）**

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w rongos/build sh -c '
  export RUSTFLAGS="-D warnings" &&
  cargo build -p agent-worker --target x86_64-unknown-linux-musl --offline &&
  cargo test -p factory-toolbus -p factoryd --target x86_64-unknown-linux-musl --offline &&
  cargo test -p agentd --target x86_64-unknown-linux-musl --offline --test p3_hotswap_running_agent -- --nocapture'
```

- [ ] **Step 6: 提交**

```bash
git add factory/toolbus/src/proxy.rs factory/daemon/src/lib.rs agentd/tests/p3_hotswap_running_agent.rs
git rm -q agentd/tests/p3_toolchain_hotswap.rs
git commit -m "feat(factoryd): bind the tool plugin at dispatch so hot swap spares running agents"
```

---

### Task 5: 随包清单与安装

**Files:**
- Modify: `deploy/tools.d/stage1-kb-docs.toml`
- Delete: `deploy/tools.d/stage2-arch-model.toml`、`deploy/tools.d/stage3-sec-scan.toml`、`deploy/tools.d/stage5-obs-telemetry.toml`
- Create: `deploy/systemd/rongos-toolsvc.service`
- Create: `deploy/install-toolsvc.sh`
- Create: `factory/toolbus/tests/deploy_manifests.rs`

**Interfaces:**
- Consumes: Task 1 的清单字段与校验；Task 3 的 `kb_search` 参数。
- Produces: 部署面文件，无代码接口。

- [ ] **Step 1: 改清单**

`deploy/tools.d/stage1-kb-docs.toml` 全文替换为：

```toml
# 总厂五态 MCP 工具链清单：知识库全文检索（项目管理态）。
# 后端是独立运行的 rongos-toolsvc（HTTP MCP 服务），由 deploy/install-toolsvc.sh 安装；
# factoryd 只经 HTTP 调用它，不在宿主上拉起任何工具进程。部署后放置于 /etc/rongos/tools.d/，
# 支持 factoryctl tool reload 热重载。令牌只从 root:root 0600 密钥文件读取。

id = "rongos-kb-docs"
name = "总厂知识库全文检索（项目管理态）"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.3.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:9200/mcp"
auth_token_file = "/etc/rongos/toolsvc.token"

[policy]
read_only = true
requires_approval = false
default_wall_ms = 15000

[[methods]]
name = "kb_search"
kind = "read"

[methods.args_schema]
type = "object"
required = ["query"]
additionalProperties = false

[methods.args_schema.properties.query]
type = "string"

[methods.args_schema.properties.top_k]
type = "integer"

[methods.args_schema.properties.path_prefix]
type = "string"
```

删除另外三份清单。

- [ ] **Step 2: 写 `deploy/systemd/rongos-toolsvc.service`**

```ini
[Unit]
Description=rongos tool service (HTTP MCP)
Documentation=https://github.com/zhurong/rongos
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/rongos-toolsvc --listen 127.0.0.1:9200 --token-file /etc/rongos/toolsvc.token --kb-root /var/lib/rongos/shared/kb --kb-index /var/lib/rongos/toolsvc/kb-index
Restart=on-failure
RestartSec=2
User=root
Group=root
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=/var/lib/rongos/shared/kb
ReadWritePaths=/var/lib/rongos/toolsvc
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallFilter=@system-service
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

- [ ] **Step 3: 写 `deploy/install-toolsvc.sh`**

脚本要点（用 `set -euo pipefail`）：

- 用法 `sudo deploy/install-toolsvc.sh [BIN_DIR]`。`BIN_DIR` 缺省先看 `./bin/rongos-toolsvc`，再看 `target/x86_64-unknown-linux-musl/release/rongos-toolsvc`。
- 可用环境变量覆盖路径（容器演练用）：`PREFIX=/usr/local/bin`、`ETC=/etc/rongos`、`VAR=/var/lib/rongos`、`SYSTEMD_DIR=/etc/systemd/system`、`SKIP_SYSTEMD=1`。
- 非 root 直接退出 1。找不到二进制退出 1 并提示先 `cargo build -p rongos-toolsvc --release`。
- `install -Dm755` 装二进制到 `$PREFIX/rongos-toolsvc`。
- `install -dm700` 建 `$ETC/tools.d`、`$VAR/shared/kb`、`$VAR/toolsvc`。
- 把 `deploy/tools.d/*.toml` 逐个 `install -Dm644` 到 `$ETC/tools.d/`。
- 令牌 `$ETC/toolsvc.token`：不存在时用 `install -m 600 /dev/null "$TOKEN"` 建空文件，再写 `head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'` 的输出（64 个十六进制字符）；已存在则原样保留。最后 `chown root:root "$TOKEN"` 并 `install -m 600 /dev/null "$TOKEN"` 不行（会清空）——改为 `chmod 0600 "$TOKEN"`。脚本任何输出里都不打印令牌内容。
- `install -Dm644` 装 systemd 单元到 `$SYSTEMD_DIR`；`SKIP_SYSTEMD` 不为 1 且 `systemctl` 可用时执行 `systemctl daemon-reload`。
- 结尾打印三行提示：`systemctl enable --now rongos-toolsvc`；把知识库文档放进 `$VAR/shared/kb`；在 factoryd 侧执行 `factoryctl tool reload`。
- 文件权限 0755（`chmod +x`）。

- [ ] **Step 4: 写 `factory/toolbus/tests/deploy_manifests.rs`**

一个测试 `shipped_manifests_are_http_only_and_cover_exactly_the_reviewed_slots`：目录 `concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/tools.d")`，读所有 `*.toml`（按文件名排序），逐个 `ToolPlugin::from_toml_str`（失败即 panic，附文件名）。对每个插件断言：

- `transport` 是 `ToolTransport::McpHttp`，`url` 以 `http://127.0.0.1:` 开头，`auth_token_file == Some("/etc/rongos/toolsvc.token")`；
- `policy.read_only` 为真、`requires_approval` 为假、`default_wall_ms > 0`；
- 每个方法 `kind == MethodKind::Read`、`path_args` 为空、`args_schema["additionalProperties"] == false`；
- 槽位不重复。

最后断言槽位集合恰好是 `{"kb.docs"}`。文件头注释写明：本测试只做静态校验，不连接任何服务。

- [ ] **Step 5: 验证**

```bash
bash -n deploy/install-toolsvc.sh
docker run --rm --platform linux/amd64 -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w rongos/build sh -c '
  export RUSTFLAGS="-D warnings" &&
  cargo test -p factory-toolbus --target x86_64-unknown-linux-musl --offline --test deploy_manifests &&
  mkdir -p /tmp/tsvc/bin /tmp/tsvc/out &&
  cp target/x86_64-unknown-linux-musl/debug/rongos-toolsvc /tmp/tsvc/bin/ 2>/dev/null || cargo build -p rongos-toolsvc --target x86_64-unknown-linux-musl --offline && cp target/x86_64-unknown-linux-musl/debug/rongos-toolsvc /tmp/tsvc/bin/;
  PREFIX=/tmp/tsvc/out/bin ETC=/tmp/tsvc/out/etc VAR=/tmp/tsvc/out/var SYSTEMD_DIR=/tmp/tsvc/out/systemd SKIP_SYSTEMD=1 /w/deploy/install-toolsvc.sh /tmp/tsvc/bin &&
  ls -l /tmp/tsvc/out/etc/tools.d /tmp/tsvc/out/etc/toolsvc.token /tmp/tsvc/out/bin &&
  stat -c "%a %U:%G" /tmp/tsvc/out/etc/toolsvc.token'
```

预期：清单测试通过；演练目录里令牌文件权限是 `600 root:root`，清单只有 `stage1-kb-docs.toml`。

- [ ] **Step 6: 提交**

```bash
git add deploy/tools.d/stage1-kb-docs.toml deploy/systemd/rongos-toolsvc.service deploy/install-toolsvc.sh factory/toolbus/tests/deploy_manifests.rs
git rm -q deploy/tools.d/stage2-arch-model.toml deploy/tools.d/stage3-sec-scan.toml deploy/tools.d/stage5-obs-telemetry.toml
git commit -m "deploy: ship the knowledge-base tool over HTTP and install the tool service"
```

---

## 验证与文档（控制者执行，不派实现者）

1. 最终树上跑常规门禁 `make test-cargo`（x86_64 容器），存档退出码与通过/失败/忽略计数。
2. aarch64：`docker run --rm --platform linux/arm64 … rongos/build-arm64 sh -c 'RUSTFLAGS="-D warnings" rustup target add aarch64-unknown-linux-musl && cargo build --workspace --target aarch64-unknown-linux-musl --offline'`。
3. 工具服务冒烟（容器内，真实 TCP，不经 factoryd）：起 `rongos-toolsvc`（临时语料 + 令牌文件），用 `cargo run -p factory-toolbus --example mcp_http_smoke` 依次 `probe` 与 `call kb_search`；把输出存档到 `docs/superpowers/audits/evidence/p3-toolsvc-smoke-2026-12-18.log`。
4. 文档：路线图 P3 的阶段状态与三条门禁、审计报告 10.3 的 P3 三行、10.8 第 6 项、新增一节记录本轮；把"现有测试与约束的冲突"完整登记。

## 完成定义

- `make test-cargo` 退出码 0；aarch64 工作区编译零警告。
- 随包清单只有 `stage1-kb-docs.toml`，是 `mcp_http`；`ToolHealthCheck` 对它做真 MCP 探活。
- 新增测试里没有任何 `mcp_stdio` 插件，没有任何 URL 可达的工具插件，没有任何监听端口。
- 在跑 Agent 跨热替换的测试通过。
- 工具服务冒烟存档。
- `Cargo.lock` 没有新增包。

## 残余风险

1. factoryd + 真实工具服务的端到端（真实模型 → 阶段 Agent → Tool Proxy → 工具服务）没有跑，受测试约束阻塞，待用户裁定。
2. `UreqTransport` 只由 `mcp_http_smoke` 手工冒烟验证，没有自动化测试。
3. 热替换快照只在 factoryd 进程内有效；factoryd 重启后恢复的授权按当前注册表解析。
4. 快照语义下，热替换不能把在跑 Agent 立刻从旧插件切走；要立刻切断得撤销授权或终止 Agent。
5. 知识库索引在锁内重建，大语料下查询会等重建完成。
6. `rongos-toolsvc` 是手写 HTTP/1.1 服务器：只支持 `Content-Length` 请求体，不支持 `Transfer-Encoding` 与 `Expect: 100-continue`，每个响应后关闭连接。
7. 架构设计态、开发构建态、运行维护态暂时没有随包工具（玩具清单已删）。
8. 索引复用靠 `(路径, 大小, mtime)` 判断；同一 mtime 时刻内等尺寸的修改可能不被察觉。
9. systemd 单元与安装脚本只做了语法检查和容器内路径演练，没有在真实 systemd 上启动过。

## 评审后修订（执行中发现的计划缺陷）

下面是执行过程中发现并已改正的计划缺陷。每一条都在 SDD 台账里有对应的裁定行；这里只记"计划哪里写错了、改成什么"，不改上面的任务正文。

1. **Task 1 的 DELETE 缺鉴权**（起飞前扫描发现）。计划里终止会话的 `DELETE` 不带 `Authorization`，而 Task 2 的服务端对 `/mcp` 的每个方法都鉴权，对接测试又断言会话已被关闭。改为：DELETE 携带 `Mcp-Session-Id`、`MCP-Protocol-Version` 与 `Authorization`，不带 `Content-Type` 与 `Accept`。
2. **Task 2 的 `serve` 用了 `Arc::try_unwrap`**（起飞前扫描发现）。`serve` 自己持有 `Arc<App>`，`try_unwrap` 永远失败。改为每个连接 `Arc::clone`；同时明确 `Request::header` 大小写不敏感。
3. **Task 5 的令牌生成命令在 `set -euo pipefail` 下必然失败**（派发前发现）。`head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'` 里 `head` 读满 32 字节先退出，`od` 继续读 `/dev/urandom` 直到收到 SIGPIPE（退出码 141），`pipefail` 让脚本中止。改为 `od -An -tx1 -N 32 /dev/urandom | tr -d ' \n'`。
4. **Task 5 的令牌文件措辞自相矛盾**（派发前发现）。定为：令牌文件不存在时 `install -m 600 /dev/null` 建空文件，写入十六进制，再无条件 `chown root:root` 与 `chmod 0600`；已存在则不动内容。任务级评审随后指出这个顺序在"建空文件"与"写入"之间中断会留下 0 字节令牌，而两端加载器都拒绝空文件、重跑又不会自愈；终审修复波改为：不存在或为空时生成，先写同目录临时文件（`umask 077` 下创建）、用 `grep -Eq '^[0-9a-f]{64}$'` 校验通过后再 `mv` 就位，退出时清理临时文件。
5. **Task 4 的日志断言用了错误的 step 编号**（实现时发现）。计划假设工具调用记为 `step=0` 与 `step=1`；worker 在每轮 LLM 调用前自增 `state.step`（`agents/worker/src/main.rs:566`），两次调用实际记为 1 与 2。断言改为"恰好两条 `tool=mcp_call]` 行，且含 `step=1` 与 `step=2`"。
6. **计划写"不改任何现有测试"，但有两条现有断言与真实探活冲突**（Task 1 实现时发现）。`factory/daemon/tests/h2_tool_call_outside_lock.rs` 里有两条断言期望不可达 URL 的 `mcp_http` 插件探活为健康，真实探活后必然失败。只翻转这两条断言为"不健康"，各加一行带日期的注释，其余一字未动。
7. **两处文件清单遗漏**。Task 2 的提交清单漏了 `Cargo.lock`；Task 3 的 Files 漏了 `toolsvc/Cargo.toml`（要用 `abi` 的 SHA-256，必须加这个工作区内路径依赖）与 `Cargo.lock`。两处都补了提交，`Cargo.lock` 没有新增第三方包。

