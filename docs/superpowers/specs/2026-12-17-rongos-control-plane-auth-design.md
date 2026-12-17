# rongos 控制面认证设计（C2）

> 日期：2026-12-17  
> 分支：`fix/c2-control-plane-auth`（基线 `master` `c799b0b`）  
> 关联：[应用层生产就绪审计](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md) C2 · [C1 能力模型设计](2026-12-17-rongos-tool-proxy-capability-model-design.md)  
> 状态：设计已确认，待实现

---

## 1. 问题

控制面的两个入口都信任调用方自称的身份：

- UDS：`factory/daemon/src/main.rs` 读取请求里的 `actor` 与 `actor_role`。`SO_PEERCRED` 取到了对端 uid，但没有用于授权；套接字权限由 umask 决定。
- HTTP：`factory/daemon/src/http.rs` 从 `X-Rongos-Actor` / `X-Rongos-Role` 头取身份，没有凭证校验。
- `factoryctl` 的角色来自环境变量，worker 在请求里写死 `developer`。

后果：沙箱内 Agent 连上 UDS 后自称 Admin，即可注册命令为 `/bin/sh` 的插件并在宿主执行任意命令。2026-12-17 审计已在本机复现整条链路。

## 2. 目标与非目标

**目标**

- 控制面不再读取请求里的身份。UDS 的身份来自内核给出的对端 uid，HTTP 的身份来自 Bearer 令牌。
- 沙箱内 Agent（uid 未登记、没有令牌）只能以自身 aid 走 Tool Proxy，不能执行任何其他控制面操作。
- 未登记的 uid、无效或缺失的令牌一律拒绝（fail closed），并落审计。

**非目标**

- C3（门禁强制）、C4（组装脚本注入）、H1–H3 的其余项。
- HTTP 的 TLS：明文 HTTP 只允许 loopback，非 loopback 需前置 TLS 代理。
- 映射表与令牌表的热重载：改动后重启 factoryd 生效。
- 多节点部署。

## 3. 身份模型

| 入口 | 身份来源 | 角色判定 |
|---|---|---|
| UDS | 内核给的对端 uid（Linux `SO_PEERCRED`，macOS/BSD `getpeereid`） | uid 0 为 `root`/Admin；其余查 uid→角色映射表；未登记的 uid 没有控制面角色 |
| HTTP | `Authorization: Bearer <令牌>` | 令牌表：令牌 SHA-256 →（actor，角色）；缺失或无效返回 401 |

请求体不再携带身份：`AuthenticatedRequest` 删除，服务端直接读 `FactoryRequest`。`WorkflowApproveGate` 的 `approver` 字段删除，审批人由服务端用认证身份填写。

## 4. 组件

### 4.1 `cred.rs`：对端身份

```rust
pub struct UdsCaller { pub uid: u32, pub gid: u32, pub pid: Option<u32> }
pub fn peer_caller(stream: &UnixStream) -> Option<UdsCaller>
```

Linux 上 `pid` 为 `Some`，取不到对端 pid 时返回 `None`。macOS/BSD 用 `getpeereid`，只有 uid/gid，`pid` 为 `None`。`verify_pid_owns_aid` 不变。旧的 `PeerCred` / `peer_cred` 删除。

### 4.2 `auth.rs`（新增）：映射表与令牌表

```rust
pub struct ActorDirectory { /* uid → (actor, role) */ }
impl ActorDirectory {
    pub fn empty() -> Self
    pub fn from_entries(Vec<(u32, String, ActorRole)>) -> Result<Self, String>
    pub fn load(path: &Path) -> Result<Self, String>   // 文件不存在视为空表
    pub fn resolve(&self, uid: u32) -> Option<(String, ActorRole)>
    pub fn is_empty(&self) -> bool
}

pub struct TokenStore { /* 令牌 SHA-256（hex）→ (actor, role) */ }
impl TokenStore {
    pub fn empty() -> Self
    pub fn from_entries(Vec<(String, String, ActorRole)>) -> Result<Self, String>
    pub fn load(path: &Path) -> Result<Self, String>   // 文件不存在视为空表
    pub fn is_empty(&self) -> bool
    pub fn verify(&self, token: &str) -> Option<(String, ActorRole)>  // 常量时间比较
    pub fn insert(&mut self, token: &str, actor: String, role: ActorRole) -> Result<(), String>
    pub fn save(&self, path: &Path) -> Result<(), String>             // 原子写，0600
}

pub fn generate_token() -> Result<String, String>   // /dev/urandom 32 字节 → 64 位小写十六进制
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool
```

校验规则：

- 映射表：uid 不为 0（uid 0 恒为 root/Admin，不允许登记）、uid 不重复、name 非空且不超过 64 字符、role 必须是五种之一。
- 映射表文件不得被组或其他用户写入（`mode & 0o022 == 0`）。
- 令牌表：哈希是 64 位十六进制、不重复；actor 非空且不超过 64 字符。
- 令牌表文件权限必须是 0600（`mode & 0o077 == 0`）。
- `verify` 遍历全部条目做常量时间比较，不因命中位置提前返回。

### 4.3 `FactoryService` 入口

```rust
pub fn handle_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> FactoryResponse
pub fn handle_http(&mut self, authorization: Option<&str>, request: FactoryRequest) -> Result<FactoryResponse, String>
pub fn authenticate_http(&mut self, authorization: Option<&str>) -> Result<(String, ActorRole), String>
pub fn with_auth(self, actors_path: &Path, tokens_path: Option<&Path>) -> Result<Self, String>
```

`handle_uds` 的判定顺序：

1. `ToolProxy` 请求：必须有对端 pid，且 pid 与 `/proc/fs/agents/<aid>` 吻合；取不到 pid 或不吻合返回 EPERM。不要求 uid 已登记。
2. 其他请求：`actors.resolve(uid)` 得不到角色时返回 EPERM；得到角色后走 RBAC 裁决，再进入 `dispatch_inner`。

`handle_http` 先 `authenticate_http`（`Bearer` 前缀大小写不敏感；令牌缺失或无效返回 `Err`，调用方映射为 401），成功后与 UDS 走同一条 RBAC 管线。

`FactoryService::handle`（以 Admin 身份直通的兼容入口）删除。测试用 `UdsCaller::root(None)` 这类显式身份。

新增字段：`actors: ActorDirectory`、`tokens: TokenStore`、`tokens_path: Option<PathBuf>`。构造函数里三者默认为空，`with_auth` 负责加载。

新增请求 `TokenAdd { actor, role }` 与响应 `Token { token }`，所需动作 `Action::TokenManage`（仅 Admin）。处理时先在副本上插入并写盘，成功后再替换内存中的表；写盘失败不影响内存状态。`tokens_path` 未配置时返回 EINVAL。

`GovernanceAudit.actor_role` 改为 `Option<ActorRole>`：`None` 表示未认证的调用方（未登记的 uid、认证失败的 HTTP 请求）。

### 4.4 UDS 入口 `main.rs`

- `FactoryService::new(...).with_auth(actors_path, Some(tokens_path))` 失败时打印原因并退出。
- 路径：`RONGOS_FACTORY_ACTORS` 默认 `/etc/rongos/factory/actors.toml`；`RONGOS_FACTORY_TOKENS` 默认 `/etc/rongos/factory/tokens.toml`。
- 套接字：绑定前临时把 umask 设为 `0o077`，绑定后恢复；随后设为 0660 并把属组改为 `RONGOS_FACTORY_SOCK_GROUP`（默认 `rongos-agent`）。属组不存在或 `chown` 失败时改为 0600 并打印警告：此时 Agent 连不上 Tool Proxy，但控制面不会对其他用户敞开。
- 每条连接：`peer_caller` 取身份（取不到直接回 EPERM）→ 读 `FactoryRequest` → `handle_uds`。

### 4.5 HTTP 入口 `http.rs`

- `spawn_portal_server` 改为同步校验并返回 `Result<(), String>`：非 loopback 地址且未设 `RONGOS_FACTORY_HTTP_PUBLIC=1` 时拒绝启动；令牌表为空时拒绝启动；绑定失败返回错误。`main.rs` 收到 `Err` 时退出。
- 免令牌：`GET /`、`GET /index.html`、`GET /healthz`。其余路径（含 `/metrics` 与全部 `/api/v1/*`）需要令牌；未知路径返回 404。
- 不再读取 `X-Rongos-Actor` / `X-Rongos-Role`。
- 兼容用的 `spawn_http_server` 删除。它提供免令牌的 `/metrics` 与 `/api/v1/efficiency`，factoryd 本身不调用它，只有 `p3_toolchain_hotswap` 测试用它充当被探测的 HTTP 端点；该测试改为在测试内起一个只回 `/healthz` 的最小服务。

### 4.6 门户页面

- 去掉 actor 输入框与角色选择框，改为令牌输入框（`type="password"`）。令牌只保存在页面内存里，不写 `localStorage`。
- `api()` 在有令牌时加 `Authorization: Bearer`；收到 401 时在页面提示。
- 渲染 API 数据统一经过 `esc()` 做 HTML 转义；行内事件不再拼接 ID，改用 `data-id`。
- 审批请求不再发送 `approver`。

### 4.7 `factoryctl` 与 worker

- `factoryctl`：直接发送 `FactoryRequest`，去掉 `RONGOS_ACTOR` / `RONGOS_ACTOR_ROLE`。`workflow approve` 不再需要审批人参数。新增 `factoryctl token add <actor> <role>`，打印一次令牌。
- worker：请求体改为 `{"ToolProxy": {...}}`，去掉 `actor` 与 `actor_role`。

## 5. 数据格式

`/etc/rongos/factory/actors.toml`：

```toml
[[actor]]
uid = 1001
name = "alice"
role = "architect"
```

`/etc/rongos/factory/tokens.toml`：

```toml
[[token]]
sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
actor = "alice"
role = "architect"
```

角色取值与 `ActorRole` 的 serde 名称一致：`admin`、`architect`、`developer`、`ops_engineer`、`end_user`。

## 6. 错误与审计

| 情形 | 结果 | 审计 |
|---|---|---|
| UDS 未登记的 uid 发控制面请求 | EPERM | actor `uid:<n>`，role `null`，allowed false |
| UDS Tool Proxy 取不到 pid 或 pid≠aid | EPERM | actor `pid:<n>` 或 `uid:<n>`，role `null` |
| HTTP 缺令牌或令牌无效 | 401 | actor `http-anon`，role `null`，allowed false |
| RBAC 拒绝 | EPERM / 403 | 认证后的 actor 与 role |
| 映射表或令牌表校验失败 | factoryd 启动失败 | — |

审计里不写令牌原文。

## 7. 测试

**单元测试**

- `auth.rs`：映射表与令牌表的加载、校验、权限检查、常量时间比较、`save` 后再 `load` 一致、`generate_token` 产出 64 位十六进制且两次不同。
- `cred.rs`：`peer_caller` 在 socketpair 上取到本进程 uid；Linux 上 pid 为 `Some`，其他平台为 `None`。
- `lib.rs`：未登记 uid 被拒；已登记 uid 按角色裁决；Tool Proxy 需要 pid；审批人取认证身份；`TokenAdd` 仅 Admin 可用、落盘后可用；HTTP 缺令牌/错令牌被拒、对的令牌按角色裁决；`with_auth` 加载两张表。

**集成测试**

- 现有 `c1`、`p2_*`–`p5_*` 改为新入口与新身份模型。
- 新增 `factory/daemon/tests/c2_control_plane_auth.rs`：
  - 经真实 UDS，未登记 uid（模拟沙箱内 Agent）走完整条攻击链（`ToolRegister` `/bin/sh` → `SpaceCreate` → `DispatchTask` → `Invoke`）全部 EPERM，宿主不产生标记文件；同一 uid 仍能用自己的 aid 调用已授权的工具。
  - root 可以注册插件；映射表里的 uid 按角色裁决。
  - 经真实 HTTP：无令牌与错令牌 401；`end_user` 令牌建空间 403；`admin` 令牌 200；`/healthz` 免令牌。

## 8. 验收

- macOS 本机：`factory-core`、`factory-toolbus`、`factoryd`、`agent-worker` 测试全绿。
- Linux 容器：`make test-cargo` 全绿。
- 审计报告 C2 小节补“修复状态”，只写实际跑过的结果。

## 9. 残余风险

- 角色粒度等于系统用户：一个人要多个角色，需要多个系统用户或 sudo。factoryd 自身的 uid 不自动是 Admin。
- 映射表里误登记了 Agent 的 uid，等于把控制面交给 Agent；factoryd 无法自行识别 Agent 的 uid，需要部署时保证。
- HTTP 无 TLS：令牌在非 loopback 上明文传输，需前置 TLS 代理。
- 两张表在启动时加载，改动后需重启。
- 连接读取仍无超时、每连接一线程（H3）。
- C3、C4 未动。
