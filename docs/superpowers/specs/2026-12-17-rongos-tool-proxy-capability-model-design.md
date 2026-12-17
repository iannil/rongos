# rongos Tool Proxy 能力模型设计（C1 修复）

> 日期：2026-12-17  
> 状态：设计已确认，待实现  
> 关联文档：[应用层生产就绪审计报告](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md) · [生产级路线图](../plans/2026-12-17-rongos-app-production-roadmap.md) · [应用层架构设计](2026-12-17-rongos-application-layer-design.md) · [后续：工具进沙箱](2026-12-17-rongos-tool-sandbox-execution-design.md)

---

## 1. 背景与目标

审计报告的 C1 指出：沙箱内 Agent 的 `mcp_call` 可以经 factoryd 在宿主上执行任意命令（`rongos-mcp-tools` 的 `run_tests` 把参数交给 `/bin/sh -c`），以 factoryd 的身份运行，绕过底座沙箱。

本设计的目标：

1. 宿主侧不再有任何执行命令的工具。
2. 每个插件显式声明它允许的方法、参数形状和可触碰的根目录，代理在调用前强制校验。
3. 工具调用有超时。
4. 五态工具链中不涉及命令执行的能力继续可用。

## 2. 范围与非目标

**本轮实现**

- `factory/toolbus`：插件契约、注册校验、代理校验、路径与 URL 约束、超时、审计字段。
- `factory/toolbus/src/bin/`：两个 MCP Server 去掉子进程调用。
- `factory/daemon`：派发时校验 workspace，工具授权记录 Agent 的 workspace。
- `agents/worker`：`ListTools` 携带方法 schema。
- `deploy/tools.d/` 与 `factory/toolbus/src/lines.rs`：按新契约改写。
- 测试与文档同步。

**本轮不做**

- 工具进 agentd 沙箱（见后续规格）。
- 控制面认证（C2）、门禁强制（C3）、全局服务锁（H2）。

## 3. 插件契约

### 3.1 `tool-plugin.toml`

```toml
id = "rongos-kb-docs"
name = "总厂知识库全文检索（项目管理态）"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "/usr/local/bin/rongos-mcp-tools"
root = "/var/lib/rongos/shared/kb"
args = []
env = {}

[policy]
read_only = true
requires_approval = false
default_wall_ms = 15000

[[methods]]
name = "kb_search"
kind = "read"
path_args = []
url_args = []
url_allowlist = []

[methods.args_schema]
type = "object"
required = ["query"]
additionalProperties = false

[methods.args_schema.properties.query]
type = "string"
```

`ToolMethod` 字段：

| 字段 | 必填 | 含义 |
|---|---|---|
| `name` | 是 | MCP `tools/call` 的方法名 |
| `kind` | 否 | `read`（默认）或 `write` |
| `path_args` | 否 | 需要按 `root` 约束的路径参数名 |
| `url_args` | 否 | 需要按白名单约束的 URL 参数名 |
| `url_allowlist` | `url_args` 非空时必填 | 允许的 URL 前缀 |
| `args_schema` | 是 | 参数的 JSON Schema（受支持子集） |

`ToolTransport::McpStdio` 新增必填字段 `root`，取值有两种：

| 取值 | 含义 |
|---|---|
| `workspace` | 每次调用解析为发起调用的 Agent 的 workspace |
| 绝对路径 | 固定根目录，对所有 Agent 相同，只用于共享资产 |

代理启动工具时追加 `--root <本次解析出的根目录>`，清单的 `args` 里不再写根目录。

`kind` 只在注册时与 `read_only` 交叉校验，运行时不再改变校验逻辑。

### 3.2 注册校验

`ToolPlugin::validate()` 在注册、`ToolRegister`、`ToolReload`、`load_dir` 四处统一执行，全部 fail-closed：

- `methods` 不能为空。
- `policy.read_only = true` 时，任何 `kind = "write"` 的方法都拒绝。
- `args_schema` 根节点必须是 `type = "object"`。只接受关键字 `type`、`properties`、`required`、`additionalProperties`、`items`、`enum`。`additionalProperties` 只接受 `false`。出现其他关键字直接拒绝注册。
- `path_args` 只能出现在 `mcp_stdio` 上。
- `url_args` 非空时 `url_allowlist` 不能为空。
- `mcp_stdio` 的 `root` 必须是字面量 `workspace` 或绝对路径。
- 删除 `policy.default_tokens`（从未被使用）。

没有 `methods` 或 `root` 的旧清单报错，整份清单不生效。应用层尚未发布，不做兼容层。

## 4. 代理校验与执行

### 4.1 校验顺序

`ToolProxyEngine::handle` 对 `Invoke` 依次执行，任一步失败即返回并写审计：

1. 槽位已授权给该 aid（现有）。
2. 槽位有已注册插件（现有）。
3. 插件 `requires_approval` 拦截（现有）。
4. 方法在该插件的 `methods` 里。
5. 参数通过 `args_schema`。
6. `path_args` 逐个约束到本次调用解析出的 root 内，通过后把参数替换为规范路径。
7. `url_args` 逐个按前缀匹配 `url_allowlist`。
8. 带超时执行，参数使用替换后的副本。

### 4.2 路径约束

**root 的解析**

- `grant(aid, slots, workspace)` 记录每个 Agent 的 workspace，`grants` 的值从槽位集合改为 `{ slots, workspace }`。
- `root = "workspace"` 的插件取该 Agent 记录的 workspace。
- 固定路径的插件取清单里的路径。
- 解析出的根目录不存在时拒绝调用，`deny_reason = "root_unavailable"`。

**派发时的 workspace 校验**

`dispatch_task` 在拉起 Agent 之前校验调用方给的 workspace：

- 必须是已存在的目录。
- canonicalize 后必须位于 workspaces root 内。workspaces root 由 `FactoryService::new` 传入，`main.rs` 从环境变量 `RONGOS_WORKSPACES_ROOT` 读取，默认 `/var/lib/rongos/workspaces`。
- 不满足时返回 `EINVAL`，不拉起 Agent。

worker 的 `--workspace` 参数与工具授权记录使用同一个规范化后的路径。

**`confine_path(root, value) -> Result<PathBuf, String>`**

- `root` 必须存在并 canonicalize。
- `value` 为相对路径时按 `root.join(value)` 解析，为绝对路径时保持不变。
- 找到路径上最深的存在祖先并 canonicalize，必须以 `root` 的规范路径为前缀。
- 剩余的不存在部分不得含 `..` 或绝对组件。
- 返回约束后的绝对路径。

空字符串视为 root 本身。`path_args` 的值不是字符串时按参数不合 schema 处理。

这一规则覆盖 root 内相对路径、root 内绝对路径、root 外绝对路径、`..`、符号链接逃逸、尚不存在的写入路径六种情形。

### 4.3 URL 白名单

`url_args` 的值必须是字符串，且以 `url_allowlist` 中某个前缀开头。不是字符串时按参数不合 schema 处理。

### 4.4 超时与进程

- 限时取 `policy.default_wall_ms`，0 表示 30000 毫秒。握手与 `tools/call` 共用这一个限时。
- stdio：主线程执行握手与 `tools/call`；看门狗线程等待完成信号，超时则 `kill` 子进程并 `wait` 回收。stdin 关闭后子进程不退出时同样由看门狗兜底。
- 子进程环境先清空，只保留插件声明的 `env`，避免继承 factoryd 的环境变量。
- HTTP：沿用 `timeout_global`。

### 4.5 错误码

| 情形 | 错误码 |
|---|---|
| 槽位未授权、方法未声明、路径越界、URL 不在白名单、`requires_approval`、根目录不可用 | `EPERM` |
| 槽位无插件 | `ESRCH` |
| 参数不合 schema、JSON-RPC 错误、超时、工具内部错误 | `EINVAL` |

### 4.6 审计

`ToolAuditEntry` 新增 `method`、`args_sha256`、`deny_reason`。`args_sha256` 是请求里原始参数对象序列化后的 SHA-256，不记录原文。拒绝与超时都落盘。`ListTools` 不再落盘审计，重复写入上一条 `Invoke` 记录的问题随之消失。

`deny_reason` 取固定值，成功时为空：

| 步骤 | `deny_reason` |
|---|---|
| 槽位未授权 | `ungranted` |
| 槽位无插件 | `no_plugin` |
| `requires_approval` | `requires_approval` |
| 方法未声明 | `undeclared_method` |
| 参数不合 schema | `schema` |
| 路径越界 | `path_escape` |
| 根目录不存在 | `root_unavailable` |
| URL 不在白名单 | `url_not_allowed` |
| 超时 | `timeout` |
| JSON-RPC 错误或工具内部错误 | `tool_error` |

## 5. 工具二进制

**`rongos-mcp-tools`**

- 删除 `run_tests`，不再依赖 `std::process::Command`。
- `emb_package_firmware` 的摘要改用 crate 内的纯 Rust SHA-256（`factory_toolbus::sha256`），用 NIST 标准向量做单测。
- 保留 `kb_search`、`arch_validate`、`secret_scan`、`health_probe`、`emb_package_firmware`。
- 路径参数直接使用代理传入的规范路径，再调用共享的 `confine_path` 复核一次。
- `tools/list` 返回实际实现的方法及 `inputSchema`。

**`mcp-fs-git`**

- 删除 `git_status`。
- `--repo` 改为 `--root`。
- `repo_search` 只读根目录下的文件。

## 6. worker

- `ListTools` 的响应沿用 `ToolProxyResponse::Tools(Vec<ToolPlugin>)`，插件里已含 `methods`。
- `mcp_call` 仍是单个工具，描述里按槽位列出方法名与 `args_schema`。
- worker 侧不做安全校验。

## 7. 配置与 LinePack

- `deploy/tools.d/` 改写为四份：`stage1-kb-docs.toml`（`kb_search`，固定 root `/var/lib/rongos/shared/kb`）、`stage2-arch-model.toml`（`arch_validate`，`path_args = ["path"]`，`root = "workspace"`）、`stage3-sec-scan.toml`（`secret_scan`，`root = "workspace"`）、`stage5-obs-telemetry.toml`（`health_probe`，`url_args = ["url"]`，白名单为 `http://127.0.0.1:9108/`、`http://127.0.0.1:9109/`、`http://127.0.0.1:9110/healthz`，`root = "workspace"`）。
- 删除 `stage4-qa-test.toml`。`qa.test` 槽位留空，测试由 ai-test / ai-code 在沙箱内用 `run_cmd` 完成。
- LinePack 缩为四个槽位，全部 `root = "workspace"`：`emb.codegen`（`arch_validate`）、`emb.sim`（`emb_package_firmware`）、`comp.ai_dev`（`repo_search`）、`comp.observe`（`health_probe`）。`emb.cross_compile`、`emb.ut`、`comp.ai_assemble`、`comp.deploy` 本轮移除。

## 8. 健康检查

stdio 探活在 `initialize` 之后增加一次 `tools/list`，核对服务端方法名是否覆盖插件声明的全部方法。缺方法判为不健康，`detail` 列出缺失项。探活同样受 `default_wall_ms` 限时。

## 9. 测试

先写失败测试，再改实现。

**toolbus 单测（macOS 本机可跑）**

- 方法未声明被拒。
- schema：缺 `required`、多余字段、类型不符被拒，合法通过。
- 注册校验：含不支持关键字的 schema、`read_only` 插件声明 `write` 方法、空 `methods`、非 object 根节点、既非 `workspace` 也非绝对路径的 `root`。
- 路径六种情形。
- root 解析：`workspace` 取自授权记录，固定路径取自清单，根目录不存在时拒绝。
- URL 白名单命中与不命中。
- 超时：以 `/bin/sleep 30` 作为假服务器，超时后被杀并返回错误。
- SHA-256 标准向量。
- `ListTools` 不写审计。

**factoryd 单测**

- 派发校验：workspace 在 workspaces root 外、不存在、经符号链接指向 root 外，三种都被 `EINVAL` 拒绝。
- 授权记录 workspace 后，同一插件对两个 aid 使用各自的根目录。

**C1 回归集成测试**

放在 `factory/daemon/tests/`，经真实 factoryd UDS 发起，macOS 与 Linux 都能跑。`agentd` 在 macOS 上无法编译，所以不走 agentd 的测试二进制。

从 worker 视角依次发起 `run_tests`、越界路径、未声明方法，全部被拒并落审计。越界路径包括 root 外的绝对路径和另一个 Agent 的 workspace。合法的 `kb_search`、`arch_validate`、`secret_scan`、`emb_package_firmware` 仍成功。

macOS 上 `cred::peer_cred` 返回 `None`，PID→AID 防伪不参与，这个测试只覆盖能力模型本身。

**现有测试更新**

- `agentd/tests/p3_toolchain_hotswap.rs`：去掉 `run_tests`，改为四个槽位。
- `agentd/tests/p5_branch_factories_real.rs`：按缩后的 LinePack 调整，固件打包改用 root 内相对路径。

**Linux 回归**

实现完成后跑一次 `make test-cargo`。

## 10. 已知残余

- 工具仍以 factoryd 的身份在宿主运行。factoryd 必须以非 root 用户运行；目前没有 systemd 单元，部署身份待定。
- 固定 root 的插件对所有 Agent 可见。目前只有共享知识库，这是设计意图。管理员以后注册固定 root 的插件时要清楚这一点。
- workspace 校验只保证路径落在 workspaces root 内。C2 未修之前，自称 Admin 的调用方仍能在 workspaces root 内任选 workspace。
- H4 的其余部分未处理：`valid_id` 允许 `..`，`app_id` 未校验。
- 工具调用仍在全局服务锁内执行（H2），一个挂死的工具最多占用 `default_wall_ms`。
- C2、C3 未处理。

## 11. 文档同步

- 审计报告 C1 补修复状态与证据，H4 的 workspace 一项同步。
- 路线图 P3 的判定行同步更新。
