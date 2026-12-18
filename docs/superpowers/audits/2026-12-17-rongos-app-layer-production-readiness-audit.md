# rongos 应用层生产就绪审计报告

> 日期：2026-12-17（首轮）；同日复核（见第 10 节）  
> 审计对象：应用层（`factory/*`、底座 A1 增量、`agentd/tests/a1_labels_mounts.rs` 与 `p2_*`–`p5_*`、`deploy/tools.d/`）  
> 代码基线：首轮为 `master` HEAD `63ff042`（应用层改动全部未提交）；复核为本地 `master` `54704d2`（C1–C4 已合入，未推送 origin）  
> 结论：**NO-GO，应用层不具备生产发布条件**（首轮因 C1–C3 三个阻断级缺陷；复核时阻断项已关闭，但路线图门禁与高危项未过，见第 10 节）  
> 关联文档：[生产级路线图（P1–P6）](../plans/2026-12-17-rongos-app-production-roadmap.md) · [应用层架构设计](../specs/2026-12-17-rongos-application-layer-design.md)

---

## 1. 结论

**复核结论（基线 `54704d2`，详见第 10 节）**：仍是 NO-GO。C1–C4 四个阻断级缺陷已关闭；路线图 14 个门禁里 6 个字面达成、4 个部分达成、4 个未达成，P6 未开始；高危项 H5 已于 2026-12-18 修复并合入本地 `master`（`cd0abf3`，未推送），见 10.13；复核新发现 N1–N3 已于 2026-12-18 修复并合入本地 `master`（`a058aa8`，未推送），见 10.12；H1 已于 2026-12-18 关闭并合入本地 `master`（`d9b267c`，未推送），见 10.9；H2 已于 2026-12-18 修复并合入本地 `master`（`cb853ba`，未推送），见 10.10；H3 已于 2026-12-18 修复并合入本地 `master`（`c7a27c1`，未推送），见 10.11。

**首轮结论（基线 `63ff042`）**：应用层未达到生产就绪。`factory/*` 是一套能跑通端到端演示的原型：五态流水线、DEEP 审批门禁，Tool Proxy、Web 门户都有真实进程参与的集成测试，本机 19 个单元测试全部通过。但它存在三个阻断级安全缺陷，持久化与并发方面有多处高危问题，运维交付（P6）完全未开始。路线图 P1–P5 的勾选与代码实际能力不符，已按本报告修订。

底座 v0.3.0 是已发布并经 M1–M13 验收的部分，不在本轮重审范围。

## 2. 范围与方法

### 2.1 审计范围

- 应用层全部源码：`factory/core`（8 个模块）、`factory/toolbus`（注册表、Tool Proxy、2 个 MCP Server）、`factory/daemon`（服务、HTTP、凭据、CLI）、`factory/web`。合计约 5,600 行。
- 底座 A1 增量 diff：`abi`、`agentd`（`sandbox.rs`、`spawn.rs`、`table.rs`、`runtime.rs`、`server.rs`、`procexport.rs`、`checkpoint.rs`）、`gateway/src/ledger.rs`、`agents/worker/src/main.rs`。
- 6 个集成测试（约 1,270 行）与测试夹具 `agentd/tests/common/mod.rs`。
- `Makefile`、`.github/workflows/ci.yml`、`deploy/`（安装脚本、systemd 单元、`tools.d/`）。

### 2.2 实际执行的验证

| 验证 | 环境 | 结果 |
|---|---|---|
| `cargo test -p factory-core -p factory-toolbus -p factoryd --offline` | macOS 本机 | 19 个测试全部通过 |
| 本机运行 `rongos-mcp-tools`，经 `tools/call` 调用 `run_tests`，命令为 `id -un; cat /etc/hosts \| head -1` | macOS 本机 | 返回宿主用户 `rong.zhu` 与 `/etc/hosts` 首行 |
| 源码静态阅读 | — | 见第 4–6 节 |

### 2.3 未执行的验证

- Linux 集成测试 `a1_labels_mounts`、`p2_*`–`p5_*` 未重跑。仓库内没有这些测试的日志存档，路线图记录的 2026-12-17 实测结果无法核对。
- 未运行真实上游 LLM。
- 未重审底座 M1–M13。

## 3. 路线图门禁逐项对照

| 阶段 | 路线图原状态 | 实际证据 | 判定 |
|---|---|---|---|
| P1 | 3 项全勾 | `ro_mounts` 真 EROFS 测试存在，特权运行无日志存档；RBAC 测试只验证“自称的角色被拒”；恢复测试是单测里 `drop` 服务，只校验一个空间 | 未达成 |
| P2 | 3 项全勾 | 真实 agentd / gateway / factoryd / worker 跑通，但上游是测试内的脚本 SSE 服务；测试未设 `RONGOS_SANDBOX=1`；resume 在同一 agentd 进程内完成；子进程池、超时熔断未实现 | 部分达成 |
| P3 | 3 项全勾 | 五态 5 个槽位指向同一个 342 行二进制；热替换测试中没有在跑 Agent | 未达成 |
| P4 | 2 项全勾 | 门户只有 10 个读接口和 2 个写接口；角色取自请求头；定价校准是全局均值对半混合 | 未达成 |
| P5 | 3 项全勾 | 勾选项按字面通过，但阶段目标（可启动固件、真实部署引擎）未达成；晋升门禁可绕过 | 未达成 |
| P6 | 未勾 | 无 systemd 单元、无安装升级脚本、无压测、无红队、CI 未覆盖 | 未开始 |

复核后的逐门禁判定见第 10.3 节。

## 4. 阻断级问题

### C1 · Tool Proxy 是沙箱逃逸通道

**现象**：沙箱内 Agent 的工具调用会变成宿主上的任意命令执行。

**调用链**：`agents/worker/src/main.rs:251`（`mcp_call` 工具，`slot` / `method` / `arguments` 全部由 LLM 给出）→ `factory/daemon/src/lib.rs:621` → `factory/toolbus/src/proxy.rs:290` → `factory/toolbus/src/bin/rongos-mcp-tools.rs:134`（`/bin/sh -c <command>`）。

**细节**：

- 命令以 factoryd 的身份在宿主执行，没有沙箱、cgroup、超时或 Token 预算。
- 槽位授权不限制方法。任何指向 `rongos-mcp-tools` 的槽位都能调用 `run_tests`。`deploy/tools.d/` 的 5 个槽位都指向这个二进制，所以 ai-req、ai-design、ai-code、ai-test、ai-observe 都能触发，包括 `allow_exec=false` 的角色。
- `ToolPolicy.read_only` 与 `default_tokens` 在代码中从未被强制。
- 同一二进制里 `health_probe`（`rongos-mcp-tools.rs:168`）是宿主侧 SSRF，`emb_package_firmware`（`:199`）接受任意绝对路径读取并可写出 `--root`，`arch_validate`（`:79`）未规范化路径。

**证据**：本机向 `rongos-mcp-tools` 发送 `tools/call`（`run_tests`），返回 `stdout: "rong.zhu\n##\nOUTSIDE_ROOT_READ_OK"`，即以宿主用户身份执行了命令并读到 `--root` 之外的文件。

**影响**：底座 M5 验收过的四层防线（路径防逃逸、降权、0600 密钥、零外网）被这条路径整体绕过，提示注入即可触发。

**修复状态（2026-12-17，分支 `fix/c1-tool-proxy-capability-model`，已合入本地 `master` `c799b0b`，未推送）**

已修：

- 宿主侧不再有执行命令的工具。`run_tests` 与 `git_status` 已删除，两个 MCP Server 里没有 `std::process::Command`。
- 插件注册时必须声明方法清单（名称、读写类型、路径参数、URL 参数与白名单、参数 schema），不合规的清单注册即被拒；`read_only` 插件不能声明写方法。
- 每次调用依次检查：槽位授权、插件存在、审批要求、方法已声明、参数合 schema、路径参数限制在 root 内（按最深的存在祖先规范化）、URL 参数在白名单前缀内、超时。任一步不过就拒绝并写审计。
- root 只有两种：workspace 或绝对路径。workspace 必须是 `RONGOS_WORKSPACES_ROOT`（默认 `/var/lib/rongos/workspaces`）之下的真实目录，不能是根本身。
- stdio 调用受 `default_wall_ms` 约束，超时后杀掉工具的整个进程组。健康检查会核对服务端是否真的暴露了声明的方法。
- 审计记录方法名、参数 SHA-256 与拒绝原因；路径与 URL 的拒绝说明只写参数名，不写原值。

验证（均为实际运行）：

| 验证 | 结果 |
|---|---|
| macOS 本机：`factory-toolbus` 15 单元 + `health_check` 2 + `tool_binaries` 5，`factoryd` 6 单元 + C1 回归 1，`agent-worker` 4 | 33 个全部通过 |
| Linux 容器 `make test-cargo`（x86_64-unknown-linux-musl） | 146 个通过，0 失败；含 C1 回归与 `p2_*`–`p5_*` 五个集成测试 |
| C1 回归（`factory/daemon/tests/c1_tool_proxy_capability.rs`，经真实 factoryd UDS） | `run_tests`、`git_status`、越界路径、另一 Agent 的 workspace、非法参数、未授权槽位与 aid 全部被拒；合法调用成功；审计不含参数原文 |

日志在 `evidence/c1-make-test-cargo-2026-12-17.log`（通过）。前两次失败运行的日志保留为 `...-run1-timeout-failed.log`（超时未杀孙进程）与 `...-run2-bin-dir-failed.log`（容器内工具二进制定位）。

仍未解决：

- 工具进程仍以 factoryd 的身份在宿主运行，没有进沙箱。把它作为受管 Agent 运行是后续设计。
- 代理侧规范化路径与工具打开文件之间存在 TOCTOU 窗口。工具侧会再查一次，但两次检查之间文件可以被替换。
- fixed root 的内容对所有 Agent 可见。
- H2 的全局锁未动：工具调用仍在服务锁内执行。
- C2、C3、C4 已修（见各自小节）。CI 仍不构建 `factory-toolbus`。

行为变化：workspace 传 `RONGOS_WORKSPACES_ROOT` 本身会被 factoryd 拒绝，必须用其下的子目录。

### C2 · 控制面没有认证，角色由调用方自称

**现象**：UDS 与 HTTP 两个入口都信任调用方声明的角色。

- UDS：`factory/daemon/src/main.rs:50` 直接读取请求里的 `actor_role`。`SO_PEERCRED` 只在 ToolProxy 请求上用于 PID→AID 校验（`lib.rs:407`）。套接字绑定后未设权限（`main.rs:27`）。沙箱内 Agent 可以连接该套接字，`p2_factory_real_mcp.rs` 里的 worker 正是这样连接的。
- HTTP：`factory/daemon/src/http.rs:65` 从 `X-Rongos-Role` 头取角色，没有凭证校验，没有 TLS。
- `factoryctl` 的角色来自环境变量 `RONGOS_ACTOR_ROLE`。

**影响**：沙箱内 Agent 自称 Admin 即可创建空间、注册工具，审批门禁、晋升资产，还能派发任意 workspace 的 Agent。P1 门禁“消除任何绕过 RBAC 的写操作”与 P4 门禁“强制 RBAC”只在“自称角色”的层面成立。

**修复状态（2026-12-17，分支 `fix/c2-control-plane-auth`；已随 `fix/c3-approval-gate-enforcement` 合入本地 `master`（`21ed9d8`），未推送）**

已修：

- UDS 的身份来自内核给出的对端 uid（Linux `SO_PEERCRED`，macOS/BSD `getpeereid`）。uid 0 为 `root`/Admin；其余 uid 查映射表（`RONGOS_FACTORY_ACTORS`，默认 `/etc/rongos/factory/actors.toml`）；未登记的 uid 没有任何控制面角色，一律 EPERM 并落审计。
- Tool Proxy 必须有对端 pid 且与 `/proc/fs/agents/<aid>` 吻合，取不到 pid 也拒绝。未登记的 uid 仍可以用自己的 aid 走 Tool Proxy。
- HTTP 改用 `Authorization: Bearer <令牌>`。令牌表只存 SHA-256（`RONGOS_FACTORY_TOKENS`，默认 `/etc/rongos/factory/tokens.toml`，文件权限必须是 0600），校验为常量时间比较。缺令牌或错令牌返回 401 并落审计。`X-Rongos-Actor` / `X-Rongos-Role` 不再被读取。
- 免令牌的只有门户页面与 `/healthz`；`/metrics` 与全部 `/api/v1/*` 都要令牌。启动时同步校验：非 loopback 地址未设 `RONGOS_FACTORY_HTTP_PUBLIC=1` 则拒绝启动，令牌表为空则拒绝启动。
- 请求体不再携带身份：`AuthenticatedRequest` 与 Admin 直通入口 `handle` 已删除，`WorkflowApproveGate` 的 `approver` 字段已删除，审批人由服务端用认证身份填写。
- 新增 `TokenAdd`（仅 Admin）与 `factoryctl token add <actor> <role>`，令牌原文只在响应里出现一次。
- 套接字：绑定期间 umask 收紧为 077，绑定后设为 0660 并把属组改为 `RONGOS_FACTORY_SOCK_GROUP`（默认 `rongos-agent`）；属组不存在或 `chown` 失败时退回 0600 并打印警告。
- 门户页面改为令牌输入框（不写 `localStorage`），API 数据渲染统一经 `esc()` 转义，行内事件改用 `data-id`。`factoryctl` 与 worker 不再发送身份。

验证（均为实际运行）：

| 验证 | 结果 |
|---|---|
| macOS 本机：`factory-core`、`factory-toolbus`、`factoryd`、`agent-worker` | 58 个全部通过：`factory-core` 11，`factory-toolbus` 22（15 单元 + `health_check` 2 + `tool_binaries` 5），`factoryd` 21（18 单元 + C1 回归 1 + C2 回归 2），`agent-worker` 4 |
| Linux 容器 `make test-cargo`（x86_64-unknown-linux-musl） | 160 个通过，0 失败，2 忽略，exit=0；含 C1、C2 回归与 `p2_*`–`p5_*` 五个集成测试 |
| C2 回归 UDS（`factory/daemon/tests/c2_control_plane_auth.rs`） | 未登记 uid 的 `ToolRegister`（`/bin/sh` 写标记文件）→ `SpaceCreate` → `DispatchTask` → `WorkflowAdvance` → `ToolReload` → `LineLoadPack` 全部 EPERM，宿主没有产生标记文件；同一 uid 仍能用 aid=1 的 Tool Proxy 调用已授权工具；root 可以注册插件；映射表里的 Architect 不能建空间但能建工单 |
| C2 回归 HTTP | `/healthz` 与门户页面免令牌 200；无令牌与错令牌 401；`/metrics` 无令牌 401；未知路径 404；`end_user` 令牌建空间 403；`admin` 令牌建空间 200；审计不含令牌原文 |

日志在 `evidence/c2-make-test-cargo-2026-12-17.log`（通过）。第一次失败运行的日志保留为 `...-run1-continue-in-closure.log`（`p2_factory_real_mcp` 的监听线程在闭包里写了 `continue`，容器内编译失败）。

说明：C2 回归的 UDS 部分用测试替身注入对端身份（模拟未登记的 uid），没有起真实的非 root 进程去连套接字；真实 `SO_PEERCRED` 路径由 `p2_factory_real_mcp` 里的 worker 覆盖。

仍未解决：

- 角色粒度等于系统用户：一个人要多个角色，需要多个系统用户或 sudo。factoryd 自身的 uid 不自动是 Admin。
- 映射表里误登记了 Agent 的 uid，等于把控制面交给 Agent；factoryd 无法自行识别 Agent 的 uid，需要部署时保证。
- HTTP 无 TLS：令牌在非 loopback 上明文传输，需前置 TLS 代理。
- 两张表在启动时加载，改动后需重启。令牌只能签发，没有运行中的吊销接口。
- 工具调用仍在服务锁内执行（H2）；连接读取无超时、每连接一线程（H3）。
- C3、C4 已修（见各自小节）。

行为变化：`factoryctl` 不能再自选角色，角色取决于运行它的系统用户；非 root 用户默认无法访问控制面；没有令牌表时 HTTP 门户不启动；取不到对端 pid 的平台（macOS/BSD）上 Tool Proxy 不可用。

### C3 · 审批门禁不由流程强制

**现象**：五态流转不受门禁约束。

- `workflow_advance`（`lib.rs:1048`）不检查当前阶段是否需要审批，不检查 Agent 退出状态，也不等待 Agent 结束。`RoleProfile.requires_approval`（`roles.rs:62`）在生产代码中从未被读取。
- 推进时只吊销上一阶段 Agent 的工具授权，不终止进程（`lib.rs:1076`）。审批恢复后立即推进到下一阶段（`lib.rs:1006`），被恢复的 Agent 随即失去工具授权。
- 阶段提示只有工单 ID 与标题（`lib.rs:1081`），不含描述、产物与前序上下文。

**影响**：Developer 角色可以把工单推进到 Completed，不经过任何门禁，也不要求 Agent 做过任何事。P2 测试通过是因为测试脚本自己调用 `WorkflowPauseForGate` 并逐个等待 Agent。

**修复状态（2026-12-17，分支 `fix/c3-approval-gate-enforcement`，基线 `fix/c2-control-plane-auth` `fa3b7aa`；已合入本地 `master`（`21ed9d8`），未推送）**

已修：

- `workflow_advance` 先判定当前阶段 Agent 的状态：仍在运行、处于 DEEP 挂起、退出状态未知时返回 `EAGAIN`（HTTP 409）；异常退出返回 `EINVAL` 并写明退出码、信号与原因；只有正常退出（退出码 0 且无信号）才能推进。
- 门禁阶段（`RoleProfile.requires_approval`：架构设计态、运行维护态）在 Agent 正常退出后转入 `AwaitingApproval`（出口门禁），不派发新 Agent。审批仍按阶段映射到 `ApproveDesignGate` / `ApproveOpsGate`，Admin 也只能审批、不能跳过。
- 审批语义分开：在途挂起的 Agent 只 `resume` 回 `Running`，不再顺手推进；已正常退出的出口门禁才推进到下一阶段；异常退出或状态未知时拒绝放行。
- 在途挂起（`WorkflowPauseForGate`）只对运行中的 Agent 有效，已退出的阶段改走出口门禁。
- 新增 `WorkflowRetryStage`（权限同推进，`factoryctl workflow retry <id>`）：终止旧 Agent、吊销工具授权、清除退出记录，用同一阶段提示重新派发；待审时不允许重试。
- 阶段提示含需求描述、产线、已登记产物与上一阶段 Agent 的日志尾部（最后 40 行、最多 4000 字符）；重试时带上一次尝试的日志尾部。
- 退出状态由 factoryd 自己采集：每次派发阶段 Agent 后起一个阻塞 `wait` 线程，Agent 退出时把退出状态写进工单的 `last_exit` 与 WAL（新 op `WorkflowRecordExit`），重启后经 WAL 恢复。请求路径优先读该记录，没有时用 `info` 兜底。

验证（均为实际运行）：

| 验证 | 结果 |
|---|---|
| macOS 本机：`factory-core`、`factory-toolbus`、`factoryd`、`agent-worker` | 72 个全部通过：`factory-core` 14，`factory-toolbus` 22（15 单元 + `health_check` 2 + `tool_binaries` 5），`factoryd` 32（23 单元 + C1 回归 1 + C2 回归 2 + C3 回归 6），`agent-worker` 4 |
| Linux 容器 `make test-cargo`（x86_64-unknown-linux-musl） | 174 个通过，0 失败，2 忽略，exit=0；含 C1、C2、C3 回归与 `p2_*`–`p5_*` 五个集成测试 |
| C3 回归（`factory/daemon/tests/c3_gate_enforcement.rs`，带等待线程的 FakeRuntime） | 运行中推进被拒且不派发新 Agent；非门禁阶段推进后的提示含描述、产物与上一阶段日志尾部；设计门禁只有 Architect 能放行，运维门禁只有 OpsEngineer 能放行，Developer 与越权角色 EPERM；异常退出后重试得到同阶段新 aid；待审期间审批只 `resume`；重启后门禁状态与退出记录经 WAL 恢复 |
| 真实环境（`agentd/tests/p2_workflow_deep_gate.rs`，容器内） | 真实 agentd + gateway + factoryd + worker：五阶段逐个正常退出后推进；架构设计态在途真实 DEEP 挂起 → 审批只恢复 → 从 checkpoint 续跑并正常退出 → 出口门禁 → 审批 → 下一阶段；运维门禁由 OpsEngineer 放行后 `Completed`；网关按空间归集全部五态 Token |

日志在 `evidence/c3-make-test-cargo-2026-12-17.log`（通过）。

说明：底座 agentd 只在 Agent 退出后保留 10 秒僵尸记录，且 `wait` 一次即回收、退出状态不落盘，所以 factoryd 必须自己起等待线程保存退出状态。等待线程的 `wait` 会回收底座的僵尸记录，外部不要再对阶段 Agent 调 `librongos::wait`，应读工单的 `last_exit`。

仍未解决：

- factoryd 停机期间退出的阶段 Agent 查不到退出状态，只能重试或驳回。
- 每个在跑工单多一个阻塞线程（factoryd 与 agentd 各一个）。
- 门禁只审“Agent 正常退出加人工放行”，不校验产物内容；自动化质量门禁没有接入。
- 上一阶段的日志尾部进入下一阶段的提示，跨阶段提示注入的风险本来就存在，这里只做截断。
- 异常退出后工单仍显示 `Running`，要推进或重试时才知道失败了。
- 推进仍由人或外部调度触发，没有自动推进。
- C4 已修（见 C4 小节）；H2、H3 未动。

行为变化：阶段 Agent 未正常退出时 `WorkflowAdvance` 返回 `EAGAIN`（HTTP 409）或 `EINVAL`；门禁阶段正常退出后必须先审批；审批不再自动推进到下一阶段；`p2_workflow_deep_gate` 改为轮询工单的退出记录，不再自己 `wait`。

### C4 · 组装脚本注入与宿主执行

**修复状态（2026-12-17，分支 `fix/c4-assembly-script-injection`，基线 `fix/c3-approval-gate-enforcement` `c208a7c`；已随该分支合入本地 `master`（`21ed9d8`），未推送）**

已修：

- factoryd 在组装路径上不再执行任何命令：`assemble_and_verify` 里的 `/bin/sh run.sh --healthcheck` 删除，组装只产出 `run.sh`、`deployment.manifest.json` 与 `components/`。
- 空间 ID、共享资产名、资产 ID、版本、资产相对路径、`app_id`、`plan.space_id` 统一过白名单（`factory/core/src/ids.rs`），不含 `..`、`/`、引号等 shell 元字符；组装时对引用的记录再校验一次。
- 资产注册时 `shared_verified` 恒为 false，只能经 `AssetPromote` 置真；重复的资产 ID 被拒；`AssemblyExecute` 不再接受 `require_verified`，落盘组装一律要求已晋升。
- 复制构件不跟随符号链接；复制前后文件数与字节数一致；清单记下每个构件的版本、文件数、字节数。
- 重复组装先在 `.{app_id}.tmp` 里完成，再原子替换；失败时旧产物原样保留。
- 落盘组装要求空间已存在（否则 ESRCH）；空间目录与只读挂载源都要求规范路径仍在各自的根目录内，共享资产目录不存在时拒绝派发。

验证（均为实际运行）：

| 验证 | 结果 |
|---|---|
| macOS 本机：`factory-core`、`factory-toolbus`、`factoryd`、`agent-worker` | 95 个全部通过：`factory-core` 31（21 单元 + 组装回归 10），`factory-toolbus` 22（15 单元 + `health_check` 2 + `tool_binaries` 5），`factoryd` 38（24 单元 + C1 回归 1 + C2 回归 2 + C3 回归 6 + C4 回归 5），`agent-worker` 4 |
| Linux 容器 `make test-cargo`（x86_64-unknown-linux-musl） | 197 个通过，0 失败，2 忽略，exit=0；含 C1、C2、C3、C4 回归与 `p2_*`–`p5_*` 五个集成测试（终审修复后重跑） |
| 组装回归（`factory/core/tests/assembler_hardening.rs`） | 静态产出且构件脚本的标记文件不存在；绕过注册注入的资产 ID 被拒；穿越的 `app_id` 不产生目录；失败时旧产物保留、成功时替换；符号链接与未晋升构件被拒 |
| 控制面回归（`factory/daemon/tests/c4_assembly_hardening.rs`） | 自封已晋升的注册被存为未晋升且组装被拒，Architect 晋升后 OpsEngineer 组装成功，宿主没有产生标记文件；非法 ID、版本、相对路径在注册时被拒，非法 `app_id` 被拒，未知空间 ESRCH；共享资产目录不存在时派发被拒 |
| 真实环境（`agentd/tests/p5_branch_factories_real.rs`，容器内） | 两个构件晋升后组装成功，构件摘要、`run.sh` 内容与清单文件正确，宿主没有产生标记文件 |

日志在 `evidence/c4-fix-round-make-test-cargo-2026-12-17.log`；终审修复前的首轮日志 `evidence/c4-make-test-cargo-2026-12-17.log` 保留。

仍未解决：

- 组装产物从未被执行过，"可运行"未经证实；沙箱内健康检查未做。
- 构件内容无哈希校验，复制后被篡改不在本轮范围。
- `hook.sh` 仍是构件自带的任意代码；以后谁执行 `run.sh`，谁就要在沙箱里执行。
- 状态快照是直接反序列化的：旧快照里自封的 `shared_verified: true` 与非法 ID 不会被清理，非法 ID 在使用时拒绝，自封的已晋升标记保留。
- `AssetPromote` 仍只有权限检查，没有质量验证前置条件。
- 检查与使用之间仍有 TOCTOU 窗口。
- H1–H3 未动。

行为变化：组装不再证明产物可运行，`healthcheck_passed` 与 `healthcheck_output` 消失；未晋升构件不能落盘组装；同一资产 ID 不能重复注册；注册请求里的 `shared_verified: true` 被存成 false；空间声明的共享资产目录不存在或越界时派发被拒。

行为变化（续）：WAL 重放时被当前校验拒绝的记录被跳过并打印一行日志；空间 ID 的白名单检查在 `ensure_space_dir`；请求 `AssemblyExecuteAndVerify` 改名为 `AssemblyExecute`（规格 §6.1）；构件含 setuid/setgid 文件被拒（EINVAL）；`dist` 是符号链接被拒（EINVAL）；从 WAL 重放的 `AssetRegister` 记录同样被置为未晋升，随后重放的 `AssetPromote` 再置真，WAL 里没有晋升记录的资产重启后变为未晋升。

## 5. 高危问题

| 编号 | 问题 | 位置 |
|---|---|---|
| H1 | 快照损坏时静默回退为空状态；11 处 WAL 写入错误被 `let _ =` 吞掉；工具授权与审计列表仅在内存，重启即失 | `wal.rs:115`、`lib.rs:695` 等、`proxy.rs:217` |
| H2 | MCP stdio 调用无超时，且在全局服务锁内执行，一个挂死的工具会阻塞整个控制面；`default_wall_ms` 只对 HTTP 生效 | `proxy.rs:114`、`main.rs:51` |
| H3 | HTTP 无认证、连接无超时、每连接一线程且无上限；门户用未转义的 `innerHTML` 渲染 API 数据，存在存储型 XSS | `http.rs:100`、`web/index.html:132` |
| H4 | `valid_id` 允许 `..`（空间 ID 与共享资产名）；`app_id` 未校验却先 `remove_dir_all`；`workspace` 已限制在 workspaces root 内的真实目录（已修）；`shared_verified` 可在注册时由调用方直接置真 —— 四项均已修，见 C4 小节 | `space.rs:39`、`assembler.rs:50`、`lib.rs:793`、`assets.rs:21` |
| H5 | 空间配额只是单 Agent 上限，没有部门级预算池与派发前余额校验 —— 已修，见 10.13（已合入本地 `master` `cd0abf3`，未推送） | `lib.rs:802` |

复核状态与三处新发现见第 10.4 节。

## 6. 中等问题

- **M1 定价**：“历史校准”是估算值与全局平均的对半混合（`metrics.rs:113`），单价由调用方传入。没有分位数、阶段耗时、一次通过率、复用率、预算水位。
- **M2 工具链**：所谓真实后端是子串检索、关键词存在性检查、4 条规则的密钥扫描、`sh -c`、HTTP GET。Git/Issue、依赖漏洞与静态扫描、三库与制品库、流水线、测试报告解析、性能压测、发布器都没有接入。
- **M3 分厂**：所谓固件包是 worker ELF 的拷贝加 `SHA256SUMS` 和 `ab-slot.json`，没有交叉编译、QEMU、启动与回滚验证。分厂 B 的“应用”是回显脚本，部署引擎只有清单里的一个布尔值（`lines.rs:98`）。构件无 SHA-256 校验与版本兼容检查。组装不再在宿主运行（已修，见 C4 小节）。
- **M4 六类助手**：角色提示是 worker 里的一句话（`main.rs:338`），无结构化输出校验。
- **M5 审计**：内存审计列表无限增长；每次请求只落盘最后一条工具审计，`ListTools` 会重复写入上一条（`lib.rs:624`）。
- **M6 P2 证据**：脚本 LLM、未开沙箱。P2 工程项 4 的“真实需求、编码改文件、跑 cargo test”场景没有跑过。
- **M7 门户**：缺工单创建/推进/挂起、任务派发、运行工单生命周期、资产注册/晋升/检索、工具注册/重载、审计页、Agent 树与日志终端。P4 测试用手写账本和预置工单。
- **M8 运维**：版本为 0.1.0。`ci.yml` 不构建 `factory-toolbus`，提交后 p2 / p3 / p5 会因缺二进制失败。

复核状态见第 10.5 节。

## 7. 底座 A1 增量

| 能力 | 实现 | 状态 |
|---|---|---|
| `labels` | 键值校验、透传至 `AgentInfo` 与 `/proc/fs/agents/<aid>`、随 `Register` 送入 gateway | 实现完整 |
| `ro_mounts` | fork 前 canonicalize 源路径并要求位于共享根内，要求 `isolate_mnt`，`MS_BIND` 后二次 `MS_REMOUNT\|MS_RDONLY`，fail-closed | 实现完整；`create_dir_all` 在宿主命名空间创建 `/mnt/rongos/<asset>`，会在宿主留下目录 |
| 账本归集 | `space_tokens` 按 `rongos.space` 标签在 debit 时累加 | 实现完整 |

三项都在工作区未提交。`a1_labels_mounts.rs` 的真 EROFS 断言由 `P1_REQUIRE_REAL_EROFS=1` 门控（`:141`），非特权容器下会走 fail-closed 分支直接通过。路线图声称的特权实测没有日志存档，本轮未复跑。

## 8. 文档与工程状态

- 路线图第 0 节原先写“原型骨架、无强制 RBAC、无持久化”，与 P1–P5 全勾自相矛盾。按代码看，第 0 节更接近实情，勾选项反映的是“按字面写的测试通过”。
- 应用层全部改动未提交，CI 从未运行过这些代码。
- 仓库内没有 P1–P5 任何门禁的日志或命令输出存档，不满足路线图的最终发版判定条件。

## 9. 建议的发布前门槛

1. **C1**：能力模型已落地（方法级授权、schema 校验、root 约束、超时）。工具进沙箱作为受管 Agent 运行是后续工作。
2. **C2**：UDS 用 `SO_PEERCRED` 的 uid 映射到角色，不接受自称，并收紧套接字权限。HTTP 加认证，默认只监听 loopback。
3. **C3**：阶段推进由服务端状态机驱动，检查 Agent 退出码，强制门禁，终止或收口上一阶段 Agent。
4. **H1–H3**：持久化错误处理与恢复测试（真实 `kill -9`）、工具调用超时与隔离、HTTP 加固与门户转义。
5. **P6**：安装升级、压测、红队、双架构 CI 与日志存档。

## 10. 复核（2026-12-17，基线本地 `master` `54704d2`）

C1–C4 全部关闭并合入本地 `master` 之后，按首轮同一范围重新核对。本节是当前状态；第 1–9 节保留首轮原文。

### 10.1 结论

**仍是 NO-GO。** 控制面认证、审批门禁、组装路径的修复是真的，四个阻断级缺陷已不存在。但按路线图的发版铁律，14 个门禁里 6 个字面达成、4 个部分达成、4 个未达成，P6 未开始；高危项 H5 已于 2026-12-18 修复并合入本地 `master`（`cd0abf3`，未推送），见 10.13；N1–N3 已于 2026-12-18 修复并合入本地 `master`（`a058aa8`，未推送），见 10.12；H1 已于 2026-12-18 关闭并合入本地 `master`（`d9b267c`，未推送），见 10.9；H2 已于 2026-12-18 修复并合入本地 `master`（`cb853ba`，未推送），见 10.10；H3 已于 2026-12-18 修复并合入本地 `master`（`c7a27c1`，未推送），见 10.11。差距不是“再补几个洞”：P3 的真实工具链、P4 的门户、P5 的可启动固件与部署引擎、P6 的安装、压测、红队都尚未实现。

### 10.2 范围与方法

- 基线：本地 `master` `54704d2`，未推送，`origin/master` 落后 51 个提交。
- 范围：应用层 `factory/*` 与底座 A1 增量。底座 v0.3.0 与 M1–M5 不在本轮重审。
- 方法：源码静态阅读，加仓库内 8 份容器日志。本轮没有为复核执行构建或测试；合并 C3 后在 `master` 上跑过应用层四个 crate，95 通过。
- 核验：三路只读核验（高危项与 C1/C2 残余、中等项与 C3/C4 残余、路线图门禁与工程状态），控制器抽查了其中的计数与关键位置。
- 未执行：真实上游 LLM、特权 EROFS、aarch64 应用层测试、压测、红队；沙箱未开启是从测试代码推断的；GitHub Actions 运行历史无法从仓库内确认。

### 10.3 路线图门禁逐项对照

| 门禁 | 复核判定 | 依据 |
|---|---|---|
| P1-1 真 EROFS（特权容器） | 未达成 | 8 份日志的 `docker run` 都没有 `--privileged`；真实 EROFS 断言 `p1_ro_mount_child_helper` 每次都是 `ignored`，`p1_labels_and_ro_mounts_real_agentd` 走的是 fail-closed 分支；“DEEP 重启后挂载仍只读”没有测试。2026-12-18 复测：特权容器实测已通过并存档（见 10.14），字面条件达成；DEEP 重启仍无测试 |
| P1-2 越权写接口与 Tool Proxy 皆 EPERM 并落盘审计 | 达成，有一处例外 | 身份取内核给出的对端 uid 与 Bearer 令牌（`factory/daemon/src/lib.rs:548`）；例外见 N1 |
| P1-3 `kill -9` 后无损恢复 | 部分达成 | 没有测试杀过 factoryd 进程；快照损坏静默清空（`factory/core/src/wal.rs:127`）；20 处 WAL 写入里 14 处吞掉错误；工具授权与审计列表不持久化 |
| P2-1 真实 MCP Server 经 Tool Proxy 被真实 worker 调用 | 字面达成 | 存档日志通过；上游是测试内的脚本 SSE 服务；未设 `RONGOS_SANDBOX`，零外网未验证 |
| P2-2 五态闭环与 DEEP 跨重启续跑 | 部分达成 | 门禁已由流程强制（C3）；resume 在同一 agentd 进程内；未开沙箱；脚本上游；真实需求场景未跑。2026-12-18 复测：字面条件达成并存档（沙箱、跨 agentd 重启、真实上游，见 10.15）；真实需求场景仍未跑 |
| P2-3 账本按空间归集 Token | 字面达成 | 用量来自脚本上游的 `usage` 字段。2026-12-18 复测：真实模型 `qwen4:latest` 的用量也已归集（5473 token 全部归到 `dept-sbx`，见 10.15） |
| P3-1 `tools.d` 无占位、真 `initialize` 探活 | 字面达成 | 4 份清单都指向 `rongos-mcp-tools`；没有任何东西把它装到 `/usr/local/bin`，也没有测试加载 `deploy/tools.d`。2026-12-18（P3-a）：随包清单只剩 `stage1-kb-docs.toml`（`mcp_http` → `rongos-toolsvc`），三份玩具清单已删，有静态校验测试与安装脚本；对真实服务的探活没有在 factoryd 内实测，见 10.16 |
| P3-2 五态每态真实后端 | 未达成 | 只有 4 个槽位，质量验证态没有插件；后端是子串检索、关键词检查、4 条规则密钥扫描、HTTP GET、ELF 拷贝；`run_tests` 已随 C1 删除，路线图里列的证据不复存在。2026-12-18（P3-a）：仍未达成；只有 `kb.docs` 一个槽位有真实后端，端到端验收未跑，见 10.16 |
| P3-3 热替换零停机、在跑 Agent 零中断 | 部分达成 | 测试里没有在跑 Agent；工具调用仍在全局服务锁内。2026-12-18（P3-a）：字面条件达成，在跑 Agent 跨两次热替换的全链路测试通过；旧插件不可达，没有证明替换后对旧插件的成功调用，见 10.16 |
| P4-1 核心操作都能在门户完成 | 未达成 | 15 个路由门户只用 9 个；缺工单创建/推进/挂起/重试、派发、资产注册/晋升、工具注册/重载、审计页、Agent 树、日志终端 |
| P4-2 效能大盘可溯源 | 部分达成 | 校准仍是估算与全局均值对半混合（`factory/core/src/metrics.rs:111`），单价由调用方传入；一次通过率、复用率、审批等待、预算水位没有 |
| P5-1 分厂 A 固件包 | 字面达成 | 产物是 worker ELF 的拷贝加 `SHA256SUMS` 与 `ab-slot.json`，不可启动；无交叉编译、QEMU、启动、回滚验证 |
| P5-2 分厂 B 应用包在沙箱内由受管 Agent 拉起 `--healthcheck` | 未达成 | C4 删掉了宿主执行，这条门禁没有对应测试；门禁文字已修订为“在沙箱内由受管 Agent 拉起 `run.sh --healthcheck` 并退出码 0 通过” |
| P5-3 晋升回流复用，未晋升被拒 | 达成 | 注册强制未晋升，只有 `promote` 能置真；残余见 10.6 |
| P6 安装、24h 压测、红队、双架构 CI | 未开始 | 没有 factoryd 的 systemd 单元与安装脚本；CI 从未跑过这些代码 |

最终发版判定不满足。

### 10.4 高危项复核

| 编号 | 复核状态 | 位置 |
|---|---|---|
| H1 | 已修（已合入本地 `master` `d9b267c`，未推送；见 10.9） | 复核时的位置：`factory/core/src/wal.rs:127`（快照损坏静默清空）；`factory/daemon/src/lib.rs:915` 等 14 处（吞掉 WAL 写入错误，首轮为 11 处）；`factory/toolbus/src/proxy.rs:348`（工具授权只在内存） |
| H2 | 已修（已合入本地 `master` `cb853ba`，未推送；见 10.10） | 复核时的位置：stdio 超时与杀进程组已加（`factory/toolbus/src/proxy.rs:129`，默认 30 秒）；工具调用仍在全局服务锁内（`factory/daemon/src/main.rs:115`） |
| H3 | 已修（已合入本地 `master` `c7a27c1`，未推送；见 10.11） | 复核时的位置：HTTP 认证与门户转义已修；连接无读超时（`factory/daemon/src/http.rs:20`）、每连接一线程且无上限（`factory/daemon/src/http.rs:124`）仍在 |
| H4 | 已修 | 四项均已强制 |
| H5 | 已修（已合入本地 `master` `cd0abf3`，未推送；见 10.13） | 复核时的位置：`factory/daemon/src/lib.rs:1046` |

复核新发现（首轮未记）：

- **N1**：`GovernanceCheck` 免 RBAC（`factory/daemon/src/lib.rs:277`），任何已登记的 uid 都能调用，并把调用方自称的 actor 与 role 写进审计列表和 `audit.jsonl`（`factory/daemon/src/lib.rs:849`）。这是审计线索完整性问题，不构成提权。
- **N2**：`tools.d` 加载失败时静默退化为空工具表（`factory/daemon/src/lib.rs:393`），配置写错不会报错。
- **N3**：`SpaceArchive` 在 `runtime.list()` 失败时跳过“无在跑 Agent”校验直接归档，也不删物理目录（`factory/daemon/src/lib.rs:712`）。

N1–N3 已于 2026-12-18 修复并合入本地 `master`（`a058aa8`，未推送），见 10.12。

### 10.5 中等项复核

| 编号 | 复核状态 | 依据 |
|---|---|---|
| M1 定价 | 仍在 | 公式未变（`factory/core/src/metrics.rs:111`） |
| M2 工具链 | 部分修复 | `sh -c` 后端已随 C1 删除，工具二进制里没有命令执行；Git/Issue、漏洞与静态扫描、三库与制品库、流水线、测试报告解析、压测、发布器一个都没接 |
| M3 分厂 | 仍在 | 部署引擎仍只是清单里的一个布尔值（`factory/core/src/lines.rs:90`）；构件无 SHA-256 |
| M4 六类助手 | 仍在 | 提示是一句话，无结构化输出校验（`agents/worker/src/main.rs:338`） |
| M5 审计 | 部分修复 | “只落盘最后一条、ListTools 重复写入”已不成立；两条内存审计列表仍无上限（`factory/daemon/src/lib.rs:321`、`factory/toolbus/src/proxy.rs:349`） |
| M6 P2 证据 | 仍在 | 脚本 LLM、未开沙箱；真实需求场景没跑过 |
| M7 门户 | 部分修复 | 认证与转义已修；功能缺口仍在 |
| M8 运维 | 仍在 | `factory/*` 三个 crate 仍是 0.1.0；CI 没有显式构建 `factory-toolbus`，但工作区级的 `cargo test` 会编译它 |

### 10.6 C1–C4 残余

第 4 节各小节“仍未解决”里列的条目逐条核对，全部成立：工具进程仍以 factoryd 身份在宿主运行；HTTP 无 TLS；令牌不能吊销；UDS 角色粒度等于系统用户；macOS/BSD 上 Tool Proxy 不可用；factoryd 停机期间退出的阶段 Agent 查不到退出状态；每个在跑工单多一个阻塞线程；门禁不校验产物内容；上一阶段日志尾部进入下一阶段提示；异常退出后工单仍显示 Running；推进仍由人或外部调度触发；组装产物从未被执行；构件无内容哈希；`hook.sh` 仍是构件自带的任意代码；快照不校验；`AssetPromote` 只查权限；检查与使用之间仍有 TOCTOU；WAL 重放会跳过被拒记录（有日志）。

### 10.7 底座 A1 增量与工程状态

- A1 三项（`labels`、`ro_mounts`、账本按空间归集）已提交在本地 `master`，首轮时在工作区未提交。
- `ro_mounts` 在宿主命名空间 `create_dir_all` 出 `/mnt/rongos/<asset>` 并留下的副作用未变（`agentd/src/sandbox.rs:99`），没有清理。
- 8 份证据日志都是非特权 x86_64 容器里的 `make test-cargo`；没有特权 EROFS、aarch64、真实模型、systemd 安装、压测或红队的存档。
- `deploy/` 没有应用层的任何交付物；`README.md`、`CONTEXT.md`、`CHANGELOG.md` 不提 `factory`；`REQUIREMENTS.md:137` 仍把 `factory/*` 写成“原型骨架（Alpha，全走 Mock 测试）”。
- 空间物理目录是扁平的 `spaces_root/<id>`，不是路线图 P1 工程项 4 写的 `<dept>/<proj>/<rel>`。

### 10.8 发布前门槛（按顺序）

1. H1：快照损坏报错而不是清空；处理 WAL 写入错误；工具授权与审计列表持久化；用真实 `kill -9` 做恢复测试。—— 已修（已合入本地 `master` `d9b267c`，未推送），见 10.9。
2. H2、H3：工具调用移出全局服务锁；HTTP 连接加超时与线程上限。—— H2 已修（已合入本地 `master` `cb853ba`，未推送），见 10.10；H3 已修（已合入本地 `master` `c7a27c1`，未推送），见 10.11。
3. N1–N3：`GovernanceCheck` 的审计记录用认证身份；`tools.d` 加载失败拒绝启动；`SpaceArchive` 在查询失败时拒绝归档。—— 已修（已合入本地 `master` `a058aa8`，未推送），见 10.12。
4. P1-1：补一次特权容器的 EROFS 实测并存档。—— 已补（2026-12-18，分支 `chore/p1-1-privileged-erofs-evidence`，未合入本地 `master`、未推送），见 10.14。
5. P2：开沙箱跑一遍，跨 agentd 重启续跑，替换脚本上游。—— 已补（2026-12-18，分支 `feat/p2-sandbox-deep-gate`，未合入本地 `master`、未推送），见 10.15。
6. P3、P4、P5：接真实工具链、补门户、把固件与部署引擎做实；按修订后的 P5-2 在沙箱内做健康检查。—— P3 的第一段已做（2026-12-18，分支 `feat/p3-tool-service-layer`；已于 2026-12-18 快进合入本地 `master` `c0de517`、分支已删除、未推送 origin）：工具服务层与第一个真实后端，见 10.16；P3 其余后端、P4、P5 未动。
7. P6：安装与 systemd、24h 压测、红队、双架构 CI，然后推送让 CI 真正跑一次。

### 10.9 H1 修复（2026-12-18）

原分支 `fix/h1-persistence-recovery`，基线本地 `master` `3598ad4`，50 个提交；已快进合入本地 `master`（`d9b267c`），分支已删除，未推送 origin。规格 `docs/superpowers/specs/2026-12-17-rongos-h1-persistence-recovery-design.md`，计划 `docs/superpowers/plans/2026-12-17-rongos-h1-persistence-recovery.md`。

10.8 第 1 项的四条要求逐条对应：

| 要求 | 现状 |
|---|---|
| 快照损坏报错而不是清空 | 快照读不出或解析失败时拒绝启动（`WalLoadError::SnapshotRead` / `SnapshotParse`），WAL 读不出同样拒绝启动；WAL 里的损坏行跳过并打印行号 |
| 处理 WAL 写入错误 | 每一处 `persist_wal` / `wal_append` / `record_audit` / `audit_log.append` 都处理错误（源码门禁测试逐处检查）；持久化失败即停机，返回 `EIO`（HTTP 503），已停机的服务拒绝所有请求，进程以非零码退出 |
| 工具授权与审计列表持久化 | `ToolGrant` / `ToolRevoke` 进 WAL，重启后只为仍在跑的阶段 Agent 恢复授权；治理审计与 Tool Proxy 审计从 `audit.jsonl` 尾部重载，内存列表封顶 |
| 真实 `kill -9` 恢复测试 | `factory/daemon/tests/h1_crash_recovery.rs`：真实 factoryd 进程加 agentd 替身，5 条（macOS 4 条），覆盖状态、授权、审计列表与监视线程跨 SIGKILL 恢复 |

同一分支上补齐的相关行为：

- 压缩幂等：快照带 `compaction_id`，WAL 里写标记行，重放只认最后一条与快照匹配的标记。
- WAL 撕裂尾行在追加前补换行。
- 重启后重接阶段退出等待线程（`resume_watchers`）；底座暂时不可达时退避重试，终局错误放弃并打一行日志。
- 停机后等待线程不再写。
- HTTP 每个分支在已停机时回 503，并在写完响应后退出。

验证：macOS 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 138 通过、0 失败、0 警告；容器 `make test-cargo` `exit=0`，241 通过、0 失败、2 忽略（日志 `docs/superpowers/audits/evidence/h1-fix-make-test-cargo-2026-12-17.log`，树 `f1586a6`）。整分支终审 0 Critical、1 Important、9 Minor；一轮修复后范围复审判定五项全修，无新增 Critical 或 Important。

残余风险（规格 §10 的要点）：

- spawn 成功但工单或授权记录未落盘即崩溃：底座上留下控制面不知道的 Agent，它在重启后没有授权。
- Tool Proxy 的审计在工具执行之后写：触发停机的那次调用只出现在 stderr。
- 停机期间已退出、超过底座 10 秒僵尸窗口的 Agent：重启后查不到退出状态，仍需人工重试或驳回。
- WAL 文件首次创建后不 fsync 父目录：进程崩溃不受影响，断电时可能丢第一条记录。
- 审计列表重启重载只读 `audit.jsonl`，不读轮转后的 `.1`；尾部窗口按行数取、不区分类型。
- 授权恢复依赖 agentd 的 aid 不复用，而 aid 单调递增依赖 agentd 的运行时快照存活；快照丢失后 aid 可能被分配给另一个 Agent，暴露面限于工单登记为当前阶段 Agent 的 aid。
- `token_add` 写 `tokens.toml` 失败仍返回 `EINVAL`、不停机；`AssetRegister` 回读为 `None` 时内存领先磁盘且不停机（实际不可达）；状态目录没有独占锁。
- 真实进程测试里 factoryd 与测试同 uid 运行；Tool Proxy 黑盒只在 Linux 容器门禁里跑。

偏离计划的一处：为让容器门禁重新编译通过，改了 agentd 的五个测试文件（`ad850c4`，只加 `.expect(...)`），agentd 生产代码未动。

### 10.10 H2 修复（2026-12-18）

原分支 `fix/h2-tool-call-outside-lock`，基线本地 `master` `18463dd`，13 个提交；已快进合入本地 `master`（`cb853ba`），分支已删除，未推送 origin。规格 `docs/superpowers/specs/2026-12-18-rongos-h2-tool-call-outside-lock-design.md`，计划 `docs/superpowers/plans/2026-12-18-rongos-h2-tool-call-outside-lock.md`。

10.8 第 2 项里属于 H2 的要求逐条对应：

| 要求 | 现状 |
|---|---|
| 工具执行期间不持有全局服务锁 | 三段式：锁内准备（`begin_*` / `ToolProxyEngine::prepare`）、锁外执行（`PreparedCall::run`）、锁内记账（`finish_*`）；UDS 与 HTTP 两个生产入口改调 `handle_uds_unlocked` / `handle_http_unlocked` |
| 健康探测期间不持有全局服务锁 | `begin_as` 只快照工具表，探测在锁外执行；同一时刻只允许一个探测在途（专用门闩，不是服务锁） |
| 工具调用并发有上限 | 同时在途的 Agent `Invoke` 上限 16，超限拒绝（`EAGAIN`，审计 `deny_reason: "inflight_limit"`）；名额随 `PreparedCall` 走，丢弃即归还 |
| 现有语义不变 | 停机即拒绝、失败即停、审计逐条落盘、授权与对端 pid 防伪、超时与错误码均不变 |

唯一的行为变化：直接向 `handle_http` 传 `ToolProxy` 请求现在返回 `EPERM`（此前不做 pid 防伪就执行；`http.rs` 的路由不构造这种请求，经 HTTP 服务不可达）。

终审与修复：整分支终审 0 Critical、1 Important、5 Minor。Important 是这轮改动自己引入的：健康探测移出锁后失去唯一的界限，而 `ToolHealthCheck` 只需 `MetricsRead` 权限（`EndUser` 就有），`mcp_stdio` 探测会拉起进程组做 30 秒握手。修复为按服务实例加专用门闩串行探测（`d506f45`），范围复审判定已解决、无新问题。任务级评审的 16 条 Minor 全部延后，终审判定分级正确。

验证：macOS 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 149 通过、0 失败、0 警告；容器 `make test-cargo` `exit=0`，253 通过、0 失败、2 忽略（日志 `docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log`，树 `d506f45`）。真实进程测试 `factory/daemon/tests/h2_tool_call_real_process.rs` 只在容器门禁里跑。

残余风险（规格 §6）：

- 不取消在途调用：撤销或停机后，stdio 工具子进程最多再活约 32 秒。
- 停机退出或 factoryd 被 `kill -9` 时，在途的 stdio 工具子进程成为孤儿：它们自成进程组，看门狗线程随 factoryd 消失。本轮不处理。
- 工具进程仍在宿主以 factoryd 身份运行，未进沙箱。
- 并发上限是常量 16，不读配置。`mcp_http` 打到同一服务时的并发由插件承受。
- 健康探测不计入上限；同一时刻只允许一个健康探测在途（专用门闩，不占服务锁），并发探测不会同时拉起多个 stdio 探测进程；同时等待门闩的探测最多 4 个，超出立即返回 `EAGAIN`（2026-12-18 随 H3 修订，规格 §6 同步）。`mcp_http` 探测只校验 URL 格式，不发请求。
- 真实进程测试只在 Linux 容器门禁里跑；macOS 取不到对端 pid，Tool Proxy 不可用。

延后项（终审判定不阻断合入）：

- `ToolProxyEngine.executor` 字段类型由 `E` 改为 `Arc<E>`（规格 §3.1 要求；仓内只有测试读它）。
- 在途调用数没有可观测指标，撞上限时只有 `inflight_limit` 审计行和 Agent 侧的 `EAGAIN`。
- 停机后打印的那行 stderr 在服务锁内写出（与既有 `halt()` 同形）。
- 源码门禁是字面子串检查（规格 §5.1 第 6 条的形状）。
- 真实进程测试在 panic 时不清理 factoryd 子进程，临时目录只进不出，子进程 stderr 不排空。
- 门闩在 `finish_locked` 上的取用与中毒恢复没有测试覆盖；门闩测试的 300 毫秒窗口在调度延迟时可能空过。

### 10.11 H3 修复（2026-12-18）

原分支 `fix/h3-http-connection-limits`，基线本地 `master` `6be974f`，7 个提交；已快进合入本地 `master`（`c7a27c1`），分支已删除，未推送 origin。计划 `docs/superpowers/plans/2026-12-18-rongos-h3-http-connection-limits.md`；没有独立规格文件，设计在对话里经用户批准，要点写在计划的 Global Constraints 里。

10.8 第 2 项里属于 H3 的要求逐条对应：

| 要求 | 现状 |
|---|---|
| HTTP 连接有读超时 | 整个请求（头与正文）共用 5 秒总时限：每次读之前把剩余时间设为套接字读超时，到点返回超时。单靠每次读超时挡不住每几秒发一个字节的慢速连接，所以按总时限收口 |
| HTTP 每连接一线程有上限 | 同时在途连接上限 64；满额时新连接直接关闭，不起线程、不写响应 |
| 响应写有超时 | 每个连接 10 秒写超时 |
| UDS 接入循环（同一类缺陷，Agent 是低信任主体） | 与 HTTP 同一套件：5 秒读总时限、10 秒写超时、64 连接上限、满额即关闭 |
| 健康探测不占满连接名额 | 同时等待探测门闩的探测最多 4 个，超出立即返回 `EAGAIN`（HTTP 409） |

对外可见的行为变化：

- HTTP 读超时回 `408 Request Timeout`；请求不完整或请求头超过 64 KiB 回 `400 Bad Request`（此前两者都回 404）。
- UDS 读超时直接关闭连接（与此前读失败相同）。
- 两个监听器满额时直接关闭新连接。
- 等待健康探测门闩的探测超过 4 个时返回 `EAGAIN`。
- 另有两处不在上面四条里、但同属这一轮：读端不读的连接 10 秒后丢掉响应（此前线程永久阻塞）；起线程失败时记一行日志并继续接入（此前 `thread::spawn` 失败会 panic，HTTP 接入循环静默死掉或进程退出）。

评审与验证：四个任务的任务级评审均为 0 Critical、0 Important，14 条 Minor 全部延后。整分支终审 0 Critical、0 Important、7 Minor，判定可合入；14 条延后 Minor 逐条裁定均可保留。验证：macOS 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 164 通过、0 失败、0 警告；容器 `make test-cargo` `exit=0`，268 通过、0 失败、2 忽略（日志 `docs/superpowers/audits/evidence/h3-fix-make-test-cargo-2026-12-18.log`，与代码同一个提交）。真实进程测试 `factory/daemon/tests/h3_connection_limits.rs`（4 条）在 macOS 与 Linux 容器都跑。合并到本地 `master` 后重跑同一命令，164 通过、0 失败、0 警告。

残余风险：

- 上限都是常量，不读配置：64 连接、5 秒读、10 秒写、4 个等待的探测。
- 本机对端可以占满任一监听器的 64 个空闲连接并每 5 秒续一次，从而拒绝控制面。这比此前"线程无上限"好得多，但仍是拒绝服务向量；按 uid 预留名额或缩短 UDS 读时限可闭合。
- 正文上限 1 MiB、时限 5 秒：非 loopback 门户下，发送速率约 200 KB/s 以上的客户端仍能把整段正文发完；loopback 不受影响。
- 408 不保证送达慢速发送方：服务端写完 408 后关闭仍有未读正文的套接字，Linux 会发 RST，客户端可能看到 `ECONNRESET`。进程内测试只断言服务端的分类；"客户端发到一半停住"这条已测的路径能收到 408。
- 请求头上限在 `(64 KiB, 64 KiB + 4095]` 这一段会漏过（终止符查找先于长度检查，与修复前同一形状）；内存上界约 68 KiB。
- 健康探测：被拒绝的探测先加后减，突发时可能多拒一个；排在服务锁上的探测不计入 4 个（仍受 64 连接上限约束，持门闩者不取服务锁，不会死锁）。
- `ConnSlots::acquire` 只在单监听线程里安全；`DeadlineReader` 不恢复套接字读超时。
- `abi::read_msg` 未改：UDS 客户端可以让每个连接在 5 秒内申请最多 16 MiB 的正文缓冲，64 个连接最坏约 1 GiB。
- `agentd` 的同类接入循环未动（`agentd/src/server.rs`）。
- 门禁日志里没有提交号，只能靠"与代码同一个提交"来对应。

延后项（终审判定不阻断合入）：

- `free_port()` 冲突时，四条真实进程测试一起红（两条 UDS 测试也拉起 HTTP 门户，门户绑定失败即 `exit(1)`），失败信息却指向 UDS。
- `assert_dropped` 的注释说它"返回是否被关闭"，实际是 panic。
- 上限测试用常量本身作循环次数，没有断言常量等于 64。
- 滴灌测试在总时限逻辑回归时会空转而不是失败。
- `main.rs` 的"无法取得对端身份"分支在设置写超时之前写响应。

### 10.12 N1–N3 修复（2026-12-18）

原分支 `fix/n1-n3-control-plane-integrity`，基线本地 `master` `a328408`，7 个提交；已快进合入本地 `master`（`a058aa8`），分支已删除，未推送 origin。计划 `docs/superpowers/plans/2026-12-18-rongos-n1-n3-control-plane-integrity.md`；没有独立规格文件，设计在对话里经用户批准，要点写在计划的 Global Constraints 里。

10.8 第 3 项逐条对应：

| 要求 | 现状 |
|---|---|
| `GovernanceCheck` 的审计记录用认证身份 | 请求不再带 `actor`、`actor_role`；裁决与审计都用认证调用方的 actor 与 role（UDS 取内核给出的 uid 映射，HTTP 取 Bearer 令牌） |
| `tools.d` 加载失败拒绝启动 | 构造期 `ToolRegistry::load_dir` 失败即返回错误，`main.rs` 打印后 `exit(1)`，不建套接字、不动状态文件；目录不存在仍视为未配置工具 |
| `SpaceArchive` 在查询失败时拒绝归档 | `runtime.list()` 返回错误时返回 `EAGAIN`（HTTP 409），不再跳过校验 |

对外可见的行为变化：

- `GovernanceCheck` 的请求格式变了：不再有 `actor` 与 `actor_role` 两个字段。旧调用方多带的这两个字段会被反序列化忽略（`FactoryRequest` 没有 `deny_unknown_fields`），然后按真实角色裁决。
- `tools.d` 里有读不出、解析失败或校验不过的清单时，factoryd 不再以空工具表启动，而是启动失败。升级后重启 factoryd 之前应先确认 `tools.d` 里的清单都能加载。
- agentd 不可达时 `SpaceArchive` 一律返回 `EAGAIN`，空间无法归档，直到能确认没有活体 Agent。

评审与验证：三个代码任务的任务级评审均为 0 Critical；任务 1 有一处 plan-mandated Important（`GovernanceCheck` 两臂逐字重复审计写入块），一轮修复后范围复审判定已解决；任务 2、3 为 0 Important。整分支终审 0 Critical、0 Important、5 Minor，判定可合入；延后的 Minor 逐条裁定为两条"应修但不阻断"、其余可保留。验证：macOS 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 168 通过、0 失败、0 警告；容器 `make test-cargo` `exit=0`，272 通过、0 失败、2 忽略（日志 `docs/superpowers/audits/evidence/n1-n3-fix-make-test-cargo-2026-12-18.log`，首行记录了门禁对应的提交 `c9b1b29`）。新增四条进程内单测。合并到本地 `master` 后重跑本机四包，168 通过、0 失败、0 警告。

残余风险：

- `SpaceArchive` 的拒绝（底座查询失败或有活体 Agent）不写审计：`begin_as` 已为 `SpaceManage` 落了一条 `allowed: true`，随后的拒绝没有记录。底座不可达期间这类拒绝会很常见，审计里会留下"放行"的痕迹。
- 未登记 uid 调用 `GovernanceCheck` 被拒时，`begin_uds` 的兜底动作记的是 `ToolManage` / `control`，不是实际请求的动作（既有行为）。
- `GovernanceCheck` 的 `target` 仍是调用方给的任意文本，长度不限，原样写进审计日志与内存列表。
- `tools.d` 是悬空符号链接时 `exists()` 为假，视为未配置；`load_dir` 逐条 `flatten()` 会吞掉单个目录项的读取错误。两者都只会让工具变少，不会多出工具；修它们要动 `factory/toolbus`。
- `main.rs` 的启动失败提示固定写"加载状态失败"，工具清单失败时前缀不准确（完整错误在同一行，带目录与文件名）。
- 活体过滤只看 `rongos.space` 标签，不排除 Zombie 或已退出的 Agent（既有行为；只让归档更严）。

延后项（终审判定不阻断合入）：

- N3 测试缺"活体 Agent 在别的空间"这一相：回归成"任何 Agent 活着就拒绝归档"不会被发现。
- 旧 `GovernanceCheck` 载荷"接受并忽略"还是"明确拒绝"没有用测试钉住；现状是接受并忽略。
- 有活体 Agent 的用例只断言 `EAGAIN`，没有断言消息文本。
- `GovernanceCheck` 分支在放行路径上多分配一个 `"ok"` 字符串。
- 门禁日志钉住了树哈希，但没有镜像 digest 与运行时间戳。

### 10.13 H5 修复（2026-12-18）

原分支 `fix/h5-department-token-budget`，基线本地 `master` `ff42553`，10 个提交（计划 2、代码 6、门禁日志 1、文档 1）；已快进合入本地 `master`（`cd0abf3`），分支已删除，未推送 origin。计划 `docs/superpowers/plans/2026-12-18-rongos-h5-department-token-budget.md`；没有独立规格文件，设计在对话里经用户批准，要点写在计划的 Global Constraints 里。

H5 的要求与现状：

| 要求 | 现状 |
|---|---|
| 部门级预算池 | 每个部门一个累计 token 池（`factory/core/src/budget.rs` 的 `BudgetStore`），随状态快照与 WAL 持久化；`SpaceSetBudget` 设 0 即取消池 |
| 派发前余额校验 | `dispatch_task` 算出有效配额后调 `check_budget`：`已用 + 占用 + 本次请求 ≤ 池`，否则 `EPERM`。`已用` 是网关账本 `space_tokens` 在该部门子树（含已归档空间）上的合计；`占用` 是子树上活体 Agent 的 `max(单 Agent 配额 − 账本已用, 0)`，僵尸记录按占用计 |
| 读不到就拒绝 | 账本读不出或解析失败、底座 `list()` 失败，都返回 `EAGAIN` |
| 没有池的部门 | 不读账本、不查底座，派发行为与改动前一致；启动时对没有池的部门各打印一行提示 |
| 归档不退池 | 归档时记下空间所属部门，消耗继续计入；同 ID 重建后旧池与历史继续生效 |
| 查询与设置 | `SpaceBudget` 需 `MetricsRead`，`SpaceSetBudget` 需 `SpaceManage`、进 WAL、经 `begin_as` 审计；UDS 与 HTTP 门户（`POST /api/v1/spaces/budget`、`POST /api/v1/spaces/budget/set`）都可用 |
| 网关 | 未改 |

对外可见的行为变化：

- 有池的部门超额时派发被拒（`EPERM`），被拒的派发不拉起 Agent、工单不留记录。
- 有池的部门在账本或底座读不到时派发被拒（`EAGAIN`）。
- 部门里有单 Agent 配额为 0（不限）的活体 Agent 时，该部门所有派发被拒（`EPERM`），直到它退出。
- `SpaceArchive` 现在拒绝归档仍有子空间的空间（`EAGAIN`），对没有池的部门同样生效；运维必须先归档叶子再归档父空间。
- `SpaceCreate` 现在拒绝"在某个部门归档过的空间 ID 拿到另一个部门下重建"（`EINVAL`），对没有池的部门同样生效；同部门重建仍允许。
- HTTP 门户新增两个路由。请求体里 `space_id` 缺失或不是字符串时取空串，由服务以 `ESRCH` 拒绝，畸形请求因此回 404 而不是 400。

评审与验证：三个代码任务的任务级评审均为 0 Critical；任务 1 有 3 条 Important、任务 2 有 1 条 Important，均经修复轮与范围复审判定已解决。整分支终审 0 Critical、2 Important、6 Minor，判定可合入；两条 Important 都是"计划的残余风险清单不完整"，不改代码，条目已全部写进本节。验证：macOS 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 199 通过、0 失败、0 警告；容器 `make test-cargo` `exit=0`，303 通过、0 失败、2 忽略（日志 `docs/superpowers/audits/evidence/h5-fix-make-test-cargo-2026-12-18.log`，首行记录了门禁对应的提交 `4f87e01`）。新增 31 条测试。合并到本地 `master` 后重跑本机四包，199 通过、0 失败、0 警告。

残余风险：

- 本次修复之前就已压进状态快照的归档空间没有归属条目：它们的历史消耗不计入任何池，池看起来比实际宽裕；这些 ID 在运行期仍可被别的部门复用，账本里该 ID 的历史消耗随之改记到新部门。旧 WAL 里尚未压进快照的归档记录重放时会补上归属。代码无法回填，控制面状态里已经没有这些空间。
- 账本文件缺 `space_tokens` 或 `accounts` 字段、或被改成 `{}` 时，`read_budget_view` 返回空表，整池历史被重新发放（fail-open；网关自己从不写 `{}`）。
- `BudgetSet` 重放被拒（更早的 `SpaceCreate` 行损坏）只打印一行并跳过，该部门重启后静默变成"不限"。
- 旧 WAL 里"归档仍有子空间的父空间"的记录重放时仍会造出孤儿空间；存量孤儿不会被修复，孤儿的消耗不计入任何池。
- 旧 WAL 里跨部门复用 ID 的记录重放语义未改；归档 → 跨部门复用 → 父链断开 → 再归档的四步链下，旧归属条目会"复活"，把消耗记回原部门。
- 网关崩溃在"写日志、未写快照"的窗口内，账本快照少算（生产网关每条都压缩，窗口极窄）。
- 僵尸记录约 10 秒内仍占额度，预算紧时阶段推进或重试可能短暂被拒；预算拒绝发生在重试或推进已终止旧 Agent 之后，工单停在"旧 Agent 已终止、状态仍 Running"，需再次重试或推进。
- 池只统计经 factoryd 派发且带 `rongos.space` 标签的 Agent；底座直接拉起的 Agent 不计。
- factoryd 的 `RONGOS_GATEWAY_LEDGER`（默认 `/var/lib/rongos/gateway/ledger.json`）与网关的 `RONGOS_LEDGER_PATH` 不一致，或网关从未启动过（账本文件不存在）时，有池部门的每一次派发都被 `EAGAIN` 拒绝。
- 调低池不影响在跑的 Agent，没有回收动作；池没有周期概念，用完由管理员调高。
- `SpaceSetBudget` 设 0 是取消池；归档部门空间不清除它的池。
- `check_budget` 里"本次请求的 token 配额为 0 → `EINVAL`"的分支经 `dispatch_task` 走不到（六个角色的默认 tokens 恒非零），只由直接调私有方法的测试覆盖。

延后项（终审判定不阻断合入）：

- 无池部门"不查底座"没有测试钉住，只钉住了不读账本。
- `SpaceSetBudget` 的审计记录没有测试断言。
- 两个 HTTP 路由臂本身没有测试覆盖，路径或标志写反时全量套件仍全绿。
- `SpaceBudget` 对无池部门也读账本与底座，读不到时回 `EAGAIN`。
- 并发测试自己持服务锁，只验占用累计，不验锁纪律。
- 归档有子空间与"底座或账本读不到"共用 `EAGAIN`（HTTP 都是 409）。
- `parse_budget_request` 的布尔参数 `set` 在调用点不透明；`http.rs` 有两行超过 100 列。
- `BudgetStore` 的归档表只增不减，`department_members` 每次派发全表扫一遍。
- 新增测试的临时目录不清理；WAL 往返测试的重放半段没有断言快照文件不存在。

### 10.14 P1-1 特权容器 EROFS 实测（2026-12-18）

分支 `chore/p1-1-privileged-erofs-evidence`，基线本地 `master` `e142875`；未合入本地 `master`、未推送 origin。

实测命令（与 `make test-cargo` 相比只多了 `--privileged` 与 `P1_REQUIRE_REAL_EROFS=1`）：

```
docker run --rm --privileged --platform linux/amd64 \
  -v <repo>:/w -v <home>/.cargo/registry:/usr/local/cargo/registry -w /w \
  -e P1_REQUIRE_REAL_EROFS=1 rongos/build sh -c \
  'rustup target add x86_64-unknown-linux-musl && cargo test -p agentd --target x86_64-unknown-linux-musl --offline --test a1_labels_mounts -- --nocapture'
```

结果：`exit=0`；`p1_labels_and_ro_mounts_real_agentd` 通过，打印 `REAL Linux CLONE_NEWNS ro_mount EROFS verified (exit=0)!`。`p1_ro_mount_child_helper` 在父进程里是 `ignored`，它作为子 Agent 在真实 `CLONE_NEWNS` + 只读绑定挂载里运行：读 `/mnt/rongos/p1-kb-<pid>/spec.txt` 成功，写 `tamper.txt` 返回 `EROFS(30)`，退出码 0 由父测试断言。日志 `docs/superpowers/audits/evidence/p1-1-privileged-erofs-2026-12-18.log`，首行记录了提交 `e142875`、树 `3a2581a`、Docker 29.8.2 与镜像 digest `sha256:04fb3fac…`。

这次实测证明了什么、没证明什么：

- 证明了 10.8 第 4 项与 P1 硬门禁 1 的字面条件：真 Linux 容器内 `ro_mounts` 写入返回 `EROFS`，且有日志存档。设了 `P1_REQUIRE_REAL_EROFS=1` 之后，无权限拉起只读挂载会 panic，不再走"无权限则跳过"的分支。
- 没证明"DEEP 挂起重启恢复后挂载依然只读有效"：工程项 1 的这一条仍没有测试。
- 子 Agent 的标准输出进的是容器内的 Agent 日志，测试结束时随临时目录删除，所以存档里没有子进程自己的 `test p1_ro_mount_child_helper ... ok` 那一行；证据是父测试的断言与上面那行标记。
- 门禁计数（10.1 的 7 达成 / 3 部分 / 4 未达成）没有因这次实测重算。

### 10.15 P2 沙箱 / 跨 agentd 重启 / 真实上游实测（2026-12-18）

分支 `feat/p2-sandbox-deep-gate`，基线本地 `master` `c3ecd6f`；未合入本地 `master`、未推送 origin。计划 `docs/superpowers/plans/2026-12-18-rongos-p2-sandbox-deep-gate.md`。测试文件经任务级评审后修订了 7 处（清单见计划文档的“评审后修订”），下面记录的是修订后那次门禁的结果。

新增 `agentd/tests/p2_deep_gate_sandbox_restart.rs`（`#[ignore]`），与 `p2_workflow_deep_gate.rs` 并存，后者一字未改，常规门禁不受影响（最终树 `b4d7d78` 上 `make test-cargo` 退出码 0，303 通过、0 失败、3 忽略；新测试在常规门禁里只以 ignored 出现；日志 `docs/superpowers/audits/evidence/p2-regular-gate-make-test-cargo-2026-12-18.log`）。

实测命令：

```
docker run --rm --privileged --cgroupns=host --platform linux/arm64 \
  -v <repo>:/w -v <home>/.cargo/registry:/usr/local/cargo/registry -w /w \
  -e P2_UPSTREAM_URL=http://host.docker.internal:11434/v1/chat/completions \
  -e P2_UPSTREAM_MODEL=qwen4:latest \
  -e P2_UPSTREAM_KEY=ollama \
  -e P2_ALLOW_CHECKPOINT_WIPE=1 \
  rongos/build-arm64 sh -c \
  'rustup target add aarch64-unknown-linux-musl && cargo build -p agent-worker --target aarch64-unknown-linux-musl --offline && cargo test -p agentd --target aarch64-unknown-linux-musl --offline --test p2_deep_gate_sandbox_restart -- --ignored --nocapture --test-threads=1'
```

结果：`exit=0`，`test result: ok. 1 passed; 0 failed; 0 ignored`，用时 26.50 秒。日志 `docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log`，首行记录了提交 `b4d7d78`、树 `a8e1a20`、Docker 29.8.2 与镜像 digest `sha256:5175549f…`。

门禁 2 的三件事与实测到的证据（日志里的 `p2_sandbox:` 行）：

| 门禁 2 的三件事 | 实测到的证据 |
|---|---|
| 开沙箱 | 六个 worker 进程各有一行 `p2_sandbox: aid=N pid=P netns="net:[…]" ifaces=["lo"] seccomp=2 no_new_privs=1`：`aid=1`、`aid=2`（重启前）、`aid=2`（重启后的续跑进程）、`aid=3`、`aid=4`、`aid=5`。测试断言 worker 与测试进程的网络命名空间不同、网卡列表只有 `lo`、`Seccomp: 2`、`NoNewPrivs: 1`。日志里不同进程出现相同的命名空间编号是先后复用（前一进程退出后命名空间销毁），每次断言比的都是当时测试进程自己的命名空间 |
| 跨 agentd 重启续跑 | `agentd restarted; aid=2 still SUSPENDED deep=1 pid=None`；随后 `aid=2 resumed from checkpoint on the restarted agentd and exited 0` |
| 真实上游 | 证据行 `p2_sandbox: upstream=http://host.docker.internal:11434/v1/chat/completions model=qwen4:latest`；网关启动行 `provider=OpenAi, upstream=http://host.docker.internal:11434/v1/chat/completions, model=qwen4:latest`；`ledger dept-sbx tokens=5473`，账本里只有 `dept-sbx` 一个空间，各 Agent 用量之和等于 5473 |

这次实测证明了什么、没证明什么：

- 证明了 10.8 第 5 项与 P2 硬门禁 2 的字面条件：真实 agentd（独立子进程，`RONGOS_SANDBOX=1` + `RONGOS_CGROUP=on`）、真实 gateway、真实 factoryd、真实 worker 二进制跑通五态到 `Completed`；`aid=2` 在真实推理途中 DEEP 挂起，`kill -9` agentd 后重启，状态由 `entry.toml` 重建，审批与 resume 发生在重启后的进程上；上游是真实模型。
- cgroup：agentd 以 `RONGOS_CGROUP=on` 运行，cgroup 创建失败即拒绝拉起（`agentd/src/server.rs:576-580`），worker 正常拉起说明每个 Agent 的 cgroup 都建成了；测试没有断言限额本身，也没有做超限行为测试。容器必须带 `--cgroupns=host`，默认 cgroup 命名空间下这一步会失败。
- 工具调用：五个阶段的日志都是 `[worker] done steps=1`，没有任何 `[worker step=` 行（测试对两者都有断言）。
- 没证明工程项 4 的真实需求场景：五个阶段模型都只回了一句话，没有调用任何工具，没有改文件，没有跑 `cargo test`。
- `run_cmd`：角色配置给 `ai-code` 与 `ai-test` 开了 `allow_exec`（`factory/core/src/roles.rs:122`、`:138`，factoryd 据此传 `--allow-exec`），这两个阶段的模型被提供了 `run_cmd` 工具但没有调用；"在沙箱内执行命令"这条路径这次没有被实际走到。
- 沙箱的两个限制这次没有覆盖：测试没有断言挂载命名空间与只读挂载；worker 未降权（测试未设 `RONGOS_AGENT_UID` / `RONGOS_AGENT_GID`，沙箱内仍是 uid 0），模型若调用 `run_cmd` 就是在沙箱里以 root 执行。
- 没覆盖 MCP / Tool Proxy 路径（P2-1 维持原判定）；测试没有注册任何工具插件。
- factoryd 与 gateway 是测试进程内的真实代码，不是独立进程；只有 agentd 是独立进程并被重启。
- 只在 aarch64 实测；x86_64 容器在 Rosetta 下 seccomp 不可用，这条门禁没有 x86_64 覆盖。
- 只跑了一次、一个模型（`qwen4:latest`，思考型）。模型行为不确定：思考阶段网关不向 worker 转发 chunk，测试等日志出现内容后才暂停，暂停前一刻复查 worker 是否仍在推理；模型答得太快时会以专用信息失败。门禁命令要求显式设 `P2_ALLOW_CHECKPOINT_WIPE=1`，因为测试会清空硬编码的 `/var/lib/rongos/agents`。
- 门禁计数（10.1 的 7 达成 / 3 部分 / 4 未达成）没有因这次实测重算。10.3 的“复核判定”列是 2026-12-17 的结论；路线图门禁 2 的勾选以 2026-12-18 复测为准。

Open item（待用户裁定，本轮未动）：`agentd/tests/p2_factory_real_mcp.rs` 注册 `ToolTransport::McpStdio`（真实 `mcp-fs-git` 子进程），与"测试用的工具插件一律 `mcp_http` + 不可达 URL（`http://127.0.0.1:1/`），不允许 `mcp_stdio`"的约束冲突。本轮按用户指示不动该文件。

### 10.16 P3-a 工具服务层（2026-12-18）

分支 `feat/p3-tool-service-layer`，基线本地 `master` `8541e16`；已于 2026-12-18 快进合入本地 `master` `c0de517`、分支已删除、未推送 origin。计划 `docs/superpowers/plans/2026-12-18-rongos-p3-tool-service-layer.md`（设计裁定 R-1..R-8 与执行中改正的七处计划缺陷见该计划）。

**交付内容**

| 部分 | 内容 |
|---|---|
| 客户端 | `factory/toolbus/src/mcp_http.rs`：`mcp_http` 传输升级为真实 MCP Streamable HTTP（协议版本 `2025-03-26`）。每次调用一个独立会话：`initialize` → `notifications/initialized` → `tools/call`，结束时若服务端给过 `Mcp-Session-Id` 就尽力 `DELETE`。支持 JSON 与 SSE 两种响应，响应上限 4 MiB，不重试。令牌只从 root:root、权限不含组/其他位的密钥文件读取，文件不合规时调用失败，不降级为匿名；不读环境变量代理 |
| 健康检查 | `mcp_http` 插件的 `ToolHealthCheck` 改为真实探活（`initialize` + `tools/list`，核对清单声明的方法齐全）；`ToolReload` 仍只校验并整体换表 |
| 工具服务 | 新 crate `rongos-toolsvc`（`toolsvc/`）：手写 HTTP/1.1 服务器、JSON-RPC 会话（上限 64、TTL 60 秒）、Bearer 鉴权、第一个真实后端 `kb_search`（BM25 全文检索，索引按内容摘要版本化，原子落盘）。随包 `deploy/systemd/rongos-toolsvc.service` 与 `deploy/install-toolsvc.sh` |
| 热替换 | 派发时把"槽位 → 插件"快照绑进授权；在跑 Agent 一直用快照里的插件，新派发用新注册表，重启后从 WAL 恢复的授权按当前注册表解析 |
| 随包清单 | 只剩 `deploy/tools.d/stage1-kb-docs.toml`（`mcp_http` → `http://127.0.0.1:9200/mcp`）；三份指向 `rongos-mcp-tools` 的玩具清单已删；新增 `factory/toolbus/tests/deploy_manifests.rs` 做静态校验 |

**实测**

提交与树见各日志首行。三条命令都在修复波之后的代码树 `6e72d9c` 上跑；其后只提交了文档与证据日志。

- 常规门禁 `make test-cargo`（x86_64 容器）：退出码 0，393 通过、0 失败、3 忽略，warning 0。日志 `docs/superpowers/audits/evidence/p3-make-test-cargo-2026-12-18.log`。
- aarch64：与 `make test-cargo-aarch64` 相同的预构建，再加 `cargo test --workspace --no-run`（`RUSTFLAGS="-D warnings"`）：退出码 0，warning 0。日志 `docs/superpowers/audits/evidence/p3-aarch64-build-2026-12-18.log`。aarch64 上只编译，没有跑测试。
- 工具服务冒烟（容器内真实 TCP，不经 factoryd）：带令牌的 `probe` 返回 `server=rongos-toolsvc tools=kb_search`；两次 `kb_search` 各命中一份文档并带 `index_revision`；不带令牌的 `probe` 得 401；未知工具得 `-32602`；索引文件权限 0600；代理环境变量指向死端口时 `probe` 仍成功（客户端不读环境变量代理；修复前同一探活以 `Connection refused` 失败）。日志 `docs/superpowers/audits/evidence/p3-toolsvc-smoke-2026-12-18.log`。
- 在跑 Agent 跨热替换：`agentd/tests/p3_hotswap_running_agent.rs` 通过（agentd + gateway + factoryd + worker 全链路，脚本上游）。不重启 agentd/factoryd，两次热替换 `kb.docs` 槽位后，在跑 Agent A 的两次调用都记在旧插件 `kb-v1` 上，新派发的 B 记在新插件 `kb-v2` 上。

**证明了什么、没证明什么**

- **P3-1**（`tools.d` 无占位、真 `initialize` 探活）：清单层面达成。没有占位二进制，随包清单指向真实可编译产物，并有静态校验测试守护。"经 `ToolHealthCheck` 对真实服务探活"没有在 factoryd 内实测：探活与冒烟示例用的是同一个函数，但全链路测试里的插件按约束是不可达 URL，探活报不健康。
- **P3-2**（五态每态真实后端）：未达成。只有项目管理态的 `kb.docs` 槽位有真实后端；架构设计态、开发构建态、质量验证态、运行维护态没有随包工具。端到端验收（真实模型 → 阶段 Agent → Tool Proxy → 真实工具服务）没有跑，受"测试用的工具插件一律不可达 URL"约束阻塞，待裁定。原证据 `p3_toolchain_hotswap.rs` 已随玩具清单删除。
- **P3-3**（热替换零停机、在跑 Agent 零中断）：字面达成。没证明的是在跑 Agent 在替换后对旧插件的一次**成功**调用——旧插件 URL 不可达，A 的两次调用都记为 `allowed: true` + `tool_error`。
- 快照语义的后果：热替换不能再收紧在跑 Agent 的任何东西——换掉的白名单、撤销的令牌文件、删掉的方法对已在跑的 Agent 仍然可用；要立刻切断得撤销授权或终止 Agent。快照只在 factoryd 进程内有效。
- systemd 单元与安装脚本只做了语法检查和容器内路径演练（安装、令牌 `600 root:root`、二次安装保留令牌、已安装的二进制能启动），没有在真实 systemd 上启动过；`SystemCallFilter=@system-service` 是否覆盖工具服务用到的系统调用无法静态确认。
- `rongos-toolsvc` 是手写 HTTP/1.1 服务器：只支持 `Content-Length` 请求体，不支持 `Transfer-Encoding` 与 `Expect: 100-continue`，每个响应后关闭连接。
- 真实 TCP 传输（`UreqTransport`）只由冒烟示例验证，没有自动化测试；客户端与服务端的协议对接由内存流测试覆盖。
- 索引复用靠 `(路径, 大小, mtime)` 判断，同一 mtime 时刻内等尺寸的修改可能不被察觉；索引在锁内重建，大语料下查询会等重建完成。
- 10.1 的门禁计数没有因本轮重算；10.3 的"复核判定"列是 2026-12-17 的结论。

**与约束的冲突登记**

约束原文："宿主侧不得新增任何执行命令的路径。测试用的工具插件一律 `mcp_http` + 不可达 URL（`http://127.0.0.1:1/`），不允许 `mcp_stdio`。"

- 本轮新增的测试（`p3_hotswap_running_agent.rs`、`deploy_manifests.rs`、`toolsvc/tests/mcp_wire.rs`、`mcp_http.rs` 的单元测试）没有 `mcp_stdio` 插件，没有可达的工具插件 URL，不监听端口（对接测试走内存流）。
- 改动的既有断言一处：`factory/daemon/tests/h2_tool_call_outside_lock.rs` 里两条"不可达 URL 的 `mcp_http` 插件探活为健康"翻转为"不健康"（真实探活的必然结果，各加一行带日期的注释）。
- 既有、本轮未动、仍与约束冲突的：`agentd/tests/p2_factory_real_mcp.rs`、`factory/toolbus/tests/health_check.rs`、`factory/toolbus/tests/tool_binaries.rs`、`factory/daemon/tests/c1_tool_proxy_capability.rs`、`factory/daemon/tests/c2_control_plane_auth.rs`、`factory/toolbus/src/proxy.rs` 的单元测试仍注册 `mcp_stdio` 插件；`factory/daemon/tests/h2_tool_call_real_process.rs` 用测试进程内可达的 `mcp_http` 端点（H2 轮引入，本轮只做协议适配）。
- `mcp_stdio` 传输代码与其余测试本轮未动。

**整分支终审与修复**

五个任务级评审之后做了一次整分支终审：0 Critical、2 Important、7 Minor，结论是可接受。两条 Important 都在随后的唯一一轮修复里改掉：

- 客户端沿用 ureq 的环境变量代理：factoryd 的环境里有 `http_proxy` 且 `NO_PROXY` 不含回环时，`Authorization: Bearer <令牌>` 会随请求发给代理，调用同时失败。修复前实测：代理变量指向 `127.0.0.1:1` 时探活以 `Connection refused` 失败。修复是显式关闭代理；工具服务恒在本机回环。
- 发布归档带了工具服务的 systemd 单元（被 `*.service` 通配带入），却没带它的二进制、安装脚本和清单，从发布包无法安装工具服务。修复是把这三样一并打进归档，缺二进制时打包直接报错。

同一轮修复还处理了 8 条延后项：旧清单字段 `auth_header_env` 的迁移错误、客户端格式化、两条测试的时序与会话回收、`accept` 持续失败时的空转、随包清单 lint 的三条断言、安装脚本的祖先目录权限、令牌临时文件的清理。升级机残留的玩具清单改为安装时检测并警告（不自动删除）。

**已知限制与延后项（Minor，未修）**

终审列出的 37 条延后项里 8 条已在修复波修掉；其余 29 条与终审新发现的 7 条 Minor 全部接受为已知限制（其中"升级机残留玩具清单"一条改为安装时检测并警告，不在表里）。下表另含四条部署与验证上的限制（真实 TCP 传输与 SSE 的覆盖、`SystemCallFilter` 未验证、factoryd 必须以 root 运行、安装脚本退出清理的退出码）。

| 位置 | 限制 |
|---|---|
| `mcp_http.rs` | 探活分支与执行器分支没有直接的单元测试（经全链路测试与冒烟间接覆盖）；探活的"服务端缺方法"分支没有测试 |
| `mcp_http.rs` | 若干边界没有测试 |
| `mcp_http.rs` | 令牌文件权限报错写"必须是 0600"，实际检查是 `mode & 0o077 == 0` |
| `mcp_http.rs` | 会话号校验排在协议版本校验之前，报错顺序与文档不一致 |
| `mcp_http.rs` | 响应体读取阶段的超时记成 `tool_error` 而不是 `timeout`，只影响审计分类 |
| `mcp_http.rs` | 真实 TCP 传输没有自动化测试，只由冒烟示例验证；SSE 解析没有对真实服务端跑过（服务端从不发 SSE） |
| `toolsvc/src/http.rs` | 早期错误响应（413/431/411/Expect、503）在大请求体下可能被 TCP RST 吞掉；客户端的请求体远小于 1 MiB |
| `toolsvc/src/auth.rs` | `load_token_file` 先 stat 再读；令牌文件在 root-only 目录里 |
| `toolsvc/src/auth.rs` | 权限报错措辞与客户端那条相同 |
| `toolsvc/src/http.rs` | 401 没有 `WWW-Authenticate` 头 |
| `toolsvc/src/mcp.rs` | 显式 `"id": null` 的请求被当作请求处理 |
| `toolsvc/src/http.rs` | 请求体截断或读超时时不发响应直接关连接 |
| `toolsvc/src/auth.rs` | auth 测试的临时路径只用 pid |
| `toolsvc/src/mcp.rs` | JSON-RPC 输入校验偏松：不检查 `jsonrpc` 字段与 `Content-Type`，标量体回 `-32700` 而不是 `-32600` |
| `toolsvc/src/mcp.rs` | 协议版本协商对不支持的版本回错误，而不是回一个自己支持的版本（规范措辞未离线核实；两端都钉死在 `2025-03-26`） |
| `toolsvc/src/auth.rs` | 令牌比较泄露长度；两端加载器只拒控制字符、不拒非 ASCII |
| `rongos-toolsvc.service`、`kb.rs` | 单元没有 `MemoryMax`；索引文件整读整解析，没有大小上限 |
| `toolsvc/src/kb.rs` | 片段读取失败会让整次检索失败（窗口是扫描之后、排序之前文件被删） |
| `toolsvc/src/kb.rs` | `path_prefix` 是原始字符串前缀：`a` 也匹配 `abc.md`，按目录限定时要以 `/` 结尾。它只用于 `starts_with`，不参与拼路径 |
| `toolsvc/src/kb.rs` | 索引 rename 前没有 `fsync`；掉电最坏是索引损坏后重建 |
| `toolsvc/src/kb.rs` | 临时索引文件名只用 pid |
| `toolsvc/tests/mcp_wire.rs` | 对接测试的临时目录只在成功路径删除 |
| `toolsvc/src/kb.rs` | 分词后为空的查询（如 `!!!`）返回空结果而不是报错 |
| `toolsvc/src/kb.rs` | 只对最后一级路径用 `O_NOFOLLOW`；中间目录被换成符号链接时，root 身份的服务可能读到根目录之外。默认部署下知识库根是 0700 root，没有可利用的写权限 |
| `factory/toolbus/src/proxy.rs` | `prepare` 第 2 步重复查一次授权并克隆整个插件 |
| `factory/toolbus/src/proxy.rs` | 快照缺槽位时 `no_plugin` 的提示文字仍说"槽位 X 当前无已注册插件"；生产路径走不到（槽位与快照出自同一份解析结果） |
| `factory/toolbus/src/proxy.rs` | `grant_bound` 不校验快照的键覆盖槽位；唯一调用点是派发 |
| `agentd/tests/p3_hotswap_running_agent.rs` | 上游线程里的断言失败只表现为轮询超时 |
| `agentd/tests/p3_hotswap_running_agent.rs` | 测试清理只在成功路径执行 |
| `agentd/tests/p3_hotswap_running_agent.rs` | 日志断言只读最后 200 行 |
| `agentd/tests/p3_hotswap_running_agent.rs` | 全链路测试走的是锁内入口（`handle_uds`），不是生产的放锁入口（`handle_uds_unlocked`）；放锁执行那一段由 `h2_tool_call_real_process.rs` 覆盖 |
| `deploy/install-toolsvc.sh` | 脚本按自身位置定位仓库根，经符号链接或拷到仓外调用时 glob 不匹配、裸报错退出 |
| `deploy/install-toolsvc.sh` | `SKIP_SYSTEMD=1` 或覆盖路径时仍无条件打印 `systemctl enable --now` |
| `deploy/install-toolsvc.sh` | 同名令牌临时文件已存在时只截断不改模式（目录 root-only） |
| `deploy/install-toolsvc.sh` | 退出清理里的 `rm -f` 若失败（临时令牌文件存在且删不掉），会把脚本退出码改成 1；只在 `$ETC` 不可写的异常情况下可达 |
| `rongos-toolsvc.service` | `SystemCallFilter=@system-service` 是否覆盖工具服务用到的系统调用，没有在真实 systemd 上验证 |
| 部署前提 | factoryd 必须以 root 运行：客户端要求令牌文件属于 root:root。factoryd 目前没有 systemd 单元；将来若配非 root 用户，`kb.docs` 槽位的每次调用与探活都会以"令牌文件必须属于 root:root"失败 |
| 快照语义 | 已写进上面的"证明了什么、没证明什么"：热替换不能再收紧在跑 Agent 的任何东西，快照只在 factoryd 进程内有效 |
