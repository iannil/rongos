# rongos 应用层生产就绪审计报告

> 日期：2026-12-17  
> 审计对象：工作区中未提交的应用层实现（`factory/*`、底座 A1 增量、`agentd/tests/a1_labels_mounts.rs` 与 `p2_*`–`p5_*`、`deploy/tools.d/`）  
> 代码基线：审计时为 `master` HEAD `63ff042`，应用层改动全部未提交；现已提交并合入本地 `master` `c799b0b`（未推送 origin），C1、C2 的修复状态见各自小节  
> 结论：**NO-GO，应用层不具备生产发布条件**  
> 关联文档：[生产级路线图（P1–P6）](../plans/2026-12-17-rongos-app-production-roadmap.md) · [应用层架构设计](../specs/2026-12-17-rongos-application-layer-design.md)

---

## 1. 结论

应用层未达到生产就绪。`factory/*` 是一套能跑通端到端演示的原型：五态流水线、DEEP 审批门禁，Tool Proxy、Web 门户都有真实进程参与的集成测试，本机 19 个单元测试全部通过。但它存在三个阻断级安全缺陷，持久化与并发方面有多处高危问题，运维交付（P6）完全未开始。路线图 P1–P5 的勾选与代码实际能力不符，已按本报告修订。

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
| H5 | 空间配额只是单 Agent 上限，没有部门级预算池与派发前余额校验 | `lib.rs:802` |

## 6. 中等问题

- **M1 定价**：“历史校准”是估算值与全局平均的对半混合（`metrics.rs:113`），单价由调用方传入。没有分位数、阶段耗时、一次通过率、复用率、预算水位。
- **M2 工具链**：所谓真实后端是子串检索、关键词存在性检查、4 条规则的密钥扫描、`sh -c`、HTTP GET。Git/Issue、依赖漏洞与静态扫描、三库与制品库、流水线、测试报告解析、性能压测、发布器都没有接入。
- **M3 分厂**：所谓固件包是 worker ELF 的拷贝加 `SHA256SUMS` 和 `ab-slot.json`，没有交叉编译、QEMU、启动与回滚验证。分厂 B 的“应用”是回显脚本，部署引擎只有清单里的一个布尔值（`lines.rs:98`）。构件无 SHA-256 校验与版本兼容检查。组装不再在宿主运行（已修，见 C4 小节）。
- **M4 六类助手**：角色提示是 worker 里的一句话（`main.rs:338`），无结构化输出校验。
- **M5 审计**：内存审计列表无限增长；每次请求只落盘最后一条工具审计，`ListTools` 会重复写入上一条（`lib.rs:624`）。
- **M6 P2 证据**：脚本 LLM、未开沙箱。P2 工程项 4 的“真实需求、编码改文件、跑 cargo test”场景没有跑过。
- **M7 门户**：缺工单创建/推进/挂起、任务派发、运行工单生命周期、资产注册/晋升/检索、工具注册/重载、审计页、Agent 树与日志终端。P4 测试用手写账本和预置工单。
- **M8 运维**：版本为 0.1.0。`ci.yml` 不构建 `factory-toolbus`，提交后 p2 / p3 / p5 会因缺二进制失败。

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
