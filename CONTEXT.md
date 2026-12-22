# rongos — Project Blueprint

> 本蓝图最初由 `fde-architect` 基于 `a610f3a` 逆向生成，已由 `fde-reconcile` 校准至 `HEAD 5140b28`（M1–M13 与 `v0.2.1` F4 修正），作为后续 FDE 开发与验收的单一事实源。
> 标注约定：`[observed]` = 代码/spec 实证；`[inferred]` = 结构推断；`[gap]` = 已知缺口。

---

## 系统全景 / System Overview `[observed]`

- **项目类型**: AI Native 操作系统研究原型（最小可启动 Linux 镜像 + 用户态系统守护进程 + ABI 库 + Shell + 演示 Agent 集）
- **一句话描述**: 以 "Agent 是 OS 第一公民" 为核心命题，通过 ABI 先行（用户态模拟）实现可启动、可测试的 agent 生命周期、配额、深度挂起、推理网关与本地智能层。
- **技术栈**:
  - **系统组件语言**: Rust（Cargo workspace，edition 2021，resolver 2），全静态 musl 链接部署至 initramfs
  - **核心依赖**: `serde` / `serde_json`、`toml`、`libc`、`ureq`（rustls 内嵌根证书）
  - **内核与根文件系统**: Linux LTS 最小配置（`kernel/rongos*.cfg`，启用 cgroup v2 与 `CONFIG_EXT4_FS=y`）+ BusyBox 静态 init + `image/init.sh`
  - **本地推理引擎**: `llama.cpp`（`llama-server` 静态 musl 构建）+ `Qwen3-0.6B` Q8 GGUF（落 ext4 独立模型盘）
  - **构建与虚拟化**: GNU `Makefile`、Docker（`rongos/build` x86_64/arm64 构建容器）、QEMU（`qemu-system-x86_64` / `qemu-system-aarch64`，支持 macOS `hvf` 加速）
- **架构红线 / Architectural Rules**:
  1. **ABI 先行与零侵入切换**：应用与 agent 仅经 `librongos` 调用原语，禁止绕过 ABI 直接依赖 `agentd` 内部状态。
  2. **单一裁决者**：`agentd` 是生命周期与配额的唯一裁决者；`health` 等智能服务必须经公开 ABI 与用户同权同责，零特权后门、不内嵌智能进 `agentd`。
  3. **硬分层路由**：系统自身行为（`agsh` NL、`health`）只走本地推理且不经 `gateway` 记账；agent 推理任务默认走 `gateway` 远端上游，仅显式 opt-in 才回落本地。
  4. **诚实降级**：本地模型/网关/API Key 缺席时明确报错并保持确定性能力面可用，严禁静默吞错或冒充成功。
  5. **原子持久化与权限收紧**：`checkpoint`、`entry.toml`、`ledger.json` 必须经临时文件 + `rename` 原子落盘；checkpoint 目录 `0700`、文件 `0600`；bundle 入口禁止路径逃逸与越界 symlink。
  6. **模型落盘原则**：模型权重与 `llama-server` 落独立 ext4 数据盘，严禁打入 `initramfs` 或提交进 Git 仓库。

---

## Unix 系统层与应用边界 `[observed]`

内核负责进程、隔离和资源限制。`agentd` 管理 Agent 生命周期，`gateway` 管理模型路由与记账，`agsh` 和 `librongos` 使用公开的 Unix 套接字协议。系统健康检查和基础 Agent 的启动、等待不依赖应用注册表、工厂状态或 Portal。`make test-system-layer-without-apps` 在独立的临时目录中启动实际进程，验证 `/healthz`、`/metrics` 和应用校验失败后的系统可用性。该测试关闭 cgroup，不覆盖内核启动或 PID 1。

应用使用 macOS 风格的 `.app` 目录。`rongos-app` 管理 `/Applications/<id>.app` 和 `/var/lib/rongos/apps/registry.json`，数据目录为 `/var/lib/rongos/apps/<id>`。配置、缓存、日志与运行态分别位于 `/etc`、`/var/cache`、`/var/log`、`/run` 下的 `rongos/apps/<id>`。Agent 的 `manifest.toml` 与应用的 `Contents/Info.plist` 是两份独立契约。

`deploy/install-app.sh` 在修改注册表之前持久化版本、目标服务集合及原清单。再次安装或卸载会读取注册表，已提交的版本向前完成发布，未提交的版本取消意图。发布通过同一文件系统内的硬链接独占创建目标。服务停用须校验实际生效的文件，清单缺失时不得据此推断服务已退出。管理员保留文件的记录与安装器所有权分开存储。`systemd` 重载成功后才提交清单。

`factoryctl app reload` 从已启用且架构、内容摘要均通过校验的应用构建工具及资源目录。`app resources` 返回 Agent、Skill、Rule 与产线声明的来源和相对路径。声明的载入不启动 Agent，也不执行规则。实际调用仍受运行时授权和 Tool Proxy 约束。详见[应用架构规格](docs/superpowers/specs/2026-12-20-rongos-unix-system-app-bundle-architecture.md)和[部署说明](deploy/README.md)。

## 核心数据字典 / Core Data Dictionary `[observed]`

### 1. `Quota`（`abi/src/lib.rs`）
| 字段 | 类型 | 约束 / 语义 | 说明 |
|---|---|---|---|
| `cpu_ms` | `u32` | 默认 `1000`，`0` = 请求未指定 / manifest 不限 | 每秒可用 CPU 毫秒数（cgroup `cpu.max`） |
| `mem_bytes` | `u64` | 默认 `256 MiB`，`0` = 请求未指定 / 不限 | 内存上限字节（cgroup `memory.max`） |
| `wall_ms` | `u64` | 默认 `0`（不限时），不继承 | 墙钟预算毫秒，自 spawn 起算 |
| `tokens` | `u64` | `#[serde(default)]`，`0` = 不限 | Token 声明预算，余额归 `gateway` 账本 |
| `pids_max` | `u32` | `#[serde(default)]`，`0` = 不限，支持 `inherit` | 最大进程/线程数（M6，cgroup `pids.max`） |
| `disk_bytes` | `u64` | `#[serde(default)]`，`0` = 不限，支持 `inherit` | 状态/检查点目录磁盘上限字节（M6，超限返 `EAGAIN`） |

### 2. `AgentSpec` & `Manifest`（`abi/src/lib.rs`, `agentd/src/manifest.rs`）
| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| `bundle_path` | `String` | 必填，含 `manifest.toml` | Agent 包目录路径 |
| `parent` | `Aid` (`u32`) | `0` = 挂靠 init | 父 agent ID |
| `quota` | `Quota` | 与 manifest/默认合并 | 请求配额 |
| `inherit` | `bool` | `true` 时对 cpu/mem/pids/disk 做 0 感知 `min` | 是否继承父配额 |
| `priority` | `i32` | v0 仅记账 | 优先级 |
| `args` | `Vec<String>` | 可选 | 传给入口二进制的命令行参数 |

`manifest.toml` 字段：`name`, `entry`, `quota_cpu_ms?`, `quota_mem_bytes?`, `quota_wall_ms?`, `quota_tokens?`, `quota_pids_max?`, `quota_disk_bytes?`, `privileged?`, `entry_sha256?`, `net_isolated?`, `mnt_isolated?`, `seccomp?`, `no_new_privs?`, `run_uid?`, `run_gid?`。

### 3. `Agent` & `AgentInfo`（`agentd/src/table.rs`, `abi/src/lib.rs`）
| 字段 | 类型 | 持久化 / 导出 | 说明 |
|---|---|---|---|
| `aid` | `Aid` (`u32`) | 单调递增，从 1 起永不复用 | Agent 全局唯一标识 |
| `parent` | `Aid` | 导出至 `AgentInfo` / `entry.toml` / `agentd-runtime.json` | 父 aid（孤儿重挂 `0`） |
| `name` | `String` | 导出 | 来自 manifest |
| `state` | `AgentState` | `New \| Running \| Suspended{deep} \| Zombie \| Dead` | 生命周期状态（`Display` 为单一显示事实源） |
| `quota` | `Quota` | 导出 | 生效配额 |
| `pid` | `Option<u32>` | 运行时 + 崩溃快照 | 对应 Linux PID（DEEP 挂起/退出后为 `None`） |
| `exit` | `Option<ExitStatus>` | `code`, `signal`, `reason: ExitReason` | 退出信息（`Normal` / `WallClockExceeded` / `OomKilled` / `ParentKilled` / `QuotaExceeded` / `Other`） |
| `cgroup` / `wall_deadline` / `zombied_at` / `escalating` / `adopted` / `privileged` | 运行时字段 | 仅 `agentd` 内存（核心字段另落 `agentd-runtime.json`） | cgroup 路径、墙钟定时器、僵尸宽限计时（10s）、SIGTERM 防重入、崩溃接管标志、特权服务标志 |

### 4. `Entry` & 运行时快照（`agentd/src/checkpoint.rs`, `agentd/src/runtime.rs`）
| 文件 / 字段 | 类型 | 说明 |
|---|---|---|
| `agents/<aid>/entry.toml` | `Entry` | DEEP 挂起跨重启重建最小表快照（`name/parent/quota/args/bundle_path/suspend_deep`）；离开 DEEP 时删除 |
| `agentd-runtime.json` | 运行时快照 | M6 新增，`agentd` 崩溃重启后 `adopt_live` 接管活体进程并恢复 `next_aid` |

### 5. `Ledger` & `LlmMessage`（`gateway/src/ledger.rs`, `abi/src/lib.rs`）
| 结构 / 字段 | 类型 | 说明 |
|---|---|---|
| `ledger.jsonl` + `ledger.json` | append-only WAL + 原子快照 | M6 升级：支持预扣（`reserve`）/ 结算（`settle`）/ 释放（`release`），防并发超刷 |
| `accounts` | `HashMap<Aid, Account>` | 按 `aid` 索引的 token 账户表（`parent` + `remaining: Option<i64>`） |
| `LlmMessage` | `{ role: String, content: Value }` | M10 新增：多轮对话与 `tool_use` / `tool_result` 消息块 |

---

## 架构模式 / Architecture Patterns `[observed]`

| 模式 | 状态 | 说明 |
|---|:---:|---|
| **ABI Shim + 用户态守护进程** | ✅ | `librongos` 暴露类 syscall 函数签名，内部经 4B 长度前缀 + JSON 帧（上限 `16 MiB`）走 UDS 调 `agentd` |
| **双平级守护进程（关注点分离）** | ✅ | `agentd` 管生命周期/cgroup/检查点，`gateway` 管 token 账本/上游推理；两本账各管各的 |
| **协作式信号状态机** | ✅ | `agentd/src/state.rs` 纯函数状态机 + `SIGUSR1` 协作深挂起标志 |
| **文件化可观测导出** | ✅ | `/proc/fs/agents/<aid>`（支持 `RONGOS_PROC_DIR`）同时作为人类/脚本视图与 `gateway` `SO_PEERCRED` PID→AID 反查数据源 |
| **硬分层本地/远端推理路由** | ✅ | 系统行为直连 guest 内 `llama-server`（127.0.0.1:8901）；agent 任务经 `gateway` 走远端（opt-in 回落本地） |
| **并发保护与 WAL 预扣账本（M6）** | ✅ | `gateway` 有界并发（`MAX_CONCURRENT_CONNS=64`）+ 重试/熔断；`ledger.jsonl` WAL + `reserve`/`settle`/`release` 防超刷；`agentd-runtime.json` 崩溃接管 |
| **进程级沙箱与统一鉴权（M7/M10）** | ✅ | `SO_PEERCRED` 统一鉴权 + `CLONE_NEWNET/UTS/IPC/NEWNS`（私有 tmpfs `/tmp`）+ 非 root UID/GID + `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` 黑名单 |
| **生产可观测（M8/M10）** | ✅ | `agentd`/`gateway` 暴露 Prometheus `/metrics`、`/healthz`、大小轮转 JSONL 审计日志与按 `aid` 采集日志（`agsh agent logs`） |

---

## 部署架构 / Deployment Architecture `[observed]`

```mermaid
graph TD
    subgraph Host["宿主 (macOS / Linux)"]
        Make["Makefile + Docker 构建容器<br/>(x86_64 / aarch64)"]
        DiskP[("persist-disk.img<br/>/var/lib/rongos")]
        DiskM[("model-disk.img (ext4)<br/>llama-server + Qwen3-0.6B")]
    end

    subgraph Guest["QEMU Guest (Linux LTS + cgroup v2 + BusyBox init)"]
        AGSH["agsh (串口 REPL / NL 入口)"]
        Health["agents/health (服务 Agent)"]
        Agents["内置 / LLM Agents<br/>(echo/counter/ckpt/llm-demo/...)"]
        Lib["librongos (ABI Shim)"]
        Agentd["agentd<br/>/run/rongos/agentd.sock"]
        Gateway["gateway<br/>/run/rongos/gateway.sock"]
        Llama["llama-server<br/>127.0.0.1:8901"]
        Proc["/proc/fs/agents/<aid>"]
    end

    Remote["Anthropic API / mock-upstream"]

    Make --> Guest
    DiskP -. virtio .-> Agentd
    DiskP -. virtio .-> Gateway
    DiskM -. virtio .-> Llama

    AGSH --> Lib
    Health --> Lib
    Agents --> Lib
    Lib -- "UDS (Request/Response)" --> Agentd
    Lib -- "UDS (LlmCall + SO_PEERCRED)" --> Gateway
    Agentd -. "Register/Unregister" .-> Gateway
    Agentd --> Proc
    Gateway -. "PID→AID 校验" .-> Proc
    AGSH -- "NL (rongos_nl=on)" --> Llama
    Gateway -- "默认远端" --> Remote
    Gateway -. "opt-in 回落" .-> Llama
```

---

## API 契约 / API Contracts `[observed]`

### 1. `librongos` ABI（`librongos/src/lib.rs` → `/run/rongos/agentd.sock`）
- `spawn(&AgentSpec) -> Result<Aid, AbiError>`
- `suspend(aid, deep: bool) -> Result<(), AbiError>`（`false`=SIGSTOP，`true`=协作 DEEP）
- `resume(aid) -> Result<(), AbiError>`
- `kill(aid)` / `kill_tree(aid) -> Result<(), AbiError>`
- `wait(aid) -> Result<ExitStatus, AbiError>`
- `info(aid) -> Result<AgentInfo, AbiError>` / `list() -> Result<Vec<AgentInfo>, AbiError>`
- `logs(aid, tail_lines) -> Result<String, AbiError>`（M10：读取 `RONGOS_AGENT_LOG_DIR/<aid>.log` 尾部，`0` 默认 100 行）
- `self_aid() -> Option<Aid>` / `checkpoint_path() -> Option<String>`
- `checkpoint(payload: &[u8])` / `checkpoint_suspend(payload: &[u8]) -> Result<(), AbiError>`
- `install_suspend_handler()` / `suspend_requested() -> bool` / `clear_suspend_requested()`
- **错误码映射**：`EPERM(1)`、`ESRCH(3)`、`EAGAIN(11)`、`EINVAL(22)`。

### 2. Gateway UDS 协议（`abi/src/lib.rs` → `/run/rongos/gateway.sock`）
- `GatewayRequest::Register { aid, parent, declared }` → `GatewayResponse::Ok`（幂等开户）
- `GatewayRequest::Unregister { aid }` → `GatewayResponse::Ok`
- `GatewayRequest::LlmCall { aid, system, prompt, max_tokens, messages?, tools?, model? }` → `GatewayResponse::LlmResult { ok, text, input_tokens, output_tokens, tool_calls? }` | `Err { code, message }`（M10 向后兼容旧帧）
- `GatewayRequest::LlmStream { aid, request_id, system, prompt, max_tokens, messages?, tools?, model? }` → `GatewayResponse::LlmChunk*` + `GatewayResponse::LlmDone { text, input_tokens, output_tokens, tool_calls?, cancelled }` | `Err { code, message }`（M11 流式 SSE 透传）
- `GatewayRequest::Cancel { aid, request_id }` → `GatewayResponse::Ok` | `Err { code: EPERM, .. }`（M11 显式取消在途流式请求，经 `SO_PEERCRED` 鉴权）
- 对应客户端函数：
  - `librongos::llm_call(system, prompt, max_tokens) -> Result<LlmOutput, LlmError>`（单轮兼容）
  - `librongos::llm_chat(system, messages, tools, model, max_tokens) -> Result<LlmChatOutput, LlmError>`（M10 多轮/tool-calling/按请求模型覆盖）
  - `librongos::llm_chat_stream(...)` / `librongos::llm_chat_stream_with_id(request_id, ..., on_chunk)` / `librongos::llm_cancel(request_id)`（M11 流式输出、回调返 `false` 断连取消与显式 `request_id` 取消，新增 `LlmError::Cancelled` / `ECANCELED=125`）

### 3. `agsh` 命令与 NL 协议（`agsh/src/lib.rs`）
- 确定性保留字：`do [workspace=<dir>] [tokens=<N>] [wall_ms=<N>] [max_steps=<N>] [model=<m>] [allow_exec=true] <任务描述>`（M12 OS-as-Agent 任务入口，启动内置 `agents/worker`）、`agent spawn|ls|info|logs|suspend|resume|kill|wait|self ...`、`help`、`exit`（spawn 支持 `quota_cpu_ms` / `quota_mem_bytes` / `quota_wall_ms` / `quota_tokens` / `quota_pids_max` / `quota_disk_bytes`、`parent`、`inherit`）。
- 非保留字行按 `RONGOS_NL`（`on` / `mock` / `off`，缺省 `mock`）路由至本地模型或固定映射表，解析为单条或分号分隔的确定性 `agent` 命令后复用 `run_cmd` 执行。

---

## 领域词汇表 / Domain Glossary `[observed]`

| 术语 | 英文 / 代码名 | 定义 | 边界 / 说明 |
|---|---|---|---|
| 智能体 | `Agent` / `Aid` | OS 托管的第一公民执行实体，由单调递增 `u32` 标识 | 底层对应 Linux 进程 + cgroup，但语义独立于 PID |
| 智能体包 | `Bundle` (`manifest.toml`) | `spawn` 的输入目录，包含元数据与入口可执行文件 | 入口严禁逃逸 bundle 根目录 |
| 轻量挂起 | `Suspended { deep: false }` | `SIGSTOP` 冻结进程，状态留内存 | 不写 `entry.toml`，不可跨重启存活 |
| 深度挂起 | `Suspended { deep: true }` | `SIGUSR1` 通知协作 checkpoint + 写 `entry.toml` + 终止进程 | 释放运行时资源，可跨重启由 `agentd` 扫描重建 |
| 检查点 | `Checkpoint` | Agent 主动上报的不透明字节流，落盘 `/var/lib/rongos/agents/<aid>/checkpoint` | OS 管原子持久化，不解释内部语义 |
| 推理网关 | `gateway` | 与 `agentd` 平级的 UDS 守护进程，负责 `SO_PEERCRED` 验身、token 记账与上游转发 | 不参与系统自身行为（`agsh` NL / `health`）的调用 |
| 硬分层路由 | Hard Tiered Routing | 按调用者身份划分本地/远端模型路径 | 不按任务复杂度动态路由 |
| 服务智能体 | Service Agent (`health`) | 常驻巡检并经公开 ABI 处置异常 agent 的系统 agent | 与普通 agent 同权同责，无特权后门 |

**术语一致性检查 `[observed]`**：代码与 spec 间术语高度一致（`Aid`、`AgentState::Display` 单一事实源），未发现混用冲突。

---

## 已固化的结构里程碑 / Solidified Milestones `[observed]`

### 原型地基（M1–M5，已完成并合入 `master`）

1. **[x] M1 — 单 Agent 生命周期与基础配额**: QEMU 启动 → `agsh` 交互；`echo`/`counter`/`longrun`；`cpu`/`mem`/`wall` 配额强制；`/proc/fs/agents` 导出。
2. **[x] M2 — 父子编排与协作检查点**: 父子 spawn + 0 感知 `min` 配额继承、`kill tree` 级联终止、孤儿挂靠 init、`10s` 僵尸兜底回收、`agent_checkpoint` 原子落盘。
3. **[x] M3a — 深度挂起与跨重启恢复**: `SIGUSR1` 协作深挂起、`entry.toml` 最小表持久化、重启扫描采纳、`RONGOS_CHECKPOINT` 注入续跑。
4. **[x] M3b — 推理网关与 Token 配额**: `gateway` UDS 服务、`SO_PEERCRED` PID→AID 防伪、`ledger.json` 持久化账本、`llm-demo`/`llm-loop` + `QuotaExceeded`（exit 3）。
5. **[x] M4 — aarch64 双架构与真机演示通路**: `build/` 与 `build-aarch64/` 并存、双架构单测与八场景回归、OrbStack 演示通路。
6. **[x] M5 — 本地智能层**: ext4 模型盘 + 静态 `llama-server` + `Qwen3-0.6B`、`agsh` 三档 NL 入口、`health` 服务 agent、`gateway` local 第三上游 opt-in 回落、macOS `hvf` 加速演示通路。

### 生产化路线（M6–M13，双形态支持、OS-as-Agent 任务闭环与 PC UEFI 裸机启动）

```mermaid
graph LR
    M5["M5: 本地智能层 ✅"] --> M6["M6: 并发与高可用底座 ✅"]
    M6 --> M7["M7: 安全沙箱与权限边界 ✅"]
    M7 --> M8["M8: 服务器/边缘运行时 ✅"]
    M7 --> M9["M9: 真板卡独立 AI OS ✅"]
    M8 --> M10["M10: 安全收口与业务原语 ✅"]
    M9 --> M10
    M10 --> M11["M11: LLM 流式与取消 ✅"]
    M11 --> M12["M12: OS-as-Agent 与全模型网关 ✅"]
    M12 --> M13["M13: ThinkPad / x86_64 UEFI 启动盘 ✅"]
```

7. **[x] M6 — 并发与高可用底座（共享核心，P0）**:
   - `gateway` 并发化（有界并发连接池 `MAX_CONCURRENT_CONNS=64` + 瞬态指数退避重试 + 熔断器 `CircuitBreaker`，上游 I/O 期间不持账本锁）
   - 账本升级为**纯 Rust append-only JSONL journal（`ledger.jsonl`）+ 原子快照（`ledger.json`）**，引入预扣（`reserve`）/ 结算（`settle`）/ 释放（`release`）防并发超刷
   - `agentd` 崩溃接管（`agentd-runtime.json` 原子运行时快照 + 启动 `adopt_live` 接管活体进程 + `reaper_loop` 经 `pid_alive` 探测接管进程退出）
   - 配额补全：`abi::Quota` 增 `pids_max` 与 `disk_bytes`（含 `inherit` 继承与 `agsh` 解析），`cgroup` 写入 `pids.max`，`checkpoint` 强制 `disk_bytes`（超限返 `EAGAIN`）
8. **[x] M7 — 安全沙箱与权限边界（共享核心，P0）**:
   - Linux namespaces（`CLONE_NEWNET` 断外网、`CLONE_NEWUTS | CLONE_NEWIPC`）+ 非 root UID/GID 降权 + `PR_SET_NO_NEW_PRIVS` + 零依赖双架构（x86_64/aarch64）`seccomp-bpf` 黑名单过滤高危 syscall
   - `agentd` 与 `gateway` 统一 `SO_PEERCRED` 鉴权：托管 agent 不得冒充他人 `aid` 上报 `Checkpoint`、不得越权控制非后代同级（`health` 以 `privileged = true` 显式授权）、不得调用 `gateway` `Register`/`Unregister` 篡改账本
   - 外部密钥注入（`gateway` 与 `image/init.sh` 优先读取 `RONGOS_ANTHROPIC_KEY_FILE`，如 `/run/secrets/anthropic_key`）+ 纯 Rust SHA-256 `entry_sha256` bundle 完整性校验（支持 `RONGOS_REQUIRE_BUNDLE_DIGEST=1` 强制模式）
9. **[x] M8 — 形态 1：服务器 / 边缘运行时与生产可观测（P1）**:
   - 标准 Linux 宿主部署（`deploy/systemd/rongos-{agentd,gateway}.service`、`deploy/config/*.env.example`、`deploy/install-host.sh`、`RONGOS_PROC_DIR`/`RONGOS_LEDGER_PATH`/`RONGOS_CGROUP` 可配置，脱离 QEMU/initramfs 强绑定）
   - 可观测性：`agentd/src/telemetry.rs` 与 `gateway/src/telemetry.rs` 提供 Prometheus `/metrics`、`/healthz` 探针与带大小轮转的 JSONL 审计日志
   - `health` 生产加固：优先从 `/proc/<pid>/stat` + `/proc/uptime` 计算真实进程运行时间，新增 `RONGOS_HEALTH_WHITELIST` 白名单与 30s 处置冷却期防误杀
   - 自动化 CI：`.github/workflows/ci.yml` 双架构（x86_64 / aarch64）`RUSTFLAGS="-D warnings"` 编译与测试门禁
10. **[x] M9 — 形态 2：真板卡独立 AI OS 交付（P1）**:
    - GPT 四分区只读根文件系统布局（`BOOT` + `ROOT_A` RO + `ROOT_B` RO + `DATA` ext4 rw）与板卡镜像构建脚本（`board/scripts/mk-board-image.sh`）
    - A/B 原子升级与 3 次失败自动回滚工具链（`board/scripts/rongos-ab-update.sh`、`board/scripts/rongos-boot-confirm.sh`），配套自动化场景验证（`tests/scenarios/ab_update.sh`）
    - 参考板卡 BSP 与引导模板（`board/configs/rpi5.cfg`、`board/configs/rk3588.cfg`、`board/configs/extlinux.conf.template`、`board/README.md`），并同步对齐 `kernel/rongos*.cfg` 的 `CGROUP_PIDS` / `SECCOMP_FILTER` / `SQUASHFS` 符号
11. **[x] M10 — 生产安全收口与业务原语增强（P0 收尾）**:
    - `CLONE_NEWNS` 挂载命名空间私有化 + 每 agent 独立 `/tmp` tmpfs（挂载失败 `fail-closed`）；`deploy/install-host.sh` 自动创建低权限用户 `rongos-agent` 并注入 `RONGOS_AGENT_UID`/`GID`
    - 按 `aid` 采集 stdout/stderr 日志（`RONGOS_AGENT_LOG_DIR`，`0600`）、`Request::Logs` 接入 `SO_PEERCRED` 鉴权（含 `PPid` 祖先链防 `fork` 绕过）与 1 MiB 尾部有界读取，及 `agsh agent logs <aid> [lines]`
    - `gateway` 与 `librongos::llm_chat` 升级支持多轮 `messages`、`tools`（tool-calling `tool_calls` 解析）与按请求模型路由（完全向后兼容旧 `llm_call` 帧）
12. **[x] M11 — LLM 流式输出（SSE）与请求取消（cancel）**:
    - `abi` 新增 `ECANCELED=125`、`GatewayRequest::{LlmStream, Cancel}`、`GatewayResponse::{LlmChunk, LlmDone}`
    - `gateway` 新增 Anthropic/OpenAI 双协议 SSE 流式解析、`StreamRegistry`（RAII 自动清理与 `SO_PEERCRED` 取消鉴权）、断连/显式取消即时中止上游并精准结算/释放预扣（零 chunk 前失败可回落本地 OpenAI SSE）、Prometheus `rongos_gateway_llm_stream_calls_total` / `rongos_gateway_llm_cancelled_total` 指标与 `mock-upstream` SSE 支持
    - `librongos` 新增 `LlmError::Cancelled`、`LlmStreamChunk`、`next_request_id()`、`llm_chat_stream` / `llm_chat_stream_with_id` / `llm_cancel`
13. **[x] M12 — 极低成本全模型网关与 OS-as-Agent 任务执行层**:
    - `gateway` 主上游新增 `Provider::{Anthropic, OpenAi}`（`RONGOS_LLM_PROVIDER=openai|anthropic` + `RONGOS_LLM_KEY_FILE` `Authorization: Bearer`），支持一行配置对接 DeepSeek / Qwen / OpenRouter / Ollama / vLLM，并在网关层透明完成 `rongos` 规范 `tools`/`tool_use`/`tool_result` 与 OpenAI `function`/`tool` 双向协议翻译
    - 新增首个内置任务型系统 Agent [agents/worker](file:///Users/rong.zhu/Code/zhurong/rongos/agents/worker/src/main.rs)：基于 `llm_chat_stream_with_id` + `tool_calls` + `checkpoint_suspend` 的多步 ReAct 执行器，内置严格路径防逃逸工作区工具（`list_dir`/`read_file`/`write_file`）、`os_agents` 只读观测与 opt-in `run_cmd`（15s 超时 + 16KiB 输出上限），支持 `QuotaExceeded`（exit 3）硬停与 `SIGUSR1` `DEEP` 跨重启续跑
    - `agsh` 新增 `do [workspace=...] [tokens=...] [wall_ms=...] [max_steps=...] [model=...] [allow_exec=true] <任务>` 统一任务入口，并已打通 OrbStack Ubuntu 真实 `systemd` + `cgroup v2` + `RONGOS_SANDBOX=1` 的 `soak_prod.sh` 与 `agsh do` 现场验收；`v0.2.1` 另补齐 `agentd` 启动清扫孤儿空 cgroup 目录（`cgroup::sweep_orphans`，F4）
14. **[x] M13 — ThinkPad / 通用 x86_64 PC UEFI 裸机可启动 U 盘镜像**:
    - 新增内核片段 [board/configs/x86_64-thinkpad.cfg](file:///Users/rong.zhu/Code/zhurong/rongos/board/configs/x86_64-thinkpad.cfg)：UEFI Stub 单文件 `BOOTX64.EFI`（内嵌 `initramfs`）、UEFI GOP `SimpleDRM` 显示、PS/2 与 USB 键盘、NVMe/SATA/USB 存储、Intel `e1000e`/`igc` & Realtek `r8169` & USB-C 网卡、RTC 与 ACPI
    - 新增零 sudo 镜像构建脚本 [board/scripts/mk-pc-uefi-image.sh](file:///Users/rong.zhu/Code/zhurong/rongos/board/scripts/mk-pc-uefi-image.sh)：组装 256 MiB GPT 双分区镜像（`p1 RONGOS_BOOT` 64 MiB FAT32 ESP + `p2 RONGOS_DATA` 190 MiB ext4）
    - 升级 [image/init.sh](file:///Users/rong.zhu/Code/zhurong/rongos/image/init.sh) 裸机启动链路：自动挂载 `RONGOS_DATA` 至 `/var/lib/rongos`、从 `RONGOS_BOOT` 导入 `gateway.env` 与 `llm_key`（落盘 `0600` 并擦除 FAT32 明文种子）、读取 `cmdline.extra` 并为有线网卡获取 DHCP
    - 新增 `Makefile` 目标 `make pc-image` / `make run-pc-uefi` / `make test-pc-uefi` 与自动化 OVMF 验收场景 [tests/scenarios/pc_uefi.sh](file:///Users/rong.zhu/Code/zhurong/rongos/tests/scenarios/pc_uefi.sh)

---

## 决策记录 / Decision Log `[observed]`

> 以下核心决策均已记录于 `docs/superpowers/specs/` 及生产化规划；若后续需要独立 `docs/adr/`，可按此表提炼。

| 决策 | 选项 | 选择 | 理由 |
|---|---|:-:|---|
| 系统形态 | 直接改 Linux 内核 vs ABI 先行用户态模拟 | **ABI 先行用户态 shim** | 快速验证 agent 原语语义，未来内核化时调用方零改动 |
| 生产交付形态 | 仅服务器运行时 vs 仅真板卡 OS vs 双形态共享核心 | **双形态共享核心（M6–M9）** | 核心引擎一致，先夯实并发与沙箱（M6–M7），再分别封装运行时（M8）与板卡 OS（M9） |
| 账本存储（M6） | SQLite WAL vs 纯 Rust append-only JSONL journal + 快照 | **纯 Rust JSONL journal + 快照** | 零 C 依赖，保持双架构 musl 全静态编译简洁，同时支持预扣/结算与崩溃恢复 |
| 参考板卡（M9） | 定制 SoC vs 通用 aarch64 + RPi5 / RK3588 | **通用 aarch64 + RPi5 / RK3588** | 主线 Linux 生态成熟、内存 ≥ 8GB 可流畅运行本地模型 |
| 检查点机制 | CRIU 透明检查点 vs 协作式检查点 | **协作式检查点** | Agent 语义状态由自身最清楚，避免内核/用户态复杂状态捕获 |
| 记账归属 | `agentd` 统一管账 vs `gateway` 独立账本 | **`gateway` 独立账本** | 两本账解耦，避免推理网络 IO 阻塞生命周期守护进程 |
| 本地推理载体 | 模型打入 initramfs vs 独立 ext4 模型盘 | **独立 ext4 模型盘** | 模型是数据非镜像；ext4 全平台容器与内核皆支持（minix 已淘汰） |
| 智能体处置通道 | 新增 hint 文件协议 / 内嵌 `agentd` vs 复用现有 ABI | **复用现有 ABI** | 零新机制、零特权后门，`agentd` 保持唯一裁决者 |
| 演示加速 | OrbStack VM 内 TCG vs 宿主直跑 `hvf` | **宿主 `hvf` 直通** | TCG 下本地推理退化至 0.16 tok/s；4 vCPU `hvf` 实测 ~118 tok/s |

---

## 测试策略 / Testing Strategy `[observed]`

- **单元测试 & 宿主集成测试**: `make test-cargo`（x86_64）与 `make test-cargo-aarch64`（arm64），覆盖 `abi` 帧往返/兼容、`agentd` 状态机穷举与集成测试（`it` / `m2_ckpt` / `m2_family` / `m3_suspend` / `m3b_quota` / `m6_ha_quota` / `m7_security` / `m10_sandbox_logs` / `m11_stream_cancel` / `m12_worker_openai`）、`agents/worker` 工作区防逃逸与 checkpoint、`librongos` fake server（含 `llm_chat`/`llm_chat_stream`/`llm_cancel`/`logs`）、`gateway` WAL 账本/OpenAI-Anthropic 翻译/SSE 流式/取消/熔断/重试/回落、`agsh` NL 与 `do` 解析、`health` 判定规则。
- **端到端与专项场景测试**:
  - QEMU 场景：`make test`（x86_64）、`make test-aarch64`（arm64）与 `make test-hvf`（本地推理 smoke），覆盖 `tests/scenarios/` 的 11 个 QEMU 场景（`lifecycle`, `suspend_resume`, `deep_suspend`, `quotas`, `family`, `checkpoint`, `agentd_crash`, `llm_tokens`, `net_probe`, `nl_demo`, `health_demo`）。
  - 生产与板卡专项：`tests/scenarios/ab_update.sh`（M9 A/B 升级与 3 次失败自动回滚，已接入 CI）、`tests/scenarios/soak_prod.sh`（标准 Linux 宿主并发压测与零泄漏验收）与 `make test-pc-uefi`（`tests/scenarios/pc_uefi.sh`，M13 QEMU OVMF UEFI + NVMe + Intel e1000e + `agsh do` 裸机链路验收）。
- **测试纪律**:
  1. 确定性双轨：自动化回归默认走 `rongos_llm=mock` 与 `rongos_nl=mock`，保证 100% 确定性；`rongos_nl=on` 仅断言连通与可执行（不以模型输出质量作自动闸）。
  2. 双架构零回归：变更须保持 x86_64 与 aarch64 双 target `RUSTFLAGS="-D warnings"` 零 warning 且场景全绿。

---

## 文档规范 / Documentation Conventions `[observed]` / `[gap]`

- **README**: [README.md](file:///Users/rong.zhu/Code/zhurong/rongos/README.md) 维护快速开始、测试命令、演示流程、目录布局与里程碑勾选。
- **设计文档**: 历史设计归档于 `docs/superpowers/specs/` 与 `docs/superpowers/plans/`；后续 FDE 迭代以根目录 `REQUIREMENTS.md` + `CONTEXT.md` 为蓝图主入口，验收证据归档于 `.agents/qa-latest.md`。
- **缺口 `[gap]`**: 仓库已补齐 [CHANGELOG.md](file:///Users/rong.zhu/Code/zhurong/rongos/CHANGELOG.md)、[LICENSE-MIT](file:///Users/rong.zhu/Code/zhurong/rongos/LICENSE-MIT)、[LICENSE-APACHE](file:///Users/rong.zhu/Code/zhurong/rongos/LICENSE-APACHE) 与 [THIRD_PARTY_NOTICES.md](file:///Users/rong.zhu/Code/zhurong/rongos/THIRD_PARTY_NOTICES.md)；尚无独立 `docs/adr/`。

---

## 部署与运行方案 / Deployment Plan `[observed]`

- **构建方式**: Docker 容器交叉/原生构建（`make build-image` / `make build-image-aarch64`），产物落 `build/` 与 `build-aarch64/`（均 git-ignored）。
- **运行形态**:
  - **QEMU 交互与演示**：`make run`（x86_64）/ `make run-aarch64` / `make model-disk-aarch64 && make run-hvf`（Apple Silicon 本地推理）；真实 API 演示支持 `ANTHROPIC_API_KEY=... make run` 或外部密钥文件 `RONGOS_ANTHROPIC_KEY_FILE`。
  - **形态 1（服务器 / 边缘运行时）**：标准 Linux 宿主经 `deploy/install-host.sh` 安装 `rongos-agentd` / `rongos-gateway` / `agsh`、低权限用户 `rongos-agent` 与 `deploy/systemd/*.service`。
  - **形态 2（真板卡 / PC UEFI 独立 AI OS）**：ARM64 板卡按 [board/README.md](file:///Users/rong.zhu/Code/zhurong/rongos/board/README.md) 用 `board/scripts/mk-board-image.sh` 生成 GPT 四分区镜像并经 `rongos-ab-update.sh` / `rongos-boot-confirm.sh` 管理 A/B 原子升级；ThinkPad / 通用 x86_64 PC 用 `make pc-image` 生成 `build-pc/rongos-pc-x86_64-uefi.img`（GPT 双分区 UEFI 启动盘），支持 `make test-pc-uefi` / `make run-pc-uefi`（OVMF）与 `dd` 写 U 盘裸机启动。
- **CI/CD `[observed]`**: [.github/workflows/ci.yml](file:///Users/rong.zhu/Code/zhurong/rongos/.github/workflows/ci.yml) 已配置 x86_64 / aarch64 双架构 `RUSTFLAGS="-D warnings"` musl 构建、`cargo test` 与 `./tests/scenarios/ab_update.sh` 门禁（QEMU 全场景与 `soak_prod.sh` 仍为本地/目标宿主执行）。

---

## 当前进度 / Current Progress

- **当前阶段**: 原型期 M1–M5、生产化双形态 M6–M9、安全加固 M10、流式与取消 M11、**M12（全模型低成本网关 + `agents/worker` + `agsh do`，已发布 `v0.2.0`/`v0.2.1`）** 与 **M13（ThinkPad / x86_64 PC UEFI 裸机启动盘，`5140b28`）** 已全部实现。
- **验证状态**: `fde-qa` 验收结论为 **`PASS`**（详见 [.agents/qa-latest.md](file:///Users/rong.zhu/Code/zhurong/rongos/.agents/qa-latest.md)）：
  - `v0.2.0`/`v0.2.1`：双架构 `cargo test`（**96/96**，`-D warnings` 零告警，含 F4 `sweep_orphans`）、OrbStack Ubuntu Noble 真实 `systemd` + `cgroup v2` + `RONGOS_SANDBOX=1` + 真实 DeepSeek API（T1–T8 全绿 + `soak_prod.sh` 零泄漏）、QEMU `aarch64` 10 场景与干净容器验包均通过。
  - `M13`（`5140b28`，2026-12-12 复验）：脚本语法检查、`./tests/scenarios/ab_update.sh` 回归与 `make test-pc-uefi`（QEMU OVMF UEFI + NVMe GPT ext4 + `gateway.env` 导入 + Intel `e1000e` DHCP + `agsh do`）全部通过。
- **已知剩余缺口**: 实体 ThinkPad U 盘裸机冷启与 RPi5/RK3588 物理板卡烧录验收仍待目标硬件现场补档；`x86_64` 常规 QEMU 全场景回归与独立 `docs/adr/` 尚待按需补充。
