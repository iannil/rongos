# rongos — 需求规格说明（逆向建模）

> 本文档最初由 `fde-architect` 基于 `a610f3a` 逆向提炼，已于 2026-12-12 由 `fde-reconcile` 校准至代码库 `HEAD 5140b28`（M1–M13 与 `v0.2.1`）。
> 标注约定：`[observed]` = 代码与既有 spec 明确实证；`[inferred]` = 基于代码结构推断；`[gap]` = 已知缺口或未决项。

---

## 1. 产品定位与核心价值 `[observed]`

- **定位**：AI Native 操作系统研究原型——把 **Agent 作为 OS 第一公民**（类比进程之于传统 OS）。
- **核心命题**：操作系统应为 agent 提供独立的生命周期原语（spawn / suspend / resume / kill / wait / checkpoint）、父子与配额治理、跨重启深度挂起、按 aid 记账的推理网关，以及不依赖远端的本地智能层。
- **技术路线**：ABI 先行（用户态 `librongos` + UDS + `agentd` 模拟）→ 未来内核补丁；应用与 agent 链接 `librongos`，未来切换真内核 syscall 时调用方零改动。
- **形态**：可一键在 QEMU（x86_64 / aarch64）或 macOS `hvf` 直通启动的最小 Linux 镜像（BusyBox init + Rust musl 静态二进制）。

---

## 2. 参与角色 `[observed]`

| 角色 | 职责 | 交互入口 |
|---|---|---|
| **操作者 / 研究者** | 在 guest 串口终端管理 agent 生命周期、演示与验证 OS 原语 | `agsh`（确定性命令 + 自然语言入口） |
| **普通 / 脚本 Agent** | 被 `agentd` 托管的确定性工作进程（如 `echo`、`counter`、`longrun`、`memhog`、`spin`、`parent`、`ckpt`） | `librongos` ABI（`self_aid` / `checkpoint` / `spawn` 等） |
| **LLM Agent** | 需要模型推理能力的 agent（如 `llm-demo`、`llm-loop`），受 token 配额约束 | `librongos::llm_call()` → `gateway` UDS |
| **系统服务 Agent** | 常驻被治理的自治服务（如 `health`），通过公开 ABI 监测并处置异常 agent | `librongos`（`list` / `kill_tree` / `suspend deep`）+ `/proc` + cgroup |
| **宿主验证者 / CI** `[inferred]` | 在 macOS/Linux 宿主经 Docker + QEMU 执行双架构单测与端到端场景回归 | `Makefile`（`make test` / `make test-aarch64` / `make test-cargo` / `make run-hvf`） |

---

## 3. 核心功能矩阵 `[observed]`

### 3.1 Agent 生命周期原语（M1）
- **Spawn**：从 bundle 目录（`manifest.toml` + 入口二进制）创建 agent，分配单调递增且不复用的 `Aid`，注入 `RONGOS_AID` 环境变量，纳入 cgroup v2 管控。
- **Bundle 安全边界**：禁止绝对路径、`..` 路径逃逸与越界 symlink（`canonicalize` + `starts_with` 校验）。
- **轻量 Suspend / Resume**：`SIGSTOP` 冻结进程、`SIGCONT` 恢复，状态保留在内存。
- **Kill**：优雅终止（`SIGTERM`）并带有限升级至 `SIGKILL`（每个 agent 至多一个升级线程）。
- **Wait / Info / List**：类似 `waitpid` 回收僵尸并返回 `ExitStatus`；查询单个或全量 `AgentInfo`。
- **Proc 导出**：`agentd` 将活跃表同步至 `/proc/fs/agents/<aid>`（文本键值视图），供外部工具与 `gateway` 反查。

### 3.2 资源配额强制（M1 / M2 / M3b）
- **合并优先级**：请求显式值（`> 0`） > `manifest.toml` 声明值 > ABI 默认值（`cpu_ms=1000`, `mem_bytes=256MiB`, `wall_ms=0`, `tokens=0`）。
- **CPU / 内存**：经 cgroup v2（`cpu.max`、`memory.max`）强约束，内存超限触发 `ExitReason::OomKilled`。
- **墙钟预算（`wall_ms`）**：自 spawn 起算，超时强制终止并标记 `ExitReason::WallClockExceeded`。
- **Token 配额（`tokens`）**：由 `gateway` 按 `aid` 记账；余额 `<= 0` 返回 `EAGAIN`（末笔允许透支），agent 自愿以退出码 `3`（`EXIT_QUOTA`）退出并由 `agentd` 映射为 `ExitReason::QuotaExceeded`。

### 3.3 父子关系、级联终止与检查点（M2）
- **配额继承（`inherit=true`）**：子 agent 的 `cpu_ms` / `mem_bytes` 按 0 感知 `min(parent, child)` 封顶（`wall_ms` 不继承；`tokens` 由 `gateway` 侧在 `Register` 时按父余额封顶）。
- **级联终止（`kill <aid> tree`）**：沿活体父子链终止子树（跳过已为 `Zombie` 的节点），后代退出原因标记为 `ExitReason::ParentKilled`。
- **孤儿与僵尸兜底**：父退出后直接子 agent 挂靠 `parent=0`（init）；僵尸超时 `ZOMBIE_GRACE = 10s` 无人 `wait` 时由 `agentd` 自动回收并清理 cgroup。
- **协作式检查点**：agent 主动上报不透明 `payload`（上限 16MiB 帧限制），`agentd` 以唯一临时文件 + `rename` 原子落盘至 `/var/lib/rongos/agents/<aid>/checkpoint`（目录 `0700`、文件 `0600`）。

### 3.4 深度挂起与跨重启恢复（M3a）
- **DEEP Suspend**：`agentd` 向目标发 `SIGUSR1`，agent 轮询 `librongos::suspend_requested()` 后调用 `checkpoint_suspend(payload)`；`agentd` 原子落盘 `checkpoint` 与 `entry.toml`（`suspend_deep=true`）并终止进程，状态转入 `Suspended { deep: true }`。
- **跨重启重建**：`agentd` 启动时扫描 `/var/lib/rongos/agents/*/entry.toml`，将有效 DEEP 条目重建为 `Suspended { deep: true }`（无 pid、无 cgroup），`next_aid` 越过最大已见 aid，失父孤儿挂靠 init。
- **DEEP Resume**：重建进程并注入 `RONGOS_CHECKPOINT` 路径，由 agent 自行反序列化续跑；离开 DEEP 状态时删除 `entry.toml`。

### 3.5 LLM 推理网关（M3b）
- **独立平级守护进程**：`gateway` 监听 `/run/rongos/gateway.sock`，与 `agentd` 解耦（`agentd` 仅 fire-and-forget 发送 `Register`/`Unregister`）。
- **身份防伪**：`LlmCall` 经 Unix socket `SO_PEERCRED` 获取对端 PID，反查 `/proc/fs/agents/<aid>` 校验调用者不得谎报 `aid`（不符返 `EPERM`）。
- **账本自治持久化**：`/var/lib/rongos/gateway/ledger.json` 原子写入（`tmp` + `sync_all` + `rename`），`Register` 幂等保护重启后的剩余余额。
- **多上游适配**：支持 `mock` 上游（确定性测试）、`anthropic` 远端上游（支持 `--probe` 无凭据连通性自检）与 M5 新增 `local` 上游（OpenAI `/v1/chat/completions` 兼容）。

### 3.6 双架构与演示载体（M4 / M5）
- **双架构构建与测试**：同一套源码产出 `build/`（x86_64）与 `build-aarch64/`（aarch64），对应双架构 `cargo test` 与 QEMU 场景回归。
- **演示通路**：macOS 宿主直跑 `make run-hvf`（`-accel hvf -cpu host -smp 4 -m 2048M` + 持久盘 + ext4 模型盘）；OrbStack VM 保留为无模型 mock 兜底通路。

### 3.7 本地智能层（M5）
- **模型落盘与 guest 内推理**：ext4 第二 virtio 盘承载静态 musl `llama-server` 与 `Qwen3-0.6B` Q8 GGUF，guest 内监听 `127.0.0.1:8901`。
- **硬分层路由**：
  - 系统行为（`agsh` NL 入口、`health` agent）**只走本地**、零远端依赖、不过 `gateway` 记账；本地不可用时诚实降级（输出 `智能功能不可用,确定性命令仍可用`）。
  - Agent 推理任务**默认远端**（`remote-first`）；1.0 线 2 起是否回落本地由四条路由决定（`remote-first` / `remote-only` / `local-first` / `local-only`），本地已配置（`RONGOS_LLM_LOCAL_UPSTREAM` 已设；激活的任务档会写它，`install --no-activate` 不写）就自动可回落，不再需要显式开启 `rongos_fallback_local=1`；网关不再读 `RONGOS_LLM_FALLBACK_LOCAL`（见 §10）。
- **`agsh` 自然语言入口**：按 `RONGOS_NL`（`on` / `mock` / `off`）路由非保留字输入；1.0 线 2 起独立 OS 交互模式下系统槽就绪时缺省 `on`（带 `rongos_test` 的测试场景仍缺省 `mock`）；保留字（`agent` / `exit` / `help`）永不被劫持。
- **`health` 服务 Agent**：定期扫描全量 agent 的 RSS 与 cgroup `cpu.stat`，RSS 连续上涨超阈值 → `kill_tree`，低 CPU 长运行 → `suspend deep`；完全走公开 ABI，零特权后门。

---

## 4. 核心状态机 `[observed]`

```mermaid
stateDiagram-v2
    [*] --> New: spawn()
    New --> Running: Start
    Running --> Suspended_Light: Freeze (SIGSTOP)
    Running --> Suspended_Deep: DeepFreeze (SIGUSR1 + checkpoint_suspend)
    Suspended_Light --> Running: Unfreeze (SIGCONT)
    Suspended_Deep --> Running: Unfreeze (respawn + RONGOS_CHECKPOINT)
    New --> Zombie: Terminate
    Running --> Zombie: Terminate (exit / OOM / wall / kill / quota)
    Suspended_Light --> Zombie: Terminate (kill)
    Suspended_Deep --> Zombie: Terminate (kill)
    Zombie --> Dead: Reap (agent_wait / 10s grace auto-reap)
    Dead --> [*]
```

---

## 5. 明确不做（v0 / M1–M5 历史 YAGNI 边界，M6+ 按里程碑演进）`[observed]`

以下内容在 M1–M5 原型期明确排除；其中**安全隔离、并发/高可用、真板卡引导链**已纳入 M6–M9 生产化路线，以下各项在当前阶段仍保持排除：
- Agent 感知内核调度器（`priority` 仅记账）
- 分布式 / 多机 agent 迁移、GUI 图形界面、真 Linux 内核 syscall 补丁（继续保持用户态 ABI 模拟 + Linux 原生隔离机制）
- CRIU 式透明检查点（坚持协作式）
- 模型权重进 initramfs、kernel 内推理、hint 文件协议、`agentd` 内嵌智能、`agsh` 多轮对话、自动模型选择

---

## 6. 生产化演进需求（M6–M13，双形态支持、原语收口与 PC UEFI 启动）`[observed]`

生产目标同时支持两种交付形态，共享同一套核心引擎（`abi` / `librongos` / `agentd` / `gateway` / `agsh` / `agents/health`）：
- **形态 1 — 服务器 / 边缘 Agent 运行时**：可直接运行在标准 Linux 发行版（systemd / 宿主进程），无需 QEMU / 定制 initramfs。
- **形态 2 — 真板卡独立 AI OS**：可烧录至 aarch64 真板卡（首个参考平台：通用 aarch64 + Raspberry Pi 5 / RK3588）的独立系统镜像（RO rootfs + A/B 升级 + 裸机原生 `llama-server`）。

| 里程碑 | 范围 | 核心需求 | 实现状态 |
|---|---|---|---|
| **M6** | 并发与高可用底座（共享核心） | `gateway` 并发化（有界并发、超时、重试、熔断）；纯 Rust append-only JSONL journal + 定期快照账本（预扣/结算防并发超刷）；`agentd` 崩溃后运行时表持久化与 cgroup re-adopt；补齐 `pids.max` 与磁盘配额 | 已实现（`49a94c1`） |
| **M7** | 安全沙箱与权限边界（共享核心） | Linux namespaces（`CLONE_NEWNET/UTS/IPC`）+ 非 root 降权 + `seccomp-bpf`；agent 默认无外网（强制经 `gateway` 出站）；`agentd`/`gateway` 统一 `SO_PEERCRED` 鉴权；外部密钥注入（`RONGOS_ANTHROPIC_KEY_FILE`）+ SHA-256 bundle 完整性校验 | 已实现（`ff75dd9`） |
| **M8** | 服务器 / 边缘运行时（形态 1） | 标准 Linux 宿主部署（systemd unit + 配置文件 + `install-host.sh`）；Prometheus `/metrics`、`/healthz` 与轮转审计日志；`health` 精确内核指标与白名单/冷却防误杀；自动化 CI + `soak_prod.sh` 压测；`llm_call` 流式 / cancel / tool-calling 透传 | 已全部收口（基础落于 `7b2fefe`+`057018b`，tool-calling 落于 M10，流式/cancel 落于 M11） |
| **M9** | 真板卡独立 AI OS（形态 2） | 只读根文件系统（RO rootfs）+ 独立持久/模型分区 + A/B 原子升级与 3 次失败回滚；参考板卡 BSP（RPi5 / RK3588 内核配置、引导模板）与裸机原生 `llama-server`；真机冷启/断电恢复/本地推理端到端验收 | 已实现（`9b67c88`；真机物理烧录待硬件现场验收） |
| **M10** | 生产安全收口与业务原语增强 | `CLONE_NEWNS` 挂载命名空间私有化 + 独立 tmpfs `/tmp`（fail-closed）；`install-host.sh` 自动创建 `rongos-agent` 非 root 用户；按 `aid` 采集 stdout/stderr 日志与 `agsh agent logs`（含 `SO_PEERCRED` 鉴权与尾部有界读取）；`librongos::llm_chat` 多轮 `messages` / `tools`（tool-calling）与按请求模型覆盖 | 已实现并双架构复验通过 |
| **M11** | LLM 流式输出（SSE）与请求取消（cancel） | `abi` 新增 `ECANCELED`/`LlmStream`/`Cancel`/`LlmChunk`/`LlmDone`；`gateway` Anthropic/OpenAI 双协议 SSE 透传、`StreamRegistry` `SO_PEERCRED` 取消鉴权、取消时精准结算/释放预扣、零 chunk 前失败回落本地 SSE、Prometheus 流式/取消指标与 `mock-upstream` SSE；`librongos::llm_chat_stream`/`llm_cancel` | 已实现并双架构复验通过 |
| **M12** | 极低成本全模型网关与 OS-as-Agent 任务执行层 | `gateway` 主上游支持 `RONGOS_LLM_PROVIDER=openai\|anthropic` + `RONGOS_LLM_KEY_FILE`（DeepSeek/Qwen/OpenRouter/Ollama）及 `rongos`↔OpenAI 工具/消息双向透明翻译；内置任务型系统 Agent `agents/worker`（受控工作区防逃逸文件工具、`os_agents`、opt-in `run_cmd`、多步流式 ReAct、`DEEP` 跨重启续跑、`QuotaExceeded` 硬停）；`agsh do` 统一任务入口与 OrbStack systemd + cgroup v2 现场验收（`v0.2.1` 另补 `cgroup::sweep_orphans` F4 修复） | 已实现并发布 `v0.2.0`/`v0.2.1`（双架构 96/96 + 真实 DeepSeek T1–T8 通过） |
| **M13** | ThinkPad / x86_64 PC UEFI 裸机启动盘 | `board/configs/x86_64-thinkpad.cfg`（UEFI Stub 单文件 `BOOTX64.EFI` 内嵌 `initramfs` + SimpleDRM + NVMe/SATA/USB + Intel/Realtek 有线网卡）；`board/scripts/mk-pc-uefi-image.sh` 零 sudo 组装 256 MiB GPT 双分区镜像（`RONGOS_BOOT` FAT32 + `RONGOS_DATA` ext4）；裸机 `image/init.sh` 自动挂盘、导入并擦除 FAT32 种子密钥与 DHCP；`make pc-image` / `make run-pc-uefi` / `make test-pc-uefi` 与 `tests/scenarios/pc_uefi.sh` | 已实现（`5140b28`）并通过 QEMU OVMF `make test-pc-uefi` 验收（实体 ThinkPad U 盘烧录待物理机现场验证） |

---

## 7. 已知缺口与待决项 `[gap]`

| # | 类别 | 描述 | 状态 / 建议 |
|---|---|---|---|
| G1 | 人工与硬件验收缺口 | 真实 DeepSeek API（T1–T8）已在 `v0.2.0` OrbStack 验收归档；实体 ThinkPad U 盘裸机冷启、RPi5/RK3588 物理板卡烧录冷启、`make run-hvf` 现场 NL/health 体验仍依赖物理硬件 | 待接入目标硬件后经 `fde-qa` 补档 |
| G2 | 历史近似（已收口） | `health` 的 `wall_ms` 已在 M8（`7b2fefe`）改为优先读取 `/proc/<pid>/stat` + `/proc/uptime` 真实进程运行时间，并增加白名单与 30s 冷却 | ✅ 已收口（M8） |
| G3 | 工程化缺口（已收口） | GitHub Actions 双架构 CI（`.github/workflows/ci.yml`）、`CHANGELOG.md`、`MIT OR Apache-2.0` 双许可、`THIRD_PARTY_NOTICES.md` 与 `deploy/package-release.sh` 均已收口 | ✅ 已收口（`v0.1.0`） |
| G4 | M8 遗留功能缺口（已收口） | M11 已实现 `llm_chat_stream` / `llm_cancel`、`gateway` Anthropic/OpenAI SSE 流式透传、回调/显式双路径取消与精准预扣结算/释放，并经 `m11_stream_cancel.rs` 双架构验证 | ✅ 已收口（M11） |
| G5 | M10 安全与测试缺口（已收口） | ① `Request::Logs` 已接入 `authorize_control`（含 `PPid` 祖先链防 `fork` 绕过）与 1 MiB 尾部有界读取 `read_log_tail`；② `agentd/src/sandbox.rs` 对 `CLONE_NEWNS` 挂载失败已改为 `fail-closed`；③ 已新增 `agentd/tests/m10_sandbox_logs.rs` 与 `librongos` M10 单测 | ✅ 已收口并双架构复验通过 |

---

## 8. 应用层演进目标（P1–P6：标准化总厂 + 特色分厂）`[alpha / blocked-from-release]`

在 v0.3.0 OS 原生 Agent 运行时底座（M1–M13）之上，RongOS 应用层定位为 **「标准化总厂 + 特色分厂」AI 原生软件研发与交付平台**，保持底座微内核化边界（应用层仅通过公开 `librongos` ABI / UDS 驱动 `agentd` 与 `gateway`，业务与治理逻辑不侵入底座）：

- **当前真实状态（诚实基线）**：L1 底座已合入 `labels` / `ro_mounts` / `gateway` 空间记账增量；L2 `factory/*` 处于 **Alpha**，已有真实进程与临时目录验收，系统服务控制仍使用隔离的测试控制器，**严禁作为生产版本发布**。
- **生产级发版铁律**：必须按 [生产级演进规划与硬门禁（P1–P6）](docs/superpowers/plans/2026-12-17-rongos-app-production-roadmap.md) 逐阶段通过全真无 Mock 验收（P1 安全加固与真存储 → P2 全真 Agent+MCP 闭环 → P3 五态真工具链 → P4 量化定价与 Web 门户 → P5 双特色分厂真产线 → P6 24h 压测与红队攻防），全部门禁通过前绝不发布。
- **完整架构蓝图**：[应用层架构设计文档（2026-12-17）](docs/superpowers/specs/2026-12-17-rongos-application-layer-design.md)。
- **与 1.0 交付的关系**：线 1 按用户裁定把应用层打进镜像并打成 `rongos-factory` 包随 1.0 交付（见 §9）；这不改变本节的状态——应用层仍是 alpha，P1–P6 未全过，镜像默认自启它也不代表它已可生产使用。

### 8.1 可选应用验收

- `make test-system-layer-without-apps` 必须能在没有应用、注册表及 Portal 的情况下启动 `agentd` 和 `gateway`，由 `agsh` 完成一次 Agent 创建与等待。应用失败后两个进程仍须可用。
- `make test-app-bundle-lifecycle` 验证默认禁用、显式授权与加载、版本切换、健康检查失败、回滚、禁用和保留数据的卸载。离线 `.rapp` 必须在注册前校验所有成员，逐个 Bundle 提交。版本最长 96 字节，仅使用 ASCII 字母、数字和 `._+-`，禁止单独使用 `.` 或 `..`。
- `make test-factory-cli` 将 Portal 每个写操作映射到 `factoryctl --jsonl` 命令。新增写操作需要扩展 `tests/scenarios/app_acceptance.py`。成功返回 0，操作失败返回 1，命令用法错误返回 2。
- 用户态 `rongos` 底座可独立安装。`rongos-factory` 作为现有包渠道的兼容入口调用 Bundle 安装器。应用初装不启动服务。独立安装与卸载不得改变其他应用或接管管理员文件。
- 工厂服务仍缺少受限的 `agentd` 控制身份，禁止将独立进程验收视为已通过打包服务启动验收。D1-3 的工厂服务启动要求和 P1–P6 生产门禁继续保留。

---

## 9. 1.0 交付形态与验收标准 `[1.0]`

1.0 的交付形态与门禁以 [线 1 规格：交付与安装](docs/superpowers/specs/2026-12-19-rongos-1.0-line1-delivery-install-design.md) 为准，摘要如下：

| 形态 | 产物 | 安装方式 |
|---|---|---|
| 物理机独立 OS（x86_64 PC） | 2 GiB 标准镜像、384 MiB 最小镜像 | U 盘冷启后 `rongos-install install <目标盘>` 装到内置盘 |
| 板卡独立 OS（aarch64） | 1680 MiB 四分区镜像（标准 / 最小） | 整盘 `dd` 直刷 |
| 虚拟机里的 OS | x86_64 qcow2、aarch64 qcow2、x86_64 OVA | 导入即用；OVA 钉 SATA + e1000e + UEFI |
| 已有 Linux 里的用户态 | `rongos` 与 `rongos-factory` 各 4 个包（deb ×2、rpm ×2、tarball ×2） | `dpkg -i` / `dnf install` / `deploy/install-*.sh` |

门禁 D1-1（x86_64 实机）、D1-2（虚拟机）、D1-3（用户态包）、D1-4（板卡镜像 QEMU 冷启）、D1-5（19 个产物与 `SHA256SUMS`）的定义与判据见线 1 规格第 8 节。

---

## 10. 1.0 线 2：模型供给 `[1.0]`

线 2 在 1.0 的四种交付形态上补齐「模型供给」：大模型的下载、校验、落盘、激活与换档，本地推理的两个槽位，以及网关的四种路由与回落。规格见 `docs/superpowers/specs/2026-12-19-rongos-1.0-line2-model-supply-design.md`（线 2 规格：模型供给）。

| 能力 | 内容 |
|---|---|
| `rongos-model` | 独立静态 musl 二进制（命令行 + `serve` 守护 + 内嵌清单）；`list` / `status` / `install` / `use` / `route` / `upstream`；断点续传、双镜像站、SHA-256 校验、硬件门槛（`--force` 放行）、`gateway.env` 保行原子写与 SIGHUP |
| 两个推理槽位 | 系统槽 `127.0.0.1:8901`（小模型，命令翻译）与任务槽 `127.0.0.1:8902`（`8b` / `30b` 任务档，同一时刻只激活一个）；就绪文件在 `/run/rongos/models/` |
| 网关四条路由 | `remote-first`（缺省）/ `remote-only` / `local-first` / `local-only`；401 / 403 与 4xx 请求错误不回落；外网未配置等同外网不可用；SIGHUP 热重载，在途请求用旧配置 |
| 装机那一步 | `rongos-install install` 由八步变九步，第 6 步「可选的大模型」（`--model` 取 `8b`、`30b` 或 `skip`）；下载失败不中止安装 |
| 用户态 | 底座包带 `rongos-model`、`/usr/lib/rongos/llama-server` 与 `rongos-llama.service`（以 `rongos-agent` 运行，随包启用，无模型时空转）；安装模型要 root |
| 虚拟盘 | 两个 qcow2 与 OVA 的虚拟盘标称 32 GiB（稀疏）；PC 原始镜像与板卡镜像不变 |

对既有条目的修正：§3.7 的「仅在显式开启 `rongos_fallback_local=1` 时回落本地」与「`RONGOS_NL` 缺省 `mock`」两条已按线 2 更新；网关不再读 `RONGOS_LLM_FALLBACK_LOCAL`。

门禁 D2-1（离线冷启、下载链路、用户态）、D2-2（镜像与用户态的路由）与 D2-3（30B 清单核对，不下载）的判据见线 2 规格第 9 节；真实 8B、装机那一步与 x86_64 真实翻译只能人工跑，清单在 [线 2 人工门禁](docs/superpowers/plans/2026-12-19-rongos-1.0-line2-manual-gates.md)。
