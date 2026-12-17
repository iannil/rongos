# rongos A1 详细设计与实施计划：底座增量 + 空间与热插拔工具链契约

> 日期：2026-12-17  
> 对应总纲：[应用层架构设计（标准化总厂 + 特色分厂）](../specs/2026-12-17-rongos-application-layer-design.md)  
> 前置基线：`rongos` v0.3.0（M1–M13，`cargo test` 与双架构回归全绿）  
> 目标：在不破坏 `agentd`/`gateway` 微内核边界的前提下，完成 L1 底座最小增量与 L2 Rust 控制面核心契约，打通「部门 → 项目 → 版本」三级空间配额继承、只读共享资源挂载与 MCP/Bundle 热插拔工具链注册。

---

## 1. A1 范围与非目标

### 本阶段交付（In Scope）
1. **L1 底座最小增量（`abi` / `librongos` / `agentd` / `gateway`）**：
   - `AgentSpec` / `AgentInfo` / `GatewayRequest::Register` 增加向后兼容的 `labels` 元数据透传（支撑空间/项目/阶段/角色维度的审计与成本归集）。
   - `AgentSpec` 增加受控只读挂载 `ro_mounts`（在 `CLONE_NEWNS` 沙箱内 `fork()` 前校验并预构建，子进程零堆分配 `MS_BIND + MS_REMOUNT|MS_RDONLY`）。
2. **L2 应用层控制面基础 Crate（Rust workspace 内新增）**：
   - `factory/core`：多级空间模型（`Department` / `Project` / `Release`）、三级配额封顶与原子持久化、六类 AI 助手角色模板（`RoleProfile`）、`RuntimeClient` 抽象 trait。
   - `factory/toolbus`：① 智能热插拔工具链契约（`tool-plugin.toml`）、五态槽位模型、MCP（stdio/HTTP）与本地 RongOS Bundle CLI 双适配注册表、受控 UDS Tool Proxy 协议定义。
   - `factory/daemon`（`factoryd` 最小骨架）：加载空间与工具链注册表，经 `librongos` 拉起带 `labels` 与 `ro_mounts` 的受控任务 Agent。
3. **测试与双架构门禁**：全量单测 + Linux `CLONE_NEWNS` 只读挂载实测 + `x86_64`/`aarch64` 编译与 `-D warnings` 零回归。

### 本阶段不做（Out of Scope，留待 A2–A4）
- Web 前端门户 UI 与可视化大盘（A2/A3）
- 完整五态审批流与人工交互工单系统（A2/A3）
- 需求定价算法模型与三方运行侧工单闭环（A3）
- 特色分厂 A（嵌入式生产线）与分厂 B（构件式生产线）具体工具链封装（A4）
- 多节点跨宿主机 `agentd` 集群调度（A1 仅预留 `RuntimeClient` trait 边界）

---

## 2. Workstream 1：L1 底座最小增量设计

### T1.1 `labels` 元数据透传（成本归集与审计关联）

#### 1) ABI 契约变更（`abi/src/lib.rs`）
在 `AgentSpec`、`AgentInfo` 与 `GatewayRequest::Register` 中追加向后兼容字段：

```rust
use std::collections::BTreeMap;

// AgentSpec 新增：
#[serde(default)]
pub labels: BTreeMap<String, String>,

// AgentInfo 新增：
#[serde(default)]
pub labels: BTreeMap<String, String>,

// GatewayRequest::Register 新增：
Register {
    aid: Aid,
    parent: Aid,
    declared: u64,
    #[serde(default)]
    labels: BTreeMap<String, String>,
},
```

**强约束与校验函数（`abi::validate_labels`）**：
- 最多 `16` 个键值对（防内存与 `/proc` 膨胀）；
- `key` 长度 `1..=32`，仅允许 `[a-z0-9_.-]`；
- `value` 长度 `0..=128`，禁止 `\n`、`\r`、`\0` 与其他 ASCII 控制字符（防止注入 `/proc/fs/agents/<aid>` 键值视图或破坏日志行）；
- 违反上述任一规则时，`agentd` 直接返回 `EINVAL`。

应用层约定标准键名（底座不硬编码，仅作为约定）：
- `rongos.space`（部门/项目/版本空间 ID）
- `rongos.stage`（五态：`pm` / `arch` / `dev` / `qa` / `ops`）
- `rongos.role`（六类 AI 助手：`ai-req` / `ai-design` / `ai-code` / `ai-test` / `ai-ops` / `ai-observe`）
- `rongos.line`（总厂 `main` 或分厂 `embedded` / `component`）

#### 2) 涉及文件与精确改动点
| 文件 | 改动内容 |
|---|---|
| [abi/src/lib.rs](file:///Users/rong.zhu/Code/zhurong/rongos/abi/src/lib.rs) | 扩展 `AgentSpec`、`AgentInfo`、`GatewayRequest::Register`，新增 `validate_labels()` 与单测 |
| [agentd/src/table.rs](file:///Users/rong.zhu/Code/zhurong/rongos/agentd/src/table.rs) | `Agent` 结构保存 `labels: BTreeMap<String, String>`，`to_info()` 透传 |
| [agentd/src/server.rs](file:///Users/rong.zhu/Code/zhurong/rongos/agentd/src/server.rs) | `Spawn` 入口校验 `validate_labels(&spec.labels)`，向 `gateway` 发送 `Register` 时携带 `labels` |
| [agentd/src/checkpoint.rs](file:///Users/rong.zhu/Code/zhurong/rongos/agentd/src/checkpoint.rs) & [agentd/src/runtime.rs](file:///Users/rong.zhu/Code/zhurong/rongos/agentd/src/runtime.rs) | `Entry` 与 `agentd-runtime.json` 持久化 `#[serde(default)] labels`，确保 `DEEP` 跨重启与崩溃接管不丢标签 |
| [agentd/src/procexport.rs](file:///Users/rong.zhu/Code/zhurong/rongos/agentd/src/procexport.rs) | 导出 `label.<k>=<v>` 行至 `/proc/fs/agents/<aid>` |
| [agentd/src/telemetry.rs](file:///Users/rong.zhu/Code/zhurong/rongos/agentd/src/telemetry.rs) | 轮转审计 JSONL 事件附加 `labels` 字段 |
| [gateway/src/ledger.rs](file:///Users/rong.zhu/Code/zhurong/rongos/gateway/src/ledger.rs) & [gateway/src/telemetry.rs](file:///Users/rong.zhu/Code/zhurong/rongos/gateway/src/telemetry.rs) | `Account` 记录 `#[serde(default)] labels`，WAL 结算事件与 Prometheus 成本指标支持按 `rongos.space` 聚合 |

---

### T1.2 受控只读挂载 `ro_mounts`（共享资源库零拷贝挂载）

#### 1) ABI 契约变更（`abi/src/lib.rs`）
```rust
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MountSpec {
    /// 宿主机共享资源路径（必须位于 RONGOS_SHARED_ROOT 内）
    pub source: String,
    /// 沙箱内挂载点（必须位于 /mnt/rongos/ 前缀内）
    pub target: String,
}

// AgentSpec 新增：
#[serde(default)]
pub ro_mounts: Vec<MountSpec>,
```

#### 2) 安全红线与 async-signal-safe 实现（`agentd/src/sandbox.rs` & `agentd/src/spawn.rs`）
严格遵循 [sandbox.rs](file:///Users/rong.zhu/Code/zhurong/rongos/agentd/src/sandbox.rs) 的既有纪律——**所有路径解析、安全校验与 `CString` 构造在 `fork()` 前完成，子进程 `apply_in_child()` 零堆分配**：

1. **前置检查（`fork()` 前，`PreparedMount` 构造阶段）**：
   - `ro_mounts` 非空时，要求 `policy.isolate_mnt == true`（否则直接返回 `EPERM`，严禁污染宿主全局挂载表）；
   - 数量上限：单 Agent 最多 `8` 个只读挂载；
   - `source` 校验：`canonicalize(source)` 必须存在且为目录，且 `starts_with(canonicalize(RONGOS_SHARED_ROOT))`（默认 `/var/lib/rongos/shared`），彻底拦截 `..` 与 symlink 逃逸；
   - `target` 校验：必须为干净绝对路径（无 `..` 组件），必须以 `/mnt/rongos/` 开头，由父进程预先确保挂载点目录存在（或位于私有 tmpfs 挂载根下），转为 `CString`。
2. **子进程内执行（`apply_in_child()`，`CLONE_NEWNS` + `MS_REC|MS_PRIVATE` 之后、降权 `setgid/setuid` 之前）**：
   - 对每条 `(src_c, dst_c)` 执行两步原始 syscall：
     1. `libc::mount(src_c, dst_c, null, MS_BIND | MS_REC, null)`
     2. `libc::mount(null, dst_c, null, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, null)`
   - 任一步返回非 0 立即返回 `Err(errno)`，子进程 fail-closed 退出。
3. **跨重启与持久性**：`Entry`（`entry.toml`）与 `agentd-runtime.json` 同步持久化 `#[serde(default)] ro_mounts`，保证 `DEEP` 恢复后共享库挂载一致。

---

## 3. Workstream 2：L2 应用层控制面核心 Crate 设计

在根 [Cargo.toml](file:///Users/rong.zhu/Code/zhurong/rongos/Cargo.toml) 的 `workspace.members` 中新增三个成员（保持与现有底座完全解耦，底座 crate 不反向依赖任何 `factory/*`）：

```text
factory/
├── core/        # factory-core: 空间模型、配额继承、六类 AI 助手模板、RuntimeClient trait
├── toolbus/     # factory-toolbus: ① 热插拔工具链协议 (MCP + Bundle CLI)、注册表与策略裁剪
└── daemon/      # factoryd: 应用层控制面最小守护进程与 CLI 入口
```

### T2.1 `factory/core`：多级空间、配额继承与角色模板

1. **空间模型（`factory/core/src/space.rs`）**：
   ```rust
   pub enum SpaceKind {
       Department, // 部门空间
       Project,    // 项目空间
       Release,    // 版本空间
   }

   pub struct Space {
       pub id: String,               // 如 "dept-core", "proj-rongos", "rel-v0.4"
       pub parent_id: Option<String>,
       pub kind: SpaceKind,
       pub quota: abi::Quota,        // 本级声明配额
       pub shared_assets: Vec<String>, // 绑定到 /var/lib/rongos/shared/<asset> 的只读资产
       pub allowed_slots: Vec<String>, // 允许使用的工具槽位白名单
   }
   ```
   - **拓扑约束**：`Department` 无父级；`Project` 父级必为 `Department`；`Release` 父级必为 `Project`（禁止环与跨级乱挂）。
   - **有效配额计算**：`effective_quota(space_id)` 沿祖先链对 `cpu_ms` / `mem_bytes` / `tokens` / `pids_max` / `disk_bytes` 执行 0 感知 `min` 封顶（与 `agentd` 的 `inherit=true` 语义完全同构）。
   - **原子持久化**：`/var/lib/rongos/factory/spaces.json`，统一采用 `tmp + sync_all + rename` 落盘。

2. **六类 AI 助手模板（`factory/core/src/roles.rs`）**：
   内置 6 个只读默认 `RoleProfile`（支持空间级覆盖，但不得越过空间配额与安全基线）：
   - `ai-req`（项目管理态 / 需求分析，只读知识库，禁 `allow_exec`）
   - `ai-design`（架构设计态 / 4A 与原型，只读构件库，支持 `DEEP` 审批挂起）
   - `ai-code`（开发构建态 / 编码与低码，绑定版本空间工作区，允许受控 `allow_exec`）
   - `ai-test`（质量验证态 / 单测与自动化测试，隔离测试沙箱）
   - `ai-ops`（运行维护态 / 发布与变更，强制人工门禁）
   - `ai-observe`（运行维护态 / 指标日志根因分析，只读观测数据源）

3. **底座抽象边界（`factory/core/src/runtime.rs`）**：
   定义 `RuntimeClient` trait（`spawn` / `suspend` / `resume` / `kill_tree` / `info` / `list` / `logs`），默认实现 `LocalLibrongosClient` 直接调用 `librongos`，单元测试可注入 `MockRuntimeClient`，未来多节点调度可替换 `ClusterRuntimeClient`。

---

### T2.2 `factory/toolbus`：① 智能热插拔工具链协议（MCP + Bundle CLI）

1. **五态枚举与插件清单（`tool-plugin.toml`）**：
   ```toml
   id = "scm-git-mcp"
   name = "Git 代码库工具"
   stage = "dev_build"          # project_mgmt | arch_design | dev_build | quality_verify | ops_maintain
   slot = "scm.git"             # 能力槽位，同槽位支持热替换
   version = "0.1.0"

   [transport]
   kind = "mcp_stdio"           # mcp_stdio | mcp_http | rongos_bundle
   command = "/usr/local/bin/mcp-server-git"
   args = ["--repository", "{workspace}"]

   [policy]
   read_only = false
   requires_approval = false
   default_tokens = 0
   default_wall_ms = 30000
   ```
2. **热插拔注册表（`Registry`）**：
   - 支持从 `/etc/rongos/tools.d/*.toml` 加载与热重载（SIGHUP 或控制面 API 触发）；
   - 按 `space.allowed_slots` 与 `role.allowed_slots` 做交集裁剪，确保每个 AI 助手只能看到并调用被授权的槽位工具；
   - **安全隔离模式**：
     - `rongos_bundle` 类型直接由 `agentd` 在沙箱内以子 Agent 拉起；
     - `mcp_stdio` / `mcp_http` 类型由 `factoryd` 托管连接与外部凭据，向沙箱内 Agent 暴露受控 UDS Tool Proxy 协议（类似 `gateway` 的 `SO_PEERCRED` PID→AID 校验，保持业务 Agent 零外网红线）。

---

### T2.3 `factory/daemon`（`factoryd` 最小控制面骨架）

- 监听 `/run/rongos/factoryd.sock`（UDS JSON 帧，与 `agentd`/`gateway` 风格一致），提供最小管理原语：
  - `SpaceCreate` / `SpaceList` / `SpaceEffectiveQuota`
  - `ToolRegister` / `ToolList` / `ToolReload`
  - `DispatchTask { space_id, role, prompt, extra_quota? }`：自动组装三级封顶 `Quota`、标准 `labels`、空间 `ro_mounts` 与角色裁剪后的工具集，经 `RuntimeClient::spawn` 下发至 `agentd`。

---

## 4. 验收标准与测试门禁

| 编号 | 验证项 | 验收方式 |
|---|---|---|
| **V1** | `abi` 向后兼容性 | 旧版不含 `labels`/`ro_mounts` 的 JSON 帧反序列化成功；`validate_labels` 拦截超长、非法字符、换行注入 |
| **V2** | `ro_mounts` 沙箱安全性 | ① `isolate_mnt=false` 时带 `ro_mounts` 拒启（`EPERM`）；② `source` 含 `..` 或越界 symlink 拒启（`EINVAL`）；③ Linux 真实 `CLONE_NEWNS` 内对挂载点尝试写文件返回 `EROFS` |
| **V3** | `gateway` 按空间成本归集 | 两个不同 `rongos.space` 的 Agent 经 `mock` 上游调用，账本与指标可按空间精确拆分 Token 消耗 |
| **V4** | 三级空间配额继承 | `Department(100k) → Project(50k) → Release(80k)` 有效 Token 封顶为 `50k`；跨级挂载/环路创建被拒绝 |
| **V5** | 热插拔工具链裁剪 | 同槽位替换插件无需重启 `agentd`；`ai-req` 无法获取 `dev_build` 写类工具 |
| **V6** | 双架构与零警告门禁 | `cargo test --workspace`、`RUSTFLAGS="-D warnings"` 及 `make test` / `make test-aarch64` 全绿 |

---

## 5. 推荐实施顺序（Checklist）

1. **Step 1（底座 ABI）**：修改 `abi/src/lib.rs` 新增 `labels`、`MountSpec`、`ro_mounts` 与校验单测。
2. **Step 2（`agentd` 透传与只读挂载）**：更新 `table.rs` / `server.rs` / `procexport.rs` / `checkpoint.rs` / `runtime.rs` / `telemetry.rs` 与 `sandbox.rs` / `spawn.rs`，补齐 `agentd/tests/a1_labels_mounts.rs`。
3. **Step 3（`gateway` 标签归集）**：更新 `gateway/src/ledger.rs` / `lib.rs` / `telemetry.rs`，支持按 `rongos.space` 统计消耗并补单测。
4. **Step 4（`factory/core`）**：搭建空间模型、三级配额封顶、六类 `RoleProfile` 与 `RuntimeClient` trait + 单测。
5. **Step 5（`factory/toolbus`）**：实现 `tool-plugin.toml` 解析、五态槽位注册表、白名单裁剪与 MCP/Bundle 适配契约 + 单测。
6. **Step 6（`factory/daemon` 与端到端回归）**：实现 `factoryd` 最小闭环并跑通全套双架构门禁。
