# rongos 应用层生产级演进规划与发版门禁（P1–P6）

> 日期：2026-12-17  
> 状态：**正式生产级规划（硬门禁：P1–P6 全部通过真实证据验收前，应用层严禁发布）**  
> 修订：2026-12-17 依据 [应用层生产就绪审计报告](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md) 校准第 0 节与 P1–P5 勾选。勾选口径为“系统层面成立且有可复现证据”；演示级测试通过不再计为门禁达成。原勾选声明保留在各条目原文里，审计判定另列。同日复核（基线本地 `master` `54704d2`，C1–C4 已合入）后再次校准第 0 节与 P1–P6 的阶段状态；各门禁新增“复核判定”，首轮“审计判定”保留原文。复核结论见[审计报告](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md)第 10 节。  
> 关联文档：[应用层架构设计](../specs/2026-12-17-rongos-application-layer-design.md) · [需求规格总纲（REQUIREMENTS.md）](../../../REQUIREMENTS.md) · [系统架构蓝图（CONTEXT.md）](../../../CONTEXT.md)

---

## 0. 当前基线诚实评估（Baseline Audit）

截至 2026-12-17，代码库真实状态必须清晰分层，**严禁将原型骨架冒充生产级交付**：

| 层级 | 当前状态 | 真实能力边界 | 能否生产发布 |
|---|---|---|---|
| **L0–L1 底座（v0.3.0 + A1 增量）** | 底座 v0.3.0 已发布；`labels` / `ro_mounts` / 账本按空间归集已实现，已提交到本地 `master`（未推送） | `agentd`/`gateway` 主体经双架构与实网验收；`ro_mounts` 的真 `EROFS` 测试存在且由 `P1_REQUIRE_REAL_EROFS=1` 门控；2026-12-18 特权容器实测已通过并存档（`docs/superpowers/audits/evidence/p1-1-privileged-erofs-2026-12-18.log`），此前 8 份日志均非特权、真实 EROFS 断言未执行 | 底座 v0.3.0 可用；A1 增量已提交，特权实测待补存档 |
| **L2–L4 应用层（`factory/*`，A1–A4）** | **端到端演示原型**：有真实进程参与的集成测试；C1–C4 四个阻断级安全缺陷已关闭并合入本地 `master`（未推送） | 控制面认证、审批门禁、组装路径已按 C1–C4 修复。持久化、并发等高危问题已关闭（H1、H2、H3 已关闭并合入本地 `master`，未推送；N1–N3 已修复并合入本地 `master`，未推送）；配额问题 H5 已于 2026-12-18 修复并合入本地 `master`（`cd0abf3`），未推送 origin。工具链与分厂产线仍为演示级实现 | **❌ 严禁发布（NO-GO）** |

2026-12-17 复核后的状态：C1–C4 已关闭，本机 95 个测试、容器 197 个测试通过。H5 已于 2026-12-18 修复并合入本地 `master`（`cd0abf3`，未推送；N1–N3 已修复并合入本地 `master`，未推送；H1、H2、H3 已关闭并合入本地 `master`，未推送），下一步按[审计报告](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md)第 10.8 节的顺序推进 P1–P6。详见 [审计报告](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md)。

### 核心发版铁律（Release Policy）
1. **禁止 Mock 替代验收**：任何阶段的生产验收必须运行在真实 Linux（`cgroup v2` + `RONGOS_SANDBOX=1`）+ 真实 `agentd`/`gateway`/`factoryd`/`worker` 进程 + 真实工具链与真实存储上。
2. **禁止占位配置入库**：任何指向不存在二进制的 `.toml` 插件清单、硬编码占位公式、未挂鉴权的写接口，均构成一票否决（NO-GO）。
3. **分阶段硬门禁**：必须按 `P1 → P2 → P3 → P4 → P5 → P6` 逐级过关，上一阶段未闭环验收，不进入下一阶段发版承诺。

---

## 1. 生产级路线图总览（P1–P6）

```mermaid
flowchart LR
    P1["P1 · 安全加固与真存储<br/>强制RBAC/SO_PEERCRED<br/>SQLite WAL/真EROFS"] --> P2["P2 · 全真Agent+MCP闭环<br/>消灭Mock/真MCP会话<br/>worker接入ToolProxy"]
    P2 --> P3["P3 · 总厂五态真工具链<br/>Git/安全/三库/CI/测试<br/>热插拔零停机"]
    P3 --> P4["P4 · 量化定价与Web门户<br/>历史校准定价/真效能<br/>Web大盘与审批台"]
    P4 --> P5["P5 · 双特色分厂真产线<br/>嵌入式交叉编译+QEMU<br/>构件库真组装+云边端OTA"]
    P5 --> P6["P6 · 生产交付与红队验收<br/>systemd打包/24h压测<br/>红队攻防/双架构CI"]
```

---

## 2. 分阶段详细规划与硬验收门禁

### P1：控制面安全加固、真持久化与 L1 真沙箱验收

**目标**：把 `factoryd` 从内存单文件骨架升级为安全、并发、崩溃可恢复的生产级控制面，并补齐 L1 `ro_mounts` 真内核验证。

**必须交付的工程项**：
1. **L1 `ro_mounts` 真 Linux 集成测试**（`agentd/tests/a1_labels_mounts.rs`）：
   - 在真实 Linux `CLONE_NEWNS` 环境下拉起子 Agent，验证：可读 `/mnt/rongos/<asset>` 内容、尝试写入必返 `EROFS`、`DEEP` 挂起重启恢复后挂载依然只读有效。
2. **`factoryd` 强制鉴权中间件与 `SO_PEERCRED` 防伪**：
   - 所有控制面请求必须携带调用主体与凭证（或经 UDS `SO_PEERCRED` 校验本机 UID/PID），在 `FactoryService::handle` 统一入口强制执行 `governance::authorize()`，**消除任何绕过 RBAC 的写操作**；
   - `ToolProxy` 接入 `SO_PEERCRED` + `/proc/fs/agents/<aid>` 反查（与 `gateway` 同构），彻底杜绝沙箱内 Agent 伪造 `aid` 盗用他人工具槽位。
3. **ACID 持久化与落盘轮转审计日志**：
   - 淘汰内存大锁 + 整文件重写 JSON，迁移至嵌入式事务存储（SQLite WAL 或纯 Rust append-only WAL + 定期快照，支持崩溃无损恢复）；
   - `GovernanceAudit` 与 `ToolAuditEntry` 独立落盘至 `/var/lib/rongos/factory/audit.jsonl`（`0600` 权限 + 大小轮转，与 `agentd` 审计纪律对齐）。
4. **空间物理目录与配额生命周期**：
   - 创建空间时自动创建并收紧 `/var/lib/rongos/spaces/<dept>/<proj>/<rel>` 权限；归档/删除空间前校验无在跑 Agent。

**阶段状态（2026-12-17 审计）**：未达成。

**阶段状态（2026-12-17 复核）**：部分达成。门禁 2 达成（有一处例外，见审计报告 N1）；门禁 1、3 未达成。

**P1 硬门禁（Go/No-Go）**：
- [x] 真 Linux 容器内 `ro_mounts` 写入返回 `EROFS` 测试通过（2026-12-17 `docker run --privileged -e P1_REQUIRE_REAL_EROFS=1 ... --test a1_labels_mounts` 实测通过，并修复 `sandbox.rs` 挂载顺序缺陷）；
  - 审计判定：测试存在且门控正确，声称的特权实测无日志存档，本轮未复跑，无法核实。
  - 复核判定（`54704d2`）：未达成。8 份存档日志的 `docker run` 都没有 `--privileged`，真实 EROFS 断言 `p1_ro_mount_child_helper` 每次都是 `ignored`；“DEEP 重启后挂载仍只读”没有测试。
  - 复测（2026-12-18）：字面条件达成并已存档。`docker run --rm --privileged --platform linux/amd64 -e P1_REQUIRE_REAL_EROFS=1 … --test a1_labels_mounts` `exit=0`，`p1_labels_and_ro_mounts_real_agentd` 通过并打印 `REAL Linux CLONE_NEWNS ro_mount EROFS verified`（日志 `docs/superpowers/audits/evidence/p1-1-privileged-erofs-2026-12-18.log`，树 `3a2581a`）。勾选只针对门禁的字面条件；工程项 1 里“DEEP 挂起重启恢复后挂载依然只读有效”仍没有测试。分支 `chore/p1-1-privileged-erofs-evidence`，未合入本地 `master`、未推送。
- [ ] `Developer` / `EndUser` / 未授权 `aid` 越权调用任意写接口或 Tool Proxy 均返回 `EPERM` 并写入落盘 `audit.jsonl`（`p1_mandatory_rbac_so_peercred_wal_crash_recovery_and_audit_log` 通过）；
  - 审计判定：单元测试通过，落盘审计已实现。但 UDS 信任请求里自称的 `actor_role`，HTTP 信任 `X-Rongos-Role` 头，没有凭证校验，拦截只在“自称角色”层面成立（C2）。
  - 复核判定（`54704d2`）：达成，有一处例外。C2 之后身份取内核给出的对端 uid 与 Bearer 令牌，未登记 uid 一律 EPERM 并落审计。一处例外是 `GovernanceCheck`：它免 RBAC，任何已登记 uid 都能把自称的 actor 与 role 写进审计（审计报告 N1；已于 2026-12-18 修复并合入本地 `master`，未推送，见审计报告 10.12）。UDS 回归用测试替身注入对端身份，真实 `SO_PEERCRED` 路径由 `p2_factory_real_mcp` 覆盖。
- [ ] `kill -9 factoryd` 重启后，空间/工单/资产/审计记录 100% 无损恢复（WAL 截断容忍 + 未压缩恢复实测通过）。
  - 审计判定：恢复测试是单元测试里 `drop` 服务，不是 `kill -9` 真实进程，且只校验一个空间。11 处 WAL 写入错误被忽略，快照损坏时静默清空，工具授权与审计列表不持久化（H1）。
  - 复核判定（`54704d2`）：部分达成。C3 把门禁状态与退出记录写进 WAL，C4 让重放时被拒的记录带行号记日志；仍没有测试杀过 factoryd 进程，20 处 WAL 写入里 14 处吞掉错误，快照损坏仍静默清空，工具授权与审计列表仍不持久化（H1）。

---

### P2：全真 `factoryd ↔ agentd ↔ gateway ↔ worker` 联调 + 真实 MCP 闭环

**目标**：彻底告别 `MockRuntimeClient` 与 `MockExec`，在真实沙箱与真实模型上跑通五态流水线和零外网 MCP 工具调用。

**必须交付的工程项**：
1. **生产级 MCP 协议客户端（`factory/toolbus`）**：
   - `mcp_stdio`：实现标准 JSON-RPC 2.0 完整握手（`initialize` → `notifications/initialized` → `tools/list` → `tools/call`）、子进程池管理、超时熔断与崩溃自愈；
   - `mcp_http`：实现 Streamable HTTP / SSE 真实传输，外部 Token 仅从 `root:root 0600` 密钥文件加载（与 `gateway` 零密钥泄露红线一致）。
2. **`agents/worker` 接入受控 Tool Proxy**：
   - `worker` 通过 `RONGOS_TOOL_PROXY_SOCK` 连接 `factoryd` UDS Tool Proxy，启动时拉取本 `aid` 被授权的工具 JSON Schema 并注册给 LLM；LLM 触发 tool_call 时经代理转发、鉴权、审计并返回结果，**Agent 进程自身继续保持 `CLONE_NEWNET` 零外网**。
3. **六类专职 AI 助手工程化**：
   - 为 `ai-req` / `ai-design` / `ai-code` / `ai-test` / `ai-ops` / `ai-observe` 编写独立的 Prompt 模板、结构化工件输出校验与共享资源库只读上下文注入；
   - 实现真实的 `DEEP` 人工审批闭环：`ai-design` 产出设计稿后主动 `checkpoint_suspend` 进入 `SUSPENDED deep=1` 释放进程，审批通过后 `agentd` 跨进程 `resume` 续跑并交接至 `ai-code`。
4. **全真端到端验收场景（无 Mock）**：
   - 在真实 Linux（`RONGOS_SANDBOX=1` + 真实 `agentd` + `gateway` + `factoryd` + 真实上游 LLM）下，完整跑通一个真实小型需求从需求分析 → 设计评审（真 `DEEP` 挂起恢复）→ 编码改文件 → 跑通 `cargo test` → 验收归档。

**阶段状态（2026-12-17 审计）**：部分达成。工程项 1 的子进程池、超时熔断、崩溃自愈未实现；工程项 3 的角色提示是一句话；工程项 4 的真实需求场景未跑。

**阶段状态（2026-12-17 复核）**：部分达成。门禁 1、3 字面达成，门禁 2 部分达成；工程项 1 的子进程池、超时熔断、崩溃自愈仍未实现（stdio 超时已加）；工程项 3、4 未变。

**阶段状态（2026-12-18 门禁 2 复测）**：门禁 2 的字面条件达成并存档；门禁 1、3 维持原判定。工程项 1 的子进程池、超时熔断、崩溃自愈仍未实现；工程项 3 的角色提示仍是一句话；工程项 4 的真实需求场景仍未跑。

**P2 硬门禁（Go/No-Go）**：
- [x] 至少 1 个真实 MCP Server（`mcp-fs-git`，完整 `initialize` → `notifications/initialized` → `tools/call`）经 `factoryd` UDS Tool Proxy（含真实 `SO_PEERCRED` 防伪）被真实 `worker` 成功调用（2026-12-17 `agentd/tests/p2_factory_real_mcp.rs` 在 Linux `aarch64` 实测通过）；
  - 审计判定：测试代码与声明一致，本轮未复跑。上游 LLM 是测试内的脚本 SSE 服务。
  - 复核判定（`54704d2`）：字面达成。存档日志通过；上游仍是测试内的脚本 SSE 服务；测试未设 `RONGOS_SANDBOX`，零外网未验证。
- [x] 真实 `agentd` + `gateway` + `factoryd` + `worker` 无 Mock 跑通完整五态闭环与 `DEEP` 跨重启审批续跑（2026-12-17 `agentd/tests/p2_workflow_deep_gate.rs` 在 Linux `aarch64` 实测通过：`SIGUSR1` 真实进入 `SUSPENDED deep=1` 且 `pid=None`、`Developer` 越权审批被 `EPERM` 拦截、`Architect` 审批 `resume` 输出 `resumed from checkpoint` 并串联跑通全部 5 态至 `Completed`）；
  - 审计判定：五态闭环成立，但 resume 在同一 `agentd` 进程内完成，没有重启 `agentd`，“跨重启”未验证。测试未设 `RONGOS_SANDBOX=1`，零外网未验证。门禁由测试脚本显式触发，流程本身不强制（C3）。
  - 复核判定（`54704d2`）：部分达成。门禁已由流程强制（C3）：推进要求阶段 Agent 正常退出，门禁阶段转 `AwaitingApproval`。resume 仍在同一 agentd 进程内完成；未开沙箱；脚本上游；真实需求场景未跑。
  - 复测（2026-12-18）：字面条件达成并已存档。新增 `agentd/tests/p2_deep_gate_sandbox_restart.rs`（`#[ignore]`，只在特权 aarch64 容器里单独跑）：agentd 是真实子进程并开 `RONGOS_SANDBOX=1` + `RONGOS_CGROUP=on`，六个 worker 进程（五个阶段加重启后的续跑进程）都位于独立网络命名空间、只有 `lo`、`Seccomp: 2`、`NoNewPrivs: 1`；`aid=2` DEEP 挂起后 `kill -9` agentd 并重启，重启后仍是 `SUSPENDED deep=1` 且 `pid=None`，Architect 审批后在新进程上 `resumed from checkpoint` 并正常退出，五态跑到 `Completed`；上游是本机 ollama 的 `qwen4:latest`，账本 5473 token 全部归到 `dept-sbx`。`docker run --rm --privileged --cgroupns=host --platform linux/arm64 …` `exit=0`（日志 `docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log`，提交 `b4d7d78`，树 `a8e1a20`）。勾选只针对门禁的字面条件；工程项 4 的真实需求场景（编码改文件、跑 `cargo test`）没有跑，五个阶段模型都没有调用工具（测试断言日志不含 `[worker step=` 且都是 `[worker] done steps=1`），`run_cmd` 虽被提供给 `ai-code` / `ai-test` 两个角色但未被调用；只在 aarch64 实测；factoryd 与 gateway 跑在测试进程内，只有 agentd 是独立进程。分支 `feat/p2-sandbox-deep-gate`，未合入本地 `master`、未推送。
- [x] `gateway` 账本精确按 `rongos.space` 归集全流程真实 Token 消耗（`p2_factory_real_mcp` 与 `p2_workflow_deep_gate` 实测精确对账）。
  - 审计判定：对账逻辑成立。用量来自脚本上游的 `usage` 字段。
  - 复核判定（`54704d2`）：字面达成。用量来自脚本上游的 `usage` 字段。

---

### P3：总厂 ① 智能热插拔工具链真实子系统接入

**目标**：让五态的核心能力槽位全部对接真实可用的工程工具，删除一切占位路径。

**必须交付的工程项**：
1. **项目管理态**：接入真实 Git/Issue MCP（如 Gitea/GitHub）+ 真实全文检索知识库（本地文档索引与版本化）。
2. **架构设计态**：接入 4A/OpenAPI/Mermaid 规范校验 Bundle + 设计评审门禁绑定。
3. **开发构建态**：接入真实 Git 仓库 MCP + 真实安全扫描 Bundle（依赖漏洞/静态扫描/密钥防泄露）+ 三库（开发/受控/产品基线 Tag + SHA-256 制品库）+ 真实构建流水线。
4. **质量验证态**：接入真实单测/集成测试执行器（解析结构化测试报告作为门禁依据）+ 基准性能压测工具。
5. **运行维护态**：接入真实应用发布器（systemd/容器）+ 一体化可观测采集（串联 `:9108` / `:9109` / `:9110`）。
6. **热插拔零停机验证**：验证在不重启 `agentd`/`factoryd` 的前提下，通过 `tools.d/*.toml` 热替换某槽位后端实现，新派发任务立即生效且不影响在跑任务。

**阶段状态（2026-12-17 审计）**：未达成。工程项 1–5 所列的 Git/Issue、依赖漏洞与静态扫描、三库与制品库、构建流水线、测试报告解析、性能压测、发布器均未接入。

**阶段状态（2026-12-17 复核）**：未达成。门禁 1 字面达成，门禁 2 未达成，门禁 3 部分达成；工程项 1–5 所列子系统仍未接入。

**阶段状态（2026-12-18 P3-a，原分支 `feat/p3-tool-service-layer`；已于 2026-12-18 快进合入本地 `master` `c0de517`、分支已删除、未推送 origin）**：部分达成。项目管理态的知识库槽位 `kb.docs` 接了真实后端（`rongos-toolsvc` 的 BM25 全文检索，经真实 MCP Streamable HTTP）；其余四态没有随包工具（三份玩具清单已删）；端到端验收未跑。详见审计报告 10.16。

**P3 硬门禁（Go/No-Go）**：
- [x] `deploy/tools.d/*.toml` 已清理全部占位二进制，全部指向真实可编译产物 `rongos-mcp-tools` 并经 `ToolHealthCheck` 真 MCP `initialize` 探活验证（注：`factory/toolbus/src/lines.rs` 中的分厂插件将在 P5 替换为真实嵌入式/构件式可执行 Bundle）；
  - 审计判定：按字面成立。`/usr/local/bin/rongos-mcp-tools` 未进安装脚本与 CI。
  - 复核判定（`54704d2`）：字面达成。4 份清单都指向 `rongos-mcp-tools`，探活做真 `initialize` 并核对声明的方法；但没有任何东西把它装到 `/usr/local/bin`，也没有测试加载 `deploy/tools.d`。
  - 2026-12-18 复测（P3-a）：清单层面达成。随包清单只剩 `stage1-kb-docs.toml`（`mcp_http` → `http://127.0.0.1:9200/mcp`，令牌文件 `/etc/rongos/toolsvc.token`），不再指向 `rongos-mcp-tools`；探活是真实 MCP `initialize` + `tools/list` 并核对声明的方法；`factory/toolbus/tests/deploy_manifests.rs` 静态校验随包清单；`deploy/install-toolsvc.sh` 负责安装二进制、清单、令牌与 systemd 单元。没有在 factoryd 内对真实服务实测过探活（全链路测试里的插件按约束是不可达 URL，探活报不健康）。
- [ ] 五态每态均有真实后端通过端到端验收（2026-12-17 `agentd/tests/p3_toolchain_hotswap.rs` 实测通过：`kb_search` / `arch_validate` / `secret_scan` / `run_tests` / `health_probe` 全 5 态真实执行）；
  - 审计判定：宿主侧命令执行已移除（`run_tests` / `git_status` 删除），Tool Proxy 改为方法级白名单 + schema + root 约束 + 超时，`qa.test` 槽位留空。四个槽位仍指向两个小二进制，功能是子串检索、关键词存在性检查、4 条规则的密钥扫描、ELF 打包、HTTP GET。演示通过，未达工程项要求。
  - 复核判定（`54704d2`）：未达成。`run_tests` 已随 C1 删除，本条门禁列的证据不复存在；只有 4 个槽位，质量验证态没有插件；后端是子串检索、关键词存在性检查、4 条规则的密钥扫描、HTTP GET、ELF 拷贝。
  - 2026-12-18 复测（P3-a）：仍未达成。原证据 `p3_toolchain_hotswap.rs` 已随三份玩具清单删除；现在只有 `kb.docs` 一个槽位有真实后端（`kb_search`）。端到端验收（真实模型 → 阶段 Agent → Tool Proxy → 真实工具服务）受“测试用的工具插件一律不可达 URL”约束阻塞，没有跑。
- [x] 热替换槽位实现零停机、在跑 Agent 零中断（`stage1-kb.toml` 从 `0.1.0` 热重载至 `0.2.0` 实测通过）。
  - 审计判定：测试中没有在跑 Agent，“在跑 Agent 零中断”未验证。
  - 复核判定（`54704d2`）：部分达成。`ToolReload` 不重启即生效；测试里没有在跑 Agent；工具调用仍在全局服务锁内（H2 已于 2026-12-18 修复并合入本地 `master`，见审计报告 10.10）。
  - 2026-12-18 复测（P3-a）：达成。`agentd/tests/p3_hotswap_running_agent.rs`（agentd + gateway + factoryd + worker 全链路，脚本上游）在不重启 agentd/factoryd 的前提下两次热替换 `kb.docs` 槽位：在跑 Agent A 的两次调用都记在旧插件 `kb-v1` 上，新派发的 B 记在新插件 `kb-v2` 上。旧插件 URL 按约束不可达，所以 A 的调用是 `allowed: true` + `tool_error`，没有证明“替换后对旧插件的一次成功调用”。快照语义下，热替换不能再收紧在跑 Agent 的权限（换掉的白名单、撤销的令牌文件、删掉的方法对已在跑的 Agent 仍然可用），要立刻切断得撤销授权或终止 Agent。

---

### P4：需求侧真实定价/效能大盘与运行侧三方 Web 门户

**目标**：交付真正可供研发团队、架构师、运维保障中心与业务用户日常使用的可视化操作面与量化闭环。

**必须交付的工程项**：
1. **真实需求智能分析与历史校准定价**：
   - `ai-req` 对需求文档做真实 LLM 拆解（功能点、影响模块、复用构件推荐）；
   - 定价引擎基于历史已完成工单的真实 `gateway` Token 消耗与阶段耗时做分位校准，输出有历史依据的预算建议。
2. **真实研发效能度量**：
   - 记录每个工单在五态的真实进入/挂起/完成时间戳，计算真实交付周期（Lead Time）、审批等待时长、一次通过率、构件复用率与单需求真实成本（RMB）。
3. **独立 Web 门户与可视化大盘**（`factory/web`，对接 `factoryd` HTTP/WS API）：
   - 空间与预算水位管理页；
   - 五态看板 + 人工审批台（查看设计稿/安全扫描/测试报告，一键批准或驳回 `DEEP` 挂起任务）；
   - 实时 Agent 运行树与流式日志终端；
   - 效能与成本可视化大盘；
   - 共享资源库检索与晋升审批页；
   - 运行侧三方协同工单台（支持监控告警 Webhook 自动建单与一键转研）。

**阶段状态（2026-12-17 审计）**：未达成。

**阶段状态（2026-12-17 复核）**：未达成。门禁 1 未达成，门禁 2 部分达成；认证与门户转义已由 C2 修复，门户功能缺口与定价公式未变。

**P4 硬门禁（Go/No-Go）**：
- [ ] 所有核心业务操作均可通过 Web 门户（`factory/web/index.html` + `factoryd` 强制 RBAC REST API）完成，无需手拼 JSON（2026-12-17 `agentd/tests/p4_web_portal_api.rs` 真 HTTP 实测通过：`GET /` 200、`Developer` 建空间 403、`Admin` 建空间 200、定价/效能/门禁 API 全通）；
  - 审计判定：门户只有 10 个读接口和 2 个写接口，缺工单创建/推进/挂起、任务派发、运行工单生命周期、资产注册/晋升/检索、工具注册/重载、审计页、Agent 树与日志终端。角色取自 `X-Rongos-Role` 头，没有认证（C2）。门户存在存储型 XSS（H3）。
  - 复核判定（`54704d2`）：未达成。认证与门户转义已由 C2 修复；15 个路由门户只用 9 个，仍缺工单创建/推进/挂起/重试、派发、资产注册/晋升、工具注册/重载、审计页、Agent 树与日志终端。
- [ ] 效能大盘所有数字均可溯源至 WAL 真实记录与 `gateway` 账本（实测 `avg_lead_time_ms`、`rongos_factory_space_tokens_total` 与 `calibrated_from_history=true` 精确对账）。
  - 审计判定：公式读取真实文件，但“历史校准”是估算值与全局均值的对半混合（`metrics.rs:113`），单价由调用方传入。测试用手写账本和预置工单。一次通过率、复用率、审批等待时长、预算水位未计算。
  - 复核判定（`54704d2`）：部分达成。公式未变（`factory/core/src/metrics.rs:111`），单价仍由调用方传入；一次通过率、复用率、审批等待时长、预算水位仍未计算。

---

### P5：特色分厂 A（嵌入式）与分厂 B（构件式）真实产线交付

**目标**：让两个特色分厂真正产出可启动的嵌入式固件与可部署的构件拼装应用。

**必须交付的工程项**：
1. **特色分厂 (A) — ② 嵌入式生产线**：
   - 将现有 `x86_64`/`aarch64` musl 交叉编译、单测/集成测试、QEMU 仿真（`x86_64`/`aarch64`/OVMF）与 `board/scripts/` GPT A/B 固件组装封装为真实可执行的 RongOS Bundle；
   - 端到端验收：在嵌入式版本空间内修改一个 Agent 代码 → 自动交叉编译 → QEMU 仿真冷启验收 → 输出带 `SHA256SUMS` 的板卡/UEFI 固件包并验证回滚。
2. **特色分厂 (B) — ③ 构件式生产线 + 构件库**：
   - 落地内容寻址真实构件库（`component.toml` 接口/依赖声明 + SHA-256 完整性校验 + 版本兼容检查）；
   - 实现真实 **AI 组装执行器**：拉取已晋升的业务构件/集成构件/数据集，生成应用组装工程并在沙箱内自动构建与联调测试；
   - 实现 **云边端真部署引擎**：`CloudLinux`（systemd 灰度发布与回滚）、`EdgeArm64`（A/B 分区 OTA 推送与 3 次失败自动回滚验证）。

**阶段状态（2026-12-17 审计）**：未达成。工程项 1 的交叉编译、QEMU 冷启、回滚验证未做；工程项 2 的构件 SHA-256 校验、版本兼容检查与沙箱内联调未做；工程项 3 的云边端部署引擎未实现。

**阶段状态（2026-12-17 复核）**：未达成。门禁 1 字面达成，门禁 2 未达成（门禁文字已修订），门禁 3 达成；工程项 1–3 未变。

**P5 硬门禁（Go/No-Go）**：
- [x] 分厂 A 产出真实 ELF 架构校验通过的 A/B 固件包（含 `SHA256SUMS` 与 `ab-slot.json`，2026-12-17 `agentd/tests/p5_branch_factories_real.rs` 实测通过；物理板卡实机烧录仍归属硬件现场验收项）；
  - 审计判定：按字面成立。产物是 worker ELF 的拷贝加两个元数据文件，不可启动。
  - 复核判定（`54704d2`）：字面达成。产物是 worker ELF 的拷贝加 `SHA256SUMS` 与 `ab-slot.json`，不可启动；无交叉编译、QEMU、启动、回滚验证。
- [ ] 分厂 B 从物理共享构件库拼装出真实可执行应用包（`run.sh` + `deployment.manifest.json`），并在沙箱内由受管 Agent 拉起 `run.sh --healthcheck`、退出码 0 通过。
  - 修订（2026-12-17）：原文字为“分厂 B 从物理共享构件库拼装出真实可执行应用包（`run.sh` + `deployment.manifest.json`）并真实拉起 `--healthcheck` 退出码 0 通过”，原勾选为 [x]。C4 之后宿主不再执行组装产物，原文字没有指明执行主体，按原文字已无法验收，故改为在沙箱内由受管 Agent 执行。
  - 审计判定（针对原文字）：按字面成立。构件是回显脚本，组装产物是回显 `run.sh`，以 factoryd 身份在宿主运行。
  - 复核判定（`54704d2`）：未达成。C4 删掉了宿主执行，这条门禁没有对应测试，产物从未被执行；按修订后的文字同样未达成，尚未实现。
- [ ] 分厂资产经 `AssetPromote` 回流总厂共享资源库并在另一项目空间（`proj-reuse-b`）成功复用组装（未晋升前被门禁拒绝）。
  - 审计判定：晋升门禁可绕过，注册资产时调用方可直接置 `shared_verified=true`（`assets.rs:21`）。
  - 复核判定（`54704d2`）：达成（C4）。注册强制未晋升并拒绝重复 ID，只有 `promote` 能置真，WAL 重放同样置为未晋升；残余是快照不校验与 `AssetPromote` 只查权限。

---

### P6：生产部署、24h 压测、红队攻防与发版门禁

**目标**：达到可长期稳定运行的生产发版标准。

**必须交付的工程项**：
1. **安装与升级体系**：`factoryd` / `factoryctl` / Web 静态资源纳入 `Makefile`、`deploy/install-host.sh`、`deploy/package-release.sh` 与 `deploy/rongos-factoryd.service`，支持干净宿主机一键安装、备份与回滚。
2. **24h 稳定性压测（Soak Test）**：多部门/多项目并发跑五态流水线、随机 `kill -9` 注入验证崩溃自愈、Token/内存/墙钟硬熔断压测，无内存/FD/cgroup 泄漏。
3. **红队安全验收**：
   - 跨空间越权读取/写入被拦截；
   - Prompt 注入试图经 Tool Proxy 越权调用高危工具被 `SO_PEERCRED` + RBAC 拦截；
   - 尝试写 `ro_mounts` 必返 `EROFS`；
   - 尝试绕过 `gateway` 访问外网必被 `CLONE_NEWNET` 拦截；
   - 全程密钥零泄露（Canary 检查通过）。
4. **双架构 CI 与文档收口**：`x86_64` + `aarch64` 全套单元/集成/QEMU/Web E2E 全绿，零 warning，更新 `README.md` / `CONTEXT.md` / `REQUIREMENTS.md` / `CHANGELOG.md`。

**阶段状态（2026-12-17 审计）**：未开始。无 `factoryd` systemd 单元，安装与打包脚本不含应用层，CI 不构建 `factory-toolbus`，无压测与红队记录。

**阶段状态（2026-12-17 复核）**：未开始。无 `factoryd` systemd 单元，安装与打包脚本不含应用层，无压测与红队记录；CI 没有显式构建 `factory-toolbus`，但工作区级 `cargo test` 会编译它。

**最终发版判定（Final Go/No-Go）**：
- 仅当 **P1–P6 全部勾选项均有可复现日志与命令输出存档** 时，才允许打应用层首个生产版本 Tag（如 `v1.0.0`）；任一门禁未过，一律保持未发布状态。
- 截至 2026-12-17，仓库内没有 P1–P5 任何门禁的日志存档，应用层代码未提交，CI 未运行过这些代码。
- 截至 2026-12-17 复核：仓库内有 8 份 `make test-cargo` 容器日志（非特权 x86_64），没有 P1–P5 各门禁的专项存档；应用层代码已提交到本地 `master`，未推送，CI 仍未运行过这些代码。
- 截至 2026-12-20 推进记录：
  - `factoryd` 已修复无 `/etc/group` 的最小 initramfs 下 `lookup_gid("root")` 返回空导致 Tool Proxy 不可用的问题（`05cbd11`），且 `rongos-factoryd.service` / `rongos-gateway.service` / `rongos-llama.service` 已补齐 systemd 沙箱加固（`2b0e542` / `eed4272`）。
  - `.github/workflows/ci.yml` 双架构均已显式构建 `factory-toolbus`（`05cbd11`）。
  - 特权 `arm64` Linux 容器实测（`task-445`）：`factory-core` 54/54 + `assembler_hardening` 10/10、`factoryd` H1–H3（`h1_crash_recovery` 6/6、`h1_persistence_fail_stop` 18/18、`h2_tool_call_outside_lock` 8/8、`h2_tool_call_real_process` 1/1、`h3_connection_limits` 4/4）全绿。
  - `p2_deep_gate_sandbox_restart` 配真实本地 `Qwen3-8B`（`--jinja --reasoning off`，`task-462`）实测通过真实沙箱隔离（`netns`、`ifaces=["lo"]`、`seccomp=2`、`no_new_privs=1`）与阶段 1→2 推理（`tokens_in=522 tokens_out=110`）；阶段 2 因本地 CPU 推理首 token > 5s 超过 `SIGUSR1` 宽限期退化为 `Suspended { deep: false }`。
  - `p2_deep_gate_sandbox_restart` 配真实 **DeepSeek API**（`deepseek-chat`，密钥来自本地环境变量未入库）**全绿通过**（`finished in 4.20s`）：五态全程真实沙箱（独立 `netns` / `lo` / `seccomp=2` / `no_new_privs=1`）、`DEEP` 挂起 + `kill -9 agentd` 重启续跑、`ledger dept-sbx tokens=4018` 精确对账。
  - P6 安全与并发压测（`arm64` 特权容器）：`P1_REQUIRE_REAL_EROFS=1 a1_labels_mounts` 实测通过（`REAL Linux CLONE_NEWNS ro_mount EROFS verified`）；`tests/scenarios/soak_prod.sh` 实测通过（30/30 并发 `echo`、10/10 并发 `llm-demo`、`auth_denied_delta=0`、`live_agents=0 leftover_cgroups=0`）；已推送 `master` 至 `origin/master` 触发远端双架构 CI。
