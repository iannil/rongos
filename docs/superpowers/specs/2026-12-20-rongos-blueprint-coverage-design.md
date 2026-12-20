# RongOS 全蓝图架构边界与能力覆盖规格

> 日期：2026-12-20  
> 状态：已批准（基于用户确认的 13 张参考蓝图对比分析）  
> 上级文档：[应用层架构设计](2026-12-17-rongos-application-layer-design.md) · [系统架构蓝图（CONTEXT.md）](../../../CONTEXT.md) · [底座需求规格（REQUIREMENTS.md）](../../../REQUIREMENTS.md)  
> 关联规格：[线 1 交付与安装](2026-12-19-rongos-1.0-line1-delivery-install-design.md) · [线 2 模型供给](2026-12-19-rongos-1.0-line2-model-supply-design.md)

---

## 1. 目标与架构红线

本文档将 13 张「标准化总厂 + 特色分厂 / AI 智能软件工厂 / 战术敏捷工厂」参考蓝图中的全部能力，显式划归到 **`L1–L5` 五层架构边界**，消除“蓝图范围与实际代码边界不清”的风险：

1. **L1（`rongos` 单机 OS 底座）保持微内核化**：只负责 Agent 生命周期、沙箱隔离（`cgroup v2` / namespaces / `seccomp` / `EROFS`）、硬预算推理网关（`gateway`）与本地模型供给（`rongos-model`）。
2. **L2/L3（总厂控制面与产品层）**：承载空间、RBAC、WAL 审批门禁、定价与效能、`Agent Manager`（Models / MCP / Tools / Skills / Rules / 知识库）、规范合规插件契约。
3. **L4（特色分厂与垂直领域包）**：嵌入式产线、构件式产线（`component-dsl.toml`）、Ontology 本体连接器与业务应用包。
4. **L5（外部基础设施与生态边界）**：明确为**外部适配集成**，严禁塞入 `rongos` 单机底座——包括中心云 CECSTACK V5、边缘云 CeaEdge、K8s 容器编排/弹性伸缩、SDN/NFV、IDE 插件（IDEA/VSCode）、可视化低代码拖拽画布、分布式调用链（OpenTelemetry）、军用地图/通讯与具体领域业务应用（目标融合/气象/商船监测等）。

---

## 2. 第一批优先落地契约（已排入实施）

### 2.1 分厂 B 组装产物沙箱健康检查闭环（P5）
- 拼装器（`factory-core::assembler`）**严禁在宿主进程内执行任何构件脚本**。
- 组装完成产出 `run.sh` + `deployment.manifest.json` 后，端到端验收由 `agentd` 托管的**沙箱 Agent** 执行 `run.sh --healthcheck`，断言退出码 `0` 且输出包含 `app_healthy=<app_id> target=<target> ab_rollback=true`。

### 2.2 统一构件标准 DSL 契约（`component-dsl.toml`）
所有注册入共享构件库（`AssetKind::Component`）并参与正式组装的构件，逐步收敛到 `component-dsl.toml`：

```toml
[metadata]
id = "biz-sensor"
name = "传感器业务构件"
version = "1.0.0"
source_line = "component"
tags = ["sensor", "iot"]

[interfaces]
provides = ["sensor.read@1"]
requires = ["transport.mqtt@1"]

[properties]
config_schema = "schema/config.json"

[behaviors]
entrypoint = "hook.sh"
healthcheck_arg = "--healthcheck"

[dependencies]
assets = []
```

### 2.3 `Agent Manager` 与线 3 门户模型设置页
在 `factoryd` REST API 与 `factory/web/` 统一提供以下受 RBAC 保护的管理视图：
- **Models 配置**：封装 `rongos-model`（`list` / `status` / `install` / `use` / `route` / `upstream`）与 `gateway.env` 契约，密钥文件仅写 `0600`，前端绝不回显明文密钥。
- **MCP / Tools**：对接 `deploy/tools.d/*.toml` 与热替换状态、探活结果。
- **Skills / Rules**：以只读挂载资产包形式纳管领域经验（`SKILL.md`）与规范约束（`rules.toml`），按空间白名单注入 Agent。
- **知识库管理**：对接 `rongos-toolsvc` 索引与后续混合检索槽位。

### 2.4 统一网关扩展（Embedding 与多模型别名路由）
- `gateway` 保持现有 `remote-first` / `remote-only` / `local-first` / `local-only` 与 `RONGOS_MODEL_TASK_READY` 门禁契约不变。
- 后续扩展：
  - 新增 `/v1/embeddings` 代理接口（受相同 Token 账本与密钥隔离约束）；
  - 支持命名模型别名映射（例如 `glm` / `minimax` / `kimi` / `deepseek` / `qwen` → 对应 OpenAI 兼容上游配置）；
  - 提供独立 OpenAPI → MCP 桥接工具（不侵入 `gateway` 核心）。

---

## 3. 合规、需求多 Agent 与多模态 / 本体插件契约（分期实现）

所有能力均以 **独立 MCP Server 插件** 接入 `factory/toolbus`，保持总厂控制面稳定：

| 插件 / 角色 | 所属阶段 | 契约范围 |
|---|---|---|
| `req-governance` / `req-doc` / `req-planner` | 项目管理态 | 拆解原单一 `ai-req`：规范性/重复/冲突检测、438C/需求文档生成、变更影响分析与作业拆解 |
| `gjb5000b_audit` | 质量验证态 | GJB5000B 过程合规检查项核验与结构化审计报告 |
| `gjb438c_docgen` | 项目管理 / 设计态 | 基于需求/架构/测试制品生成 438C 标准文档骨架 |
| `sbom_cve_scan` | 开发构建态 | 依赖 SBOM 生成与离线 CVE 漏洞库比对 |
| `desensitize_check` | 开发 / 运行态 | 发布与低代码数据输出脱敏规则核查 |
| `rag_multimodal` / `embedding_store` | 共享资源库 | 在 BM25 之上扩展向量检索与文档/图片/音视频解析槽位 |
| `ontology_connector` | 特色分厂 | 统一本体实体/关系映射查询接口，供垂直领域应用消费 |

---

## 4. 国产化与外部基础设施适配边界

- **国产化自主可控**：`rongos` 双架构（`x86_64` / `aarch64`）静态 musl 构建已具备迁移基础；`openEuler 24.03`（`arm64`，OrbStack VM，`task-680`）已实测通过 `rongos-1.0.0-1.aarch64.rpm` 与 `rongos-factory-1.0.0-1.aarch64.rpm` 安装、全部 5 个加固 systemd 服务拉起、`rongos-model status` 与 `:9108/:9109 /healthz` 验收。下一步补充 `loongarch64`（鲲鹏/飞腾/龙芯 + 麒麟/统信）实机适配矩阵。
- **分布式调度（`rongos-clusterd`）**：若需多机 `Connect` / `Runtime Registry` / `Team Router`，作为可选上层集群控制面通过 mTLS 纳管多台单机 `rongos` 节点。
- **外部系统适配（L5）**：CECSTACK V5、CeaEdge、K8s、SDN/NFV、SSO/OIDC、军用地图/通讯、IDE 插件与低代码画布均为外部独立组件，通过标准 REST / gRPC / MCP 与 `factoryd` 和 `gateway` 集成。
