# 后续：工具进 agentd 沙箱（设计要点）

> 日期：2026-12-17  
> 状态：**设计要点，尚未评审，本轮不实现**  
> 关联文档：[Tool Proxy 能力模型设计](2026-12-17-rongos-tool-proxy-capability-model-design.md) · [应用层生产就绪审计报告](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md)

---

## 1. 动机

能力模型封住了任意命令执行，但工具进程仍以 factoryd 的身份在宿主运行，工具自身的缺陷会落在 factoryd 用户可读写的文件上。架构设计的红线要求本地工具以 RongOS Agent Bundle 在 `agentd` 沙箱中运行。

## 2. 目标

文件型工具（`kb_search`、`arch_validate`、`secret_scan`、`emb_package_firmware`、`repo_search`）作为受管 Agent 运行，隔离强度与 worker 相同：namespaces、seccomp、cgroup、非 root、只读挂载、墙钟预算。

## 3. 设计要点

- **中继协议**：`agentd` 拉起的子进程没有可用的 stdin/stdout 管道，工具需要通过 UDS 连接 factoryd，由 factoryd 充当中继转发 JSON-RPC 帧。连接需经 `SO_PEERCRED` 校验 PID→AID。
- **bundle 打包**：每个工具打包为带 `manifest.toml` 的 bundle，声明入口、沙箱策略和只读挂载。
- **生命周期**：每次调用拉起一个 Agent，或按 (aid, slot) 维持长驻 Agent 并在工单结束时回收。两种方式都受 `agentd` 的墙钟与 cgroup 预算约束。
- **root 隔离**：工具的 root 由 Agent 的 workspace 与只读挂载决定，替换能力模型里的静态 `root`。
- **网络**：`health_probe` 与 `mcp_http` 无法在零外网沙箱内运行，继续留在宿主侧，由能力模型约束。

## 4. 与能力模型的关系

插件对外契约（`methods`、`args_schema`、`path_args`）不变。代理在第 6 步之后把调用交给沙箱执行器，替换 `LocalToolExecutor` 的 stdio 分支。能力模型是本方案的前置条件。

## 5. 待评审的问题

- 中继放在 factoryd 还是独立的 `toolrelay` 进程。
- 长驻 Agent 的回收时机与孤儿清理。
- 沙箱内工具访问 workspace 的属主与权限模型。
