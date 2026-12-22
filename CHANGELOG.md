# Changelog

All notable changes to `rongos` are documented in this file.

## [Unreleased]

- 新增 `.app` 组装、`.rapp` 离线安装及升级。`rongos-app` 管理注册表、版本与能力授权，部署脚本负责服务发布、卸载及旧工厂数据迁移。
- `factoryctl --jsonl` 覆盖 Portal 核心操作。`app reload` 校验已启用应用的工具与资源，`app resources` 显示资源来源。
- 新增 `test-system-layer-without-apps`、`test-factory-cli` 和 `test-app-bundle-lifecycle`。工厂应用服务仍等待受限的 `agentd` 授权支持。

## [1.0.0] - 2026-12-19

**生产级 1.0 交付与安装（线 1）**：四种交付形态、19 个发布产物、`rongos-install` 一条命令装到内置盘。

**模型供给（线 2）**：`rongos-model` 装模型、换档、写路由；网关四条路由与 SIGHUP 热重载；装机多一步「可选的大模型」；虚拟机虚拟盘扩到 32 GiB。

### Added
- **PC 镜像两档**：`make pc-image`（2 GiB，含小模型与 `llama-server`）与 `make pc-image-min`（384 MiB）；BOOT 分区扩到 128 MiB，DATA 为 ext4。
- **`rongos-install`**：`status` 与 `install <目标盘>`（预检、确认、分区、写 BOOT、初始化 DATA、导入密钥、校验、收尾九步；失败即停不回滚）。
- **应用层进镜像**：`factoryd`、`factoryctl`、`rongos-toolsvc` 随镜像启动；镜像内工具服务令牌开机生成。应用层本身仍是 alpha（P1–P6 生产门禁未全过，见 `REQUIREMENTS.md` §8）；随 1.0 交付是用户已批准的裁定。
- **虚拟机镜像**：`make vm-image-x86_64`、`make vm-image-aarch64`（aarch64 UEFI 新路径，`board/configs/aarch64-virt.cfg`）、`make ova`（VMDK + OVF + `.mf`，钉 SATA + e1000e + UEFI）。
- **板卡镜像**：`make board-image` / `make board-image-min` 填满四分区（squashfs gzip 根、空 ROOT_B、DATA）；`make test-board` QEMU 直接内核引导冷启验收。
- **用户态包**：`rongos` 与 `rongos-factory` 的 deb / rpm / tarball 各两个架构；安装前检查 PID 1 是 systemd、cgroup v2、CPU 架构。
- **`make release-1.0` / `make release-check`**：一次构建 19 个产物并校验 `SHA256SUMS`、分区布局、OVA 结构与依赖声明。
- **`rongos-model`（线 2）**：内嵌清单的静态 musl 二进制（命令行 + `serve` 守护）；`list` / `status` / `install` / `use` / `route` / `upstream`；断点续传下载、双镜像站、SHA-256 校验、硬件门槛（`--force` 放行）、`gateway.env` 保行原子写与 SIGHUP。
- **两个推理槽位（线 2）**：系统槽 8901（小模型，命令翻译）与任务槽 8902（`8b` / `30b`）；`rongos-model serve` 托管 `llama-server`，就绪与 pid 文件落 `/run/rongos/models/`，日志落 `/var/log/rongos/`。
- **网关四条路由（线 2）**：`remote-first` / `remote-only` / `local-first` / `local-only`；401 / 403 与 4xx 请求错误不回落；外网未配置等同外网不可用。
- **装机第 6 步「可选的大模型」（线 2）**：`rongos-install install` 由八步变九步，`--model 8b|30b|skip`；下载失败不中止安装。
- **用户态模型供给（线 2）**：底座包带 `rongos-model`、`/usr/lib/rongos/llama-server` 与 `rongos-llama.service`（不带模型）。
- **虚拟机虚拟盘 32 GiB（线 2）**：两个 qcow2 与 OVA 用 `--disk-mb 32768` 单独构建稀疏原始盘再转换。
- **门禁 D2-1 / D2-2 / D2-3（线 2）**：`make check-manifest`、`make test-nl-hvf`、`make test-x86-ready`、`make test-model-supply`、`make test-routes` 与 `sh tests/host/d2-user-space.sh build-pkgs 1.0.0 aarch64`；真实 8B、装机那一步、x86_64 真实翻译与 30B 清单的人工清单见 `docs/superpowers/plans/2026-12-19-rongos-1.0-line2-manual-gates.md`。

### Changed
- `deploy/package-release.sh` 改为 1.0 的产物汇总与校验入口（`package-release.sh <version> <dist_dir> [--check]`）；旧的 `v0.3.0` 四归档打包不再提供。
- `deploy/install-host.sh` 增加安装前检查与 `--uninstall`；`deploy/install-toolsvc.sh` 并入新的 `deploy/install-factory.sh`。
- `image/init.sh` 先按 GPT 分区名找持久盘（带 GPT 的 `/dev/vda` 不再被 `mkfs.minix` 抹掉），并支持只读 squashfs 根。
- `board/scripts/mk-pc-uefi-image.sh` 变成参数化 `board/scripts/mk-uefi-image.sh` 的兼容入口；`board/scripts/mk-board-image.sh` 改为容器内格式化并填充分区。
- `gateway`（线 2）读 `RONGOS_LLM_ENV_FILE`（缺省 `/var/lib/rongos/gateway.env`，不存在取 `/etc/rongos/gateway.env`）；路由三键文件优先于环境变量；启动时把 pid 写到 `RONGOS_LLM_PID_FILE`（缺省 `/run/rongos/gateway.pid`）；SIGHUP 热重载，在途请求继续用旧配置。
- 记账与可观测（线 2）：账本与审计日志加「上游」字段（`remote` / `local`；审计日志另有 `none`，表示这次调用没有成功用到任何上游——配额拒绝、鉴权拒绝、无可用上游，或上游调用失败），指标加 `rongos_gateway_local_first_total` 与 `rongos_gateway_local_only_total`。
- `image/init.sh`（线 2）：模型启动段改由 `rongos-model serve` 托管；独立 OS 交互模式下系统槽就绪时 `RONGOS_NL` 缺省 `on`；`agsh` 的就绪文件改读 `RONGOS_MODEL_SYSTEM_READY`（缺省 `/run/rongos/models/system.ready`）。
- `deploy/install-host.sh`（线 2）：同步装 `rongos-model`、`llama-server` 与 `rongos-llama.service`，提示里的 `anthropic_key` 改成 `llm_key`；`rongos-gateway.service` 加 `Environment=RONGOS_LLM_ENV_FILE=/etc/rongos/gateway.env`。

### Removed
- `deploy/install-toolsvc.sh`（职责并入 `deploy/install-factory.sh`）。
- `RONGOS_LLM_FALLBACK_LOCAL`（线 2）：网关不再读这个键，远端失败是否回落本地改由 `RONGOS_LLM_ROUTE` 决定。

## [0.3.0] - 2026-12-12

**ThinkPad / x86_64 PC UEFI 裸机可启动 AI OS 发布（M13）**（在 `v0.2.1` 单机生产运行时之上，新增可直接写入 U 盘或 NVMe/SATA 盘裸机引导的 x86_64 UEFI 单文件启动镜像与自动化 OVMF 验收）。

### Added
- **ThinkPad / 通用 x86_64 PC UEFI 裸机启动盘（M13）**：
  - 新增内核配置片段 `board/configs/x86_64-thinkpad.cfg`（UEFI Stub 单文件 `BOOTX64.EFI` 内嵌 `initramfs`、UEFI GOP `SimpleDRM` 160×50 显示、PS/2 & USB 键盘、NVMe/AHCI SATA/USB 存储、Intel `e1000e`/`igc` & Realtek `r8169` & USB-C 有线网卡、RTC 与 ACPI）。
  - 新增零 sudo 容器化镜像构建脚本 `board/scripts/mk-pc-uefi-image.sh`，产出 256 MiB GPT 双分区镜像（`p1 RONGOS_BOOT` 64 MiB FAT32 ESP + `p2 RONGOS_DATA` 190 MiB ext4）。
  - 升级 `image/init.sh` 裸机启动链路：自动挂载 `RONGOS_DATA` 至 `/var/lib/rongos`、从 `RONGOS_BOOT` 导入 `gateway.env` 与 `llm_key`（落盘 `0600` 并自动擦除 FAT32 明文种子）、支持 `cmdline.extra` 与有线网卡 DHCP。
  - 新增 `Makefile` 目标 `make pc-image`、`make run-pc-uefi`、`make test-pc-uefi` 与自动化 OVMF 验收场景 `tests/scenarios/pc_uefi.sh`。
- **多语言文档与贡献指南**：重构英文优先 `README.md`，新增中文版 `README.zh-CN.md` 与 `CONTRIBUTING.md`。
- **发布打包升级**：`deploy/package-release.sh` 新增 `rongos-v0.3.0-pc-x86_64-uefi.tar.gz` 归档及 `SHA256SUMS` 校验。

## [0.2.1] - 2026-12-03

### Fixed
- 修复 `agentd` 在存在处于 `Zombie` 10 秒宽限期的 agent 时发生重启会遗留孤儿空 cgroup 目录的问题（F4）：新增 `cgroup::sweep_orphans` / `sweep_orphans_in`，在 `agentd` 启动恢复 `adopt_live` 后安全清扫 `/sys/fs/cgroup/agents/*` 下不再归属任何活体/接管 agent 的孤儿空目录（仅非递归 `rmdir`，绝不误伤活体进程或非 Aid 目录），并补充单元测试 `sweep_orphans_removes_only_empty_untracked_aid_dirs`。

## [0.2.0] - 2026-12-03

**OS-as-Agent 单机生产就绪版本**（在 `v0.1.0` 生产底座之上补齐 M12 全模型低成本网关、`agents/worker` 任务执行器、`agsh do` 实时流式任务入口，并完成真实 DeepSeek API + OrbStack Ubuntu `systemd`/`cgroup v2` 现场验收）。

### Added
- **通用低成本主上游（OpenAI 兼容 + Anthropic 双协议）**：`gateway` 新增 `RONGOS_LLM_PROVIDER=openai|anthropic` 与 `RONGOS_LLM_KEY_FILE`（`Authorization: Bearer`），支持直接对接 DeepSeek / Qwen (DashScope) / OpenRouter / Ollama / vLLM；网关层自动完成 `rongos` 规范 `tools`/`tool_use`/`tool_result` 与 OpenAI `function`/`tool` 双向协议翻译，并在 `deploy/config/gateway.env.example` 内置开箱配置模板。
- **首个内置任务型系统 Agent（`agents/worker`）**：基于 `llm_chat_stream_with_id` + `tool_calls` + `checkpoint_suspend` 的多步 ReAct 任务执行器；内置严格路径防逃逸工作区工具（`list_dir`/`read_file`/`write_file`）、`os_agents` 只读观测与 opt-in `run_cmd`（15s 超时 + 16 KiB 输出上限），支持 `QuotaExceeded`（exit 3）硬熔断与 `SIGUSR1` `DEEP` 跨重启续跑。
- **`agsh do` 统一任务入口与实时日志跟随**：新增 `do [workspace=<dir>] [tokens=<N>] [wall_ms=<N>] [max_steps=<N>] [model=<m>] [allow_exec=true] <任务描述>`（保护任务文本内分号 `;`、并行 `wait` + 实时增量流式打印任务输出）与 `agent logs <aid> -f`；`deploy/install-host.sh` 自动预建并授权 `/var/lib/rongos/workspaces`（`rongos-agent` 属主）作为零前置配置默认工作区。
- **双架构门禁与真实 DeepSeek 生产现场验收**：新增 `agentd/tests/m12_worker_openai.rs`（双架构 95/95 全绿零告警），并在 OrbStack Ubuntu Noble 真实 `systemd` + `cgroup v2` + `RONGOS_SANDBOX=1` 环境下完成 `soak_prod.sh`（30/30 `echo` + 10/10 `llm-demo` 零泄漏）及真实 DeepSeek API 端到端验收（多步工具诊断、硬 Token 熔断、`CLONE_NEWNET` 断外网、越界路径与 `llm_key` 权限防线、墙钟止损自动取消在途 SSE 释放预扣、实时日志无丢字输出）。

### Fixed
- 修复 `agsh` `run_line` 对含分号 `;` 的 `do` 任务文本误拆分问题（F1）。
- 修复 `agentd` `read_log_tail` 对未换行流式日志尾部伪造 `\n` 导致增量跟随丢字的问题（F2）。

## [0.1.0] - 2026-12-03

首个“一核双发”里程碑版本（覆盖 M1–M11 全部核心能力）：
- **形态 1（Beta）— Linux 单机 Agent 运行时**：`rongos-v0.1.0-linux-{x86_64,aarch64}.tar.gz`，可直接安装至标准 Linux 发行版或 OrbStack Ubuntu/Debian VM（systemd 托管），提供 OS 级 Agent 生命周期、沙箱隔离、Token 预算账本与可观测能力。
- **形态 2（Preview）— 独立 AI OS 镜像与板卡固件工具链**：`rongos-v0.1.0-os-aarch64-preview.tar.gz`，含自有极简 Linux LTS 内核、`initramfs`（开机直进 `rongos>` `agsh`）与 GPT 四分区 RO rootfs A/B 升级工具链（RPi5 / RK3588 BSP 模板；待实体板卡物理烧录验收）。

### Added
- **Agent 生命周期与父子治理（M1–M2）**：`abi` 原语契约、`librongos` UDS shim、`agentd` 状态机与 `/proc/fs/agents` 导出、`agsh` REPL/批处理入口；CPU/内存/墙钟配额强制、父子 `inherit` 0 感知 `min` 继承、`kill tree` 级联终止、孤儿重挂、10s 僵尸兜底回收、协作式原子 `checkpoint` 与 bundle 路径逃逸防线。
- **跨重启深度挂起与推理网关（M3a–M3b）**：`SIGUSR1` + `checkpoint_suspend` 协作深挂起、`entry.toml` 跨重启重建 `SUSPENDED deep=1` 与 `RONGOS_CHECKPOINT` 注入续跑；平级 `gateway` 守护进程、`SO_PEERCRED` PID→AID 防伪、持久化 Token 账本与 `QuotaExceeded`（exit 3）。
- **双架构与本地智能层（M4–M5）**：`x86_64` 与 `aarch64` 全静态 musl 构建与 QEMU 双架构回归；ext4 独立模型盘（`llama-server` + `Qwen3-0.6B`）、`agsh` 三档 NL 入口（`on`/`mock`/`off`）、无特权后门的 `health` 自治服务 Agent、`gateway` opt-in 本地回落与 Apple Silicon `hvf` 演示通路。
- **并发与高可用底座（M6）**：`gateway` 有界并发连接池（64）、瞬态重试与熔断器、纯 Rust append-only JSONL WAL（`ledger.jsonl`）+ 预扣/结算/释放防并发超刷；`agentd` 运行时快照崩溃接管（re-adopt）；补齐 `pids.max` 与 `disk_bytes` 配额。
- **安全沙箱与统一鉴权（M7 / M10）**：Linux namespaces（`CLONE_NEWNET` 默认断外网、`CLONE_NEWUTS`/`IPC`、`CLONE_NEWNS` + 64MiB 私有 tmpfs `/tmp` 且挂载失败 `fail-closed`）、`rongos-agent` 非 root UID/GID 降权、`PR_SET_NO_NEW_PRIVS`、双架构零依赖 `seccomp-bpf` 黑名单；统一 `SO_PEERCRED` + `PPid` 祖先链防 `fork` 绕过鉴权；外部密钥文件 `RONGOS_ANTHROPIC_KEY_FILE` 与纯 Rust SHA-256 bundle 完整性校验。
- **生产部署、可观测与日志（M8 / M10）**：`deploy/install-host.sh`、systemd unit 与 env 配置模板；`agentd`/`gateway` Prometheus `/metrics`、`/healthz` 与轮转 JSONL 审计日志；`health` 真实 `/proc/<pid>/stat` 运行时间、名称白名单与 30s 冷却；按 `aid` 采集 stdout/stderr（`0600`）、`Request::Logs` 鉴权与 1 MiB 尾部有界读取、`agsh agent logs <aid> [lines]`；GitHub Actions 双架构 CI 与 `soak_prod.sh` 宿主压测脚本。
- **独立板卡 AI OS 工具链（M9）**：GPT 四分区（`BOOT` / `ROOT_A` RO / `ROOT_B` RO / `DATA` rw）构建脚本 `mk-board-image.sh`、SHA-256 A/B 原子升级与 3 次启动失败自动回滚（`rongos-ab-update.sh` / `rongos-boot-confirm.sh` + `tests/scenarios/ab_update.sh`）、RPi5/RK3588 BSP 配置与内核符号对齐。
- **多轮、Tool-Calling、SSE 流式与取消（M10–M11）**：`librongos::llm_chat`、`llm_chat_stream`、`llm_chat_stream_with_id`、`llm_cancel`（`ECANCELED=125`）；`gateway` Anthropic/OpenAI 双协议 SSE 解析、`StreamRegistry` `SO_PEERCRED` 取消鉴权、取消时精准结算/释放预扣、零 chunk 前失败无缝回落本地 OpenAI SSE、Prometheus 流式/取消指标与 `mock-upstream` SSE 支持；CLI `--version` 输出与 `deploy/package-release.sh` 双形态打包脚本。

### License
- 采用 **MIT OR Apache-2.0** 双许可（见 `LICENSE-MIT` / `LICENSE-APACHE`），并附 `THIRD_PARTY_NOTICES.md` 说明独立 OS 镜像中 Linux 内核（GPL-2.0）、BusyBox（GPL-2.0）等第三方组件来源与授权。

### Known Limitations
- **单机边界**：不涵盖多机分布式编排、跨节点迁移、GUI 或真 Linux 内核 syscall 补丁。
- **外部/硬件验证边界**：`x86_64` 与 `aarch64` 双架构 89 项单元/集成测试（`-D warnings` 零告警）、QEMU `aarch64` 10 场景、M9 A/B 回滚脚本及干净容器双形态安装/启动均已实测通过；实体 RPi5/RK3588 板卡物理烧录、真实 Anthropic API Key 现场三连与标准 Linux systemd `soak_prod.sh` 仍待目标硬件/凭据环境补档。
