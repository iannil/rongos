<div align="center">

# rongos

**面向 AI Agent 的 OS 原生 Linux 运行时——内核级沙箱隔离、硬 Token 预算、零密钥泄露。**

[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![CI](https://github.com/iannil/rongos/actions/workflows/ci.yml/badge.svg)](https://github.com/iannil/rongos/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/iannil/rongos?label=version&sort=semver)](CHANGELOG.md)
[![Last Commit](https://img.shields.io/github/last-commit/iannil/rongos)](https://github.com/iannil/rongos/commits/master)
[![Stars](https://img.shields.io/github/stars/iannil/rongos?style=social)](https://github.com/iannil/rongos)

[English](README.md) | 简体中文

</div>

让自主运行的 AI Agent 像操作系统进程一样运行在任意 Linux 服务器或独立 ARM64 镜像上——杜绝失控烧钱、API 密钥泄露和 Prompt 注入越权。`rongos` 在守护进程/cgroup/namespace 层强制执行 CPU、内存、墙钟与 Token 硬预算，将模型密钥隔离在 `0600` 权限网关背后（支持 DeepSeek、Qwen、OpenRouter、Anthropic 或本地 Ollama），并通过 `agsh do` 开箱实时流式执行多步任务。

```mermaid
graph LR
    User["调用方 / agsh do"] -->|UDS + SO_PEERCRED| Agentd["agentd<br/>cgroup v2 · namespaces · seccomp"]
    Agentd -->|非 root 降权拉起| Worker["worker agent<br/>默认断外网 · /tmp 64M tmpfs"]
    Worker -->|UDS llm_chat_stream| Gateway["gateway<br/>WAL Token 账本 · SSE 实时取消"]
    Gateway -->|0600 密钥 · HTTPS/HTTP| LLM["DeepSeek · Qwen · Anthropic · Ollama"]
```

```sh
$ sudo agsh -c "do tokens=15000 allow_exec=true -- Read orders.csv; write summarize.py and run it; save report.md"
task aid=2
[worker step=1 tool=read_file] order_id,region,amount,status ...
[worker step=2 tool=write_file] ok: wrote 1621 bytes to summarize.py
[worker step=3 tool=run_cmd] exit=0 valid paid orders: 5 total revenue: 760.00
[worker step=4 tool=write_file] ok: wrote 1057 bytes to report.md
[worker] done steps=5 tokens_in=7170 tokens_out=1404
exit aid=2 code=0 signal=none reason=Normal
```

---

## 快速开始（3 分钟跑通）

**前置要求：** 带 `systemd` 与 `cgroup v2` 的 Linux（`x86_64` 或 `aarch64`，macOS 可用 OrbStack Ubuntu VM），以及 DeepSeek / Qwen / OpenRouter / Anthropic API Key（或本地 Ollama）。

```sh
# 1. 编译静态 musl 产物（或直接解压 rongos-1.0.0-linux-<arch>.tar.gz）
git clone https://github.com/iannil/rongos.git && cd rongos
make bins-aarch64                                     # x86_64 使用: make bins-in-container

# 2. 安装 systemd 服务、低权限用户 (rongos-agent) 与默认工作区
sudo ./deploy/install-host.sh target/aarch64-unknown-linux-musl/release

# 3. 对接 DeepSeek（或按 /etc/rongos/gateway.env 模板切换 Qwen/OpenRouter/Anthropic/Ollama）
sudo sed -i 's/^RONGOS_LLM_PROVIDER=.*/RONGOS_LLM_PROVIDER=openai/; s/^RONGOS_LLM_MODEL=.*/RONGOS_LLM_MODEL=deepseek-chat/' /etc/rongos/gateway.env
echo 'RONGOS_LLM_UPSTREAM=https://api.deepseek.com/v1/chat/completions' | sudo tee -a /etc/rongos/gateway.env >/dev/null
printf '%s' "$DEEPSEEK_API_KEY" | sudo tee /etc/rongos/secrets/llm_key >/dev/null && sudo chmod 600 /etc/rongos/secrets/llm_key

# 4. 启动守护进程并下发首个带预算沙箱任务
sudo systemctl enable --now rongos-agentd rongos-gateway
sudo agsh -c "do tokens=10000 -- 检查工作区并生成简短摘要到 hello.md"
```

**预期输出：**
```text
task aid=1
[worker step=1 tool=list_dir] ...
[worker step=2 tool=write_file] ok: wrote ... bytes to hello.md
[worker] done steps=3 tokens_in=... tokens_out=...
exit aid=1 code=0 signal=none reason=Normal
```

跑通首个沙箱任务了吗？欢迎给仓库点个 ⭐ [Star](https://github.com/iannil/rongos)，让更多开发者看到 OS 原生 Agent 运行时。

---

## 核心特性（痛点直击）

- **真正管得住成本的 Token 与墙钟硬熔断** — `gateway` 以纯 Rust append-only WAL 账本（`ledger.jsonl`）按 `aid` 预扣结算，超额当步返回 `EAGAIN`（`QuotaExceeded`）；墙钟 `wall_ms` 到点立即中止在途 SSE 推理流并释放未消耗预扣额度。
- **就算允许执行命令，密钥也绝对不可见** — 模型密钥仅以 `root:root 0600` 存于 `gateway` 侧；Agent 进程降权为 `rongos-agent` 并落入 `CLONE_NEWNET`（默认零外网）、64 MiB 私有 `tmpfs` `/tmp`（`CLONE_NEWNS` 失败即拒启）、`PR_SET_NO_NEW_PRIVS` 与 `seccomp-bpf` 黑名单。
- **三行配置切换极低成本全模型** — 原生支持 OpenAI 兼容协议（DeepSeek、Qwen、OpenRouter、Ollama、vLLM）与 Anthropic SSE 流式调用，网关自动完成 tool-calling 双向协议翻译。DeepSeek 实测单次多步任务成本仅约 `¥0.02`。
- **开箱即用的实时流式任务执行** — `agsh do` 拉起内置 ReAct 任务 Agent `worker`，终端实时增量回显工具调用与模型输出，文件读写严格锁定在 `/var/lib/rongos/workspaces` 内并拦截路径逃逸。
- **崩溃自愈、级联治理与跨重启深度挂起** — `agentd` 支持重启后自动接管活体进程并清扫孤儿 cgroup，支持父子 `inherit` 继承与 `kill tree` 级联终止，以及 `SIGUSR1` `DEEP` 检查点跨重启续跑。
- **生产级可观测与审计开箱即用** — 内置 `:9108`/`:9109` Prometheus `/metrics` 与 `/healthz`、大小轮转 JSONL 审计日志、`0600` 按 `aid` 实时日志（`agsh agent logs <aid> -f`）及 `/proc/fs/agents/<aid>` 实时视图。
- **一核双发：服务器运行时 + 独立 AI OS 镜像** — 形态 1 直接部署在任意标准 Linux 宿主（`~7 MB` 静态 musl 包）；形态 2 提供自带极简 Linux LTS 内核、开机直进 `rongos>`、可选本地 `Qwen3-0.6B` 模型盘与 ARM64 板卡 GPT A/B 回滚固件工具链。

---

## 架构概览

`rongos` 采用 **ABI 先行、双平级守护进程** 架构，业务 Agent 零特权、零外网直连：

| 目录 / 组件 | 职责 | 关键机制 |
|---|---|---|
| `abi/` & `librongos/` | 类 syscall 契约与 UDS 客户端 shim | 长度前缀 JSON 帧；生命周期原语（`spawn`/`wait`/`kill`/`suspend`/`resume`/`checkpoint`/`logs`）与流式推理（`llm_chat_stream`/`llm_cancel`）。 |
| `agentd/` | 唯一生命周期与沙箱裁决者 | Agent 状态机、`cgroup v2`（`cpu.max`/`memory.max`/`pids.max`）、namespaces + `seccomp-bpf`、`SO_PEERCRED` 鉴权、崩溃接管、孤儿 cgroup 清扫与 `:9108` 指标。 |
| `gateway/` | Token 账本与推理代理 | 经 `SO_PEERCRED` 反查 PID→AID，WAL 预扣/结算/释放、Anthropic/OpenAI SSE 与工具协议翻译、断连实时取消与 `:9109` 指标。 |
| `agsh/` | 确定性 CLI + 自然语言 Shell | `do <任务>` 实时流式执行、`agent ls/info/logs -f/suspend/resume/kill`，独立 OS 形态支持本地模型 NL 解析。 |
| `agents/worker` | 内置 ReAct 任务执行器 | 防逃逸工作区工具（`list_dir`/`read_file`/`write_file`）、只读 `os_agents`、opt-in `run_cmd`（15s 超时 + 16 KiB 上限）与 `DEEP` 续跑。 |
| `rongos-app/` | 可选应用 Bundle 管理器 | 校验不可变 `.app` Bundle，隔离应用可变目录，执行能力授权，生成受限 `systemd` unit，并提供事务化的安装、启用、升级、回滚与移除。 |

深入文档：[架构蓝图（`CONTEXT.md`）](CONTEXT.md) · [应用 Bundle 架构](docs/superpowers/specs/2026-12-20-rongos-unix-system-app-bundle-architecture.md) · [原始设计文档](docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md) · [变更日志（`CHANGELOG.md`）](CHANGELOG.md)。

---

## 应用 Bundle（Alpha）

`rongos-app` 在不改变 Unix 运行时的前提下增加可选应用层。应用以不可变的 `<Name>.app` 目录交付，必须包含 `Contents/Info.plist` 与声明的入口。管理器在注册前校验 manifest、目标架构、可执行文件路径、声明的内容摘要、能力和服务定义。

应用生命周期是显式的。`install` 会分别创建数据、配置、缓存、日志和运行态目录。`enable` 与 `launch` 是独立操作，安装 Bundle 不会隐式启动应用。应用服务通过生成的 `systemd` unit 运行，默认使用非 root 用户，并启用 `NoNewPrivileges`、`PrivateTmp`、`ProtectSystem=strict` 和显式可写路径，同时拒绝 shell hook。`upgrade` 与 `rollback` 使用持久化事务日志，`--jsonl` 可输出供自动化消费的生命周期事件。

在源码仓库中构建管理器并查看命令：

```sh
cargo test -p rongos-app --offline
cargo run -p rongos-app --offline -- --help
```

`rongos-app install` 和 `upgrade` 接受 `.app` 与离线 `.rapp`（需 Python 3）。安装位置为 `/Applications/<id>.app`，数据保存在 `/var/lib/rongos/apps/<id>`。有服务声明的应用请使用[部署脚本](deploy/README.md)发布和退休 systemd 单元。安装器默认禁用新应用，卸载保留数据。

```sh
make app-image APP=portal ARCH=aarch64
sudo ./deploy/install-app.sh build-app/portal.rapp
rongos-app --jsonl list
make test-system-layer-without-apps test-app-bundle-lifecycle
```

`factoryctl --jsonl app reload` 显式刷新已启用应用，`factoryctl --jsonl app resources` 列出 Agent、Skill、Rule 和产线声明。`make test-factory-cli` 可在没有 Portal 时验证命令。工厂服务仍需受限的 `agentd` 控制身份，当前安装器会拒绝启用该服务。

### 工厂治理与验证入口

| 任务 | 入口 | 需要核实的条件 |
| --- | --- | --- |
| 部门预算与离线对账 | [网关计量](gateway/USAGE.md) · [读者配置](deploy/README.md) | 需要独立身份、有效授权与完整计量，旧账本仅作历史资料。 |
| IDE 变更交接 | [VS Code 与 IDEA 模板](factory/ide/README.md) | 查看当前版本，按版本提交差异，由另一位获授权人员复核。 |
| 需求与组装 | Portal 的需求复核、组装工作台与发布预览 | 冻结前对照原文逐条确认。画布冲突时重新打开，发布预览只读。 |
| 上报工单 | `factoryctl ticket history ID` | 解决后由本人或有效受托人验收，拒收时填写重办理由。 |
| 蓝图验收 | [证据归档](tests/scenarios/blueprint_evidence.md) · [效果复算](tests/scenarios/blueprint_effects.md) | `make test-blueprint-evidence` 运行工具单测。真实结果需要独立复核原始材料。 |

受限诊断脚本 `tests/scenarios/factory_scoped_preflight.sh` 会检查启用拒绝和授权查询。正式工厂服务的激活限制仍生效。预览和节点操作需要受信运行时提供生命周期与日志权限，不能向读者开放通用管理端点。

### 工作流事件订阅与旧游标迁移

`factoryctl --jsonl events pull 0 64` 沿用 `WorkflowEventPull`。它可以跳过不可见事件，只读拉取不会登记订阅或获得裁剪权限。需要参与全局保留水位的归档进程按以下步骤操作。

1. 管理员执行 `factoryctl events register archive-a alice alpha`。订阅名全局唯一，绑定认证主体 `alice` 和组织 `alpha`，从当前保留水位起算。负责人需有该组织的有效成员权限和 `WorkflowAdvance` 角色权限。为不互信的消费者分配不同主体和订阅名，避免共用账号。
2. 负责人执行 `factoryctl --jsonl events read archive-a 64`，保存返回的 `EventPage`。服务端从本订阅确认点之后连续返回，遇到异组织、组织未标明或当前不可见的事件就停。空页没有回执，不能跳过缺口。只需按可见范围浏览时使用 `pull`。
3. 持久处理完整页后，用 `EventPage.next_cursor` 执行 `factoryctl events ack archive-a 17`（示例游标为 17），从标准输入传入该页 `receipt` 原文一行。每个订阅串行处理，回包丢失可原样重试确认。重新读取非空页会替换上一份回执，消费者应按原幂等键去重。确认会重查成员权限和事件归属，水位取所有订阅确认点的最小值。
4. 旧快照和 WAL 的游标仍参与水位计算，未绑定负责人。管理员可用 `factoryctl events confirm legacy 17` 明确维护旧游标，也可用 `factoryctl events unregister legacy` 注销停用或阻塞的订阅。注销本身不裁剪，下次推进可能回收历史。迁移或换负责人前先暂停其他确认，注销后再登记，从保留水位重读。旧确认命令无法覆盖受管订阅。管理、拉取与确认权限审计可由管理员用 `factoryctl audit ls` 查看。

---

## 部署形态一览

| 部署方式 | 状态 | 启动入口 | 适用场景 |
|---|---|---|---|
| **标准 Linux 服务器 / 边缘节点（`systemd`）** | 生产就绪（`v0.3.0`） | 见上方[快速开始](#快速开始3-分钟跑通)或 `make release-1.0` 产出的 `1.0.0` deb / rpm / tarball（见 [deploy/README.md](deploy/README.md)） | 任意 Ubuntu/Debian/Linux 宿主运行隔离限额 Agent |
| **macOS OrbStack Ubuntu VM** | 已实网验收（`v0.3.0`） | 在 OrbStack Ubuntu Noble VM 内解压安装 `aarch64` 发布包 | Apple Silicon 本机体验完整 `systemd` + `cgroup v2` + 沙箱 |
| **独立 AI OS（QEMU / `hvf` 本地智能）** | Preview（`v0.3.0`） | `make run`（x86_64）或 `make run-hvf`（Apple Silicon + `Qwen3-0.6B` 模型盘） | 极简 Linux 内核开机直进 `rongos>`，零宿主机依赖 |
| **ThinkPad / x86_64 PC（UEFI U 盘直启）** | QEMU OVMF 已验（`v0.3.0`） | `make pc-image` / `make pc-image-min`，再用 `rongos-install install <目标盘>` 装到内置盘；Secure Boot 必须关闭（见 [board/README.md](board/README.md)） | ThinkPad/PC 免装系统 U 盘裸机直进 `rongos>` |
| **虚拟机（qcow2 / OVA）** | QEMU 已验（`1.0.0`）；OVA 在 VirtualBox / VMware 上待人工验收 | `make vm-image-x86_64` / `make vm-image-aarch64` / `make ova`（见 [board/README.md](board/README.md)） | 在 KVM / Proxmox / VirtualBox / VMware 上把 rongos 当客户机 OS 运行 |
| **ARM64 开发板（RPi5 / RK3588）** | 镜像可构建，仅 QEMU 冷启验收（`1.0.0`） | `make board-image` / `make board-image-min`；详见 [board/README.md](board/README.md) | GPT 四分区只读根文件系统 + 3 次失败自动回滚固件 |
| **源码编译与双架构回归** | CI 全绿（`x86_64` & `aarch64`） | `make test` / `make test-aarch64` / `cargo test` | 二次开发或定制 ABI、沙箱与系统 Agent |

> **应用层状态**：底座运行时（`agentd`、`gateway`、`agsh`、内置 Agent）是稳定的执行路径。可选应用层仍处于 **alpha**。
> P1–P6 生产门禁仍未全部通过（见 [REQUIREMENTS.md](REQUIREMENTS.md) §8）。
>
> **aarch64 虚拟机镜像的启动前提**：`rongos-1.0.0-vm-aarch64.qcow2` 目前只在 QEMU `-M virt,acpi=off` + AAVMF 下验证过。
> ACPI 开启时固件不把设备树交给 EFI stub，内核没有编 ACPI，于是没有控制台。宿主不能为客户机关掉 ACPI 时，
> 1.0 的 `dist/` 里没有可用的 aarch64 交付物：只能自己从源码构建出 `build-arm64-uefi/Image` 用 `-kernel` 直接引导
> （没有门禁覆盖、也没有验收过），或等 ACPI 支持。

---

## 模型供给

`rongos-model` 负责本地大模型的下载、校验、落盘、激活与换档，并同步网关的路由键。两种形态跑同一个静态二进制：独立 OS 镜像里是 `/usr/bin/rongos-model`；用户态包里它与 `llama-server`、`rongos-llama.service` 一起交付（见 [deploy/README.md](deploy/README.md)）。

### 装模型

    rongos-model list                # 各档：是否已装、硬件够不够、是否激活
    sudo rongos-model install 8b     # 下载 → SHA-256 → 落盘 → 激活（要 root）
    rongos-model status              # 两个槽位、路由、回落目标、外网配置、硬件(用户态包里要 sudo)

档位就是清单 id：`small`（系统槽，命令翻译）、`8b` 与 `30b`（任务槽，Agent 推理）、`test`（只给门禁用）。`8b` 要 16 GiB 内存与 8 GiB 空闲磁盘，`30b` 要 32 GiB 与 20 GiB；不达标时退出码 `3` 并打印差多少，`--force` 放行，只在 stdout 打一行 `rongos-model: --force 跳过门槛检查(<原因>)`（`model.log` 里没有专门的记录）。下载失败退出码 `1`；SHA-256 不符退出码 `4` 并删掉半截文件；已装的档不重下。清单编在二进制里，`/etc/rongos/models.toml` 可覆盖或新增档位——换同量级的别的型号就改这里。模型落在 `/var/lib/rongos/models`（镜像里是 `/models`），运行态在 `/run/rongos/models`，日志在 `/var/log/rongos`。任务档同一时刻只能激活一个。

### 换档

    sudo rongos-model use 30b        # 在已装的档位间切换
    sudo rongos-model use --none     # 停用任务槽

换档会停掉旧的 `llama-server` 再按新 id 起新的；新档加载期间 `rongos-model status` 报任务槽 `loading`，不是 `down`。网关不检查本地是否就绪：本地是否可用只看 `RONGOS_LLM_LOCAL_UPSTREAM` 有没有设，而 `rongos-model` 在激活时就写了它（早于新档就绪），所以换档期间落到本地的调用会失败，直到任务槽就绪（30B 加载是几十秒级）。`install`、`use`、`use --none` 之后，`rongos-model` 同步 `gateway.env` 里的 `RONGOS_LLM_LOCAL_UPSTREAM` 与 `RONGOS_LLM_LOCAL_MODEL` 并给网关发 `SIGHUP`；网关没在运行时退出码 `5`，配置在下次启动时生效。

### 四种路由

    sudo rongos-model route remote-first    # 缺省

| 路由 | 先试 | 换到另一边的条件 | 换不了时 |
|---|---|---|---|
| `remote-first` | 远端 | 远端失败，且还没给调用方发出任何内容，本地已配置 | 失败 |
| `remote-only` | 远端 | 不换 | 失败 |
| `local-first` | 本地 | 本地失败，且还没发出任何内容，远端已配置 | 失败 |
| `local-only` | 本地 | 不换，网关不向远端发起任何连接 | 失败 |

可回落的远端失败：连接失败、超时、5xx、熔断器打开。`401` / `403` 与其它 4xx 请求错误直接报错给调用方，绝不被本地模型掩盖。外网未配置等同外网不可用。`RONGOS_LLM_FALLBACK_LOCAL` 不再读：没设 `RONGOS_LLM_ROUTE` 时，有 `RONGOS_LLM_LOCAL_UPSTREAM` 就是 `remote-first`，没有就是 `remote-only`。

### 离线行为

- 本地已配置（`RONGOS_LLM_LOCAL_UPSTREAM` 已设；激活的任务档会写它，`install --no-activate` 不写）且用缺省的 `remote-first` 时，远端连不上就回落本地模型，账本记 `upstream=local`；本地没配置时远端失败就是失败，系统其余照常。
- `local-only` 下即使配了 key 也不连远端——这就是「显式只用本地」。
- 命令翻译只依赖系统槽。独立 OS 交互模式下系统槽就绪时 `RONGOS_NL` 缺省 `on`（测试场景仍缺省 `mock`）；系统槽没就绪时提示 `智能功能不可用,确定性命令仍可用`，确定性命令照常可用。

---

## Claude Code / AI Agent 集成

可将 `rongos` 作为 Claude Code、Codex、CI 流水线或外部编排器的**隔离限额执行底座**，确保委派出去的任务既不能窃取宿主机密钥，也不会无限循环烧干额度。

在项目的 `CLAUDE.md` 中添加委派约定：

```markdown
## Sandboxed Task Delegation (rongos)
处理不可信外部文档、运行脚本排障或需要硬 Token 上限的多步任务时，通过 `rongos` 执行：

- 单次带预算任务：`agsh -c "do workspace=<dir> tokens=15000 wall_ms=60000 allow_exec=true -- <任务描述>"`
- 实时跟随后台任务：`agsh -c "agent logs <aid> -f"`
- 查看在跑 Agent 与配额：`agsh -c "agent ls"`
```

支持确定性退出码便于自动化编排（`0` = 成功，`3` = `QuotaExceeded`，信号 `15` = `WallClockExceeded`）。

---

## 生产验收实测数据（2026-12-03，自测记录）

基于 `v0.2.1` 在 OrbStack Ubuntu Noble `aarch64`（真实 `systemd` + `cgroup v2` + `RONGOS_SANDBOX=1` + DeepSeek 生产 API）实网验收：

| 验收维度 | 覆盖范围 | 实测结果 |
|---|---|---|
| **双架构测试门禁** | `x86_64-unknown-linux-musl` + `aarch64-unknown-linux-musl`（`-D warnings`） | 双架构均 **96/96 通过**，0 warning |
| **真实 DeepSeek 端到端验收（T1–T8）** | 零配置数据处理 + 代码排障回归 + Prompt 注入/逃逸攻防 + 硬预算熔断 + SSE 取消 + 三路并发隔离 + `systemctl restart` WAL 恢复 | **8/8 全部通过**，47 次网关调用，**上游错误 0**，密钥/canary 零泄露 |
| **总推理成本（13 个真实任务）** | `52,090` 输入 + `7,623` 输出（共 `59,713` tokens，`deepseek-chat`） | 全套总计约 **¥0.05–¥0.13** |
| **干净容器与 QEMU 验包** | `SHA256SUMS` + 干净安装 + `--version` + `agsh do` + QEMU `lifecycle` | `aarch64`、`x86_64` 与 OS 预览包全部 **PASS** |

---

## 参与贡献

欢迎提交 PR 与 Issue，构建步骤、双架构测试命令与架构红线请见 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 社区与支持

- **GitHub Issues** — Bug 反馈与可复现的沙箱/网关问题：[提交 Issue](https://github.com/iannil/rongos/issues)
- **GitHub Discussions** — 架构讨论、模型接入配置与用例分享：[加入讨论](https://github.com/iannil/rongos/discussions)
- **版本记录** — 完整里程碑历史与校验和：[CHANGELOG.md](CHANGELOG.md)

---

## 许可证

自研源码采用 **MIT OR Apache-2.0** 双许可（任选其一，见 [LICENSE-MIT](LICENSE-MIT) 与 [LICENSE-APACHE](LICENSE-APACHE)）。独立 OS 镜像涉及的第三方组件授权（Linux LTS 内核 GPL-2.0、BusyBox GPL-2.0 等）见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

---

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=iannil/rongos&type=Date)](https://star-history.com/#iannil/rongos&Date)
