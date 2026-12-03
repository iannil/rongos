# rongos

AI Native 操作系统研究原型:agent 是第一公民。

OS 之于 agent,应当如进程之于程序。rongos 把这个命题做成可启动、可测试的最小系统。
rongos 的能力面:父子/级联 agent 编排、协作检查点、DEEP 深挂起跨重启、按 aid 记账的推理网关与多轮/tool-calling 原语(`llm_chat`)——模型调用是系统原语;工具执行循环等上层对话编排归 agent 侧。

- 设计文档:[docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md](docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md)
- 路线:ABI 先行(用户态模拟)→ 内核补丁。`abi/` 即未来系统调用的契约。

## 快速开始

依赖:Docker、QEMU(`brew install qemu`)、GNU make。

```sh
make run    # 构建并进入 rongos 交互环境(首次需数分钟:内核编译)
```

进入 `rongos>` 提示符后:

```
agent spawn /agents/counter                        # 启动一个 agent(aid=1)
agent info 1                                       # 查看状态
agent suspend 1                                    # 冻结
agent resume 1                                     # 恢复
agent spawn /agents/counter parent=1 inherit=true  # 父子 spawn + 配额继承(aid=2)
agent kill 1 tree                                  # 级联终止 aid=1 及其全部活体后代
agent spawn /agents/ckpt                           # 检查点演示 agent(aid=3)
agent kill 3                                       # 终止
agent wait 3                                       # 回收
agent spawn /agents/longrun quota_wall_ms=3000     # 带配额启动(aid=4,约 3s 后被 wall 配额强制终止)
agent wait 4                                       # 回收
```

序列按 aid 回收边界编排:aid 单调分配不复用,每条引用 aid 的命令都在该 aid 被 wait 回收之前,全新 QEMU 会话可逐行顺序复跑。

agent 的 proc 视图由系统导出在 `/proc/fs/agents/<aid>`(agsh 本身无文件命令;`make test` 场景以 `test -f`/`ls` 验证存在性,内容读取见 `rongos_test=proc_export` 冒烟脚本的 busybox `cat`)。

## 测试

```sh
make test        # QEMU 端到端:生命周期 / suspend-resume / deep_suspend / 三类配额 / 父子与级联 / 检查点 / agentd 崩溃守护 / llm_tokens
# docker 直跑 cargo 的前置:需先有 rongos/build 镜像——先 `make build-image`(或先跑任一 make 目标触发构建)
docker run --rm --platform linux/amd64 -v "$PWD":/w -w /w rongos/build cargo test   # 宿主级单元与集成
```

| 场景 | 链路 |
|---|---|
| `deep_suspend` | `agent suspend <aid> deep` → 杀 QEMU → 重启 → `agent resume` 仍见 SUSPENDED deep=1 → resume 后 counter 从 checkpoint 续值 |
| `llm_tokens` | mock 上游:llm-demo 扣账 → llm-loop 透支 `exit 3`(reason=QuotaExceeded)→ DEEP 挂起重启后账本接续 |

### LLM 推理网关(M3b)

agent 经 `librongos::llm_call()` 使用模型,gateway 按 aid 记账 token 配额:

    QEMU 内:agsh -c "agent spawn /agents/llm-demo quota_tokens=1000 -- 用一句话解释什么是 agent OS"
    → 回复全文 + [tokens] input=N output=M,exit 0;预算耗尽 exit 3(reason=QuotaExceeded)

测试走 mock 上游(cmdline `rongos_llm=mock`,`make test` 的 llm_tokens 场景已覆盖:扣账/透支/DEEP 跨重启账本接续)。
真实 API 演示:

    ANTHROPIC_API_KEY=sk-ant-... make run
    # key 经 build/fs/.anthropic_key(0600)进镜像;build/ 已 git-ignore,key 不入仓库、不进测试镜像

## aarch64(M4)

同一份代码构建双架构产物:`build/`(x86_64)与 `build-aarch64/`(aarch64)。

    make image-aarch64   # linux/arm64 容器原生构建(不经 Rosetta)
    make test-aarch64    # 八场景同判据(qemu-system-aarch64 -M virt)
    make test-cargo-aarch64

## OrbStack 演示

真机演示通路(macOS + OrbStack):VM 内跑同架构 QEMU(tiny 内核 boot 秒级;TCG 性能立场:agent 操作毫秒级,真实 LLM 瓶颈在上游网络)。

> 注(M5 起):OrbStack machine 通路为**无模型 mock 兜底**形态——模型盘/hvf/本地推理
> 走宿主直跑 `make run-hvf`(见"本地智能"段);VM 内 TCG 形态 NL 恒 mock。

    make build-image-aarch64                             # 首次:arm64 构建容器(make demo 本身不构建产物)
    ANTHROPIC_API_KEY=sk-ant-... make image-aarch64      # 产出 build-aarch64/{Image,initramfs.cpio.gz}
    # 演示盘用全新文件:累积了旧账本的盘,旧余额会顶掉本次 quota_tokens 声明
    rm -f build-aarch64/demo-persist-disk.img && truncate -s 16m build-aarch64/demo-persist-disk.img
    make demo                                            # 确保 OrbStack 机器/工具链就绪,打印 VM 内启动命令
    orb -m rongos-demo ssh
    # VM 内启动(<repo> = 宿主仓库绝对路径,/mnt/mac 直读免拷贝;make demo 打印的命令已带全路径,
    # 跨重启链须带 -drive 挂持久盘,不挂则仅当次会话):
    qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M \
      -kernel /mnt/mac/<repo>/build-aarch64/Image \
      -initrd /mnt/mac/<repo>/build-aarch64/initramfs.cpio.gz \
      -drive file=/mnt/mac/<repo>/build-aarch64/demo-persist-disk.img,format=raw,if=virtio \
      -append "console=ttyAMA0 panic=-1" -nographic -no-reboot

交互(串口即终端;数值为 mock 上游实测,真实回复与 usage 随上游):

    agent spawn /agents/llm-demo quota_tokens=1000 -- 用一句话解释什么是 agent OS
    → 回复全文 + [tokens] input=100 output=20    # 记账:1000-120,余额 880
    agent spawn /agents/counter                  # aid=2;DEEP 链用 counter(llm-demo 一笔调用后即退出)
    agent suspend 2 deep
    # 等 checkpoint 落盘(约 30 秒)再退 QEMU(Ctrl-a x),同盘重跑上面的启动命令:
    agent info 2     # state=SUSPENDED deep=1(persist 盘扫描重建)
    agent resume 2   # counter 从 checkpoint 续值;账本跨重启接续

无 key 也可演示:`-append` 追加 `rongos_llm=mock` 走 mock 上游,回复为固定文案,记账/账本/检查点链路全真。
账本数值核对在 VM 外做(交互 guest 只有 agsh、无 shell):宿主侧 `strings build-aarch64/demo-persist-disk.img` 可提取 ledger.json,实测 `{"accounts":{"1":{"parent":0,"remaining":880},"2":{"parent":0,"remaining":null}}}`。
key 经 build-aarch64/fs/.anthropic_key(0600)进 initramfs,VM 端零 key 明文;build-aarch64/ 已 git-ignore,key 不入仓库。

## 本地智能(M5)

系统自带本地模型(Qwen3-0.6B,落 ext4 模型盘),`rongos_nl=on` 时 agsh 自然语言入口直连 guest 内 llama-server,零远端依赖;agent LLM 任务默认远端,`rongos_fallback_local=1` 显式 opt-in 回落本地(硬分层路由)。缺省 `rongos_nl=mock`:固定映射表,全确定性。

```sh
# 1. 构建模型盘(幂等;HF 下载走 hf-mirror,~610MB)
make model-disk-aarch64

# 2. 双盘启动(hvf 直通 + 4 vCPU + 2G 内存,实测 generation ~120 tok/s)
rm -f build-aarch64/persist-disk.img && truncate -s 16m build-aarch64/persist-disk.img   # 演示盘用全新文件(旧账本会顶掉本次 quota_tokens 演示)
make run-hvf
# 系统内:
#   起一个计数器          → nl: agent spawn /agents/counter(真实本地解析,自动执行)
#   列出所有 agent        → nl: agent ls(实测样例)
#   agent ls             → 保留字照常(NL 入口不劫持确定性命令)
```

无模型盘(或 llama-server 未就绪)时:`nl: 智能功能不可用,确定性命令仍可用`——系统其余能力面零变化(诚实降级)。health service agent(cmdline `rongos_health=1` 启用,make run-hvf 已带)循环扫描:RSS 连涨超阈值 → kill_tree;低 CPU 长运行 → suspend deep。处置经现有 ABI,与用户敲命令同权同责(零特权后门)。

## 布局

| 目录 | 职责 |
|---|---|
| `abi/` | ABI v0 契约(未来 syscall 的原型与类型) |
| `librongos/` | ABI shim:签名不变,UDS 实现 |
| `agentd/` | agent 的内核参考实现:表、状态机、配额、沙箱、收尸、可观测 |
| `gateway/` | 推理网关:有界并发、WAL 预扣账本、`SO_PEERCRED` 验身、多上游路由 |
| `agsh/` | agent shell(确定性命令 + NL 入口 + `do` 任务执行 + `agent logs`) |
| `agents/` | 内置演示与系统 agent,均 Rust 实现(echo/counter/longrun/memhog/spin/parent/ckpt/llm-demo/llm-loop/health/worker) |
| `deploy/` | 形态 1(标准 Linux 宿主)systemd 服务、配置模板与安装脚本 |
| `board/` | 形态 2(真板卡独立 AI OS)GPT 分区构建、A/B 原子升级与 RPi5/RK3588 BSP |
| `image/` | init 脚本与构建容器 |
| `tests/` | QEMU 场景测试、A/B 回滚验收与宿主并发压测(`soak_prod.sh`) |
| `kernel/` | 内核构建输入:`rongos.cfg` 配置片段 + 内核源码树(构建时下载,不入库) |
| `docs/` | 设计文档与开发计划 |

## 生产部署形态（v0.2.0 一核双发：M6–M12）

`rongos` 共享同一套核心（并发 `gateway` + OpenAI/Anthropic 双协议 + WAL 预扣账本、`agentd` 崩溃接管、`SO_PEERCRED` 鉴权、namespaces/私有 tmpfs `/tmp`/非 root UID/`seccomp-bpf` 沙箱、Prometheus/`/healthz`/审计日志、按 `aid` 实时日志与 `agents/worker` + `agsh do` 任务执行层），提供两种发布形态（完整变更见 [CHANGELOG.md](CHANGELOG.md)）：

1. **形态 1（单机生产就绪）— Linux 单机 Agent 运行时**：无需 QEMU/initramfs，直接部署至标准 Linux 发行版或 OrbStack Ubuntu/Debian VM（systemd 托管，自动创建低权限 `rongos-agent` 用户、默认可写工作区 `/var/lib/rongos/workspaces` 与按 `aid` 日志采集）：
   ```sh
   # 从发布包解压目录安装（自动安装 ./bin 与 ./agents 到 /usr/local/bin 与 /opt/rongos/agents）
   tar -xzf rongos-v0.2.0-linux-aarch64.tar.gz && cd rongos-v0.2.0-linux-aarch64
   sudo ./deploy/install-host.sh
   # 写入模型 API Key（以 DeepSeek/Qwen/OpenRouter 或 Anthropic 为例，模板见 /etc/rongos/gateway.env）
   printf '%s' 'sk-...' | sudo tee /etc/rongos/secrets/llm_key >/dev/null && sudo chmod 600 /etc/rongos/secrets/llm_key
   sudo systemctl enable --now rongos-agentd rongos-gateway
   # 零前置设置直接执行 OS-as-Agent 多步任务（实时流式输出）
   sudo agsh -c "do tokens=4000 -- 检查工作区并生成摘要到 summary.md"
   ```
   也可在源码目录直接指定 release 目录安装（`sudo ./deploy/install-host.sh target/<arch>-unknown-linux-musl/release`）；支持 `agsh -c "agent logs <aid> [lines|-f]"` 查看或实时跟随托管 agent 输出。
2. **形态 2（Preview）— 独立 AI OS 镜像与真板卡工具链**：`rongos-v0.2.0-os-aarch64-preview.tar.gz` 含自有极简 Linux 内核与 `initramfs`（可经 `make run-hvf` / QEMU 启动直进 `rongos>`），以及 GPT 四分区（`BOOT` + 只读 `ROOT_A`/`ROOT_B` + 可写 `DATA`）+ A/B 原子升级与 3 次失败自动回滚工具链（支持通用 aarch64 / Raspberry Pi 5 / RK3588，待真板卡硬件验收），详见 [board/README.md](board/README.md)。

> 构建本地双形态发布归档与 `SHA256SUMS`：`./deploy/package-release.sh v0.2.0 dist`。

## 里程碑

- [x] M1 单 agent 生命周期 + cpu/mem/wall 配额 + /proc/fs/agents
- [x] M2 父子 agent 与配额继承(min)、tree 级联终止、孤儿挂靠 init、ZOMBIE 兜底回收(10s)、agent_checkpoint 协作式检查点
- [x] M3 深度挂起跨重启存活、推理网关、LLM agent + token 配额(M3a/M3b 均已交付:`agent suspend deep` 协作式深挂起——agent checkpoint 后进程终止,重启经 checkpoint 目录 entry.toml 扫描重建 SUSPENDED(DEEP),`agent resume` 跨重启从 checkpoint 续值)
- [x] M4 aarch64 移植 + OrbStack 真机演示通路
- [x] M5 本地智能层:模型盘 + llama-server guest 内推理 + agsh NL 入口(rongos_nl 三档)+ health service agent + gateway local opt-in 回落
- [x] M6 并发与高可用底座:有界并发 `gateway` + 重试/熔断 + 纯 Rust JSONL WAL 预扣/结算账本 + `agentd` 崩溃接管(`runtime.json` re-adopt) + `pids.max`/磁盘配额
- [x] M7 安全沙箱与权限边界:`agentd`/`gateway` 统一 `SO_PEERCRED` 鉴权 + Linux namespaces/UID/`seccomp-bpf` 沙箱 + 外部密钥文件 + SHA-256 bundle 完整性校验
- [x] M8 形态 1(服务器/边缘运行时):标准 Linux systemd 部署 + Prometheus `/metrics`/`/healthz`/轮转审计 + `health` 精确内核指标与防误杀 + 双架构 CI
- [x] M9 形态 2(真板卡独立 AI OS):GPT 四分区 RO rootfs + A/B 原子升级与自动回滚 + RPi5/RK3588 BSP 配置 + 内核安全符号对齐
- [x] M10 生产安全收口与业务原语增强:`CLONE_NEWNS` 私有挂载/tmpfs `/tmp`(fail-closed)、`rongos-agent` 非 root 降权、按 `aid` 日志(`SO_PEERCRED` 鉴权与尾部有界读取)与 `agsh agent logs`、多轮/tool-calling `llm_chat`
- [x] M11 LLM 流式输出(SSE)与请求取消(cancel):`abi` 流式/取消帧(`ECANCELED`)、`gateway` Anthropic/OpenAI SSE 透传与 `SO_PEERCRED` 取消注册表、取消精准结算/释放预扣、Prometheus 流式/取消指标与 `librongos::llm_chat_stream`/`llm_cancel`
- [x] M12 极低成本全模型网关与 OS-as-Agent 任务执行层:`gateway` OpenAI 兼容主上游(`RONGOS_LLM_PROVIDER=openai`,一行对接 DeepSeek/Qwen/OpenRouter/Ollama 并自动翻译工具协议)+ 内置任务 Agent `agents/worker`(工作区防逃逸读写/opt-in 命令执行/`DEEP` 断点续跑)+ `agsh do <任务>` + OrbStack Ubuntu `systemd`/`cgroup v2` 现场压测通过

## 许可证

`rongos` 自研源码采用 **MIT OR Apache-2.0** 双许可（任选其一，见 [LICENSE-MIT](LICENSE-MIT) 与 [LICENSE-APACHE](LICENSE-APACHE)）。独立 OS 镜像与可选模型盘涉及的第三方组件授权（Linux LTS 内核 GPL-2.0、BusyBox GPL-2.0 等）见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
