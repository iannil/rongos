# rongos M5:本地智能 — 设计文档

日期:2026-11-21
状态:已与需求方四项裁定确认(范围/路由/性能/执行通道)
父文档:`2026-11-18-rongos-agent-os-design.md`(§1 定位、§12 里程碑、§14 明确不做)
前置:M4 已合并 master(921c08f,aarch64 双架构 + OrbStack 演示通路)

## 1. 背景与命题

M4 完成后系统的立意是"agent 用模型"——模型是 agent 的资源,gateway 记账路由。M5 推进命题:**OS 自身要用模型,且默认不依赖远端**。动机(与需求方确认的两条):

1. 远端 LLM 是外部依赖:key 过期、余额耗尽、断网都会让依赖它的行为失效——系统内大多数行为的智能化必须本地化;
2. 系统行为的智能化(调度仲裁、异常检测、自然语言入口)有四条硬约束:可用性(不依赖网络)、实时性(秒级交互)、安全(系统遥测不外泄)、无网引导(开机即用)——全部指向本地 SLM。

远端 LLM 在 M5 后的定位:**agent 重任务的上游插槽**(与 M3b 不变),不是系统的地基。

## 2. 已确认的四项裁定

1. **范围 = A+B+C 全要**(D checkpoint 时机决策并入 C 的判定场景,不单列):
   - **A 调度/资源仲裁 hint**:异常 agent 的处置建议(泄漏→kill、低效→DEEP 挂起);
   - **B agsh 自然语言入口**:自然语言→agent 命令解析,本地模型直连;
   - **C 健康检测 service agent**:常驻特权 agent 扫描遥测判定异常并处置——OS 的智能本身是个被治理的 agent;
2. **硬分层路由**:系统行为(agsh 解析、C 判定)**只走本地**,本地不可用→诚实降级回确定性默认行为(提示"智能功能不可用",系统其余照常);agent 的 LLM 任务**默认远端**,远端不可用→可选回落本地(质量降级,可选键)。分层边界按**调用者是谁**划分(可测),不按任务难度(不可测);
3. **性能硬门槛 → 甲案**:本地推理不能慢→不能 TCG→QEMU **KVM/hvf 加速直通** + **模型落盘 guest 内推理**。演示载体升级为宿主直跑(`-accel hvf -cpu host`,探针实测 lifecycle 全场景 1.4s),OrbStack machine 通路保留为无模型 mock 兜底;真机 M5 板卡 kvm/裸机同构(板卡最终形态是裸机直启,llama-server 跑 rongos 用户态原生)。
4. **执行通道 = 现有 ABI(裁定 a)**:C service agent 发现异常后**自己调用 librongos 现有 API**(`kill_tree`/`suspend deep`)——零新 ABI 零新机制;其执行与用户敲命令同权同责,自动过 agentd 状态机、配额、SO_PEERCRED。hint/policy 分离的 v0 边界:**智能是调用者,agentd 是唯一裁决者**。hint 文件协议与 agentd 内嵌智能明确不做(YAGNI)。

不做(YAGNI):多上游自动 fallback 路由(单本地+单远端,手动配置切换)、模型权重进 initramfs(落盘原则)、kernel 内推理、hint 文件协议、agsh 对话式多轮交互(单轮解析,不保持上下文)、模型选择自动化(钉死一个)。

## 3. 核心机制

### 3.1 本地推理栈(探针八项全部实证,Task 0 已完成)

- **引擎**:llama.cpp `llama-server`,Alpine arm64 容器静态 musl 构建(`-DGGML_OPENMP=OFF` 防 libgomp 动态库静态冲突;`-DGGML_CPU_ARMV8_2=ON`;`-DCMAKE_EXE_LINKER_FLAGS="-static"`;需 `linux-headers` 包)。产出 ~17.4MB 静态 aarch64 ELF,digest 钉版进模型盘;
- **模型**:Qwen3-0.6B Q8 GGUF(609.8MB)。下载走 **hf-mirror.com**(HF 主站本机网络不通,探针实证);sha256 钉版(前缀 9465e63a22add5354d9b,计划期取全量);
- **模型盘**:ext4(裁定:minix 被 OrbStack/容器内核淘汰——宿主侧 mkfs/mount 拷贝需要 loop 挂载,ext4 全平台内核皆有)。900MB virtio 第二盘:模型权重 + llama-server 二进制。内核侧 `CONFIG_EXT4_FS=y` 补进 rongos-arm64.cfg(x86 cfg 同补,双架构对齐);
- **性能实测(4 vCPU hvf)**:prompt 205.6 tok/s、generation **118.1 tok/s**——超过 Claude API 流式速度,本地推理在速度上真正可用;
- **教训三条回填 init**:`-M virt` 默认 1 vCPU 是性能崩塌根因(0.16 tok/s,`-smp 4` 后 722 倍)——rongos guest 必须显式 `-smp 4` + llama `-t 4`;**lo 接口须 up**(bind 127.0.0.1 失败,M3b mock 同型第三次);**/tmp 须建**(第三次)。

### 3.2 硬分层路由

调用点划分与数据流:

```
系统行为路径(B/C)——只走本地,零远端依赖:
  agsh NL 输入 ──直连──> llama-server(127.0.0.1:8901)──> 确定性命令 → run_cmd
  C health-agent ──直连──> llama-server ──> 异常判定 → 现有 ABI 执行

agent 任务路径——默认远端(M3b 不变):
  agent ──UDS──> gateway ──> anthropic(远端,记账)
                         └──> local(可选回落:远端失败时 env RONGOS_LLM_FALLBACK_LOCAL=1 → llama-server HTTP)
```

- **gateway 第三上游 `local`**:OpenAI 兼容协议适配(`/v1/chat/completions`,与 anthropic 协议并存;mock 上游照旧)。默认不启用回落——诚实降级原则:上游失败就是失败,回落是显式 opt-in(env 键);
- **系统行为零记账**:B/C 直连 llama-server,不过 gateway——OS 的自身动作不给自己的 agent 记账(语义裁定);gateway 的 mock/anthropic 记账面零变化;
- **降级语义(可测判据)**:llama-server 未就绪/连接失败 → B 输出 `nl: 智能功能不可用,确定性命令仍可用` + 返回错误;C 退出为普通 agent 失败(init watch 语义:不重启系统)。**系统其余能力面零变化**。

### 3.3 B:agsh 自然语言入口

- agsh 内 ureq 直连 llama-server(依赖已在:rustls WebPki 内嵌根,musl 静态已证);
- 触发:非 `agent`/`exit`/`help` 开头的输入行,经 `rongos_nl=on|off|mock`(cmdline 或 env,缺省 mock——见 3.6)路由;
- system prompt 单轮:要求模型输出**一条或分号分隔的多条 agent 命令**,agsh 拿到后喂 `run_cmd`(执行语义与手敲完全一致);模型输出非命令内容→报错回显,不执行;
- 本地不可用→诚实降级提示;解析出的命令仍受 agentd 全部机制约束(spawn 配额/acl 语义同手敲)。

### 3.4 C:health service agent

- 新 agent `health`(特权,init 启动段拉起,manifest 与其余 agent 同格式);循环:list() 全量 agent → 采集 RSS/运行时长/tick 频率(经 /proc/fs/agents + info)→(mock 模式:固定规则;本地模式:直连 llama-server 判定)→ 异常处置经现有 ABI(kill_tree 泄漏者 / suspend deep 低效者)→ sleep 间隔;
- **判定规则 v0(mock 确定性)**:RSS 连续 N 采样单调上涨超阈值→建议 kill;运行超 wall 且 CPU 使用低→建议 deep suspend;规则表硬编码,模型路径只做"规则外的模糊判定"(人工验收);
- C 的执行受全部机制约束:它 spawn 出来的子行为、它 kill 的对象、它自身的配额——与普通 agent 无差别;agentd 对"谁在调用"只验 SO_PEERCRED 归属,不给特权后门。

### 3.5 演示通路升级(hvf)

- `make demo` 升级:宿主直跑 `qemu-system-aarch64 -accel hvf -cpu host -smp 4 -m 2048M` + 模型盘(第二块 virtio)+ cmdline `rongos_nl=on`(演示形态启用真实本地解析;测试/缺省恒为 mock);OrbStack machine 通路降级为"无模型 mock 兜底"形态(README 如实标注);boot 交互体验(串口即终端)不变;
- 模型盘分发:`make model-disk`(幂等)——hf-mirror 下载(digest 校验)+ Alpine 容器静态构建 llama-server(或 digest 钉版二进制,计划定稿)+ mkfs.ext4 + 拷入。模型盘 git-ignored,真机形态(M5 后板卡)=同一构建产物烧 data 分区。

### 3.6 测试口径(协议确定性 + 质量人工验收)

- **确定性双轨**:cmdline `rongos_nl=mock`(缺省)时 B 用**固定映射表伪本地模型**(少量 NL→命令样例),C 用固定规则——测**协议、路由、降级路径**;`rongos_nl=on` 走真实 llama-server——**一条 smoke 判据**(能连、能回、命令可执行),推理**质量**不进自动判据;
- **八场景零回归闸**:M1-M4 全部判据逐字保留;新增场景(计划分解):nl_mock(解析→执行→降级)、health_agent(异常注入→C 处置→判据)、local_fallback(远端失败→回落 local)——全部 mock/确定性;
- cargo 测试:gateway local 上游适配(单测)、agsh NL 解析协议(单测)、health 判定规则(单测)——全 ≥ 既有计数口径(50+ 零 warning 双 target);
- make demo 真实三连(M4 I-2 遗留)+ **新增本地演示项**(NL 交互、health 现场处置)为人工验收项。

## 4. 测试策略

- 双架构全量(x86 + aarch64 八场景 + 新场景双架构)+ test-cargo 双 target 全绿零 warning + fresh-clone 复跑(kernel 冷下载规避沿用);
- 本地推理 smoke:双架构 guest 内 llama-server 拉起→health ready→单轮推理(判据 = ready + 非空回复,不判质量);
- x86 零回归:M1-M4 全判据;gateway 记账面(mock/anthropic)零变化断言;
- 演示通路人工:make demo(hvf 形态)NL 现场问答 + health 现场处置 + M4 DEEP 三连回归。

## 5. 风险与未知(计划阶段逐项实证)

| 风险 | 预判 | 阶段 |
|---|---|---|
| 模型盘体积(610MB)对仓库/CI 影响 | 盘为 git-ignored 产物,构建脚本可复现 | 计划 |
| llama-server 静态二进制双架构(x86 侧) | 同 Alpine amd64 路线,低险 | Task 0 增量 |
| agsh ureq→本地 HTTP 明文(无 TLS) | 环回安全面=本机进程,v0 可接受(与 mock 同型) | spec 已裁定 |
| C 与 agentd 竞态(C kill 正在 spawn 的链) | 现有收尸/幂等语义覆盖,探针场景验证 | 计划 |
| 2GB guest 内存下八场景稳定性 | M4 场景 512M 预算→M5 测试内存参数升级,判据不变 | 计划 |
| Qwen3-0.6B 指令跟随质量 | 中文命令解析人工验收;不够→换 Qwen3-1.7B(1.1GB)同盘 | 人工 |

## 6. 与里程碑衔接

- M5 = 本地智能层;完成即系统自治运行(无网带模型)可演示,真板卡(M5 板卡线)只剩板级引导一步——板卡形态下 llama-server 直接跑 rongos 用户态(原生,无 QEMU);
- 父文档 §12 增补 M5 行;§14 增补排除项(多上游自动 fallback/权重进 initramfs/kernel 内推理/hint 文件协议/agsh 多轮对话);
- M3b backlog 与 M4 open item(真实 key 三连)继续有效,不进 M5 范围。
