# rongos:AI Native 操作系统研究原型 — 设计文档

日期:2026-11-18
状态:已与需求方逐节确认

## 1. 背景与定位

rongos 探索一个研究问题:**操作系统应该为 agent 提供什么原语?** 立场是 agent 是第一公民——类比进程之于传统 OS,agent 应是可 spawn/suspend/resume/kill、有父子关系、受配额约束的系统实体。

本项目是**研究/原型平台**,不预设产品形态。原型聚焦**生命周期原语**,以"ABI 先行、内核后补"路线推进:先设计未来系统调用契约,用用户态 shim 模拟,内核补丁留待验证思想后进行。

### 已确认的设计共识

| 决策点 | 结论 |
|---|---|
| 定位 | 研究/原型平台 |
| 核心原语 | 生命周期(spawn/suspend/resume/kill、父子、配额) |
| 技术路线 | ABI 先行,用户态 shim,内核补丁后补 |
| 原型形态 | QEMU 一键启动的可启动最小镜像 |
| Agent 本体 | 脚本 agent(确定性,测试用)+ LLM agent(走推理网关)双轨,ABI 不假设 LLM 存在 |
| MVP 验收 | M1→M2→M3 三阶段递进 |

## 2. 总体架构

```
┌──────────────────── QEMU ────────────────────────┐
│  Linux 内核 (LTS, cgroup v2)                      │
│  ┌─────────── 用户态 ─────────────────────────┐  │
│  │ BusyBox init → agentd → agsh (console)     │  │
│  │                                            │  │
│  │  agsh ──调用──▶ librongos ──IPC(UDS)──▶ agentd │  │
│  │                  (ABI shim)          (agent 表) │  │
│  │  agents/  内置脚本 agent(echo/counter/…)   │  │
│  │  /proc/fs/agents (agentd 导出的虚拟目录)     │  │
│  └────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────┘
```

### 组件职责

| 组件 | 职责 | 说明 |
|---|---|---|
| **agentd** | agent 表、生命周期状态机、配额执行、检查点存储。UDS 服务于 `/run/rongos/agentd.sock` | 系统核心,未来内核 agent 子系统的参考实现 |
| **librongos** | ABI shim:函数签名与未来系统调用 1:1,内部转 agentd IPC | 换真内核 API 时应用代码零改动 |
| **agsh** | agent shell:交互式 REPL + 一次性脚本模式(供测试),操作经 librongos | 用户进系统的第一个界面 |
| **agents/** | 内置脚本 agent 包:echo / counter / longrun / llm-demo(M3),确定性、可断言 | 链接 librongos,验证原语本身 |
| **gateway**(M3) | 推理网关:UDS,按 aid 记账 token,转发 Claude API | LLM agent 的唯一模型出口 |
| **image/** | initramfs 构建、BusyBox、init 脚本、QEMU 启动 | `make run` 一键进系统 |

实现语言统一 Rust,静态 musl 链接(免依赖部署进 initramfs)。

### 目录结构

```
rongos/
  abi/           # ABI 契约(未来内核补丁的依据)
  librongos/     # ABI shim 库
  agentd/        # 监督者守护进程
  agsh/          # agent shell
  agents/        # 内置脚本 agent
  gateway/       # M3 推理网关
  image/         # initramfs 构建、busybox 配置、init 脚本
  tests/         # QEMU 集成测试
  docs/          # 设计文档
```

## 3. ABI v0 契约

函数签名即未来系统调用原型(当前经 librongos → UDS → agentd 模拟):

```c
aid_t agent_spawn(const agent_spec_t *spec);      /* 类 fork+exec,一步到位 */
int   agent_suspend(aid_t aid, unsigned flags);   /* flags: 0=轻量, DEEP=深检查点 */
int   agent_resume(aid_t aid);
int   agent_kill(aid_t aid, unsigned flags);      /* 优雅→强制; TREE=级联 */
int   agent_wait(aid_t aid, agent_status_t *out); /* 类 waitpid,回收僵尸 */
int   agent_getinfo(aid_t aid, agent_info_t *out);
int   agent_checkpoint(const void *payload, size_t len); /* agent 自身上报可恢复状态 */
aid_t agent_self(void);                           /* agent 自查身份 */
```

`agent_spec_t` 核心字段:

- `bundle_path`:agent 包路径
- `parent`:父 aid,0 = 挂靠 init
- `quota{cpu_ms, mem_bytes, wall_ms, tokens}`:配额声明
- `inherit`:继承父配额/内存的标志位
- `priority`:优先级(v0 仅记账,不参与调度)

错误语义与未来内核 errno 对齐:配额拒绝 → EAGAIN;查无此 agent → ESRCH;越权 → EPERM;bundle 缺失或 manifest 非法 → EINVAL。

## 4. Agent 包(bundle)

spawn 的单位:

```
myagent/
  manifest.toml   # name, entry, default_quota, memory_dir
  agent           # 可执行入口
  memory/         # 持久记忆目录
```

## 5. 状态机

与进程状态同构:

```
NEW → RUNNING ↔ SUSPENDED → ZOMBIE →(agent_wait)→ DEAD
```

SUSPENDED 分两档,是与进程模型的关键差异点:

- **轻量 suspend**:SIGSTOP 冻结,状态留内存,resume 即 SIGCONT。快,但不释放资源。
- **深度 suspend(DEEP)**:agent 经 `agent_checkpoint` 上报全量状态,agentd 落盘至 `/var/lib/rongos/agents/<aid>/checkpoint` 后终止进程。resume 时重建进程、回放上下文。慢,但可跨系统重启存活。

ZOMBIE:已终止、状态未被 `agent_wait` 回收,与进程模型一致。

## 6. 父子关系与孤儿语义

- 子 agent 配额上限 = min(父剩余配额, 子声明值)
- 父终止后子挂靠 init(与 Unix 孤儿一致);级联终止走显式 `agent_kill --tree`
- `/proc/fs/agents`(tmpfs overmount,由 init 挂载到 procfs 自带的 `/proc/fs` 目录上):目录 = aid,内含 aid / parent / name / state / pid / quota,由 agentd 导出。`ls /proc/fs/agents` 即 `ps`。注:procfs 不允许用户态 mkdir,故借用 overmount;将来内核补丁可直接创建原生 `/proc/agents`

## 7. 运行时数据流

**spawn**:

```
agsh → librongos(agent_spawn)→ UDS → agentd:
  1. 解析 bundle manifest,校验配额声明
  2. 创建 cgroup(cpu.max/memory.max,按继承规则取 min)
  3. fork/exec bundle 入口,注入环境变量 RONGOS_AID、RONGOS_SOCK
  4. agent 表登记 NEW→RUNNING,/proc/fs/agents 出现该 aid
  5. 返回 aid
```

**深 suspend**:agentd 发暂停请求 → agent 序列化自身状态(对 LLM agent = 完整对话历史 + memory 引用)调 `agent_checkpoint` → agentd 落盘并终止进程 → 状态 SUSPENDED(DEEP)。

**深 resume**:agentd 重新 spawn 同一 bundle,经环境变量告知 checkpoint 路径,agent 自行恢复。

**超时不配合**:agent 收到暂停请求后 5 秒内未 checkpoint,升级为轻量 SIGSTOP(诚实降级,可观察)。

## 8. 配额机制

| 配额 | 执行点 | 超限行为 |
|---|---|---|
| cpu_ms / mem_bytes | 内核 cgroup v2 | 节流 / OOM 终止 |
| wall_ms | agentd 定时器 | 先优雅终止,超时强制 |
| tokens(M3) | 推理网关记账 | 拒绝调用,agent 标记 QUOTA_EXCEEDED 终止 |

## 9. 检查点的设计立场:协作式,而非透明式

OS 不窥探 agent 内部状态(CRIU 式透明检查点),而要求 agent 自己上报。类比:进程必须会处理 SIGTERM,agent 必须会响应 SUSPEND。

分工:**状态语义归 agent,持久化与生命周期归 OS**。OS 只管存取 payload,不解释内容。这正是"agent 是第一公民"在检查点问题上的具体化。

## 10. 错误处理

- **agentd 崩溃** = 系统级故障:init 检测到 agentd 退出即重启系统。v0 不做 agent 表恢复,诚实声明单点;这是内核化后由内核解决的第一课。
- **agentd/系统重启**:SUSPENDED(DEEP) agent 存活可 resume(checkpoint 目录 entry.toml 扫描重建,最小持久化);Running agent 丢失(诚实单点对活进程仍然成立);Zombie 不恢复——M3a 修订,取代本节上文"v0 不做 agent 表恢复"的绝对表述
- **agent 崩溃**:进 ZOMBIE,exit code 与信号记录在案,`agent_wait` 回收;长期无人回收由 agentd 兜底回收。
- **spawn 失败**:EINVAL 返回调用方,不留半成品。
- **权限**:v0 单用户,UDS socket 限 root;EPERM 语义保留在 ABI,留给多用户阶段。

## 11. 测试策略

脚本 agent 全确定性,全链路可精确断言。

- **单元测试**(cargo test):agentd 状态机、配额继承 min 计算、manifest 解析
- **集成测试**(每次提交跑):QEMU 启动镜像 → agsh one-shot 模式执行脚本 → 串口输出断言 `NEW→RUNNING→SUSPENDED→RUNNING→ZOMBIE→DEAD` 全链路、配额超限终止、deep suspend 后 kill QEMU 再启动、resume 成功(跨重启存活)
- **冒烟**:`make run` 人工交互演示

## 12. 里程碑

- **M1**:镜像启动 → agsh 交互;echo / counter / longrun 三个脚本 agent 完整生命周期;cpu/mem/wall 配额强制;/proc/fs/agents 可读
- **M2**:父子 spawn 与配额继承、`--tree` 级联终止、孤儿挂靠、ZOMBIE 回收语义、轻量 suspend + agent_checkpoint
- **M3**:DEEP suspend/resume 跨重启存活、推理网关(UDS,按 aid 记账)、LLM demo agent(Claude API)+ token 配额强制
- **M4**:aarch64 双架构移植 + OrbStack 真机演示通路(`build/` 与 `build-aarch64/` 并存、`make test` 与 `make test-aarch64` 双架构八场景、test-cargo 双 target、`make demo` 一键演示)
- **M5**:本地智能层——OS 自带模型(ext4 模型盘 + llama-server guest 内推理,hvf 直通 ~118 tok/s)、agsh 自然语言入口(rongos_nl 三档,缺省 mock 确定性)、health 特权 service agent(mock 固定规则处置)、gateway local 第三上游(opt-in 回落);硬分层路由:系统行为只走本地,agent 任务默认远端

每阶段结尾都有可在 QEMU 中演示的可运行物。

## 13. 构建与运行

- `make`:产出 bzImage(最小内核配置)+ BusyBox 静态二进制 + Rust 组件 → `initramfs.cpio.gz`
- `make run`:QEMU 启动(无盘;M3 起需要网络访问推理 API)
- `make test`:单元 + QEMU 集成测试

## 14. 明确不做(YAGNI)

- 多用户与安全隔离模型(EPERM 仅保留语义)
- agent 感知调度器(priority 仅记账)
- 分布式 / 多机 agent 迁移
- GUI / 图形界面
- 内核补丁(仅维护 abi/ 契约)
- CRIU 式透明检查点
- Parallels 载体(仅 ARM64 客户机,无内核直启;OrbStack 通路为前站)
- OrbStack 桥接 Mac 终端(演示走 VM 内 SSH)
- x86-on-arm TCG 演示通路(仅同架构原生演示)
- 真板卡板级驱动/引导链(→M5 板卡线)
- 多上游自动 fallback 路由(单本地+单远端;回落是显式 opt-in env 键)
- 模型权重进 initramfs(落盘原则:模型是数据不是系统镜像)
- kernel 内推理(llama-server 跑用户态)
- hint 文件协议 / agentd 内嵌智能(智能是调用者,agentd 是唯一裁决者)
- agsh 对话式多轮交互(单轮解析,不保持上下文)
- 模型选择自动化(钉死 Qwen3-0.6B Q8)
