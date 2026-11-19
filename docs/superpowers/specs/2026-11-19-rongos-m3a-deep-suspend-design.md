# rongos M3a:DEEP suspend/resume 跨重启存活 — 设计文档

日期:2026-11-19
状态:已与需求方逐节确认
父文档:`2026-11-18-rongos-agent-os-design.md`(§5 状态机、§7 数据流、§9 协作式检查点、§12 里程碑)

## 1. 背景与范围裁定

M2 已交付轻量 suspend(SIGSTOP)+ agent_checkpoint 原语(协作式、原子落盘、仅 Running、wait 后保留)。M3 原规划三大件(DEEP suspend、推理网关、LLM demo)性质迥异:DEEP suspend 是确定性内核式工作;gateway/LLM 需要网络、API key 与外部服务,行为不确定。**已裁定拆分**:

- **M3a(本文档)**:DEEP suspend/resume 跨重启存活。无网络依赖,全确定性测试,延续 M2 风格。
- **M3b(后续单独 brainstorm)**:推理网关(UDS,按 aid 记账 tokens)、LLM demo agent(Claude API)、token 配额强制、QEMU 网络栈。SO_PEERCRED 与 README 文档批改届时收口。

M3a 不动 tokens 配额(ABI quota 字段不加),不动网络。

## 2. 交付物

- `agent suspend <aid> deep`:协作式深挂起——agent 序列化自身状态 checkpoint 后进程终止,状态 SUSPENDED(DEEP)
- `agent resume <aid>`:重建进程,env 注入 checkpoint 跨重启路径,agent 自行恢复上下文,状态转 RUNNING
- **跨 QEMU 重启存活**:kill QEMU → 重启镜像 → `agent info` 仍见 SUSPENDED(DEEP) 条目 → resume 成功且 agent 上下文连续
- 超时诚实降级:暂停请求 5 秒不配合 → SIGSTOP 升级为轻量 SUSPENDED(可观察)
- QEMU 场景 `deep_suspend.sh`(含跨重启双阶段)+ run-qemu.sh 重启续跑支持
- 表持久化(最小范围,见 §3.3)——修订父文档 §10 边界

不做(YAGNI):全量表 journal、CRIU 式透明检查点(父文档 §14 既定)、agent 表的 Running/Zombie 恢复、多代理并发 suspend 编排。

## 3. 核心机制

### 3.1 暂停送达:SIGUSR1 协作信号

agent 是纯客户端(只发不收),让 agent 变服务端属架构反转,不做。送达机制:

1. agentd 向目标 agent 进程发 SIGUSR1;
2. librongos 进程启动时预装 SIGUSR1 handler,**handler 仅设置进程内原子标志**(信号安全,不做任何分配/IO);库同时提供轮询辅助 `suspend_requested() -> bool`(读该标志);
3. bundle agent 的主循环负责周期调用 `suspend_requested()`,为 true 时序列化自身状态 → 调用 `checkpoint()` 并带 `suspend: true` 标记(轮询节奏归 agent,库不注入线程——与"状态语义归 agent"一致);
4. agentd 收到带 suspend 标记的 checkpoint → 原子落盘 + 写 entry.toml(§3.3)→ 终止该进程 → 表置 SUSPENDED(DEEP)。

协作式哲学不变:OS 发出请求,agent 决定何时以何种粒度交出状态(SIGTERM 处理类比)。

### 3.2 超时降级

SIGUSR1 发出时 agentd 起 5 秒定时器(终审既定参数)。期限内未收到 suspend 标记的 checkpoint → SIGSTOP(轻量,状态 SUSPENDED 轻量档,与 M1 语义一致)。降级是可观察的诚实行为,非错误。集成测试用短超时(如 500ms)验证降级路径,避免测试拖时。

### 3.3 最小表持久化(修订 §10 边界)

持久化介质 = 既有 checkpoint 目录(M2 已保证 wait/兜底回收不删除它):

- 深挂起落盘 checkpoint 时,同目录**原子写 `entry.toml`**(tmp+rename,与 checkpoint 同纪律):name / parent / quota / args / suspend_deep=true / bundle_path;
- agentd 启动时扫描 `/var/lib/rongos/agents/*/`,凡 entry.toml 存在且 suspend_deep=true → 重建表条目为 SUSPENDED(DEEP)(无 pid、无 cgroup——进程已死);entry 缺失、损坏或 suspend_deep 非 true 的目录忽略;
- **Running/Zombie 不恢复**(重启即失,与 M1"agentd 崩溃 = 系统级故障"语义一致)。

修订后的 §10 表述:**agentd/系统重启后,SUSPENDED(DEEP) agent 存活可 resume;Running agent 丢失(诚实单点对活进程仍然成立);Zombie 不恢复**。

aid 分配不受影响:重启后 alloc_aid 从扫描到的最大 aid+1 继续(不与存活条目冲突)。

### 3.4 resume

- `agent resume <aid>`(仅 SUSPENDED(DEEP) 或轻量 SUSPENDED 可 resume):DEEP 档走 fork+execveat 重建进程(M2 spawn 路径复用),env 增注入 `RONGOS_CHECKPOINT=<checkpoint 绝对路径>`;
- agent 库检测该 env:存在则 agent 启动早期自行读取并恢复自身语义(状态语义归 agent,OS 只交付路径——§9 分工不变);
- 表条目转 RUNNING,新 pid 入 cgroup,挂靠原 parent(parent 若已不存在/出表则置 0,复用 M2 入表父复检);
- resume 失败(bundle 缺失/exec 失败)→ 回 Err,条目回退 SUSPENDED(DEEP),不删 checkpoint。

### 3.5 ABI 增量(v0.1 → v0.2)

- `Request::Suspend` 增 `deep: bool` 字段(false = M1 轻量行为,缺省语义不变);
- `Request::Checkpoint` 增 `suspend: bool` 字段;
- `AgentState::Suspended` 携带 `deep: bool`(info 输出可见 `state=SUSPENDED deep=1`);
- librongos:`suspend(aid, deep)`/`resume(aid)`;`checkpoint` 保持旧签名 `checkpoint(payload)`(等价于 suspend=false)并新增 `checkpoint_suspend(payload)`(suspend=true)——旧调用方(ckpt agent 等)零改动;新增 `suspend_requested() -> bool` 轮询辅助与 SIGUSR1 handler 注册(启动即装,库 init 内完成);`RONGOS_CHECKPOINT` 读取辅助;
- 帧上限、errno 语义(ESRCH/EINVAL)沿用 M2。

### 3.6 交互与展示

- agsh:`agent suspend <aid> deep`(无 deep 即轻量)、`agent resume <aid>`;info 输出 deep 档标记;help 补两行。
- /proc/fs/agents:SUSPENDED(DEEP) 条目照常导出(pid=none)。

## 4. defer-M3 归并清单(M2 终审 triage 的分派)

**并入 M3a 计划**:
1. checkpoint 唯一 tmp 名(pid 后缀)——M3a 引入 suspend 并发场景,固定 tmp 名互踩由理论变现实;
2. checkpoint 机制级验证(测试钉死 tmp+rename,直写实现必须红)——entry.toml 同步写需要同等原子性,一并覆盖。

**并入 M3b 计划**:SO_PEERCRED(网关按 aid 记账的正确性前提)、README"tool 系统"措辞与回放性改写(LLM demo 落地时批改)。

**M3a 顺手 polish 批**(零风险,不单开任务):subtree_live doc 补 parent<aid 不变式一句、agsh 未知键措辞与 help 行序、librongos ENV_LOCK into_inner 惯用法、spawn.rs "attach" 历史注释措辞。

**继续 parked(不进 M3a/M3b 计划,单独裁定)**:mark_zombie 锁内读 memory.events 两段式重构、per-pid waitpid(触发条件:任一测试文件需加第二个全栈测试时必做)、publish-Mutex、escalating 去重单测、帧上限 Reader wrapper、QEMU 时序断言宽化、⚠️ KVM 时序与 execveat 两分支互斥(KVM CI 落地才相关)。

## 5. 测试策略(全确定性)

- **单元**:状态机转换(Running→SUSPENDED(deep)/超时降级轻量);entry.toml 读写对称与原子性;启动扫描重建(正常条目、损坏条目拒绝、suspend_deep=false 忽略、aid 分配避让);resume 失败回退(条目回 SUSPENDED(DEEP)、checkpoint 不删);5s 降级定时器逻辑(短超时注入)。
- **集成**(容器,agentd/tests/ 每文件单测试——reaper 约束沿用):
  - `m3_suspend.rs`:DEEP 全链不含真实跨重启——suspend deep → 进程消失 + SUSPENDED(DEEP) → resume → 新 pid + RUNNING + agent 从 checkpoint 恢复(输出续值断言);短超时降级路径。
- **QEMU 场景** `deep_suspend.sh`(跨重启双阶段):
  - 阶段一:spawn counter → 若干 tick → suspend deep → 断言 `state=SUSPENDED deep=1` 且 pid=none → 输出 `TEST-RESULT SUSPEND-PHASE-OK`;
  - run-qemu.sh 检测该标记后**杀 QEMU 再重启同一镜像**(第二段会话);
  - 阶段二:info 仍见该 aid SUSPENDED deep=1 → resume → counter 继续 tick 且 **tick 值 > suspend 前**(跨重启存活的确定性判据)→ kill 收尾 → `TEST-RESULT pass deep_suspend`。
- **run-qemu.sh 增强**:支持重启续跑模式(两段命令注入,中间 QEMU 退出再启;判据跨两段累积匹配)。这是 harness 唯一结构性改动。
- **验收链**:`make test` 七场景全 PASS(六既有 + deep_suspend);cargo 全量零 warning。

## 6. 与里程碑衔接

- M3a 完成后:父文档 §10 按 §3.3 修订句更新;README 补 deep suspend 一行(随 Task 收尾);
- M3b 范围届时单独 brainstorm(spec §12 第三件:gateway + LLM demo + tokens),本文档不预支其设计。
