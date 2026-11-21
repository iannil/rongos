# rongos M3b:推理网关 + LLM demo + token 配额 — 设计文档

日期:2026-11-21
状态:已与需求方逐项确认(范围归并/测试策略/key 与网络/tool 裁定四项)
父文档:`2026-11-18-rongos-agent-os-design.md`(§5 状态机、§7 数据流、§8 配额、§12 里程碑、§13 构建运行)
前置:`2026-11-19-rongos-m3a-deep-suspend-design.md`(M3a 已合并 master,10f9638)

## 1. 背景与范围裁定

M3 三大件中 DEEP suspend/resume 已由 M3a 交付。M3b 兑现余下两件:**推理网关**(UDS,按 aid 记账 tokens)与 **LLM demo agent**(Claude API),外加 **token 配额强制**(父文档 §8 第三行)。

需求方四项裁定(本文档的边界基线):

1. **defer 全部并入**:M3a/M2 台账积累的 defer-M3b 小项一个 polish 批清账(§6);
2. **mock 上游 + 人工演示**:真实 Claude API 不进 make test(不可断言、要 key、慢且花钱);确定性测试走仓库内 mock 上游,真实 API 仅 make run 人工演示;
3. **slirp 直连 + key 不入 git**:QEMU user-mode 网络 guest 直连 `https://api.anthropic.com`;API key 由 make run 时从宿主环境拷入镜像文件(git-ignored),不进仓库、不进测试镜像;
4. **不含 tool 调用循环**:父文档 M3 无 tool 承诺、§14 YAGNI 清单未列;M2 README"tool 系统"措辞张力以改词收口(§6)。

## 2. 交付物

- **gateway**(新顶层 crate,musl 静态 bin):init 拉起的常驻 daemon,UDS `/run/rongos/gateway.sock`,按 aid 记账 token,转发 Claude Messages API
- **librongos::llm_call()**(新原语):agent 调用 LLM 的唯一入口;连接 gateway UDS,收发帧协议(复用 abi crate 的 4 字节长度前缀 + JSON 编码)
- **token 配额强制**:`Quota.tokens` 声明、gateway 记账、余额耗尽拒绝、agent 以 `ExitReason::QuotaExceeded` 终止(ABI v0.3)
- **mock-upstream**(gateway crate 第二个 bin):脚本化 mock 服务器,固定响应与 usage,make test 的上游
- **agents/llm-demo**:单轮对话演示 agent(spawn 给 prompt → 打印回复与 usage → 退出)
- **QEMU 场景 `llm_tokens.sh`**(入 make test,七→八场景)与 guest 网络栈(slirp + DHCP + Kconfig)
- **make run 真实 API 演示**路径与 README 文档

不做(YAGNI):tool 调用循环、流式响应、多模型路由、对话历史管理(OS 只管 token 账,对话语义归 agent——延续"状态语义归 agent,持久化与生命周期归 OS"分工)、gateway 多线程(单线程事件循环足够)、记账锁优化。

## 3. 核心机制

### 3.1 组件与拓扑

```
llm-demo ── librongos::llm_call() ── UDS /run/rongos/gateway.sock ── gateway
                                                                          │
agentd ──(fire-and-forget:Register/Unregister)────────────────────────────┘
                                                                          │
                                              上游:mock(127.0.0.1:8300,明文)
                                                  或 anthropic(rustls,HTTPS)
```

- gateway 与 agentd 平级,互不依赖:agentd 仅在 spawn/terminate 时发通知,**fire-and-forget(独立短连接,失败仅 eprintln,不阻塞主流程)**——gateway 不在则 LLM 世界降级,脚本 agent 世界零感知;
- `librongos::llm_call(system, prompt, max_tokens) -> Result<LlmOutput, LlmError>`:aid 由库从 `RONGOS_AID` env 自取(与既有 spawn 注入一致),调用方不传 aid;
- ABI v0.3 消息集:`LlmCall { aid, system, prompt, max_tokens }` / `LlmResult { ok, text, input_tokens, output_tokens, error }` / `Register { aid, parent, declared }` / `Unregister { aid }`。帧编码、帧上限、errno 风格沿用 M2。

### 3.2 上游双模式

gateway 启动模式经内核 cmdline `rongos_llm=` 传递(init.sh 解析,缺省 `anthropic`):

- **anthropic 模式**:rustls + 同步 HTTP 客户端(ureq 栈,webpki-roots 内嵌 CA——不依赖 guest 侧证书文件),直连 `https://api.anthropic.com/v1/messages`;模型名经 env `RONGOS_LLM_MODEL`(缺省 `claude-sonnet-5-5`);凭据 env `RONGOS_ANTHROPIC_KEY`——init.sh 若 `/.anthropic_key` 文件存在(make run 时 Makefile 从宿主 `ANTHROPIC_API_KEY` 拷入,0600,git-ignored)则读入 export;**无 key 时仍外发无凭据请求,上游 401 即诚实错误向上(gateway 启动打印降级警告;探针模式剥离凭据为不变式,见 §3.7),不 crash**(fix-now M-1 回写:原文本地拒绝不出网,实现语义经终审裁定等价且更简单,spec 归实现);
- **mock 模式**:明文 HTTP 指向 `127.0.0.1:8300`;mock-upstream 由 init.sh 同步拉起,响应文本与 usage 经 env 固定(缺省文本 `mock-reply`、usage input=100/output=20),**完全确定性**——make test 走此模式,测试镜像永不携带 key。

### 3.3 记账与配额

- **预算声明**:`Quota` 增 `tokens: u64`(serde default;0=不限,与 wall_ms 语义一致),manifest 与 spawn 侧同规则声明;
- **开户(继承)**:spawn 成功后 agentd 发 `Register{aid, parent, declared}`,gateway 按 `min(父剩余, declared)` 开户(父 0=不限则取 declared)——与 cpu/mem 的启动快照语义一致,**消耗只扣子账户,父账户不动**;Register 幂等(已有户头则忽略)——重启后 adopt_suspended 重建条目再发 Register 不覆盖盘上恢复的余额;
- **扣账**:上游响应成功后按 usage(input+output)扣减;**余额≤0 拒绝新调用(`LlmResult{ok:false, error:"quota exceeded"}`);末笔允许透支**(响应后才知道精确 usage,原型简化,文档如实);
- **账本自治持久化**:`/var/lib/rongos/gateway/ledger.json`(持久盘,复用 M3a 挂载),tmp+rename 原子写,每次开户/扣账/注销落盘;gateway 启动时从盘重建——与 agentd scan_suspended 同哲学;**entry.toml 不动**,M3a 语义保持纯净;gateway 崩溃窗口丢最近一笔记账(与 checkpoint fsync 观察项同档,内核化时一并裁定);死 agent 残户无害(aid 单调不复用),不主动清理;
- **注销**:agentd 在 terminate 直杀/树杀/wall 超时路径 fire-and-forget `Unregister`(网关不回答、失败不重试;残户由上一条兜底);
- **QUOTA_EXCEEDED 终止**:agent 收到 `ok:false, error 含 quota` → 打印原因 → `exit(3)`;agentd 在 wait 映射 `ExitReason::QuotaExceeded`(新变体)——父文档 §8"拒绝调用,agent 标记 QUOTA_EXCEEDED 终止"的最小 OS 化:退出码约定(3=QuotaExceeded,ABI 注释文档化),reason 判定权在 agentd,与 WallClockExceeded 同构。

### 3.4 身份验证:SO_PEERCRED(M3a spec §4 承诺归并项)

gateway 按 aid 记账的正确性前提是**消息里的 aid 不可谎报**。gateway 对每个入连接 `getsockopt(SO_PEERCRED)` 取对端 pid,扫 `/proc/fs/agents/*/`(procexport 已导出 pid)建 pid→aid 映射,与消息 aid 比对——不匹配即拒绝(EPERM 语义)。零 agentd 改动(proc 文件即事实源),单用户 root 边界内把"谎报 aid 烧别人预算"在结构上堵死。每次调用扫描代价 O(agent 数),原型可接受。

### 3.5 gateway 崩溃立场

gateway 死 ≠ 系统重启(与 agentd 的系统级单点区分):init 以简单 watch 循环拉起 gateway,退出即重启进程本身(账本从盘恢复,调用方只看到瞬时 ECONNREFUSED)。llm agent 对 ECONNREFUSED 的处置:打印诚实错误、exit 非零(非 3,不冒充配额语义)。

### 3.6 llm-demo agent

`agents/llm-demo`:args = prompt(多词 join);固定一句 system;单轮调用;成功打印回复全文与 `input=N output=M tokens`,exit 0;拒绝打印原因 exit(3);上游/连接错误打印 exit 1。manifest 声明 `quota.tokens`(具体值随测试场景 spawn 侧覆盖)。QEMU 内可精确断言(mock usage 固定),真实 API 演示留 make run。

### 3.7 guest 网络栈(基建)

- Kconfig 增补:M3a 教训——**菜单闸符号必须显式列出**,否则整链静默丢弃。预判需增 `CONFIG_NETDEVICES=y`(菜单闸)与 `CONFIG_VIRTIO_NET=y`;计划阶段以探针实证为准(同 M3a Task 1 探针先例,缺什么补什么,记录在案);
- QEMU:run-qemu.sh 增 `-nic user,model=virtio-net-pci`(slirp,DNS 10.0.2.3);make test 全场景无差别携带(无网场景零回归风险,mock 走 guest 内环回);
- guest 侧配置:init.sh 增 busybox `udhcpc`(slirp DHCP:10.0.2.15/网关/DNS),配套极简 hook 脚本(ifconfig + resolv.conf);
- **网络探针(Task 0,同 M3a 先例)**:两阶段实证——①guest 内 mock HTTP 环回 round-trip;②真实链路以 **HTTP 401 为判据**(DNS+TCP+TLS 全通的最小证明,无需有效 key)。探针经 gateway 专用探针模式(cmdline `rongos_llm_probe=1`:强制剥离凭据外发请求——fix-now I-2 定为不变式,带 key 也不附凭据),预期上游回 401。探针结论回填本节与计划。

## 4. defer 归并清单(M3a spec §4 与 M2 台账的分派兑现)

**并入 M3b polish 批(§6,一个任务清账)**:
1. SUSPENDED 口径收敛 abi(`impl fmt::Display for AgentState`)+ procexport 改用 + procexport 侧 SUSPENDED 标签测试(M3a Task 6 遗留);
2. 文档批:agsh help 补"未协作 agent 收 deep 挂起请求会被请求本身终止"一句;README"tool 系统"措辞改实际交付 + 快速开始块回放性改写(M2 台账既定);deep_suspend.sh 孤儿记号恢复口令注释(删 build/persist-disk.img);init.sh 挂载失败路径补一行串口诊断(M3a Task 1 遗留);
3. `arm_wall_timer` 提炼:server.rs 两处 12 行逐字重复的 wall 线程闭包收敛(M3a fix-now 复审遗留);
4. QEMU wall + deep-suspend 正向覆盖:M3a"DEEP resume 重挂 wall 定时器"(10f9638)无宿主侧正向证据,补场景断言(并入既有 quotas 场景或独立场景,计划阶段定)。

**继续 parked(不进 M3b)**:fsync 观察项(内核化时裁定)、per-pid waitpid(触发条件:任一测试文件加第二个全栈测试——M3b 新增测试一律新文件,不触发)、KVM 时序类、mark_zombie 两段式、publish-Mutex、帧上限 Reader wrapper。

## 5. 测试策略(mock 链全确定性)

- **单元**(cargo test,零 warning):
  - gateway 记账纯逻辑:开户 min 继承(父不限/父有限/父已耗尽)、扣账、透支末笔、余额拒绝、Register 幂等、Unregister、账本 ledger.json round-trip 与损坏容忍;
  - ABI v0.3:Quota.tokens serde default 旧帧兼容(v0.1/v0.2 帧可反序列化);ExitReason::QuotaExceeded 序列化(同镜像耦合,无跨版本 wire 兼容承诺——与 M3a Suspended{deep} 同性质的已接受破坏);llm_call 帧编解码;
  - SO_PEERCRED 映射:pid→aid 匹配/不匹配拒绝(proc 目录 fixture);
  - agentd:exit(3) → QuotaExceeded 映射;QuotaExceeded 时 procexport/显示口径;
- **QEMU `llm_tokens.sh`**(mock 模式,入 make test,七→八场景):
  1. llm-demo 成功路径:回复文本断言 + usage 断言(mock 固定 input=100/output=20)+ gateway 账本余额精确断言;
  2. 预算耗尽:同 aid 第二笔 → 拒绝 → llm-demo `exit(3)` → `agent wait` 断言 `reason=QuotaExceeded`;
  3. **DEEP 存活链**(与 M3a 衔接):llm-demo suspend deep → 杀 QEMU → 重启(run-qemu RESTART_MARK 双阶段)→ info 仍 SUSPENDED deep=1 → resume → 账本余额精确接续 → 再调成功(预算跨重启存活判据);
  4. 无网关诚实失败:gateway 未起/被杀后 llm_call ECONNREFUSED,agent exit 1 非 3;
- **验收链**:`make test` 八场景全 PASS;`make test-cargo`(退出码闸门)全绿零 warning;fresh-clone 复跑;
- **make run 人工演示**:README 一段(spawn llm-demo → 真实回复;key 不入 git 的操作说明)。

## 6. 与里程碑衔接

- M3b 完成即 **M3 全部兑现**(父文档 §12 三大件齐);父文档 §8 tokens 行由"占位"转"已实现",无需文字修订;
- README 增 llm-demo 行与 make run 演示说明;agsh help 不增 LLM 命令(llm-demo 是 agent,经 spawn 使用,无新 agsh 命令);
- spec 附录"明确不做"与父文档 §14 对齐:tool 循环/流式/多模型/对话历史管理均不进 v0。
