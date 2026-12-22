# RongOS 受限运行时正式接入 A1–A6 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在真实 Linux 上让两个独立服务通过专用 UDS 各创建一个受限任务，按归属读取，撤销后失效，重启后原授权至多只读原任务。

**Architecture:** 独立协议和监听器驻留在 agentd 内部；系统管理身份、资源与任务实例，不解释业务策略。先交付可独立验证的 A1，再按 A2–A6 逐步接通认证、读路径、受限创建、恢复和真实隔离验收。每阶段的通过证据只对该阶段有效。

**Tech Stack:** Rust 2021、Cargo workspace、serde、serde_json、toml、libc、Linux UDS `SOCK_SEQPACKET`、cgroup v2、受控本地文件、Python 3、Bash。

**Spec:** [方案 A 接入设计](../specs/2026-12-22-rongos-scoped-runtime-integration-design.md) · [受限控制协议](../specs/2026-12-22-rongos-scoped-control.md) · [计量边界](../specs/2026-12-22-rongos-usage-view.md) · [A1 可独立执行分册](2026-12-22-rongos-scoped-runtime-a1.md)

## Global Constraints

- 原管理协议、CLI、检查点 ABI 和无应用启动路径保持兼容。
- 本阶段允许的能力上限是 `spawn`、`list`、`info`、`logs`。`Wait` 会消费退出记录，不属于只读查询。
- 请求和响应各限 64 KiB（含前缀），用有界缓冲区接收，验证消息未截断、声明长度等于实际正文长度、只有一个 JSON 值。
- 受限任务不进入旧 `runtime_snapshot`、普通 `List`、`procexport` 或基于 aid 的日志查询。
- 不接受任意二进制、外部父任务、任意环境和挂载。禁止把旧 `do_spawn`、`publish()`、`gw_notify` 或可选 `AuditLogger::record` 当成严格授权和提交证明。
- 不移除 `rongos-app/src/lifecycle.rs:884-900` 的 Factory 固定拒绝。不部署新系统单元，不使用外部模型、真实生产账户及宿主系统配置。真实服务端点仅 Linux；任何需要特权或改变宿主状态的试验均需单独获准并在一次性隔离环境执行。
- 各阶段以评审快照为界。提交命令仅在明确获准后执行，不自动合并或推送。新增日志不记录原始请求、凭据、私有参数或任务输出正文。

---

## 依赖、范围与文件地图

源基线 `83e7da5`。`01.1 → A1/A2/A3`，`01.2 的非特权根任务子集 → A4`，`01.3 的同机重启、撤权和归属子集 → A2/A5`，`A6` 将这些路径串联。未配置时从 A1 到 A6 都维持默认关闭。A2 开始真实身份与授权状态写入，A4 开始真实执行，仅在相应阶段门禁满足后进入；A5 前不得把创建路径部署到持久环境。A6 通过也不自动放开 01.4–01.6 或认定 8.22 已解决。

| 阶段与执行单元 | 文件（未存在的为新增） | 出口证据 |
| --- | --- | --- |
| A1.1–A1.2 协议、配置与启动 | `agentd/src/scoped/{mod,wire,config}.rs`、`agentd/src/{lib,main}.rs`、`agentd/tests/scoped_startup.rs` | 四种操作双向编解码，关闭与降级，真实旧 List |
| A2.1 授权和审计，A2.2 传输与撤销 | `agentd/src/scoped/{identity,store,transport}.rs`、`agentd/src/{auth,server}.rs`、`agentd/tests/scoped_identity.rs` | 真实对端与授权代次绑定，撤销有序，拒绝无副作用 |
| A3.1 服务端投影，A3.2 旧端点隔离 | `agentd/src/scoped/{owned,query}.rs`、`agentd/src/{table,server,procexport}.rs`、`agentd/tests/scoped_query.rs` | A/B 分离，旧路径看不到受限实例 |
| A4.1 模板与隔离，A4.2 屏障，A4.3 提交与重投 | `agentd/src/scoped/{template,launch,journal}.rs`、`agentd/src/{manifest,spawn,sandbox,cgroup,server}.rs`、`agentd/tests/scoped_launch.rs`、`agentd/tests/fixtures/scoped_probe.rs` | 实际受控进程和日志，一次请求至多执行一次 |
| A5.1 恢复分流，A5.2 故障对账 | `agentd/src/scoped/recovery.rs`、`agentd/src/{runtime,table,server,cgroup}.rs`、`agentd/tests/scoped_recovery.rs` | 旧授权只读，进程、代次、占用和截止时间一致 |
| A6.1 双服务验证，A6.2 故障与回归归档 | `agentd/tests/scoped_control.rs`、`agentd/tests/common/scoped.rs`、`tests/scenarios/scoped_runtime.sh` | 真实 Linux 日志、隔离检查、故障矩阵与回归记录 |

各阶段的新模块在 `agentd/src/scoped/mod.rs` 注册。协议对外类型来自 A1；A2–A5 内部类型仅服务端可见。原 `agentd::serve` 与 `serve_with_suspend_timeout` 仍走旧参数。二进制显式传入预检结果的新入口只在受限路径使用；不得由库自动读取环境改变既有测试。`wire::TaskRef` 公开 `aid: abi::Aid` 与 `instance_id: String`，`wire::Limits` 公开四个同名字段并派生 `Clone`。每个全栈测试二进制只运行一个主场景，使用独立子进程、唯一短目录、限时等待和退出清理。

## 统一测试和评审流程

- [ ] 在新任务前比对 `git status -sb`、`git rev-parse HEAD`，记录已审快照、测试命令和构建平台。先针对该小节写失败断言，再加入实现；实际未命中的过滤器不能算通过。阶段内每个小节单独红绿并评审。
- [ ] 原有测试基准：`cargo test --locked --offline -p agentd -p abi --lib`、`make test-system-layer-without-apps`。每阶段结束附 `git diff --check` 和单文件格式检查。跨模块变更重跑 `cargo test --workspace --locked --offline --no-fail-fast`。旧 `agentd/src/lib.rs` 的 `serve` 换行差异不混入本次补丁。
- [ ] 终审须分别给出规格与质量判定。出现错误时封闭新端点，记录原因，保留状态和有效日志。只有纯代码改动可直接回退；存在在途事务时遵守 A5 的降级门禁。

### Task 1: A1 协议与默认关闭

**Files:** `agentd/src/scoped/mod.rs`、`agentd/src/scoped/wire.rs`、`agentd/src/scoped/config.rs`、`agentd/src/lib.rs:3-15`、`agentd/src/main.rs:1-17`、`agentd/tests/scoped_startup.rs`。

**Interfaces:** `wire::{decode_request,encode_request,decode_response,encode_response}`、`config::preflight`，完整类型、字段、失败测试和提交范围见 [A1 分册](2026-12-22-rongos-scoped-runtime-a1.md)，该分册是本项的执行正文。

- [ ] A1.1 先验新旧帧隔离和 65536/65537 字节边界，再完成四种请求、对应成功响应和错误响应。协议只表达数据，不能传递 `uid`、`owner` 或 `actions`。
- [ ] A1.2 用子进程先复现旧程序忽略错误配置，再接入受控配置检查。配置有效也只输出 `scoped: listener unavailable`，不得绑定受限 socket。Linux root 路径测试在一次性容器执行，macOS 只核对关闭和不支持。
- [ ] 用 `cargo test --locked --offline -p agentd --test scoped_startup` 核实启动时旧端点始终可执行 `abi::Request::List`；记录四种配置状态。A1 的数据结构不是 A2 的认证依据。

### Task 2: A2 实例授权与撤销

**Files:** Create `agentd/src/scoped/identity.rs`、`store.rs`、`transport.rs`（同目录），`agentd/tests/scoped_identity.rs`。Modify `agentd/src/scoped/mod.rs`、`agentd/src/lib.rs:18-35`、`agentd/src/main.rs:1-17`、`agentd/src/auth.rs:12-58`、`agentd/src/server.rs:32-155`。Test `agentd/tests/scoped_identity.rs` 及三个模块单测。

**Interfaces:** `Grant` 含 `principal:String`、`uid:u32`、`epoch:u64`、`expires_ms:u64`、`scope:String`、`service_instance:ProcessIdentity`、`actions:Vec<String>`、`template_ids:Vec<String>`、`limits:wire::Limits`。`ProcessIdentity` 使用 `boot_id:String`、`pid:u32`、`start_ticks:u64`、`unit_instance:String`、`cgroup:String`；只由系统管理者提供。`authorize(grant:&Grant, peer:&ProcessIdentity, uid:u32, now_ms:u64, revoked_through:u64) -> bool` 只比较经验证的快照。`recv_packet(fd:BorrowedFd<'_>, deadline:Instant) -> io::Result<(Vec<u8>,crate::auth::PeerCred)>` 仅 Linux。`commit_record(dir:&std::fs::File, key:&str, bytes:&[u8]) -> io::Result<()>` 原子更新系统私有记录。

- [ ] **A2.1 红测：** `identity` 单测复制同一记录，逐次变更 UID、PID、启动时间、boot ID、单元、cgroup、有效期和撤销高水位；仅完整匹配通过。`store` 单测注入文件同步、改名和父目录同步失败，任何错误不得上报成功。先跑 `cargo test --locked --offline -p agentd --lib scoped::identity`，预期缺判定函数。

```rust
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessIdentity { boot_id:String, pid:u32, start_ticks:u64, unit_instance:String, cgroup:String }
fn same_process(expected:&ProcessIdentity, actual:&ProcessIdentity)->bool {
    actual.pid != 0 && actual.start_ticks != 0 && !actual.boot_id.is_empty()
        && !actual.unit_instance.is_empty() && !actual.cgroup.is_empty() && expected==actual
}
#[test]
fn pid_alone_is_not_an_instance() {
    let a=ProcessIdentity {boot_id:"b".into(),pid:23,start_ticks:9,unit_instance:"u".into(),cgroup:"/a".into()};
    assert!(same_process(&a,&a));
    assert!(!same_process(&a,&ProcessIdentity{start_ticks:10,..a.clone()}));
}
```

- [ ] **A2.1 实现：** 由唯一系统写者持有跨进程互斥，持久化全局非零 epoch 高水位、每主体撤销水位和授权摘要，先落盘再发布。加载时拒绝共用 UID、未批准模板、未知动作、旧版本回滚、同代异文及时间不可确认。拒绝缺少授权，不得由空配置补权。`commit_record` 只收系统生成的单段 key，使用固定目录 fd 下独占临时文件、完整写、文件同步、原子替换、目录同步；最后一步失败将该存储标为需对账。授权状态和审计不能依赖 `telemetry::AuditLogger::record`。审计内容限请求号、主体、代次、实例、动作、时间、结论与内部原因，审计满或写入失败时封闭受限入口。

```rust
fn authorize(grant:&Grant,peer:&ProcessIdentity,uid:u32,now_ms:u64,revoked_through:u64)->bool {
    uid!=0 && uid==grant.uid && grant.epoch>revoked_through
        && now_ms<grant.expires_ms && same_process(&grant.service_instance,peer)
}
```

- [ ] **A2.2 红测：** 新建测试 `scoped_identity`，在隔离 Linux 内由系统夹具启动两个非特权服务、同 UID 不同进程及未注册进程。分别测已连接未发送时撤权、旧代重连、超时、未授权动作及认证后的空 List。期望只向有 `list` 的当前主体返回空集合，其余操作在后续实现前显式拒绝。`cargo test --locked --offline -p agentd --test scoped_identity -- --nocapture`，预期 A1 尚无监听器。
- [ ] **A2.2 实现：** 已检查目录中每主体一个具名 `SOCK_SEQPACKET` 监听器，系统控制父目录、socket 身份、访问权限及旧文件清理证明。使用 `SO_PEERCRED`、`SO_PASSCRED`、`recvmsg`，核对发送实例、有效进程引用、启动记录和受控 cgroup；接收截断、控制数据截断、非预期 fd 或凭据缺失均拒绝并关闭收到的 fd。只用非阻塞 I/O 和同一单调截止时间；每请求一条连接，先占全局及主体额度，超载显式拒绝。A1 有效配置入口只有在授权历史、审计和恢复检查成功后才能替换 `listener unavailable`。旧管理循环独立，不得将新报文送入 `handle`。
- [ ] **A2.2 撤销：** 由管理员在同一提交边界阻止新请求、持久化撤销、使旧连接失效。处理请求与写回前重新核验原授权代次、连接主体、双时钟及撤销状态；命中撤销不交付结果。不把慢客户端写操作放在普通任务表锁内。运行 A2.1、A2.2 及 `scoped_startup`，更新有效配置预期为仅配置没有活动授权时不发布服务。检查旧管理 RPC 仍健康。

```bash
cargo test --locked --offline -p agentd --lib scoped::
cargo test --locked --offline -p agentd --test scoped_identity --test scoped_startup
# 授权提交后执行
git add -- agentd/src/scoped agentd/src/lib.rs agentd/src/main.rs agentd/src/auth.rs agentd/src/server.rs agentd/tests/scoped_identity.rs agentd/tests/scoped_startup.rs
git diff --cached --check && git commit -m "feat(agentd): authenticate scoped service instances on dedicated sockets"
```

### Task 3: A3 任务归属、受限读取与兼容隔离

**Files:** Create `agentd/src/scoped/owned.rs`、`agentd/src/scoped/query.rs`、`agentd/tests/scoped_query.rs`。Modify `agentd/src/scoped/mod.rs`、`agentd/src/table.rs:16-125,177-208`、`agentd/src/server.rs:157-519,537-662,937-983`、`agentd/src/procexport.rs`。Test `agentd/tests/scoped_query.rs`、`agentd/src/scoped/query.rs`。

**Interfaces:** `Owner { principal:String, uid:u32, epoch:u64, instance_id:String }`，`OwnedTask` 绑定 `Owner`、`wire::TaskRef`、`wire::TaskState`、模板、额度及独占日志句柄。受限记录放入独立 `OwnedTable`，与旧表共用串行化的 aid 保留机制但不把受限条目塞进旧表。`may_read(peer:u32, grant:&Grant, owner:&Owner, requested:&str, action:&str, now:u64) -> bool`；仅用于已确认当前有效的服务、同 aid 的目标。

- [ ] **A3.1 先写失败测试。** 两条授权、同 UID 旧代、未知实例、跨主体、只有 `list`、权限已过期各一组。比较拒绝结果的完整序列化内容（固定相同 request_id），确保不存在可见字段差异。进程内的测试表不能替代 A6 的真实进程。`OwnedTable::lookup(&self, aid:abi::Aid, instance:&str) -> Option<&OwnedTask>` 从 `BTreeMap<abi::Aid,OwnedTask>` 查目标，再用下面的生产函数核实成对引用。先加测试再定义函数。

```rust
#[test]
fn target_reference_needs_both_parts() {
    let task=wire::TaskRef {aid:7,instance_id:"i7".into()};
    assert!(same_task(&task,7,"i7"));
    assert!(!same_task(&task,7,"old"));
    assert!(!same_task(&task,8,"i7"));
}
fn same_task(task:&wire::TaskRef, aid:abi::Aid, instance:&str)->bool {
    task.aid==aid && task.instance_id==instance
}
```

`cargo test --locked --offline -p agentd --lib scoped::query` 先确认缺少查询实现。

- [ ] **A3.1 实现。** 每行先匹配受信主体和范围，调用已存在的 `permits`，再投影字段。List 先验 `list` 后过滤、排序、计数；`info`/`logs` 用同一实例和同一授权快照复核，`logs` 从实例私有文件读有界尾部并按最终编码长度截断，标记 `truncated`；日志 I/O 失败报 `EIO`，不能返回空成功。

```rust
fn may_read(peer:u32, grant:&Grant, owner:&Owner, requested:&str, action:&str, now:u64)->bool {
    if grant.principal!=owner.principal || requested!=owner.instance_id || !matches!(action,"info"|"logs") {return false;}
    let owns=crate::control_scope::permits(Some(peer),(grant.uid,grant.epoch,grant.expires_ms),Some((owner.uid,owner.epoch)),now);
    let actions:Vec<_>=grant.actions.iter().map(String::as_str).collect();
    crate::control_action::target_allowed(action,&actions,owns)
}
```

- [ ] **A3.2 旧端点隔离。** 保留普通 `Agent` 与 `runtime_snapshot()` 的旧结构。旧端点不可按受限 aid 打开遗留日志、等待、读写、派生或发出生命周期通知；拒绝以受限模板走旧启动路径。受限任务的 cgroup、日志和进程退出归属不得按文件名与普通任务混用。逐项测试不暴露数据、新旧任务 ID 不碰撞及普通用例不变。A3 仅证明查询机制；真实正例在 A4/A6。

```bash
cargo test --locked --offline -p agentd --test scoped_query --test it --test m2_family --test m10_sandbox_logs
git add -- agentd/src/scoped agentd/src/table.rs agentd/src/server.rs agentd/src/procexport.rs agentd/tests/scoped_query.rs
git diff --cached --check && git commit -m "feat(agentd): project only tasks owned by the scoped caller"
```

### Task 4: A4 受限模板、执行屏障和创建事务

**Files:** Create `agentd/src/scoped/template.rs`、`agentd/src/scoped/launch.rs`、`agentd/src/scoped/journal.rs`、`agentd/tests/fixtures/scoped_probe.rs`、`agentd/tests/scoped_launch.rs`。Modify `agentd/src/scoped/mod.rs`、`agentd/src/manifest.rs:32-125`、`agentd/src/spawn.rs:41-230`、`agentd/src/sandbox.rs:337-443`、`agentd/src/cgroup.rs:43-87`、`agentd/src/server.rs:537-662,803-937`。

**Interfaces:** `bounded(request:&wire::Limits, cap:&wire::Limits) -> bool`；`CreateKey=(String,u64,String)` 对应主体、代次、请求号。`Phase` 为 `enum Phase { Prepared, Bound, Launching, Started, Failed, Exited }`；`CreateRecord` 保存 key、规范化输入摘要、模板与入口摘要、实例引用、归属、资源、原期限、进程实例、阶段和可重放结果。`reserve_or_replay` 在一个写者下返回新保留、原结果、未决或冲突，不在不确定时启动第二个进程。

- [ ] **A4.1 红测**：以下单测验证显式请求不能用旧的零值语义扩大权限；Linux 另测入口摘要、工作区、挂载任一不符时启动标记文件不存在。先执行 `cargo test --locked --offline -p agentd --lib scoped::template`。

```rust
#[test]
fn zero_is_not_a_scoped_cap() {
    let cap=wire::Limits {cpu_ms:50,mem_bytes:67108864,pids_max:1,wall_ms:1000};
    assert!(bounded(&cap,&cap));
    let mut q=cap.clone(); q.wall_ms=0; assert!(!bounded(&q,&cap));
    q.wall_ms=1001; assert!(!bounded(&q,&cap));
}
fn bounded(q:&wire::Limits,c:&wire::Limits)->bool {
    (1..=c.cpu_ms).contains(&q.cpu_ms) && (1..=c.mem_bytes).contains(&q.mem_bytes)
        && (1..=c.pids_max).contains(&q.pids_max) && (1..=c.wall_ms).contains(&q.wall_ms)
}
```

- [ ] **A4.1 资源解析**：只允许固定非特权探针，按模板、授权上限与请求收窄值求交，`run_ms` 不超过最终墙钟上限，单进程、无派生、无模型、无工具。固定目录对象与入口 fd 后校验并使用同一对象；摘要不符、不可证明只读、权限扩大、子树控制器、组身份或隔离缺失都在放行前拒绝。禁止沿用普通创建的环境继承和 gateway 尽力通知。测试探针只输出系统分配的任务标记和隔离事实，不读取真实业务数据。
- [ ] **A4.2 屏障红测**：用受控测试进程在父端关闭、入组失败、归属写失败与过期四处分别阻断。断言执行计数为 0，cgroup 回收有证据，失败未产生新授权。`cargo test --locked --offline -p agentd --test scoped_launch -- --nocapture`。
- [ ] **A4.2 实现**：父端持有对象和写入许可；子进程在 fork 后仅用预构造数据及异步信号安全调用，确认严格入组、剥离补充组、受限挂载视图和环境、网络隔离、seccomp、非 root、禁止提权后等待单次放行。区分准备、放行、入口执行错误与探针就绪四个事件。先持久化 `Bound` 再在有效授权下提交 `Launching`，最后允许执行。任何管道 EOF、意外子进程死亡或超时均不得直接认定已启动。`Started` 需要执行后一次性就绪确认并持久化结果。回收事件只能交给一个所有者；早退与父端登记在同一同步边界对账。
- [ ] **A4.3 先测幂等。** 固定相同主体、代次及 request_id 并发两次，相同输入仅出现一个执行标记；同号异文 `EINVAL`；结果未明 `EAGAIN`；确认失败返回原失败；丢弃第一次应答后重试取得同一任务引用。不同主体不能命中其他主体的结果。

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Replay { Conflict, Pending, Saved }
fn replay(same_input:bool, phase:Phase)->Replay {
    if !same_input {return Replay::Conflict;}
    match phase {
        Phase::Prepared|Phase::Bound|Phase::Launching=>Replay::Pending,
        Phase::Started|Phase::Failed|Phase::Exited=>Replay::Saved,
    }
}
#[test]
fn never_relaunch_uncertain_work() {
    assert_eq!(replay(true,Phase::Launching),Replay::Pending);
    assert_eq!(replay(false,Phase::Started),Replay::Conflict);
    assert_eq!(replay(true,Phase::Started),Replay::Saved);
}
```

- [ ] **A4.3 实现与回归**：鉴权先于重放。`reserve_or_replay` 对规范化的强类型输入及模板绑定取摘要，锁内查 key，已存在交 `replay`，不存在先分配不复用实例、保留 aid 和额度，写 `Prepared` 意图和审计后方可 fork。状态迁移只允许规范路径；`Failed` 须有确定失败证据，`Exited` 不等于可以重开同号请求。不能安全清理的记录达到容量上限则拒绝创建。A5 前 `spawn` 只允许一次性验收环境，通用服务入口不得解除恢复门禁。

```bash
cargo test --locked --offline -p agentd --lib scoped::
cargo test --locked --offline -p agentd --test scoped_launch --test m7_security --test m6_ha_quota
git add -- agentd/src/scoped agentd/src/manifest.rs agentd/src/spawn.rs agentd/src/sandbox.rs agentd/src/cgroup.rs agentd/src/server.rs agentd/tests/scoped_launch.rs agentd/tests/fixtures/scoped_probe.rs
git diff --cached --check && git commit -m "feat(agentd): persist ownership before releasing scoped workers"
```

### Task 5: A5 同机重启、只读恢复和未决对账

**Files:** Create `agentd/src/scoped/recovery.rs`、`agentd/tests/scoped_recovery.rs`。Modify `agentd/src/scoped/mod.rs`、`agentd/src/runtime.rs:36-89`、`agentd/src/table.rs:55-60,144-265`、`agentd/src/server.rs:74-127,803-949`、`agentd/src/cgroup.rs:98-130`。

**Interfaces:** `restored_action(action:&str, granted:&[String]) -> bool` 是恢复授权上限；`remaining_ms(deadline:u64,now:u64) -> Option<u64>` 只用于已核实同一时基。重启恢复消费 A4 的持久记录和 A2 的不可回退授权水位，产生只读恢复视图、隔离或已核实的终态，不产生自动重发指令。

- [ ] **A5.1 红测：** 同一存活任务重启时墙钟不重置，过期、撤权、旧实例或不同启动 ID 拒绝；同一旧代未创建过任务也不能在重启后重新取得创建权。执行 `cargo test --locked --offline -p agentd --lib scoped::recovery`。

```rust
#[test]
fn recovery_restricts_even_explicit_grants() {
    let g=["list","spawn","wait"].map(String::from);
    assert!(restored_action("list",&g));
    for a in ["spawn","wait","info"] {assert!(!restored_action(a,&g));}
    assert_eq!(remaining_ms(100,99),Some(1));
    assert_eq!(remaining_ms(100,100),None);
}
fn restored_action(action:&str,granted:&[String])->bool {
    matches!(action,"list"|"info"|"logs") && granted.iter().any(|s|s==action)
}
fn remaining_ms(deadline:u64,now:u64)->Option<u64> {
    deadline.checked_sub(now).filter(|d|*d>0)
}
```

- [ ] **A5.1 接入**：新端点接收前，先恢复旧 DEEP、旧运行态、受限保留及授权最高代次。合并 aid 高水位，检查上溢、同号冲突和 cgroup 保留集，再清理已证实无主的空资源。通用 `adopt_live` 不接管受限实例；未配置端点也不允许旧任务被普通路径认领。用系统私有的固定位置记录已启用状态根的身份，配置缺失仍可排除这些受限资源，未曾配置不产生记录。启动时持久冻结旧代的创建权，在服务实例、任务实例、实际 cgroup、模板摘要、原时基和截止时间均可信时才交付受限只读投影。不可验证则隔离，不向未知 PID 发信号。
- [ ] **A5.2 故障重放**：使用测试构建的事务边界夹具分别在 `Prepared`、`Bound`、`Launching`、就绪后结果落盘前、`Started`、退出回收时中断独立测试 daemon。打断只发生在专用测试进程；不得在生产路径添加环境变量故障后门。未放行且可证明未启动才释放；`Launching` 未知保留占用和审计，绝不重派；终态仅依据可信退出记录，不伪造正常退出。测试重试、损坏记录、旧进程退出但数字 PID 相同、重启后撤销和新代无法接管。
- [ ] **A5.2 降级**：先封闭新请求并持久化撤销，确认活跃及未决归零，保留撤销证据和高水位。只删除身份核实属于自身的 socket；未满足条件拒绝降级。普通任务与旧 DEEP 恢复仍按原契约。

```bash
cargo test --locked --offline -p agentd --test scoped_recovery --test m2_ckpt --test m3_suspend --test m6_ha_quota
git add -- agentd/src/scoped agentd/src/runtime.rs agentd/src/table.rs agentd/src/server.rs agentd/src/cgroup.rs agentd/tests/scoped_recovery.rs
git diff --cached --check && git commit -m "feat(agentd): reconcile scoped ownership and recover old grants read-only"
```

### Task 6: A6 双服务真实进程验收和证据

**Files:** Create `agentd/tests/scoped_control.rs`、`agentd/tests/common/scoped.rs`、`tests/scenarios/scoped_runtime.sh`。Test `agentd/tests/scoped_control.rs`，复用 A2–A5 专项程序和 `tests/scenarios/system_layer_without_apps.sh`。

**Interfaces:** 独立验收二进制从系统测试夹具获得端点与批准模板；每项产生包含 `case`、`revision`、`principal`、`instance_id`、`expected`、`observed`、`audit_id` 的脱敏 JSONL，关联该次运行的原始日志。禁止把合成记录算作验收。

- [ ] **A6.1 红测**：隔离 Linux 上启动两名不同 UID 的真实服务 A/B；仅通过专用 UDS 各建一任务。分别核验仅有自身任务、日志标记、状态和额度；跨主体、错实例、未知目标均收相同拒绝，`wait` 不回收结果。验证身份源缺失、非授权进程及旧连接撤销。在 A/B 服务和探针内核实视图隔离，另从受控观察器核实 UID、补充组、命名空间、seccomp、实际 cgroup 与回收结果。缺任一项退出非零，不能以 mock 覆盖。
- [ ] **A6.2 归档**：脚本设置 `set -euo pipefail`、`umask 077`，要求一次性测试根和明确的平台授权，只清理本次创建且身份匹配的进程和临时目录。每场景写入对应命令、退出码、内核与架构、代码和模板摘要、审计号、两端回执。真实断线、重启、不同代、超时、持久化失败、重复请求和普通系统回归分开记录。原始日志与评审结果分开保存。对空目录、缺失条目和非零退出先做负对照。

```bash
: "${EVIDENCE_ROOT:?required isolated evidence directory}"
: "${REVISION:?required tested revision}"
set -o pipefail
cargo test --locked --offline -p agentd --test scoped_control -- --nocapture 2>&1 | tee "$EVIDENCE_ROOT/control.log"
python3 -I - "$EVIDENCE_ROOT/results.jsonl" "$REVISION" <<'PY'
import json,sys
from pathlib import Path
rows=[json.loads(s) for s in Path(sys.argv[1]).read_text().splitlines()]
required={'own_a','own_b','foreign_a','foreign_b','revoke','restart','pid_reuse','ambiguous','retry','audit_failure','isolation','cleanup'}
if not required.issubset({r['case'] for r in rows}): raise SystemExit('missing evidence')
for row in rows:
    if row['revision']!=sys.argv[2] or row['expected']!=row['observed']:raise SystemExit('mismatch')
    if any(not row[k] for k in ('principal','instance_id','audit_id')): raise SystemExit('missing correlation')
PY
```

- [ ] **A6.2 复验**：`scoped_runtime.sh` 调用上述流程，先核验环境和真实能力，再跑各专项，不把过滤后零测试、权限不足、平台跳过当作 Linux 成功。脚本校验只检查材料，独立评审须将每个断言对照原日志；审计失败按请求关联号记录拒绝，不伪造审计落盘成功。对未产生任务的拒绝场景 `instance_id` 填被测引用或显式 `not-created` 并核查无执行证据。

```bash
bash tests/scenarios/scoped_runtime.sh
cargo test --workspace --locked --offline --no-fail-fast
make test-system-layer-without-apps test-app-bundle-lifecycle
git add -- agentd/tests/scoped_control.rs agentd/tests/common/scoped.rs tests/scenarios/scoped_runtime.sh
git diff --cached --check && git commit -m "test(agentd): gate scoped runtime on two-service isolation and recovery"
```

## 结束条件

A1 的解析和默认关闭、A2 的身份和撤销、A3 的逐目标裁剪、A4 的启动屏障、A5 的重启对账、A6 的真实进程证据必须分别签收。A1–A6 不覆盖生产 Factory 启用、计量或跨端产品验收。未通过的阶段明确记录缺失环境、失败命令与最近已验证的版本，保留管理面的独立运行能力。
