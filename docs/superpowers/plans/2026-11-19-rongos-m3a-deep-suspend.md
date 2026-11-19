# rongos M3a:DEEP suspend/resume 跨重启存活 — 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** agent 可被 `agent suspend <aid> deep` 协作式深挂起(进程终止、状态落盘),跨 QEMU 重启后表内条目存活并可 resume,上下文连续。

**Architecture:** SIGUSR1 协作暂停(librongos handler 仅设原子标志,agent 主循环轮询)+ 5s 降级 SIGSTOP;最小表持久化 = checkpoint 目录内同写 entry.toml,agentd 启动扫描重建 SUSPENDED(DEEP);持久介质 = QEMU virtio-blk 盘挂 `/var/lib/rongos`(内核加 virtio+minix,init 首挂格式化)。resume 走 M2 fork_exec 复用,env 注入 `RONGOS_CHECKPOINT`。

**Tech Stack:** Rust(musl 静态)、serde_json 帧协议、cgroup v2、busybox mkfs.minix、内核 6.12.8 tinyconfig 增量。

**Spec:** `docs/superpowers/specs/2026-11-19-rongos-m3a-deep-suspend-design.md`(用户已逐节批准)

## Global Constraints

- Rust 工具链:x86_64-unknown-linux-musl 静态;所有 docker 命令 `--platform linux/amd64`
- cargo 验证管道一律 `cargo test 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"`(旧 `grep -v "0 failed"` 会吞全绿行)
- `agentd/tests/` 每个 *.rs 只放一个全栈测试(reaper waitpid(-1) 进程全局;common/mod.rs 头注释钉死)
- checkpoint 目录纪律:0o700 目录 / 0o600 文件、tmp+rename 原子、wait 后不删除
- **run-qemu.sh 是 POSIX sh**(经 `sh tests/run-qemu.sh` 调):不用 bash 数组/[[ ]];盘参数用未加引号的 `$DRIVE_ARG`(空值展开为零词)
- QEMU 串口 grep 一律 `grep -qF`;测试 sleep 不压边界
- 31 cargo 测试基线 + 6 QEMU 场景不得回归;终态预期 ~38 cargo 测试 + 7 场景,cargo 全程零 warning
- 不加新外部 crate(libc/toml/serde/serde_json workspace 已有);librongos 新增 libc 仅用 signal

## 关键设计事实(所有任务共用,实现前先读)

1. **SIGUSR1 handler 只设原子标志**:`static SUSPEND_FLAG: AtomicBool`;handler 内 `store(true, Relaxed)`。handler 经 `libc::signal(libc::SIGUSR1, handler as libc::sighandler_t)` 安装,librongos 首次 `call()` 时惰性安装(`Once` 防重)——链接本库且启动即调库的 agent 等价于"启动预装"。
2. **suspend deep 全链时序**(Task 4 核心):`Suspend{deep}` 请求 → 锁内 `transition(Running, DeepFreeze)` → 发 SIGUSR1 → **连接线程内同步轮询**(10ms 间隔,`suspend_timeout` 到期)等 `Checkpoint{suspend:true}` 到来 → checkpoint 臂落盘 checkpoint+entry.toml → 锁内 `pid.take()` → **SIGKILL + 显式 waitpid**(防 reaper 抢尸进 pending_exits)→ publish → 请求方拿到 Ok。超时未到 → 再查一次是否刚完成,否则 SIGSTOP 降级为 `Suspended{deep:false}`。
3. **entry.toml 是表的持久化影子,checkpoint 是 agent 状态的持久化载体**:两者都在 `/var/lib/rongos/agents/<aid>/` 下;resume 失败回退时都不删;wait/kill 对 SUSPENDED(DEEP) 不删(与 M2 "wait 后保留"一致)。
4. **SUSPENDED(DEEP) 的收尸不变式**:表条目 `state=Suspended{deep:true}, pid=None, exit=None`;reaper 见到该态的 pid 对账时**只清 pid 不转 Zombie 不 reparent**(DEEP agent 未死,是挂起)。
5. **显示口径(spec §3.5 字面)**:agsh info 与 /proc/fs/agents 对深档输出 `state=SUSPENDED deep=1`,轻量档 `state=SUSPENDED`;其余状态沿用 `{:?}` 拼写(Running/Zombie/New/Dead 不变,故 lifecycle/family 场景 grep 零影响)。suspend_resume.sh 的一处 grep 随 T6 同步更新。
6. **DEEP resume 的失败回退**:bundle/cgroup/fork_exec 任一失败 → 回 EINVAL,表条目原样保留 `Suspended{deep:true}`(pid 仍 None),checkpoint/entry 不删。
7. **容器内测试走 CHECKPOINT_ROOT 真实路径**(`/var/lib/rongos/agents`,m2_ckpt.rs 同款,容器内可写),测试尾部逐 aid 清理。

---

### Task 1: 内核持久盘 + init 挂载 + harness 盘透传

**Files:**
- Modify: `kernel/rongos.cfg`
- Modify: `image/init.sh`
- Modify: `tests/run-qemu.sh`
- Modify: `Makefile`

**Interfaces:**
- Consumes: 现有 init.sh 挂载序列、Makefile image 打包、run-qemu.sh 单阶段判据
- Produces: `/var/lib/rongos` 是 minix 持久挂载点(agentd 持久化介质);`build/persist-disk.img` 生成目标;run-qemu.sh 的 `$DRIVE_ARG` 透传(其余场景零盘自动降级 tmpfs,行为不变)

**控制器已完成的探针实证**(2026-11-19,写进报告即可):`CONFIG_BLOCK/BLK_DEV/PCI/VIRTIO_MENU/VIRTIO_BLK/VIRTIO_PCI/MISC_FILESYSTEMS/MINIX_FS=y` 重建 bzImage 后,16MB raw 盘 `-drive if=virtio` 两阶段 QEMU 实测:阶段一 init 内 `mkfs.minix`+写标记+`reboot -f` 自退,阶段二全新 QEMU 进程读回标记成功(`TEST-RESULT persist-found value=m3a-probe-payload`)。**核心教训:VIRTIO_MENU 与 MISC_FILESYSTEMS 是两道 tinyconfig 菜单闸,缺一整链静默丢弃(连 "not set" 行都不出现)。**

- [ ] **Step 1: kernel/rongos.cfg 增持久盘配置**

文件末尾 `CONFIG_SHMEM=y` 之后追加:

```
# M3a:持久盘(virtio-blk + minix fs)——/var/lib/rongos 跨 QEMU 重启存活。
# 两道 tinyconfig 菜单闸:VIRTIO_MENU 与 MISC_FILESYSTEMS 缺任一,其下符号整链
# 静默丢弃(与 CGROUP_SCHED 同型坑,探针实测定位),闸符号必须显式列出。
CONFIG_BLOCK=y
CONFIG_BLK_DEV=y
CONFIG_PCI=y
CONFIG_VIRTIO_MENU=y
CONFIG_VIRTIO_BLK=y
CONFIG_VIRTIO_PCI=y
CONFIG_MISC_FILESYSTEMS=y
CONFIG_MINIX_FS=y
```

- [ ] **Step 2: 跑内核构建确认配置生效**

```bash
make build/bzImage
grep -E "CONFIG_VIRTIO_BLK=|CONFIG_MINIX_FS=" kernel/linux-6.12.8/.config
```

Expected: 两行均 `=y`。(若 bzImage 无变化,`rm kernel/linux-6.12.8/.config` 强制重生成后再跑。)

- [ ] **Step 3: image/init.sh 增挂载块**

在 `mkdir -p /sys/fs/cgroup /run/rongos /var/lib/rongos/agents` 行之后、`mount -t cgroup2 none /sys/fs/cgroup` 行之前插入:

```sh
# M3a:持久盘——virtio-blk 上 minix fs 挂 /var/lib/rongos,checkpoint/entry 跨重启存活。
# 无盘(本地/降级调用)时跳过,保持 tmpfs 语义;首次挂载失败即裸盘,格式化后重挂。
if [ -b /dev/vda ]; then
  if ! mount -t minix /dev/vda /var/lib/rongos 2>/dev/null; then
    mkfs.minix /dev/vda >/dev/null 2>&1 && mount -t minix /dev/vda /var/lib/rongos
  fi
  mkdir -p /var/lib/rongos/agents
fi
```

- [ ] **Step 4: Makefile image 目标生成持久盘**

`image:` 目标里 `mkdir -p build/fs/opt/rongos/test` 行之后追加(行首 TAB):

```make
# M3a:16MB 持久盘镜像(agentd checkpoint/entry 跨重启介质);make test 各场景共用,
# 内容随场景累积(场景隔离靠 run-qemu.sh 判据自包含,不依赖盘初始态)
	truncate -s 16m build/persist-disk.img
```

macOS 无 truncate 时的等价替代(先探一下,二选一落地):

```make
	dd if=/dev/zero of=build/persist-disk.img bs=1048576 count=16
```

探测:`command -v truncate` 有输出用 truncate 版,否则用 dd 版(dd 每次覆盖写,幂等)。`.PHONY` 不加(文件目标)。

- [ ] **Step 5: tests/run-qemu.sh 盘透传**

变量区(`PATTERN="${3:-}"` 行之后)加:

```sh
# M3a:持久盘透传(存在才挂;deep_suspend 场景需要,其余场景无盘自动走 tmpfs)
DRIVE_ARG=""
if [ -f build/persist-disk.img ]; then
  DRIVE_ARG="-drive file=build/persist-disk.img,format=raw,if=virtio"
fi
```

qemu 启动行改为(仅插一个词,其余不动):

```sh
qemu-system-x86_64 -m 512M $DRIVE_ARG \
  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
```

- [ ] **Step 6: 双阶段持久性验证(探针复现,证据进报告)**

```bash
make image
# 阶段一:写盘后 init 自退(reboot -f + -no-reboot → QEMU 退出)
qemu-system-x86_64 -m 512M $DRIVE_ARG \
  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
  -append "console=ttyS0 rongos_test=lifecycle panic=-1" \
  -display none -serial file:/tmp/m3a-p1.log -no-reboot >/dev/null 2>&1 || true
```

(盘自证:阶段一后宿主 `xxd build/persist-disk.img | grep -c minix` 应 >0——格式化痕迹;更可靠的阶段判据由 Task 8 的 deep_suspend 场景端到端承担,本步骤只需确认 boot 挂载不破 lifecycle 判据。)然后:

```bash
make test
```

Expected: 既有六场景全 PASS(挂盘后无回归)。

- [ ] **Step 7: Commit**

```bash
git add kernel/rongos.cfg image/init.sh tests/run-qemu.sh Makefile
git commit -m "feat(m3a): virtio-blk 持久盘地基——内核 virtio/minix 配置、init 首挂格式化、run-qemu 盘透传"
```

---

### Task 2: ABI v0.2 + librongos 客户端原语 + 全仓桥接

**Files:**
- Modify: `abi/src/lib.rs`
- Modify: `librongos/src/lib.rs`、`librongos/Cargo.toml`
- Modify(桥接编译): `agentd/src/state.rs`、`agentd/src/server.rs`、`agsh/src/lib.rs`、`agentd/tests/it.rs`

**Interfaces:**
- Consumes: 现有 Request/Response 帧协议、self_aid()
- Produces(后续任务依赖,签名精确):
  - `abi::Request::Suspend { aid: Aid, deep: bool }`
  - `abi::Request::Checkpoint { aid: Aid, payload: Vec<u8>, suspend: bool }`
  - `abi::AgentState::Suspended { deep: bool }`(变体携带字段;New/Running/Zombie/Dead 不变)
  - `abi::ENV_CHECKPOINT: &str = "RONGOS_CHECKPOINT"`
  - `librongos::suspend(aid: Aid, deep: bool)`(**签名变更**,轻量调用方传 false)
  - `librongos::checkpoint_suspend(payload: &[u8])` 与既有 `checkpoint(payload)`(旧签名保持,内部走 `checkpoint_inner(payload, suspend)`)
  - `librongos::suspend_requested() -> bool`
  - `librongos::checkpoint_path() -> Option<String>`(读 RONGOS_CHECKPOINT)
  - `librongos::install_suspend_handler()`(pub,惰性 Once;`call()` 首行自动调)

- [ ] **Step 1: 写失败测试(abi)**

`abi/src/lib.rs` tests 模块追加(既有 4 个测试保留;`kill_tree_and_checkpoint_roundtrip` 的 Checkpoint 构造处同步补 `suspend: false`):

```rust
    #[test]
    fn v02_suspend_and_checkpoint_fields_roundtrip() {
        let req = Request::Suspend { aid: 4, deep: true };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, Request::Suspend { aid: 4, deep: true }));

        let req = Request::Checkpoint { aid: 3, payload: b"p".to_vec(), suspend: true };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, Request::Checkpoint { aid: 3, suspend: true, .. }));

        // v0.2 向后兼容:旧帧(无新字段)必须仍可反序列化(serde 缺省 false)
        let legacy = br#"{"Suspend":{"aid":4}}"#;
        let back: Request = serde_json::from_slice(legacy).unwrap();
        assert!(matches!(back, Request::Suspend { aid: 4, deep: false }), "旧帧 deep 缺省 false: {back:?}");
        let legacy = br#"{"Checkpoint":{"aid":3,"payload":[112]}}"#;
        let back: Request = serde_json::from_slice(legacy).unwrap();
        assert!(matches!(back, Request::Checkpoint { aid: 3, suspend: false, .. }), "旧帧 suspend 缺省 false: {back:?}");

        assert_ne!(
            AgentState::Suspended { deep: true },
            AgentState::Suspended { deep: false },
            "深浅两档是不同状态"
        );
    }
```

注意:Suspend/Checkpoint 的新字段带 `#[serde(default)]`,上述旧帧兼容才成立——测试先红(字段不存在),实现时加属性。

- [ ] **Step 2: 确认 abi 测试红**

Run: `cargo test -p abi 2>&1 | tail -5`
Expected: 编译失败(字段不存在)

- [ ] **Step 3: 改 abi 枚举**

`Request`:`Suspend { aid: Aid, deep: bool }` 与 `Checkpoint { aid: Aid, payload: Vec<u8>, suspend: bool }`,两个新字段都带 `#[serde(default)]` 并各配一行注释(`/// deep=true 协作式深挂起;false=M1 轻量 SIGSTOP` / `/// suspend=true 携带深挂起请求,agentd 落盘后终止该进程`)。
`AgentState`:`Suspended { deep: bool }`(doc 注释:`/// deep=true=DEEP 档:状态已落盘、进程已终止;deep=false=SIGSTOP 冻结`)。
`ENV_AID` 常量后加:

```rust
/// resume 时注入 agent 进程的环境变量:checkpoint 文件绝对路径(agent 自行恢复语义)
pub const ENV_CHECKPOINT: &str = "RONGOS_CHECKPOINT";
```

- [ ] **Step 4: abi 测试绿**

Run: `cargo test -p abi 2>&1 | grep "test result"`
Expected: 5 passed; 0 failed

- [ ] **Step 5: 写失败测试(librongos)**

tests 模块追加(ENV_LOCK 串行纪律沿用;`checkpoint_sends_aid_and_payload` 若匹配臂写死字段则同步补 `suspend: false`):

```rust
    #[test]
    fn suspend_deep_and_checkpoint_suspend_wire_format() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("librongos-m3a-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_SOCK", &sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::Request::Suspend { aid: 6, deep: true }), "{req:?}");
            abi::write_msg(&mut c, &abi::Response::Ok).unwrap();
            let (mut c2, _) = l.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c2).unwrap();
            assert!(matches!(req, abi::Request::Checkpoint { aid: 6, suspend: true, ref payload } if payload == b"deep"), "{req:?}");
            abi::write_msg(&mut c2, &abi::Response::Ok).unwrap();
        });
        std::env::set_var(abi::ENV_AID, "6");
        suspend(6, true).unwrap();
        checkpoint_suspend(b"deep").unwrap();
        h.join().unwrap();
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_SOCK");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn suspend_requested_flag_and_checkpoint_path() {
        // 标志初值 false;checkpoint_path 读 RONGOS_CHECKPOINT
        assert!(!suspend_requested());
        std::env::set_var(abi::ENV_CHECKPOINT, "/var/lib/rongos/agents/1/checkpoint");
        assert_eq!(checkpoint_path().as_deref(), Some("/var/lib/rongos/agents/1/checkpoint"));
        std::env::remove_var(abi::ENV_CHECKPOINT);
        assert!(checkpoint_path().is_none());
    }
```

- [ ] **Step 6: 实现 librongos 新 API**

`librongos/Cargo.toml` `[dependencies]` 加 `libc = { workspace = true }`。

lib.rs 头部 `use` 区加 `use std::sync::atomic::{AtomicBool, Ordering};`,call() 之前加:

```rust
/// SIGUSR1 协作暂停标志(spec §3.1):handler 只做这一件事(信号安全,无分配无 IO);
/// 轮询节奏归 agent 主循环。经 libc::signal 安装(BSD 语义,自动重启被中断的 syscall)。
static SUSPEND_FLAG: AtomicBool = AtomicBool::new(false);
static INSTALL_SIGNAL: std::sync::Once = std::sync::Once::new();

extern "C" fn on_suspend_signal(_: libc::c_int) {
    SUSPEND_FLAG.store(true, Ordering::Relaxed);
}

/// 预装 SIGUSR1 handler。惰性(首次 ABI 调用时)——链接本库且启动即调库的 agent,
/// 效果等价"进程启动预装"。SIGUSR1 默认处置是终止进程,未装 handler 的进程收到即死,
/// 故所有经 call() 的调用方在首个请求前必然已装好。
pub fn install_suspend_handler() {
    INSTALL_SIGNAL.call_once(|| unsafe {
        libc::signal(libc::SIGUSR1, on_suspend_signal as libc::sighandler_t);
    });
}

/// agent 主循环周期调用:true 时应序列化状态并调 checkpoint_suspend()(spec §3.1)
pub fn suspend_requested() -> bool {
    SUSPEND_FLAG.load(Ordering::Relaxed)
}
```

`call()` 函数体首行加 `install_suspend_handler();`。suspend/checkpoint 区改造:

```rust
/// deep=false = M1 轻量(SIGSTOP);deep=true = 协作深挂起(SIGUSR1+超时降级,spec §3.1/§3.2)
pub fn suspend(aid: Aid, deep: bool) -> Result<(), AbiError> {
    check(call(Request::Suspend { aid, deep }))
}
pub fn resume(aid: Aid) -> Result<(), AbiError> { check(call(Request::Resume { aid })) }
```

(删掉旧的单参 suspend 行。)checkpoint 区:

```rust
pub fn checkpoint(payload: &[u8]) -> Result<(), AbiError> { checkpoint_inner(payload, false) }

/// 带暂停标记的 checkpoint:agentd 落盘 + 写 entry.toml 后终止本进程(SUSPENDED(DEEP))
pub fn checkpoint_suspend(payload: &[u8]) -> Result<(), AbiError> { checkpoint_inner(payload, true) }

fn checkpoint_inner(payload: &[u8], suspend: bool) -> Result<(), AbiError> {
    let aid = self_aid()
        .ok_or_else(|| AbiError::Io("RONGOS_AID 未注入:非 agent 进程不可 checkpoint".into()))?;
    check(call(Request::Checkpoint { aid, payload: payload.to_vec(), suspend }))
}

/// resume 后 agent 读取注入的 checkpoint 路径(spec §3.4:OS 只交付路径,状态语义归 agent)
pub fn checkpoint_path() -> Option<String> {
    std::env::var(abi::ENV_CHECKPOINT).ok().filter(|s| !s.is_empty())
}
```

- [ ] **Step 7: 全仓桥接(AgentState 变体带字段后,裸 `Suspended` 不再是合法模式——必改点如下,另 `cargo check` 兜底)**

已知必改点(逐一过):

1. `agentd/src/state.rs` transition 匹配表三处:`(Running, Event::Freeze) => Suspended,` → `=> Suspended { deep: false },`;`(Suspended, Event::Unfreeze)` → `(Suspended { .. }, Event::Unfreeze)`;`(New, Event::Terminate) | (Running, Event::Terminate) | (Suspended, Event::Terminate)` → `Suspended { .. }, Event::Terminate`。穷举测试里的状态列表 `[New, Running, Suspended, Zombie, Dead]` → `[New, Running, Suspended { deep: false }, Suspended { deep: true }, Zombie, Dead]`,want 表同步(本任务只求编译与旧断言等价,穷举扩展归 Task 3)。
2. `agentd/src/server.rs` 两处 `matches!(a.state, AgentState::New | AgentState::Running | AgentState::Suspended)`(terminate 主体与升级线程)→ `... | AgentState::Suspended { .. }`;Suspend 臂 `Request::Suspend { aid }` → `Request::Suspend { aid, .. }`。
3. `agentd/tests/it.rs` 四处:`librongos::suspend(aid)` ×3 → `suspend(aid, false)`;`abi::AgentState::Suspended` 值比较 ×2 → `abi::AgentState::Suspended { deep: false }`。
4. `agsh/src/lib.rs` suspend 臂:`librongos::suspend(aid)` → `librongos::suspend(aid, false)`(fmt_info 的 `{:?}` 自动含字段,展示改造归 Task 6)。
5. `agentd/tests/m2_family.rs` / `m2_ckpt.rs`:`grep -n "Suspended" agentd/tests/` 兜底,凡裸 `AgentState::Suspended` 模式/值一律 `{ deep: false }`。

Run: `cargo test 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"`
Expected: 全绿——abi 5、librongos 5、其余 crate 既有全数(基线 31 → 33),0 failed,零 warning

- [ ] **Step 8: Commit**

```bash
git add abi/src/lib.rs librongos/ agentd/src/ agsh/src/lib.rs agentd/tests/
git commit -m "feat(m3a): ABI v0.2——Suspend.deep/Checkpoint.suspend/Suspended.deep + librongos SIGUSR1 协作原语"
```

---

### Task 3: state 深档穷举 + checkpoint 存储(唯一 tmp 名、entry.toml、扫描)

**Files:**
- Modify: `agentd/src/state.rs`(Event::DeepFreeze + 穷举扩展)
- Modify: `agentd/src/checkpoint.rs`
- Test: 各文件 tests 模块

**Interfaces:**
- Consumes: Task 2 的 `AgentState::Suspended { deep }`
- Produces(后续任务依赖):
  - `state::Event::DeepFreeze`(仅 Running→`Suspended{deep:true}`);Unfreeze 统一 `Suspended{..}`→Running(两档同语义);Terminate 对 `Suspended{..}` 合法(协作窗口内进程死亡)
  - `checkpoint::store_under(root, aid, payload) -> io::Result<PathBuf>`(签名不变,tmp 名变 `.checkpoint.<agentd_pid>.<seq>.tmp`)
  - `checkpoint::Entry { name: String, parent: Aid, quota: Quota, args: Vec<String>, bundle_path: String, suspend_deep: bool }`(Serialize+Deserialize+Debug+Clone+PartialEq)
  - `checkpoint::store_entry_under(root, aid, &Entry) -> io::Result<()>`(tmp+rename 同纪律)
  - `checkpoint::load_entry_under(root, aid) -> io::Result<Option<Entry>>`(None = 文件缺失/损坏/suspend_deep 非 true)
  - `checkpoint::scan_suspended(root) -> io::Result<Vec<(Aid, Entry)>>`(aid 升序;目录缺失→空表;损坏目录跳过)
  - `checkpoint::entry_path_for(root, aid) -> PathBuf`

- [ ] **Step 1: 写失败测试(state)**

`illegal_transitions` 穷举测试改为 6 状态 × 5 事件 = 30 组合(状态列表含两档 Suspended),合法格:

- `(New, Start)→Running`、`(Running, Freeze)→Suspended{deep:false}`、`(Running, DeepFreeze)→Suspended{deep:true}`
- `(Suspended{deep:false}, Unfreeze)→Running`、`(Suspended{deep:true}, Unfreeze)→Running`
- `(New|Running|Suspended{..}, Terminate)→Zombie`(4 格)
- `(Zombie, Reap)→Dead`

共 10 合法格、20 非法格。同步更新 `legal_transitions`(加 DeepFreeze 与两档 Unfreeze 断言)。

- [ ] **Step 2: 实现并跑绿(state)**

Event 加变体 `DeepFreeze,`(带注释 `// 协作式深挂起:SIGUSR1 已发,等 suspend checkpoint(spec §3.1)`)。transition 匹配表:

```rust
    let ok = match (cur, ev) {
        (New, Event::Start) => Running,
        (Running, Event::Freeze) => Suspended { deep: false },
        (Running, Event::DeepFreeze) => Suspended { deep: true },
        (Suspended { .. }, Event::Unfreeze) => Running,
        (New, Event::Terminate) | (Running, Event::Terminate) | (Suspended { .. }, Event::Terminate) => Zombie,
        // Dead 为终态标记,生产路径 agentd 以移除记录实现(wait 语义),供内核化时对齐 spec §5
        (Zombie, Event::Reap) => Dead,
        _ => return Err(format!("非法转移: {cur:?} --{ev:?}-->")),
    };
```

Run: `cargo test -p agentd --lib 2>&1 | grep "test result"` → 全绿(穷举 30 组合)

- [ ] **Step 3: 写失败测试(checkpoint)**

tests 模块追加(既有 `store_is_atomic_and_overwrites` 保留,其中 `.checkpoint.tmp` 残留断言改为"目录内无任何 *.tmp 残留"以匹配新命名):

```rust
    fn entry() -> Entry {
        Entry {
            name: "counter".into(),
            parent: 0,
            quota: Quota::default(),
            args: vec![],
            bundle_path: "/agents/counter".into(),
            suspend_deep: true,
        }
    }

    #[test]
    fn entry_roundtrip_load_and_scan() {
        let root = std::env::temp_dir().join(format!("rongos-entry-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        // 写 + 读对称,权限 0o600
        store_entry_under(&root, 5, &entry()).unwrap();
        assert_eq!(load_entry_under(&root, 5).unwrap().as_ref(), Some(&entry()));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(entry_path_for(&root, 5)).unwrap().permissions().mode() & 0o777,
            0o600,
            "entry.toml 与 checkpoint 同纪律 0o600"
        );
        // suspend_deep=false → 不重建(轻量挂起不留 entry,M1 语义)
        let mut light = entry();
        light.suspend_deep = false;
        store_entry_under(&root, 6, &light).unwrap();
        assert!(load_entry_under(&root, 6).unwrap().is_none());
        // 损坏 TOML → None(不 panic)
        let dir7 = root.join("7");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir7).unwrap();
        std::fs::write(dir7.join("entry.toml"), "not [valid toml !!!").unwrap();
        assert!(load_entry_under(&root, 7).unwrap().is_none());
        // 扫描:5(deep 收录)、6(light 忽略)、7(损坏忽略)、8(无 entry 忽略)、baddir(非 aid 名忽略)
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("8")).unwrap();
        std::fs::DirBuilder::new().recursive(true).create(root.join("baddir")).unwrap();
        assert_eq!(scan_suspended(&root).unwrap(), vec![(5, entry())]);
        // root 不存在 → 空表(启动首日)
        assert_eq!(
            scan_suspended(&std::env::temp_dir().join("rongos-nonexistent-root")).unwrap(),
            vec![]
        );
        std::fs::remove_dir_all(&root).ok();
    }
```

并发原子性(机制级验证,defer-M3a #2:直写实现必须红):

```rust
    #[test]
    fn concurrent_stores_never_tear_the_final_file() {
        // 唯一 tmp 名(defer-M3a #1)+ rename:并发写同 aid 时,最终文件任意时刻
        // 读到的都是某一次完整写入(A 或 B),绝无 A 头 B 尾的混合。
        // 机制级:payload 64KiB(多页,直写 open+write 非原子),50 轮交替 +
        // 读线程 2000 次采样——直写实现(无 tmp+rename)几乎必红。
        let root = std::env::temp_dir().join(format!("rongos-ckconc-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let aid = 21;
        let pa = vec![b'a'; 64 * 1024];
        let pb = vec![b'b'; 64 * 1024];
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let root_r = root.clone();
        let reader = std::thread::spawn(move || {
            let final_path = path_for(&root_r, aid);
            let mut torn = 0usize;
            for _ in 0..2000 {
                if let Ok(bytes) = std::fs::read(&final_path) {
                    let all_a = bytes.iter().all(|&b| b == b'a');
                    let all_b = bytes.iter().all(|&b| b == b'b');
                    if !all_a && !all_b {
                        torn += 1;
                    }
                }
            }
            (stop2, torn)
        });
        let root_w = root.clone();
        let writer = std::thread::spawn(move || {
            for i in 0..50 {
                let p = if i % 2 == 0 { &pa } else { &pb };
                store_under(&root_w, aid, p).unwrap();
            }
        });
        writer.join().unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_, torn) = reader.join().unwrap();
        // 完整性:最终文件必为整块 a 或整块 b
        let bytes = std::fs::read(path_for(&root, aid)).unwrap();
        assert!(bytes == pa || bytes == pb, "最终文件必为完整写入之一");
        assert_eq!(torn, 0, "读线程采样到 {torn} 次撕裂内容——原子性被破坏");
        // tmp 不残留
        let tmps: Vec<String> = std::fs::read_dir(root.join(aid.to_string())).unwrap()
            .flatten()
            .filter_map(|d| d.file_name().into_string().ok())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(tmps.is_empty(), "tmp 不得残留: {tmps:?}");
        std::fs::remove_dir_all(&root).ok();
    }
```

注:读线程的 2000 次采样在写线程结束后仍可能跑几轮(无害,文件不再变化)。`stop` flag 仅作形式上的协作哨兵。

- [ ] **Step 4: 实现 checkpoint.rs**

文件头注释改:

```rust
//! 协作式检查点存储(spec §9:状态语义归 agent,持久化归 OS;OS 不解释 payload)。
//! 原子落盘:唯一 tmp 名(.checkpoint.<agentd_pid>.<seq>.tmp;defer-M3a:固定名在
//! 并发下互踩由理论变现实)+ rename,崩溃不留半文件。目录 0o700、文件 0o600。
//! entry.toml 与 checkpoint 同目录同纪律:M3a 最小表持久化(spec §3.3)。
```

imports 加 `use serde::{Deserialize, Serialize};`、`use abi::Quota;`、`use std::sync::atomic::{AtomicU64, Ordering};`。核心新增:

```rust
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn entry_path_for(root: &Path, aid: Aid) -> PathBuf {
    root.join(aid.to_string()).join("entry.toml")
}

/// 表持久化条目(spec §3.3 最小字段)。suspend_deep=false 的 entry 不存在——
/// 轻量挂起不留 entry(状态留内存,M1 语义)。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub parent: Aid,
    pub quota: Quota,
    pub args: Vec<String>,
    pub bundle_path: String,
    pub suspend_deep: bool,
}

/// 唯一 tmp 名:agentd pid + 进程内单调序号(同进程并发 store 也不互踩)
fn atomic_write(dir: &Path, base: &str, final_name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{base}.{}.{}.tmp", std::process::id(), seq));
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?
        .write_all(bytes)?;
    match std::fs::rename(&tmp, dir.join(final_name)) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}
```

`store_under` 的写盘段替换为 `atomic_write(&dir, "checkpoint", "checkpoint", payload)?;`(tmp 前缀即 base);新增:

```rust
/// 原子写 entry.toml(与 checkpoint 同纪律:唯一 tmp + rename、0o600)
pub fn store_entry_under(root: &Path, aid: Aid, e: &Entry) -> std::io::Result<()> {
    let dir = root.join(aid.to_string());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let text = toml::to_string(e).map_err(std::io::Error::other)?;
    atomic_write(&dir, "entry", "entry.toml", text.as_bytes())
}

/// 读取 entry:文件缺失 / TOML 损坏 / suspend_deep 非 true → None(重建时忽略该目录)
pub fn load_entry_under(root: &Path, aid: Aid) -> std::io::Result<Option<Entry>> {
    let text = match std::fs::read_to_string(entry_path_for(root, aid)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let Ok(e) = toml::from_str::<Entry>(&text) else { return Ok(None) };
    if !e.suspend_deep {
        return Ok(None);
    }
    Ok(Some(e))
}

/// 启动扫描重建(spec §3.3):凡 entry.toml 有效且 suspend_deep=true 的目录收录。
/// 单目录损坏跳过,不拖垮其余;root 不存在 → 空表。
pub fn scan_suspended(root: &Path) -> std::io::Result<Vec<(Aid, Entry)>> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for d in rd.flatten() {
        let Ok(name) = d.file_name().into_string() else { continue };
        let Ok(aid) = name.parse::<Aid>() else { continue };
        if let Some(e) = load_entry_under(root, aid)? {
            out.push((aid, e));
        }
    }
    out.sort_by_key(|(aid, _)| *aid);
    Ok(out)
}
```

- [ ] **Step 5: 跑绿并 commit**

Run: `cargo test 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"`
Expected: 全绿(agentd lib 新增 2 测试)

```bash
git add agentd/src/state.rs agentd/src/checkpoint.rs
git commit -m "feat(m3a): DeepFreeze 状态转移 + checkpoint 唯一 tmp 名 + entry.toml 原子写与扫描重建"
```

---

### Task 4+5(合并派发): agentd 深挂起协议 + counter 协作 + 集成测试

> **派发说明(控制器)**:协作全链没有 counter 的轮询就无法端到端验证,故 server 侧与 agent 侧一次派发、报告分两段、commit 分开(先 server 后 agent/测试)。实现者拿到本任务全文 + Task 2/3 的 Produces 接口清单。

**Files:**
- Modify: `agentd/src/server.rs`、`agentd/src/lib.rs`、`agentd/src/table.rs`
- Modify: `agents/counter/src/main.rs`
- Modify: `agentd/tests/common/mod.rs`
- Create: `agentd/tests/m3_suspend.rs`

**Interfaces:**
- Consumes: Task 2/3 全部 Produces
- Produces(Task 6/8 依赖):
  - `agentd::serve(sock, proc_dir, cgroup_enabled)` 签名不变(main.rs 零改动,默认 5s)
  - `agentd::serve_with_suspend_timeout(sock, proc_dir, cgroup_enabled, suspend_timeout: Duration)`
  - `agent suspend <aid> deep` 全链:SIGUSR1 → 协作 checkpoint → checkpoint+entry 落盘 → 进程终止 → `Suspended{deep:true}, pid=None`
  - 超时降级:`Suspended{deep:false}` + pid 保留(SIGSTOP)
  - `agent resume <aid>` 两档通用;DEEP 档 fork_exec 重建 + `RONGOS_CHECKPOINT` 注入 + 父复检 + 失败回退
  - 启动扫描重建:`Table::adopt_suspended(&mut self, entries: Vec<(Aid, Entry)>)`(重建条目、父归零、next_aid 避让)
  - `Agent` 增字段 `args: Vec<String>`、`bundle_path: String`(spawn 时填充,info 不暴露)
  - counter:启动读 `RONGOS_CHECKPOINT` 恢复 tick;循环轮询 `suspend_requested()` → `checkpoint_suspend("tick {n}")`

- [ ] **Step 1: 写失败测试(table::adopt_suspended,单元)**

`agentd/src/table.rs` tests 追加:

```rust
    #[test]
    fn adopt_suspended_rebuilds_avoids_aid_and_reparents_orphans() {
        let mut t = Table::new();
        let e1 = crate::checkpoint::Entry {
            name: "c1".into(), parent: 9, quota: Quota { cpu_ms: 100, mem_bytes: 1, wall_ms: 0 },
            args: vec!["x".into()], bundle_path: "/agents/c".into(), suspend_deep: true,
        };
        let e2 = crate::checkpoint::Entry { name: "c2".into(), parent: 1, ..e1.clone() };
        t.adopt_suspended(vec![(7, e1), (3, e2)]);
        assert_eq!(t.agents[&3].state, AgentState::Suspended { deep: true });
        assert_eq!(t.agents[&3].pid, None, "重建条目无进程");
        assert_eq!(t.agents[&3].quota.cpu_ms, 100, "quota 从 entry 恢复");
        assert_eq!(t.agents[&3].parent, 0, "父 9 不在表 → 挂靠 init");
        assert_eq!(t.agents[&7].parent, 3, "父 3 在表 → 保持挂靠");
        assert_eq!(t.next_aid, 8, "alloc_aid 避让:越过最大已见 aid");
        assert_eq!(t.alloc_aid(), 8);
    }
```

(需 `use crate::checkpoint::Entry;` 或全限定;`Quota` 字段构造按已有 import。)

- [ ] **Step 2: 实现 adopt_suspended(table.rs)**

`impl Table` 内加:

```rust
    /// 启动扫描重建(spec §3.3):entry → SUSPENDED(DEEP) 条目,无 pid 无 cgroup;
    /// 父不在表(未活过重启)→ 挂靠 init;next_aid 越过最大已见 aid(alloc 避让)。
    pub fn adopt_suspended(&mut self, entries: Vec<(Aid, crate::checkpoint::Entry)>) {
        for (aid, e) in entries {
            self.next_aid = self.next_aid.max(aid + 1);
            self.agents.insert(aid, Agent {
                aid,
                parent: e.parent,
                name: e.name,
                state: AgentState::Suspended { deep: true },
                quota: e.quota,
                pid: None,
                cgroup: None,
                wall_deadline: None,
                pending_reason: None,
                zombied_at: None,
                escalating: false,
                exit: None,
                args: e.args,
                bundle_path: e.bundle_path,
            });
        }
        let aids: std::collections::HashSet<Aid> = self.agents.keys().copied().collect();
        for a in self.agents.values_mut() {
            if a.parent != 0 && !aids.contains(&a.parent) {
                a.parent = 0;
            }
        }
    }
```

同时 `Agent` 结构体加两字段(带注释 `/// spawn 时的参数与 bundle 路径(DEEP entry 快照源;不进 AgentInfo)`):

```rust
    pub args: Vec<String>,
    pub bundle_path: String,
```

`do_spawn` 的 insert 处补 `args: spec.args.clone(), bundle_path: spec.bundle_path.clone(),`;table.rs tests 的 `agent()` 构造器补 `args: vec![], bundle_path: String::new()`。

- [ ] **Step 3: 跑单元红→绿**

Run: `cargo test -p agentd --lib 2>&1 | grep "test result"`
Expected: 全绿

- [ ] **Step 4: 写失败测试(集成 m3_suspend.rs,终版)**

新文件 `agentd/tests/m3_suspend.rs`(单测试约束;依赖 counter 新行为——本任务 Step 8 一并落地):

```rust
//! M3a 全栈:DEEP 深挂起全链(counter 协作)+ 超时降级 + resume 失败回退 + resume 成功。
//! 单测试文件:见 common/mod.rs 顶部说明(reaper waitpid(-1) 进程全局)。
mod common;

use common::{boot_server_with_timeout, write_bundle};
use std::time::Duration;

#[test]
fn m3_deep_suspend_full_chain() {
    let tmp = std::env::temp_dir().join(format!("rongos-it-m3a-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    boot_server_with_timeout(&tmp, Duration::from_millis(300));
    let counter_bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/counter");
    assert!(std::path::Path::new(counter_bin).exists(), "counter 测试二进制缺失(cargo test --target x86_64-unknown-linux-musl 会自动构建): {counter_bin}");
    let bundle = write_bundle(&tmp, "counter", counter_bin);
    let mk = || abi::AgentSpec {
        bundle_path: bundle.clone(),
        parent: 0,
        quota: abi::Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec![],
    };
    let root = std::path::Path::new(agentd::checkpoint::CHECKPOINT_ROOT);
    let wait_state = |aid: u32, pred: &dyn Fn(&abi::AgentInfo) -> bool| {
        for _ in 0..50 {
            let i = librongos::info(aid).unwrap();
            if pred(&i) {
                return i;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("状态未在 5s 内到达: {}", librongos::info(aid).unwrap());
    };

    // —— 1) DEEP 协作全链:counter 轮询 → checkpoint_suspend → agentd 落盘+终止 ——
    let aid = librongos::spawn(&mk()).unwrap();
    wait_state(aid, &|i| i.state == abi::AgentState::Running);
    librongos::suspend(aid, true).unwrap();
    let i = wait_state(aid, &|i| matches!(i.state, abi::AgentState::Suspended { deep: true }));
    assert_eq!(i.pid, None, "DEEP 挂起进程已终止");
    assert!(root.join(aid.to_string()).join("checkpoint").exists(), "checkpoint 落盘");
    assert!(root.join(aid.to_string()).join("entry.toml").exists(), "entry.toml 落盘");

    // —— 2) resume 失败回退:bundle 已删 → EINVAL;条目保持 DEEP;checkpoint/entry 不删 ——
    std::fs::remove_dir_all(&bundle).unwrap();
    match librongos::resume(aid) {
        Err(librongos::AbiError::Invalid) => {}
        other => panic!("bundle 缺失的 resume 应 EINVAL 回退: {other:?}"),
    }
    let i = librongos::info(aid).unwrap();
    assert!(matches!(i.state, abi::AgentState::Suspended { deep: true }), "失败回退保持 DEEP: {i:?}");
    assert!(root.join(aid.to_string()).join("checkpoint").exists(), "回退不删 checkpoint");

    // —— 3) 恢复 bundle 后 resume 成功:新进程 + RUNNING + entry.toml 已清 ——
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::copy(counter_bin, std::path::Path::new(&bundle).join("agent")).unwrap();
    std::fs::write(
        std::path::Path::new(&bundle).join("manifest.toml"),
        "name = \"counter\"\nentry = \"agent\"\n",
    ).unwrap();
    librongos::resume(aid).unwrap();
    let i = wait_state(aid, &|i2| i2.state == abi::AgentState::Running);
    let pid2 = i.pid.expect("resume 后有新 pid");
    assert!(!root.join(aid.to_string()).join("entry.toml").exists(), "离开 DEEP 时 entry.toml 已删");
    assert!(root.join(aid.to_string()).join("checkpoint").exists(), "checkpoint 保留");

    // —— 4) 超时降级:/bin/sleep 不轮询 → 300ms 后 SIGSTOP 轻量档,pid 保留 ——
    let sleep_bundle = write_bundle(&tmp, "sleeper", "/bin/sleep");
    let aid2 = librongos::spawn(&abi::AgentSpec { bundle_path: sleep_bundle, ..mk() }).unwrap();
    librongos::suspend(aid2, true).unwrap();
    let i2 = wait_state(aid2, &|i2| matches!(i2.state, abi::AgentState::Suspended { deep: false }));
    assert!(i2.pid.is_some(), "降级 SIGSTOP,进程仍在");
    assert!(!root.join(aid2.to_string()).join("entry.toml").exists(), "降级不留 entry");

    // —— 5) 轻量档 resume(SIGCONT)→ kill/wait 清场 ——
    librongos::resume(aid2).unwrap();
    wait_state(aid2, &|i2| i2.state == abi::AgentState::Running);
    librongos::kill(aid2).unwrap();
    wait_state(aid2, &|i2| i2.state == abi::AgentState::Zombie);
    librongos::wait(aid2).unwrap();
    // DEEP-resumed 的 counter 也清场
    librongos::kill(aid).unwrap();
    wait_state(aid, &|i2| i2.state == abi::AgentState::Zombie);
    librongos::wait(aid).unwrap();

    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
    for a in [aid, aid2] {
        let _ = std::fs::remove_dir_all(root.join(a.to_string()));
    }
}
```

`common/mod.rs` 加夹具(原 `boot_server` 保留不动):

```rust
/// M3a:可注入 suspend 协作超时(集成 300ms 验降级;生产默认 5s 由 serve 包装)
pub fn boot_server_with_timeout(tmp: &std::path::Path, timeout: std::time::Duration) {
    let sock = tmp.join("agentd.sock");
    let proc_dir = tmp.join("agents");
    let sock2 = sock.clone();
    let pd = proc_dir.clone();
    std::thread::spawn(move || agentd::serve_with_suspend_timeout(&sock2, &pd, false, timeout).unwrap());
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(sock.exists(), "agentd socket 未就绪");
}
```

- [ ] **Step 5: 实现 server 侧(lib.rs / server.rs)**

`agentd/src/lib.rs`:

```rust
use std::io::Result;
use std::time::Duration;

/// 阻塞服务。cgroup_enabled=false 为本地测试降级模式(无配额强制)。
pub fn serve(sock: &std::path::Path, proc_dir: &std::path::Path, cgroup_enabled: bool) -> Result<()> {
    serve_with_suspend_timeout(sock, proc_dir, cgroup_enabled, Duration::from_secs(5))
}

/// M3a:suspend_timeout 可注入(集成测试 300ms;生产 5s,spec §3.2)
pub fn serve_with_suspend_timeout(
    sock: &std::path::Path,
    proc_dir: &std::path::Path,
    cgroup_enabled: bool,
    suspend_timeout: Duration,
) -> Result<()> {
    server::run(sock, proc_dir, cgroup_enabled, suspend_timeout)
}
```

`agentd/src/server.rs`:

1. `run` 签名加 `suspend_timeout: Duration`,`Ctx` 加 `pub suspend_timeout: Duration,`(构造处填入)。
2. `run` 里 Ctx 构造之后、reaper spawn 之前加:

```rust
    // 启动扫描重建(spec §3.3):checkpoint 目录内有效 deep entry → SUSPENDED(DEEP)
    let scanned = match crate::checkpoint::scan_suspended(Path::new(crate::checkpoint::CHECKPOINT_ROOT)) {
        Ok(v) => v,
        // 目录不可读:跳过重建(诚实降级,不崩 agentd;§10 单点语义不变)
        Err(_) => Vec::new(),
    };
    ctx.table.lock().unwrap().adopt_suspended(scanned);
    if !ctx.table.lock().unwrap().agents.is_empty() {
        publish(&ctx);
    }
```

3. Suspend 臂拆分:

```rust
        Request::Suspend { aid, deep: false } => with_agent(ctx, aid, |a| {
            let next = state::transition(a.state, state::Event::Freeze)?;
            if let Some(pid) = a.pid {
                let _ = unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
            }
            a.state = next;
            Ok(Response::Ok)
        }),
        Request::Suspend { aid, deep: true } => suspend_deep(ctx, aid),
```

4. 新函数(terminate 之前):

```rust
/// 协作式深挂起(spec §3.1/§3.2):SIGUSR1 请求 → 等待该 agent 的 suspend checkpoint
/// (连接线程内同步轮询;suspend_timeout 到期降级)。Ok = 深挂起完成或已诚实降级。
fn suspend_deep(ctx: &Arc<Ctx>, aid: Aid) -> Response {
    let pid = {
        let mut t = ctx.table.lock().unwrap();
        let Some(a) = t.get_mut(aid) else {
            return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") };
        };
        match state::transition(a.state, state::Event::DeepFreeze) {
            Ok(next) => a.state = next,
            Err(e) => return Response::Err { code: abi::EINVAL, message: e },
        }
        a.pid
    };
    let Some(pid) = pid else {
        return Response::Err { code: abi::EINVAL, message: "无 pid,不可深挂起".into() };
    };
    let _ = unsafe { libc::kill(pid as i32, libc::SIGUSR1) };
    let deadline = std::time::Instant::now() + ctx.suspend_timeout;
    while std::time::Instant::now() < deadline {
        if suspend_done(ctx, aid) {
            return Response::Ok;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // 截止前最后一查(checkpoint 与超时赛跑的窄窗口)
    if suspend_done(ctx, aid) {
        return Response::Ok;
    }
    // 降级(spec §3.2):SIGSTOP 转轻量档。Running 才可 Freeze——协作窗口内 agent
    // 仍 Running;若恰好已被 kill→Zombie,transition 报错走 Err。
    with_agent(ctx, aid, |a| {
        let next = state::transition(a.state, state::Event::Freeze)?;
        let _ = unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
        a.state = next;
        Ok(Response::Ok)
    })
}

/// 该 agent 的深挂起是否已落定(状态深档 + pid 已清)
fn suspend_done(ctx: &Arc<Ctx>, aid: Aid) -> bool {
    let t = ctx.table.lock().unwrap();
    match t.get(aid) {
        Some(a) => matches!(a.state, AgentState::Suspended { deep: true }) && a.pid.is_none(),
        None => false,
    }
}
```

5. Checkpoint 臂整体替换:

```rust
        Request::Checkpoint { aid, payload, suspend } => {
            // 校验在锁内(状态/限额),文件 I/O 在锁外(publish 同款纪律)
            let verdict: std::result::Result<(), (u16, String)> = {
                let t = ctx.table.lock().unwrap();
                match t.get(aid) {
                    None => Err((abi::ESRCH, format!("无此 agent: {aid}"))),
                    Some(a) if a.state != AgentState::Running => {
                        Err((abi::EINVAL, format!("仅 Running 可 checkpoint,当前 {:?}", a.state)))
                    }
                    Some(_) if payload.len() > abi::MAX_FRAME_BYTES => {
                        Err((abi::EINVAL, format!("checkpoint 超限: {} 字节", payload.len())))
                    }
                    Some(_) => Ok(()),
                }
            };
            if let Err((code, message)) = verdict {
                return Response::Err { code, message };
            }
            if let Err(e) = crate::checkpoint::store(aid, &payload) {
                return Response::Err { code: abi::EINVAL, message: format!("checkpoint 落盘失败: {e}") };
            }
            if !suspend {
                return Response::Ok;
            }
            // suspend checkpoint(spec §3.1 步 4):锁外写 entry → 锁内清 pid → SIGKILL
            // + 显式 waitpid(防 reaper 抢尸进 pending_exits)→ publish。
            // 注:此刻状态已是 DeepFreeze 落定的 Suspended{deep:true}(suspend_deep 在等它)。
            let snapshot = {
                let t = ctx.table.lock().unwrap();
                let a = t.get(aid).expect("verdict 已确认在表");
                crate::checkpoint::Entry {
                    name: a.name.clone(),
                    parent: a.parent,
                    quota: a.quota,
                    args: a.args.clone(),
                    bundle_path: a.bundle_path.clone(),
                    suspend_deep: true,
                }
            };
            if let Err(e) = crate::checkpoint::store_entry_under(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid, &snapshot) {
                return Response::Err { code: abi::EINVAL, message: format!("entry.toml 落盘失败: {e}") };
            }
            let kill_pid = {
                let mut t = ctx.table.lock().unwrap();
                t.get_mut(aid).and_then(|a| a.pid.take())
            };
            if let Some(p) = kill_pid {
                let _ = unsafe { libc::kill(p as i32, libc::SIGKILL) };
                let mut st = 0i32;
                let _ = unsafe { libc::waitpid(p as i32, &mut st, 0) };
            }
            publish(ctx);
            Response::Ok
        }
```

6. reaper_loop 的收尸段、waitpid 找到 pid 之后,mark_zombie 之前加 DEEP 特判(只清 pid,不转 Zombie 不 reparent——DEEP agent 未死):

```rust
            if matches!(a.state, AgentState::Suspended { deep: true }) {
                // 深挂起收尾:进程已死但 agent 是挂起态(协作窗口内的残留尸体、
                // 或 resume 失败回退路径的旧尸)。状态保持,不 reparent(SUSPENDED 是活体)。
                a.pid = None;
                drop(t);
                publish(&ctx);
                continue;
            }
```

7. Resume 臂整体替换(DEEP 重建 + 轻量直通):

```rust
        Request::Resume { aid } => {
            // 档位判定(锁内);DEEP 走重建(锁外 IO),轻量走原路径
            let deep_entry = {
                let t = ctx.table.lock().unwrap();
                match t.get(aid) {
                    None => return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") },
                    Some(a) => match a.state {
                        AgentState::Suspended { deep: false } => None,
                        AgentState::Suspended { deep: true } => Some(crate::checkpoint::Entry {
                            name: a.name.clone(),
                            parent: a.parent,
                            quota: a.quota,
                            args: a.args.clone(),
                            bundle_path: a.bundle_path.clone(),
                            suspend_deep: true,
                        }),
                        other => {
                            return Response::Err { code: abi::EINVAL, message: format!("仅 Suspended 可 resume,当前 {other:?}") }
                        }
                    },
                }
            };
            let Some(e) = deep_entry else {
                return with_agent(ctx, aid, |a| {
                    let next = state::transition(a.state, state::Event::Unfreeze)?;
                    if let Some(pid) = a.pid {
                        let _ = unsafe { libc::kill(pid as i32, libc::SIGCONT) };
                    }
                    a.state = next;
                    Ok(Response::Ok)
                });
            };
            // DEEP 重建(spec §3.4):bundle → cgroup → fork_exec(+RONGOS_CHECKPOINT)→ 入表
            let bundle = PathBuf::from(&e.bundle_path);
            let (_, entry) = match manifest::load_bundle(&bundle) {
                Ok(x) => x,
                Err(msg) => {
                    // 失败回退:表条目原样保持 SUSPENDED(DEEP),checkpoint/entry 不删
                    return Response::Err { code: abi::EINVAL, message: format!("resume bundle 加载失败: {msg}") };
                }
            };
            let cg = if ctx.cgroup_enabled {
                match cgroup::create(aid, &e.quota) {
                    Ok(d) => Some(d),
                    Err(err) => return Response::Err { code: abi::EINVAL, message: format!("resume cgroup 重建失败: {err}") },
                }
            } else {
                None
            };
            let cp_path = crate::checkpoint::path_for(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
            let env = [
                (abi::ENV_AID, aid.to_string()),
                ("RONGOS_SOCK", abi::sock_path()),
                (abi::ENV_CHECKPOINT, cp_path.to_string_lossy().into_owned()),
            ];
            let pid = match crate::spawn::fork_exec(&entry, &e.args, &env, cg.as_deref()) {
                Ok(p) => p,
                Err(err) => {
                    if let Some(d) = &cg {
                        cgroup::destroy(d);
                    }
                    return Response::Err { code: abi::EINVAL, message: format!("resume 启动失败: {err}") };
                }
            };
            let resp = {
                let mut t = ctx.table.lock().unwrap();
                let Some(a) = t.get_mut(aid) else {
                    // 竞态:resume 期间条目被 wait 兜底回收(DEEP 无 Zombie 路径,理论上不可达,防御)
                    let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                    if let Some(d) = &cg {
                        cgroup::destroy(d);
                    }
                    return Response::Err { code: abi::ESRCH, message: format!("无此 agent: {aid}") };
                };
                a.parent = if e.parent != 0 {
                    match t.get(e.parent) {
                        Some(p) if p.state != AgentState::Zombie => e.parent,
                        _ => 0,
                    }
                } else {
                    0
                };
                match state::transition(a.state, state::Event::Unfreeze) {
                    Ok(next) => {
                        a.state = next;
                        a.pid = Some(pid);
                        a.cgroup = cg;
                        a.pending_reason = None;
                        a.zombied_at = None;
                        a.escalating = false;
                        a.exit = None;
                    }
                    Err(msg) => {
                        // 竞态:重建期间状态被改(kill→Zombie)。杀多余进程,条目保持现状。
                        let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                        if let Some(d) = &cg {
                            cgroup::destroy(d);
                        }
                        return Response::Err { code: abi::EINVAL, message: format!("resume 与终止竞争: {msg}") };
                    }
                }
            };
            // 离开 DEEP:entry.toml 删除(不变式:entry 存在 ⇔ 表中存在 SUSPENDED(DEEP));锁外 IO
            crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
            publish(ctx);
            resp
        }
```

8. `checkpoint::remove_entry`(Task 3 未列,T4 补,checkpoint.rs 加一行级函数):

```rust
/// 离开 SUSPENDED(DEEP) 时删除 entry.toml(不变式收口;文件不存在亦视为成功)
pub fn remove_entry(root: &Path, aid: Aid) {
    let _ = std::fs::remove_file(entry_path_for(root, aid));
}
```

9. kill-deep 直接 Zombie:terminate() 里,`if a.escalating` 检查之前加分支(挂在"活体判定"之后):

```rust
        if a.pid.is_none() {
            if matches!(a.state, AgentState::Suspended { deep: true }) {
                // DEEP kill:无进程可杀,直接 Zombie(exit 无 code/signal,reason 用登记值)
                let reason = a.pending_reason.take().unwrap_or(reason);
                a.exit = Some(ExitStatus { code: None, signal: None, reason });
                a.state = AgentState::Zombie;
                a.zombied_at = Some(std::time::Instant::now());
                a.escalating = false;
                deep_killed = true;
            }
            return;
        }
```

`terminate` 签名改 `-> bool`(返回是否 deep 直杀);调用点(Kill 臂 tree 循环与单杀)在 terminate 返回 true 时锁外 `crate::checkpoint::remove_entry(...)` + `publish(ctx)` + `t.reparent_children(aid)`(reparent 须持锁——在 terminate 的锁段内直杀分支里做:`t.reparent_children(aid);`)。函数开头加 `let mut deep_killed = false;`,直杀分支设 true,函数尾 `deep_killed`。

(实现者注意:terminate 现有返回类型是 `()`,本改造把它变成 `-> bool`,两处调用点都要接返回值。)

- [ ] **Step 6: 实现 counter(Task 5 部分)——全文替换 `agents/counter/src/main.rs`**

```rust
//! counter agent:每 500ms 打一个 tick,直到被杀。用于 suspend/resume 与 CPU 节流演示。
//! M3a 协作(spec §3.1/§3.4):主循环周期轮询 suspend_requested();为 true 时把 tick
//! 计数作为 payload 调 checkpoint_suspend——agentd 落盘+写 entry 后终止本进程
//! (SUSPENDED(DEEP))。resume 时经 RONGOS_CHECKPOINT 读回 tick 计数续跑:
//! 状态语义归 agent,OS 只存取 payload 与交付路径。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    let mut n: u64 = 0;
    if let Some(p) = librongos::checkpoint_path() {
        if let Ok(data) = std::fs::read(&p) {
            if let Some(v) = String::from_utf8(data)
                .ok()
                .and_then(|s| s.split_whitespace().last().and_then(|x| x.parse::<u64>().ok()))
            {
                n = v;
                println!("[aid={aid} counter] resumed from tick {n}");
                use std::io::Write;
                std::io::stdout().flush().unwrap();
            }
        }
    }
    loop {
        n += 1;
        println!("[aid={aid} counter] tick {n}");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        if librongos::suspend_requested() {
            // payload = 最后打印的 tick(协议:checkpoint 值恒等于已打印的最大 tick,
            // QEMU 场景续值判据依赖此不变式);成功后 agentd 将终止本进程,
            // 失败则打印并继续跑,由 agentd 超时降级兜底(spec §3.2)。
            let payload = format!("tick {n}");
            if let Err(e) = librongos::checkpoint_suspend(payload.as_bytes()) {
                println!("[aid={aid} counter] checkpoint_suspend 失败: {e:?}");
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}
```

续值协议说明(评审用):suspend 标志在 loop 头部轮询;SIGUSR1 无论如何到达,下一次 loop 头才会观察到,而此刻 n 已是"最后打印值"——payload 恒等于已打印的最大 tick,resume 后从该值继续(+1 起)。竞态窗口内多打的 tick 不存在(轮询在打印前)。

- [ ] **Step 7: 跑全部测试**

Run: `cargo test 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"`
Expected: 全绿——新增 table 1 + m3_suspend 1,基线 33 → 35,零 warning

Run(集成单独跑一次,确认无 flake): `cargo test -p agentd --test m3_suspend 2>&1 | grep "test result"`
Expected: 1 passed

- [ ] **Step 8: Commit(两个,顺序固定)**

```bash
git add agentd/src/server.rs agentd/src/lib.rs agentd/src/table.rs agentd/src/checkpoint.rs
git commit -m "feat(m3a): agentd 深挂起协议——SIGUSR1/降级/suspend checkpoint/entry/DEEP resume 重建/kill-deep 直杀"
git add agents/counter/src/main.rs agentd/tests/
git commit -m "test(m3a): counter 协作轮询与恢复 + adopt_suspended 单元 + 深挂起全栈集成"
```

---

### Task 6: agsh deep 语法 + SUSPENDED 显示 + help 行序收口

**Files:**
- Modify: `agsh/src/lib.rs`
- Modify: `tests/scenarios/suspend_resume.sh`(state=SUSPENDED 口径联动,一行)
- Test: agsh tests 模块

**Interfaces:**
- Consumes: `librongos::suspend(aid, deep)`、`AgentState::Suspended { deep }`
- Produces: `agent suspend <aid> [deep]`;info/procexport 显示口径 `state=SUSPENDED deep=1` / `state=SUSPENDED`(spec §3.5 字面),其余状态沿用 `{:?}`

- [ ] **Step 1: 写失败测试(agsh tests 追加)**

```rust
    #[test]
    fn suspend_args_parse_deep_flag() {
        assert_eq!(super::parse_suspend_args(&["1"]).unwrap(), (1, false));
        assert_eq!(super::parse_suspend_args(&["12", "deep"]).unwrap(), (12, true));
        assert!(super::parse_suspend_args(&["x"]).is_err());
        assert!(super::parse_suspend_args(&["1", "deep", "extra"]).is_err());
        assert!(super::parse_suspend_args(&[]).is_err());
    }

    #[test]
    fn state_label_suspended_deep_marker() {
        // 显示口径 spec §3.5:SUSPENDED deep=1 / SUSPENDED;其余状态沿用 Debug 拼写
        assert_eq!(state_label(&abi::AgentState::Suspended { deep: true }), "SUSPENDED deep=1");
        assert_eq!(state_label(&abi::AgentState::Suspended { deep: false }), "SUSPENDED");
        assert_eq!(state_label(&abi::AgentState::Running), "Running");
        assert_eq!(state_label(&abi::AgentState::Zombie), "Zombie");
    }
```

- [ ] **Step 2: 实现**

run_cmd 拆臂:

```rust
        ["agent", "suspend", rest @ ..] => {
            let (aid, deep) = parse_suspend_args(rest)?;
            librongos::suspend(aid, deep).map_err(fmt_err)?;
            println!("ok aid={aid}{}", if deep { " deep" } else { "" });
            Ok(true)
        }
        ["agent", "resume", a] => {
            let aid = parse_aid(a)?;
            librongos::resume(aid).map_err(fmt_err)?;
            println!("ok aid={aid}");
            Ok(true)
        }
```

(删除旧的 `op @ ("suspend" | "resume")` 合并臂。)

新纯函数(fmt_info 复用,同时给 /proc 口径对齐留参照):

```rust
/// state 显示口径(spec §3.5):SUSPENDED 档带 deep 标记,其余沿用 Debug 拼写
fn state_label(s: &abi::AgentState) -> String {
    match s {
        abi::AgentState::Suspended { deep: true } => "SUSPENDED deep=1".into(),
        abi::AgentState::Suspended { deep: false } => "SUSPENDED".into(),
        other => format!("{other:?}"),
    }
}

/// suspend 参数:(aid, deep);"deep" 是唯一开关,多余 token 拒绝
fn parse_suspend_args(rest: &[&str]) -> Result<(u32, bool), String> {
    match rest {
        [a] => Ok((parse_aid(a)?, false)),
        [a, "deep"] => Ok((parse_aid(a)?, true)),
        _ => Err("用法: agent suspend <aid> [deep]".into()),
    }
}
```

fmt_info 改用 label(格式串其余不动):

```rust
fn fmt_info(i: &AgentInfo) -> String {
    let pid = i.pid.map(|p| p.to_string()).unwrap_or_else(|| "none".into());
    let exit = i.exit.map(|e| fmt_exit(&e)).unwrap_or_else(|| "none".into());
    format!(
        "aid={} parent={} name={} state={} pid={} quota=(cpu_ms={},mem_bytes={},wall_ms={}) exit={}",
        i.aid, i.parent, i.name, state_label(&i.state), pid, i.quota.cpu_ms, i.quota.mem_bytes, i.quota.wall_ms, exit
    )
}
```

print_help 更新(行序收口,polish 批):

```rust
fn print_help() {
    println!("agent spawn <bundle> [key=val ...] [-- <agent 参数...>]");
    println!("  支持的配额键:quota_cpu_ms quota_mem_bytes quota_wall_ms");
    println!("  spawn 父子键:parent=<aid> inherit=true|false");
    println!("agent kill <aid> [tree]      # tree=级联终止全部活体后代");
    println!("agent suspend <aid> [deep]   # deep=协作深挂起:checkpoint 落盘后终止进程,跨重启可 resume");
    println!("agent ls | info <aid> | resume <aid> | wait <aid> | self");
    println!("exit | help");
}
```

`agentd/src/procexport.rs` 的 `state={:?}` 同步口径(同一显示契约,server 侧一行):

```rust
            let state_s = match a.state {
                abi::AgentState::Suspended { deep: true } => "SUSPENDED deep=1".to_string(),
                abi::AgentState::Suspended { deep: false } => "SUSPENDED".to_string(),
                other => format!("{other:?}"),
            };
```

(format! 里 `state={:?}` → `state={}`,传 `state_s`。)

场景联动 `tests/scenarios/suspend_resume.sh` 第 8 行:

```sh
i=$(agsh -c "agent info 1"); echo "$i" | grep -q "state=SUSPENDED" || fail "suspend 状态: $i"
```

- [ ] **Step 3: 跑绿**

Run: `cargo test 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"`
Expected: 全绿(agsh +2)

- [ ] **Step 4: Commit**

```bash
git add agsh/src/lib.rs agentd/src/procexport.rs tests/scenarios/suspend_resume.sh
git commit -m "feat(m3a): agsh suspend deep 语法、SUSPENDED deep=1 显示口径、help 行序收口"
```

---

### Task 7: polish 批(M2 终审 triage 分派的零风险收口)

**Files:**
- Modify: `agentd/src/table.rs`(subtree_live doc 补一句)
- Modify: `librongos/src/lib.rs`(ENV_LOCK poison 惯用法)
- Modify: `agentd/src/spawn.rs`(注释措辞)

**Interfaces:** Produces: 仅注释与惯用法,零行为变更。

- [ ] **Step 1: 三处 polish(逐字)**

1. `table.rs` `subtree_live` doc 的 `/// Zombie 后代视为已死…` 行之后加:

```rust
    /// 不变式:parent 只能指向已存在的更小 aid(aid 单调分配),故无环;root 不在表时调用方已先 ESRCH。
```

2. `librongos/src/lib.rs` 三个 fake-server 测试的 `let _g = ENV_LOCK.lock().unwrap();` 统一改为:

```rust
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
```

(M2 终审 triage:测试断言 panic 会毒化 Mutex,poison 恢复惯用法让后续测试不受连坐。)

3. `spawn.rs` 注释 `// cgroup 入组:调用方传 cgroup 目录(M1 attach 语义),实际写入其下 cgroup.procs 文件` 改:

```rust
    // cgroup 入组:调用方传 cgroup 目录,实际写入其下 cgroup.procs 文件
    // (M2 起为 exec 前入组,进程从第一条指令起受限;旧称"attach 语义"已消亡)
```

- [ ] **Step 2: 全测 + commit**

Run: `cargo test 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"` → 全绿

```bash
git add agentd/src/table.rs librongos/src/lib.rs agentd/src/spawn.rs
git commit -m "docs(m3a): polish 批——subtree_live 不变式、spawn attach 措辞、ENV_LOCK poison 惯用法"
```

---

### Task 8: QEMU deep_suspend 双阶段场景 + run-qemu 重启续跑

**Files:**
- Create: `tests/scenarios/deep_suspend.sh`
- Modify: `tests/run-qemu.sh`
- Modify: `Makefile`

**Interfaces:**
- Consumes: Task 1 盘透传、Task 4/5 运行时、Task 6 显示口径
- Produces: `make test` 第 7 场景 `deep_suspend`(跨重启双阶段,PATTERN=`resumed from tick`)

- [ ] **Step 1: tests/scenarios/deep_suspend.sh(终版全文)**

```sh
#!/bin/sh
# M3a 场景:DEEP suspend 跨 QEMU 重启(双阶段;宿主 run-qemu.sh 以 restart-mark 续跑)。
# 阶段判定:.deep_suspend_aid 记号文件在持久盘上——存在即阶段二(重启后)。
# 续值判据(spec §5"tick 值 > suspend 前"的精确化):counter 落盘 payload 恒等于
# 已打印的最大 tick(counter 续值协议),resume 后首行 "resumed from tick N" 的 N
# 即挂起前最后 tick,宿主侧 grep "resumed from tick" 锁定该行。
fail() { echo "TEST-RESULT fail deep_suspend: $1"; exit 1; }
AID_FILE=/var/lib/rongos/agents/.deep_suspend_aid
if [ ! -f "$AID_FILE" ]; then
  # —— 阶段一:spawn → ticks → suspend deep → 断言深档 → restart 标记 ——
  out=$(agsh -c "agent spawn /agents/counter")
  echo "$out" | grep -q "spawned aid=1" || fail "spawn: $out"
  echo 1 > "$AID_FILE"
  sleep 2   # tick 1..4(counter 500ms,首 tick 即刻;挂起前 ≥3 个 tick)
  agsh -c "agent suspend 1 deep" > /dev/null || fail "suspend deep"
  sleep 1   # 协作窗口:checkpoint+entry 落盘、进程终止
  i=$(agsh -c "agent info 1")
  echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "深挂起状态: $i"
  echo "$i" | grep -q "pid=none" || fail "深挂起应无 pid: $i"
  test -f /var/lib/rongos/agents/1/checkpoint || fail "checkpoint 缺失"
  test -f /var/lib/rongos/agents/1/entry.toml || fail "entry.toml 缺失"
  sync
  echo "TEST-RESULT SUSPEND-PHASE-OK"
  exit 0
fi
# —— 阶段二(重启后;init 重调本脚本,盘上记号与 checkpoint 都在) ——
i=$(agsh -c "agent info 1")
echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "重启后仍深档: $i"
agsh -c "agent resume 1" > /dev/null || fail "resume"
i=$(agsh -c "agent info 1")
echo "$i" | grep -q "state=Running" || fail "resume 状态: $i"
sleep 2   # counter 打 resumed from tick N + 续值 tick(串口宿主侧判据)
echo "TEST-RESULT pass deep_suspend"
```

(`.deep_suspend_aid` 以点开头,`scan_suspended` 的 `parse::<Aid>()` 会拒绝非数字目录名——记号文件不干扰重建。)

- [ ] **Step 2: tests/run-qemu.sh 重启续跑模式**

头注释追加一行:

```sh
# 用法: run-qemu.sh <scenario> <log> [extra-grep-pattern] [restart-mark]
# restart-mark 非空:双阶段重启续跑——阶段一 guest 打 "<mark>"(或 QEMU 自退)后,
# 重启同场景取第二段;串口日志同文件追加,判据跨两段累积。
```

变量区加 `RESTART_MARK="${4:-}"`。主循环(QEMU 启动 + 180s 等待 + 尾部宽限 + kill)整体替换为:

```sh
boot() {
  qemu-system-x86_64 -m 512M $DRIVE_ARG \
    -kernel build/bzImage -initrd build/initramfs.cpio.gz \
    -append "console=ttyS0 rongos_test=$SC panic=-1" \
    -display none -serial "file:$LOG" -no-reboot &
  QPID=$!
}
# 等待:TEST-RESULT 出现或 QEMU 退出(180s 预算)
await() {
  i=0
  while [ "$i" -lt 180 ]; do
    if grep -qF "TEST-RESULT" "$LOG" 2>/dev/null; then return 0; fi
    kill -0 "$QPID" 2>/dev/null || return 0
    i=$((i+1)); sleep 1
  done
}
# 尾部宽限 + 收尸(两段共用)
settle() {
  if kill -0 "$QPID" 2>/dev/null; then
    sleep 3
  fi
  kill "$QPID" 2>/dev/null || true
  wait "$QPID" 2>/dev/null || true
}

boot
await
if [ -n "$RESTART_MARK" ]; then
  settle
  grep -qF "$RESTART_MARK" "$LOG" || {
    echo "FAIL $SC —— 阶段一未到 restart 标记: $RESTART_MARK"
    tail -30 "$LOG"; exit 1
  }
  boot          # 第二段:同场景、同盘(checkpoint/entry 在持久盘上)、日志追加
  # 第二段的 TEST-RESULT 在首行就能 grep 到(阶段一残留)——不能用 await;
  # 等第二段的 pass 行或 QEMU 退出
  i=0
  while [ "$i" -lt 180 ]; do
    if ! kill -0 "$QPID" 2>/dev/null; then break; fi
    if grep -qF "TEST-RESULT pass $SC" "$LOG" 2>/dev/null; then break; fi
    i=$((i+1)); sleep 1
  done
  settle
else
  settle
fi
```

(原实现的内联等待/宽限逻辑删除,由 boot/await/settle 承担;最终判据两行不变。阶段二等待里 `grep "TEST-RESULT pass $SC"` 含场景名,阶段一的 `SUSPEND-PHASE-OK` 不会误触发。)

- [ ] **Step 3: Makefile test 目标追加行(行首 TAB)**

```make
# M3a:deep suspend 跨 QEMU 重启(双阶段;SUSPEND-PHASE-OK 触发重启续跑)
	sh tests/run-qemu.sh deep_suspend /tmp/rongos-deep.log "resumed from tick" SUSPEND-PHASE-OK
```

- [ ] **Step 4: 实测**

```bash
make image
sh tests/run-qemu.sh deep_suspend /tmp/rongos-deep.log "resumed from tick" SUSPEND-PHASE-OK
make test
```

Expected: 单场景 PASS(日志含两段会话与 `resumed from tick N`);make test 七场景全 PASS。

- [ ] **Step 5: Commit**

```bash
git add tests/scenarios/deep_suspend.sh tests/run-qemu.sh Makefile
git commit -m "test(m3a): deep_suspend 跨 QEMU 重启双阶段场景 + run-qemu 重启续跑模式"
```

---

### Task 9: 文档收口(父 spec §10 修订句 + README)

**Files:**
- Modify: `docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md`
- Modify: `README.md`

**Interfaces:** Produces: 文档与实现一致(M3a spec §6 的衔接义务)。

- [ ] **Step 1: 父 spec §10 插句**

在 §10 列表首条(agentd 崩溃 = 系统级故障…)之后插入一条:

```markdown
- **agentd/系统重启**:SUSPENDED(DEEP) agent 存活可 resume(checkpoint 目录 entry.toml 扫描重建,最小持久化);Running agent 丢失(诚实单点对活进程仍然成立);Zombie 不恢复——M3a 修订,取代本节上文"v0 不做 agent 表恢复"的绝对表述
```

- [ ] **Step 2: README deep suspend 行**

先读 README 现状(M2 版场景清单/快速开始结构),在场景清单追加一行(格式随现有表/列表风格):

```markdown
| `deep_suspend` | `agent suspend <aid> deep` → 杀 QEMU → 重启 → `agent resume` 仍见 SUSPENDED deep=1 → resume 后 counter 从 checkpoint 续值 |
```

若 README 有"里程碑"或交付摘要段落,补一句 DEEP suspend 跨重启存活的交付描述(不超过两句,保持既有文风)。

- [ ] **Step 3: 全测 + commit**

Run: `cargo test 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"` → 全绿(文档任务零代码,惯例确认)

```bash
git add docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md README.md
git commit -m "docs(m3a): 父 spec §10 重启语义修订句 + README deep suspend 场景行"
```

---

## 附录 A:派发顺序与依赖

```
Task 1(盘基建)
  → Task 2(ABI v0.2 + 桥接)
    → Task 3(state 穷举 + checkpoint 存储)
      → Task 4+5(合并派发:server 协议 + counter + 集成测试;commit 分两个)
        → Task 6(agsh + 显示口径)
          → Task 7(polish)
            → Task 8(QEMU 双阶段)
              → Task 9(文档收口)
```

严格串行(SDD 纪律:同一时刻至多一个实现者)。Task 6 之后任何时刻可跑 `make test` 回归。

## 附录 B:验证命令速查与预期

| 验证 | 命令 | 预期 |
|---|---|---|
| 全量 cargo | `cargo test 2>&1 \| grep "test result" \| grep -v "0 passed; 0 failed"` | 全绿;基线 31 → 终态 ~37 |
| 零 warning | `cargo build --target x86_64-unknown-linux-musl 2>&1 \| grep -c warning` | 0 |
| 镜像 | `make image` | 成功 |
| 单场景 | `sh tests/run-qemu.sh <sc> /tmp/x.log [pattern] [restart-mark]` | PASS |
| 全场景 | `make test` | 7 场景全 PASS |

## 附录 C:实现者必读的 M2 遗产约束

1. **reaper 单测试约束**:`agentd/tests/` 每文件一个全栈测试;m3_suspend.rs 独立二进制合规;未来加第二个测试前先做 per-pid waitpid 提案。
2. **Rosetta execveat 回退**:容器内走 `/proc/self/fd` 回退分支,QEMU 走 AT_EMPTY_PATH 主路径;DEEP resume 复用 fork_exec,两分支均已被 M2 验证。
3. **锁外 I/O 纪律**:checkpoint/entry 落盘在表锁外("锁内校验+锁外文件",publish 同款)。
4. **显式 waitpid**:suspend checkpoint 处理里的 SIGKILL 后必须显式 waitpid,防 reaper 抢尸进 pending_exits(Task 4 步 5)。
5. **测试时序**:counter tick 500ms;协作窗口轮询 10ms;集成 sleep 取中间值不压边界(M2 checkpoint.sh 的 1.5s 取中教训)。
6. **测试计数审计**:报告里给出逐 crate 计数(abi 5、librongos 5、agsh 8、agentd lib ~10 + 集成 4),与"~37"预期对账,偏差要解释。
