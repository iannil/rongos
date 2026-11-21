# rongos M3b:推理网关 + LLM demo + token 配额 — 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 兑现父 spec §12 M3 余下两件——推理网关(UDS,按 aid 记账)与 LLM demo agent,外加 token 配额强制(exit(3)=QuotaExceeded)。

**Architecture:** 独立 gateway daemon(与 agentd 平级,init watch 循环拉起,死≠系统重启);agent 经 `librongos::llm_call()` 走 UDS 帧协议;账本 gateway 自治持久化(`/var/lib/rongos/gateway/ledger.json`);SO_PEERCRED 防 aid 谎报;上游双模式(anthropic: rustls 直连 / mock: guest 环回 HTTP,确定性判据)。

**Tech Stack:** Rust std + ureq 3(内嵌 Mozilla 根,无需独立证书文件)+ serde;mock-upstream 为纯 std TCP。容器 musl 静态构建(已实证 ring 经 musl-tools 编译通过)。

**Spec:** `docs/superpowers/specs/2026-11-21-rongos-m3b-gateway-design.md`

## Global Constraints

- **POSIX sh**:`tests/run-qemu.sh`、`tests/scenarios/*.sh`、`image/init.sh` 不用 bash 数组/`[[ ]]`;**POSIX make**:recipe 退出码直通(I-1 教训),不接吞码管道
- **容器测试命令**(worktree 内):`docker run --rm --platform linux/amd64 -v <worktree-abs-path>:/w -v $HOME/.cargo/registry:/usr/local/cargo/registry -w /w rongos/build sh -c 'cargo test --target x86_64-unknown-linux-musl --offline'`;新依赖先在宿主 `cargo fetch` 填 registry(M3a Task 3 教训)
- **ABI v0.3 兼容**:`Quota.tokens` 带 `#[serde(default)]`(v0.1/v0.2 帧可反序列化);`ExitReason::QuotaExceeded` 新变体属同镜像耦合(agent 与 agentd 同镜像交付),无跨版本 wire 兼容承诺——与 M3a `Suspended{deep}` 同性质的已接受破坏,测试注释写明
- **errno 复用**:gateway 配额拒绝 = `EAGAIN`(ABI 既有语义"配额拒绝");谎报 aid/无户头 = `EPERM`;上游错误 = code 0(经 librongos `err_from` 风格落 `Io`)
- **退出码约定**:`abi::EXIT_QUOTA: i32 = 3`;agentd `mark_zombie` 仅在无登记原因(Normal)且 `signal==None && code==Some(3)` 时映射 `QuotaExceeded`
- **entry.toml 不变式不动**(M3a §3.3):token 余额在 gateway ledger;entry.toml 的 quota 字段序列化自动携带 tokens(声明值),两本账各管各的
- **SO_PEERCRED 只验 LlmCall**:Register/Unregister 是 agentd→gateway 信任通道(v0 单用户 root);校验在 gateway accept 循环取 `peer_cred().pid`,经 procexport pid= 行反查 aid 与消息 aid 比对,零 agentd 改动
- **固定值**:gateway sock `/run/rongos/gateway.sock`(env `RONGOS_GATEWAY_SOCK` 覆盖);mock 上游 `http://127.0.0.1:8300`;ledger `/var/lib/rongos/gateway/ledger.json`;cmdline 键 `rongos_llm=mock|anthropic`(缺省 anthropic)、`rongos_llm_probe=1`;模型缺省 `claude-sonnet-5-5`(env `RONGOS_LLM_MODEL`)
- **key 不入 git**:Makefile image 目标在打包前从宿主 `ANTHROPIC_API_KEY` 条件拷 `build/fs/.anthropic_key`(0600;build/ 已 git-ignore);测试镜像永不携带
- **测试卫生**:agentd/tests 每文件一个全栈 #[test](reaper waitpid(-1) 进程全局约束,M2 Task 10);新集成测试一律新文件;全量测试 ≥50(预期 abi 6 + gateway 4 + librongos 6 + agsh 10 + agentd 24)且零 warning
- **显示口径**:quota 元组两处同步扩 `tokens=N`(agsh fmt_info、procexport);state 口径沿用 M3a §3.5(`SUSPENDED deep=1`)
- **测试专用 agent**:新增 `llm-loop`(协作式 LLM 循环,counter 的 LLM 版)——单轮 llm-demo 无法产生"第二次调用被拒"(首调余额恒>0)与"协作 DEEP 深挂起",spec §5 场景②③的被试必须是循环 agent;这是对 spec §2 交付物清单的测试性补充,不进 README 演示
- 仓库注释风格:中文、解释"为什么"

---

### Task 1: 网络栈基建(slirp + DHCP + Kconfig)

**Files:**
- Modify: `kernel/rongos.cfg`(末尾追加)
- Modify: `image/init.sh`(mkdir 行后插网络段)
- Modify: `tests/run-qemu.sh`(boot() 加 `-nic`)
- Create: `tests/scenarios/net_probe.sh`(探针场景,交付为调试资产;**不进 make test 判据**)

**Interfaces:**
- Consumes: 无(纯基建)
- Produces: guest 侧 eth0(10.0.2.15/24)+ lo up + `/etc/resolv.conf`(nameserver 10.0.2.3);Task 3 的 mock 环回/外网直连与 Task 6 场景依赖此基建;run-qemu.sh 所有场景携带 `-nic user,model=virtio-net-pci`

- [ ] **Step 1: rongos.cfg 末尾追加(逐字)**

```
# M3b 网络栈(slirp+DHCP+外网直连)。tinyconfig 菜单闸教训三连(M3a 探针同型):
# INET=IPv4 协议族本体,缺它 AF_INET socket 直接 "Address family not supported";
# PACKET=AF_PACKET 原始套接字(udhcpc DHCP 依赖);NETDEVICES 是 virtio-net 的
# 菜单闸(VIRTIO_MENU 同型),缺任一其下符号整链静默丢弃。
CONFIG_INET=y
CONFIG_PACKET=y
CONFIG_NETDEVICES=y
CONFIG_VIRTIO_NET=y
```

- [ ] **Step 2: init.sh 网络段**

在 `mkdir -p /proc/fs/agents` 行之后、agentd 启动段之前插入(逐字):

```sh
# M3b 网络栈:slirp + DHCP(探针实证:eth0 须显式 admin-up,udhcpc 不代拉;
# initramfs 无 /etc,resolv.conf 落点须先建;mock 上游走 lo,lo 同样须 up)
mkdir -p /etc
ifconfig lo up
ifconfig eth0 up
cat > /run/udhcpc-hook.sh <<'EOF'
#!/bin/sh
case "$1" in
  bound|renew)
    ifconfig "$interface" "$ip" netmask "${subnet:-255.255.255.0}"
    [ -n "$router" ] && route add default gw "$router" 2>/dev/null
    echo "nameserver ${dns:-10.0.2.3}" > /etc/resolv.conf
    ;;
  deconfig) ifconfig "$interface" 0.0.0.0 ;;
esac
EOF
chmod +x /run/udhcpc-hook.sh
udhcpc -i eth0 -q -n -t 5 -s /run/udhcpc-hook.sh >/dev/null 2>&1 \
  || echo "rongos: DHCP 失败(外网 LLM 诚实降级;mock 模式走环回不受影响)"
```

- [ ] **Step 3: run-qemu.sh boot() 加网卡**

`boot()` 的 qemu 参数中 `-kernel` 行之前插一行(逐字;所有场景无差别携带,mock 走环回、无网场景零回归):

```sh
    -nic user,model=virtio-net-pci \
```

- [ ] **Step 4: net_probe.sh 探针场景(全文)**

```sh
#!/bin/sh
# 网络探针(M3b Task 1):slirp/DHCP/DNS/环回/外发 TCP 全链实证,调试资产不进 make test。
# 判据:TEST-RESULT pass net_probe;各分项独立打点不遮蔽。
# 已知限制:busybox wget 无 CA 根,https 项 informational(真实 TLS 归 gateway rustls 栈)。
mkdir -p /tmp /etc
echo "[probe] dhcp:"
cat > /run/udhcpc-hook.sh <<'EOF'
#!/bin/sh
case "$1" in
  bound|renew)
    ifconfig "$interface" "$ip" netmask "${subnet:-255.255.255.0}"
    [ -n "$router" ] && route add default gw "$router" 2>/dev/null
    echo "nameserver ${dns:-10.0.2.3}" > /etc/resolv.conf
    ;;
  deconfig) ifconfig "$interface" 0.0.0.0 ;;
esac
EOF
chmod +x /run/udhcpc-hook.sh
ifconfig lo up
ifconfig eth0 up
udhcpc -i eth0 -q -n -t 5 -s /run/udhcpc-hook.sh >/dev/null 2>&1 \
  && echo "[probe] DHCP OK" || echo "[probe] DHCP FAILED rc=$?"
echo "[probe] eth0: $(ifconfig eth0 | grep 'inet ')"
echo "[probe] resolv: $(cat /etc/resolv.conf 2>/dev/null)"
nslookup api.anthropic.com >/dev/null && echo "[probe] DNS OK" || echo "[probe] DNS FAILED rc=$?"
mkdir -p /tmp/www && echo probe-ok > /tmp/www/index.html
httpd -f -p 8300 -h /tmp/www >/dev/null 2>&1 &
sleep 1
wget -O - http://127.0.0.1:8300/ && echo "[probe] LOOPBACK OK" || echo "[probe] LOOPBACK FAILED rc=$?"
nc -w 3 api.anthropic.com 443 </dev/null >/dev/null \
  && echo "[probe] TCP443 OK" || echo "[probe] TCP443 FAILED rc=$?"
echo "[probe] tls(informational):"
wget -T 10 -O /dev/null https://api.anthropic.com/v1/messages 2>&1 | head -2
echo "TEST-RESULT pass net_probe"
```

- [ ] **Step 5: 构建并验收探针(判据,与附录 C 一致)**

```bash
make image && sh tests/run-qemu.sh net_probe /tmp/rongos-netprobe.log "TEST-RESULT pass net_probe"
```

预期 `PASS net_probe`,且日志含 `DHCP OK`/`inet addr:10.0.2.15`/`nameserver 10.0.2.3`/`DNS OK`/`LOOPBACK OK`/`TCP443 OK`。

- [ ] **Step 6: 提交**

```bash
git add kernel/rongos.cfg image/init.sh tests/run-qemu.sh tests/scenarios/net_probe.sh
git commit -m "feat(m3b): 网络栈基建——INET/PACKET/NETDEVICES/VIRTIO_NET 四符号、init DHCP 段、run-qemu slirp 透传、探针场景"
```

---

### Task 2: ABI v0.3(gateway 契约 + Quota.tokens + QuotaExceeded)

**Files:**
- Modify: `abi/src/lib.rs`

**Interfaces:**
- Consumes: 无依赖(纯契约)
- Produces: `Quota.tokens: u64`(serde default);`ExitReason::QuotaExceeded`;`pub const EXIT_QUOTA: i32 = 3`;`GatewayRequest::{Register{aid,parent,declared}, Unregister{aid}, LlmCall{aid,system,prompt,max_tokens}}`;`GatewayResponse::{LlmResult{ok,text,input_tokens,output_tokens}, Ok, Err{code,message}}`(`Err.code` 类型沿用既有 `Response::Err.code` 的字段类型);`GATEWAY_SOCK_PATH`/`gateway_sock_path()`(RONGOS_GATEWAY_SOCK 覆盖,与 `sock_path()` 同构)。Task 3/4/5 全部消费

- [ ] **Step 1: 写失败测试(abi/src/lib.rs tests 模块追加)**

```rust
    #[test]
    fn v03_gateway_contract_and_quota_tokens() {
        // GatewayRequest/Response 帧往返
        let req = GatewayRequest::LlmCall {
            aid: 2, system: "s".into(), prompt: "p".into(), max_tokens: 64,
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayRequest::LlmCall { aid: 2, max_tokens: 64, .. }));

        let resp = GatewayResponse::LlmResult { ok: true, text: "t".into(), input_tokens: 100, output_tokens: 20 };
        let mut buf = Vec::new();
        write_msg(&mut buf, &resp).unwrap();
        let back: GatewayResponse = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayResponse::LlmResult { ok: true, input_tokens: 100, output_tokens: 20, .. }));

        // Register 帧
        let mut buf = Vec::new();
        write_msg(&mut buf, &GatewayRequest::Register { aid: 3, parent: 0, declared: 130 }).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayRequest::Register { aid: 3, parent: 0, declared: 130 }));

        // Quota.tokens serde default:v0.2 旧帧(无 tokens)必须仍可反序列化且缺省 0
        let legacy = br#"{"cpu_ms":500,"mem_bytes":1024,"wall_ms":0}"#;
        let q: Quota = serde_json::from_slice(legacy).unwrap();
        assert_eq!(q.tokens, 0, "旧帧 tokens 缺省 0(=不限)");
        let mut buf = Vec::new();
        write_msg(&mut buf, &Quota { cpu_ms: 1, mem_bytes: 2, wall_ms: 3, tokens: 130 }).unwrap();
        let back: Quota = read_msg(&mut buf.as_slice()).unwrap();
        assert_eq!(back.tokens, 130);

        // QuotaExceeded 变体:同镜像耦合(无 wire 兼容承诺,M3a Suspended{deep} 同性质)
        let st = ExitStatus { code: Some(3), signal: None, reason: ExitReason::QuotaExceeded };
        let mut buf = Vec::new();
        write_msg(&mut buf, &st).unwrap();
        let back: ExitStatus = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back.reason, ExitReason::QuotaExceeded));
        assert_eq!(EXIT_QUOTA, 3);
    }
```

- [ ] **Step 2: 跑红**

容器命令(Global Constraints)→ 预期 E0425/找不到类型(编译红)。

- [ ] **Step 3: 最小实现(abi/src/lib.rs)**

`Quota` 结构体 `wall_ms` 字段后加(带 serde 属性与注释):

```rust
    /// token 预算(M3b):按 aid 在推理网关记账;0 = 不限
    #[serde(default)]
    pub tokens: u64,
```

同步修两处构造:`Default` impl 加 `tokens: 0`;`unspecified()` 加 `tokens: 0`。
`ExitReason` 的 `Other` 变体前加:

```rust
    /// agent 自愿退出码 3(EXIT_QUOTA)= token 预算耗尽(spec M3b §3.3;
    /// "agent 标记 QUOTA_EXCEEDED 终止"的 OS 化:reason 判定权在 agentd)
    QuotaExceeded,
```

常量区(`EINVAL` 后)加:

```rust
/// gateway UDS 服务地址(M3b;agentd 平级 daemon,init watch 循环拉起)
pub const GATEWAY_SOCK_PATH: &str = "/run/rongos/gateway.sock";
/// agent 自愿退出码 = token 预算耗尽(agentd 映射 ExitReason::QuotaExceeded)
pub const EXIT_QUOTA: i32 = 3;

/// 可被环境变量覆盖的网关地址(测试注入用,与 sock_path 同构)
pub fn gateway_sock_path() -> String {
    std::env::var("RONGOS_GATEWAY_SOCK").unwrap_or_else(|_| GATEWAY_SOCK_PATH.to_string())
}
```

`Request` 枚举后加两个枚举(`code` 字段类型照抄既有 `Response::Err` 的 `code`):

```rust
/// gateway UDS 帧协议(M3b §3.1;编码复用 4 字节长度前缀 + JSON)。
/// LlmCall 由 agent 发起(aid 经 SO_PEERCRED 核验,§3.4);Register/Unregister
/// 由 agentd 发起(信任通道,v0 单用户 root,不做 cred 校验)。
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum GatewayRequest {
    /// spawn/adopt 后开户:declared 为解析后的声明值(0=不限);幂等(已有户头不覆盖)
    Register { aid: Aid, parent: Aid, declared: u64 },
    /// 直杀/树杀/wall 超时后注销(fire-and-forget;残户无害,aid 单调不复用)
    Unregister { aid: Aid },
    /// 单轮调用:余额≤0 拒绝(EAGAIN);响应后按 usage 扣账(末笔允许透支)
    LlmCall { aid: Aid, system: String, prompt: String, max_tokens: u32 },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum GatewayResponse {
    /// 成功结果(ok 恒为 true,保留字段为将来流式/部分成功留位而不改帧型;
    /// 拒绝/上游错误一律走 Err——简化消费方匹配)
    LlmResult { ok: bool, text: String, input_tokens: u64, output_tokens: u64 },
    Ok,
    Err { code: u16, message: String },
}
```

- [ ] **Step 4: 跑绿(容器;abi 5→6)→ 零 warning**
- [ ] **Step 5: 提交**

```bash
git add abi/src/lib.rs
git commit -m "feat(m3b): ABI v0.3——GatewayRequest/Response、Quota.tokens(default 兼容)、QuotaExceeded、EXIT_QUOTA"
```

---

### Task 3: gateway crate(记账 + 双上游 + SO_PEERCRED)+ mock-upstream

**Files:**
- Create: `gateway/Cargo.toml`、`gateway/src/lib.rs`、`gateway/src/ledger.rs`、`gateway/src/cred.rs`、`gateway/src/upstream.rs`、`gateway/src/main.rs`、`gateway/src/bin/mock-upstream.rs`
- Modify: `Cargo.toml`(workspace members + workspace.dependencies 加 `ureq = "3"`)
- Modify: `Makefile`(image 目标:cp gateway/mock-upstream + key 条件拷)
- Modify: `image/init.sh`(gateway/mock 拉起段)

**Interfaces:**
- Consumes: Task 2 全部产物
- Produces: `gateway::run(sock_path: &Path, proc_dir: &Path, ledger_path: &Path, cfg: Config) -> std::io::Result<()>` 与 `gateway::Config { upstream_url: String, api_key: Option<String>, model: String, probe: bool }`(Task 4 宿主集成测试直接消费);bin `gateway`(env 装配)/bin `mock-upstream`(env `MOCK_TEXT`/`MOCK_INPUT`/`MOCK_OUTPUT`,缺省 mock-reply/100/20);`gateway::ledger::handle(ledger, proc_dir, peer_pid: Option<u32>, ledger_path, cfg, upstream, req) -> GatewayResponse`(纯逻辑入口,单元可测)

- [ ] **Step 0: 宿主依赖预取(新依赖唯一入口)**

```bash
cargo fetch   # 填 $HOME/.cargo/registry,容器 --offline 依赖此步(M3a Task 3 教训)
```

- [ ] **Step 1: workspace 与 gateway/Cargo.toml**

workspace members 加 `"gateway"`;`[workspace.dependencies]` 加 `ureq = "3"`。

`gateway/Cargo.toml`:

```toml
[package]
name = "gateway"
version = "0.1.0"
edition = "2021"

[lib]
name = "gateway"
path = "src/lib.rs"

[[bin]]
name = "gateway"
path = "src/main.rs"

[[bin]]
name = "mock-upstream"
path = "src/bin/mock-upstream.rs"

[dependencies]
abi = { workspace = true }
serde = { workspace = true }
serde_json = { workspace = true }
ureq = { workspace = true }
```

- [ ] **Step 2: ledger.rs(实现+测试同文件;红相以全量编译错呈现)**

```rust
//! token 账本(spec M3b §3.3):内存 HashMap + ledger.json 原子持久化(tmp+rename)。
//! gateway 单线程处理,无锁;"OS 记的账 OS 存"——账本自治持久化,与 agentd
//! scan_suspended 同哲学;崩溃窗口丢最近一笔记账,与 fsync 观察项同档(内核化裁定)。

use abi::{Aid, GatewayRequest, GatewayResponse};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const LEDGER_PATH: &str = "/var/lib/rongos/gateway/ledger.json";

/// remaining:None = 不限(declared 0);Some(i64) = 余额,末笔透支可为负
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Account {
    pub parent: Aid,
    pub remaining: Option<i64>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Ledger {
    pub accounts: HashMap<Aid, Account>,
}

impl Ledger {
    /// Register 开户(spec §3.3):min(父余额, declared);declared 0=不限。
    /// 幂等:已有户头不覆盖——重启恢复语义(DEEP resume 后 agentd adopt 再 Register,
    /// 盘上余额必须原样保留)。消耗只扣子账户,父账户不动。
    /// 父无户头按不限处理 + 警告(fail-open 裁定:父缺席是 gateway 账本丢失等
    /// 异常态,fail-closed 会把阻断连锁到全部子代;残户危害有限且 aid 单调)。
    pub fn register(&mut self, aid: Aid, parent: Aid, declared: u64) -> String {
        if self.accounts.contains_key(&aid) {
            return format!("register aid={aid} 已有户头,幂等忽略(保护恢复余额)");
        }
        let remaining = match self.accounts.get(&parent).map(|a| a.remaining) {
            None if parent == 0 => opt_min(None, declared),
            None => {
                eprintln!("gateway: 父 {parent} 无户头,子 {aid} 按 declared 开户(fail-open)");
                opt_min(None, declared)
            }
            Some(p) => opt_min(p, declared),
        };
        self.accounts.insert(aid, Account { parent, remaining });
        format!("register aid={aid} remaining={}", fmt_rem(remaining))
    }

    pub fn unregister(&mut self, aid: Aid) -> String {
        match self.accounts.remove(&aid) {
            Some(_) => format!("unregister aid={aid}"),
            None => format!("unregister aid={aid} 无户头(忽略)"),
        }
    }

    /// None = 无户头(拒绝,EPERM 语义);Some(None) = 不限;Some(Some(b)) = 余额
    pub fn balance(&self, aid: Aid) -> Option<Option<i64>> {
        self.accounts.get(&aid).map(|a| a.remaining)
    }

    /// 扣账(响应成功后);不限账户不减,有限账户可透支为负(spec §3.3 末笔透支)
    pub fn debit(&mut self, aid: Aid, tokens: u64) -> String {
        match self.accounts.get_mut(&aid) {
            Some(a) if a.remaining.is_some() => {
                let r = a.remaining.unwrap() - tokens as i64;
                a.remaining = Some(r);
                format!("debit aid={aid} remaining={r}")
            }
            Some(a) => format!("debit aid={aid} 不限,不扣"),
            None => format!("debit aid={aid} 无户头(忽略)"),
        }
    }
}

fn opt_min(parent: Option<i64>, declared: u64) -> Option<i64> {
    match (parent, declared) {
        (None, 0) => None,                      // 父不限 + 子不限 = 不限
        (None, d) => Some(d as i64),            // 父不限 → 子声明
        (Some(p), 0) => Some(p),                // 子不限 → 被父封顶
        (Some(p), d) => Some(p.min(d as i64)),  // 双限取 min
    }
}

fn fmt_rem(r: Option<i64>) -> String {
    match r {
        None => "unlimited".into(),
        Some(v) => v.to_string(),
    }
}

/// 读账本:缺失/损坏 → 空账本 + 警告(诚实降级;Register 幂等重建由 agentd 侧补偿)
pub fn load(path: &Path) -> Ledger {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("gateway: 账本损坏({e}),按空账本启动");
                Ledger::default()
            }
        },
        Err(_) => Ledger::default(),
    }
}

/// 原子写(tmp+rename;唯一 tmp 名,单线程下防御性保留 M3a 惯用法)
pub fn store(path: &Path, ledger: &Ledger) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body = serde_json::to_vec(ledger).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// 单连接处理(纯逻辑入口,SO_PEERCRED 的 pid 由 accept 循环传入)。
/// LlmCall 流程:① 身份(消息 aid 不可谎报,spec §3.4)→ ② 预算(无户头 EPERM、
/// 余额≤0 EAGAIN)→ ③ 上游调用 → ④ 扣账+落盘。Register/Unregister 是 agentd
/// 信任通道,不做 cred 校验。
pub fn handle(
    ledger: &mut Ledger,
    proc_dir: &Path,
    peer_pid: Option<u32>,
    ledger_path: &Path,
    cfg: &crate::Config,
    upstream: &dyn Fn(&crate::Config, &str, &str, u32) -> Result<(String, u64, u64), String>,
    req: GatewayRequest,
) -> GatewayResponse {
    match req {
        GatewayRequest::Register { aid, parent, declared } => {
            eprintln!("{}", ledger.register(aid, parent, declared));
            if let Err(e) = store(ledger_path, ledger) {
                eprintln!("gateway: 账本落盘失败: {e}");
            }
            GatewayResponse::Ok
        }
        GatewayRequest::Unregister { aid } => {
            eprintln!("{}", ledger.unregister(aid));
            if let Err(e) = store(ledger_path, ledger) {
                eprintln!("gateway: 账本落盘失败: {e}");
            }
            GatewayResponse::Ok
        }
        GatewayRequest::LlmCall { aid, system, prompt, max_tokens } => {
            // ① 身份:对端 pid 经 procexport 反查 aid,与消息 aid 比对
            let verified = peer_pid
                .and_then(|p| crate::cred::aid_for_pid(proc_dir, p))
                .is_some_and(|a| a == aid);
            if !verified {
                return GatewayResponse::Err {
                    code: abi::EPERM,
                    message: format!("SO_PEERCRED 校验失败: aid={aid} 与对端进程不符"),
                };
            }
            // ② 预算:无户头 EPERM;余额≤0 EAGAIN(ABI 既有语义"配额拒绝")
            match ledger.balance(aid) {
                None => GatewayResponse::Err { code: abi::EPERM, message: format!("aid={aid} 无户头(记账缺席)") },
                Some(Some(b)) if b <= 0 => {
                    GatewayResponse::Err { code: abi::EAGAIN, message: "quota exceeded".into() }
                }
                _ => match upstream(cfg, &system, &prompt, max_tokens) {
                    Err(e) => GatewayResponse::Err { code: 0, message: format!("upstream: {e}") },
                    Ok((text, it, ot)) => {
                        ledger.debit(aid, it + ot);
                        if let Err(e) = store(ledger_path, ledger) {
                            eprintln!("gateway: 账本落盘失败: {e}");
                        }
                        GatewayResponse::LlmResult { ok: true, text, input_tokens: it, output_tokens: ot }
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    fn cfg() -> Config {
        Config { upstream_url: "http://x".into(), api_key: None, model: "m".into(), probe: false }
    }
    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gw-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ledger_register_min_debit_and_persist() {
        let mut l = Ledger::default();
        // min 四象限(spec §3.3 继承):父不限/父有限/子不限/双限
        assert!(l.register(1, 0, 0).contains("unlimited"));   // 父不限+子不限
        assert!(l.register(2, 0, 130).contains("130"));       // 父不限 → 子声明
        assert!(l.register(3, 2, 0).contains("130"));         // 子不限 → 被父封顶
        assert!(l.register(4, 2, 50).contains("50"));         // 双限取 min(130,50)
        // 幂等:已有户头不覆盖(重启恢复语义)
        l.debit(2, 120);
        assert_eq!(l.balance(2), Some(Some(10)));
        assert!(l.register(2, 0, 999).contains("已有户头"));
        assert_eq!(l.balance(2), Some(Some(10)), "幂等必须保护余额");
        // 末笔透支为负(spec §3.3);拒绝判定在 handle(见下一测试)
        l.debit(2, 120);
        assert_eq!(l.balance(2), Some(Some(-110)));
        l.unregister(2);
        assert_eq!(l.balance(2), None);
        // persist round-trip + 损坏容忍
        let d = tmp_dir("ledger");
        let p = d.join("ledger.json");
        store(&p, &l).unwrap();
        let back = load(&p);
        assert_eq!(back.accounts.get(&1), Some(&Account { parent: 0, remaining: None }));
        std::fs::write(&p, "not-json").unwrap();
        assert_eq!(load(&p).accounts.len(), 0, "损坏按空账本");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn handle_rejects_depleted_and_spoofed_aid() {
        let d = tmp_dir("handle");
        let agents = d.join("agents");
        // procexport 形态 fixture:aid5↔pid4242,aid6↔pid4243
        std::fs::create_dir_all(agents.join("5")).unwrap();
        std::fs::create_dir_all(agents.join("6")).unwrap();
        std::fs::write(agents.join("5"), "aid=5\nparent=0\nname=x\nstate=Running\npid=4242\n").unwrap();
        std::fs::write(agents.join("6"), "aid=6\nparent=0\nname=y\nstate=Running\npid=4243\n").unwrap();
        let led = d.join("ledger.json");
        // 余额耗尽:余额 -120 ≤0 → EAGAIN,且上游不被调用、不再扣账
        let mut l = Ledger::default();
        l.register(5, 0, 130);
        l.debit(5, 250);
        let noop = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Err("上游不应被调用".into())
        };
        let resp = handle(&mut l, &agents, Some(4242), &led, &cfg(), &noop,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code, .. } if code == abi::EAGAIN));
        assert_eq!(l.balance(5), Some(Some(-120)));
        // 谎报:pid=4242 属 aid5,消息却称 aid7 → EPERM
        let resp = handle(&mut l, &agents, Some(4242), &led, &cfg(), &noop,
            GatewayRequest::LlmCall { aid: 7, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        // 正常路径:身份匹配+余额充足 → fake 上游成功 → 扣 120
        let mut l2 = Ledger::default();
        l2.register(6, 0, 130);
        let fake = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Ok(("ok".into(), 100, 20))
        };
        let resp = handle(&mut l2, &agents, Some(4243), &led, &cfg(), &fake,
            GatewayRequest::LlmCall { aid: 6, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::LlmResult { ok: true, ref text, input_tokens: 100, output_tokens: 20 } if text == "ok"));
        assert_eq!(l2.balance(6), Some(Some(10)));
        assert!(std::fs::read_to_string(&led).unwrap().contains(r#""remaining":10"#), "成功后落盘");
        std::fs::remove_dir_all(&d).ok();
    }
}
```

- [ ] **Step 3: cred.rs / upstream.rs / lib.rs / main.rs / mock-upstream(全文)**

`gateway/src/cred.rs`:

```rust
//! SO_PEERCRED 身份校验(spec M3b §3.4):对端 pid → procexport pid= 行反查 aid,
//! 与消息 aid 比对。零 agentd 改动(proc 文件即事实源);v0 单用户 root,uid 不比。
//! 扫描代价 O(agent 数),原型可接受。

use abi::Aid;
use std::path::Path;

/// pid → aid;找不到返回 None(调用方拒绝)。aid 取目录名,匹配取 pid= 行值。
pub fn aid_for_pid(proc_dir: &Path, pid: u32) -> Option<Aid> {
    for e in std::fs::read_dir(proc_dir).ok()?.flatten() {
        let aid = e.file_name().to_string_lossy().parse::<Aid>().ok();
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        for line in text.lines() {
            if let Some(p) = line.strip_prefix("pid=") {
                if p == pid.to_string() {
                    return aid;
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aid_for_pid_maps_procexport_layout() {
        let dir = std::env::temp_dir().join(format!("gw-cred-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("7")).unwrap();
        std::fs::create_dir_all(dir.join("12")).unwrap();
        std::fs::write(dir.join("7"), "aid=7\nparent=0\nname=x\nstate=Running\npid=4242\n").unwrap();
        std::fs::write(dir.join("12"), "aid=12\nparent=0\nname=y\nstate=SUSPENDED deep=1\npid=none\n").unwrap();
        assert_eq!(aid_for_pid(&dir, 4242), Some(7));
        assert_eq!(aid_for_pid(&dir, 99), None, "无此 pid 必须拒绝");
        std::fs::remove_dir_all(&dir).ok();
    }
}
```

`gateway/src/upstream.rs`:

```rust
//! 上游调用(spec M3b §3.2):anthropic(rustls,WebPki 内嵌根)与 mock(明文)
//! 统一 Anthropic Messages 请求/响应形状——mock-upstream 产同形 JSON,解析单轨。

use crate::Config;

/// 发起调用,返回 (text, input_tokens, output_tokens)。错误一律 String(含状态码),
/// 由 handle 包成 GatewayResponse::Err{code:0}。
pub fn call_messages(cfg: &Config, system: &str, prompt: &str, max_tokens: u32) -> Result<(String, u64, u64), String> {
    let agent = build_agent();
    let body = serde_json::json!({
        "model": cfg.model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": [{ "role": "user", "content": prompt }],
    })
    .to_string();
    let mut req = agent
        .post(&cfg.upstream_url)
        .header("content-type", "application/json");
    // mock(环回)不带凭据头;anthropic 缺 key 时仍发无凭据请求——上游 401 即诚实错误向上
    if !cfg.upstream_url.starts_with("http://127.0.0.1") {
        if let Some(k) = &cfg.api_key {
            req = req.header("x-api-key", k).header("anthropic-version", "2023-06-01");
        }
    }
    match req.send(body) {
        Ok(mut resp) => {
            let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
            parse_message_response(&text)
        }
        // ureq v3:非 2xx → Err(StatusCode(code, resp))——401/403 是上游诚实回绝
        Err(ureq::Error::StatusCode(code, mut resp)) => {
            let detail = resp.body_mut().read_to_string().unwrap_or_default();
            Err(format!("http {code}: {}", truncate(&detail, 200)))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// 探针自检(spec §3.7):无凭据外发,401/403 = DNS+TCP+TLS+HTTP 全通。
/// 返回进程退出码(0=通)。
pub fn probe(cfg: &Config) -> i32 {
    match call_messages(cfg, "probe", "probe", 8) {
        Err(e) if e.contains("http 401") || e.contains("http 403") => {
            println!("PROBE-OK {e}");
            0
        }
        other => {
            println!("PROBE-FAIL {other:?}");
            1
        }
    }
}

fn build_agent() -> ureq::Agent {
    // WebPki(Mozilla 根)是 RootCerts 默认值——静态内嵌,不依赖 guest 证书文件
    ureq::Agent::new_with_config(ureq::Agent::config_builder().build())
}

/// Anthropic Messages 响应 → (content[0].text, usage.input_tokens, usage.output_tokens)
fn parse_message_response(body: &str) -> Result<(String, u64, u64), String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("响应非 JSON: {e}"))?;
    let text = v["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("响应缺 content[0].text: {}", truncate(body, 200)))?
        .to_string();
    let it = v["usage"]["input_tokens"].as_u64().ok_or("响应缺 usage.input_tokens")?;
    let ot = v["usage"]["output_tokens"].as_u64().ok_or("响应缺 usage.output_tokens")?;
    Ok((text, it, ot))
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anthropic_and_mock_response_shape() {
        // mock-upstream 产的同形 JSON(mock 模式确定性判据的解析单轨)
        let body = serde_json::json!({
            "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock",
            "content": [{ "type": "text", "text": "mock-reply" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 100, "output_tokens": 20 }
        })
        .to_string();
        let (text, it, ot) = parse_message_response(&body).unwrap();
        assert_eq!((text.as_str(), it, ot), ("mock-reply", 100, 20));
        assert!(parse_message_response("{\"bad\":1}").is_err());
    }
}
```

`gateway/src/lib.rs`:

```rust
//! gateway:LLM 推理网关(UDS,按 aid 记账;spec M3b §3.1-§3.5)。
//! 与 agentd 平级:agentd 仅 Register/Unregister fire-and-forget;agent 经
//! librongos::llm_call 连入。单线程 accept 循环(YAGNI,上游调用期间串行化)。

pub mod cred;
pub mod ledger;
pub mod upstream;

use abi::{read_msg, write_msg, GatewayRequest, GatewayResponse};
use std::io::Result;
use std::os::unix::net::UnixListener;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Config {
    pub upstream_url: String,
    pub api_key: Option<String>,
    pub model: String,
    /// 探针自检:启动即无凭据外发一次,401/403=链路通,打印后退出(spec §3.7)
    pub probe: bool,
}

pub fn run(sock_path: &Path, proc_dir: &Path, ledger_path: &Path, cfg: Config) -> Result<()> {
    // 探针在 bind 之前:探针进程退出后 watch 循环会再拉起,不留半开 socket
    if cfg.probe {
        std::process::exit(upstream::probe(&cfg));
    }
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    if cfg.upstream_url.starts_with("https://") && cfg.api_key.is_none() {
        // anthropic 无 key:诚实降级——不退出(记账/注册照常),调用时上游 401 向上
        eprintln!("gateway: RONGOS_ANTHROPIC_KEY 未配置,LLM 调用将以 401 诚实失败");
    }
    println!("gateway ready (upstream={})", cfg.upstream_url);
    let mut ledger = ledger::load(ledger_path);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        // SO_PEERCRED 在 accept 层取(peer_cred 属于连接,handle 只收 pid)
        let peer_pid = s.peer_cred().ok().map(|c| c.pid);
        let Ok(req) = read_msg::<GatewayRequest>(&mut s) else { continue };
        eprintln!("gateway: {req:?}");
        let resp = ledger::handle(&mut ledger, proc_dir, peer_pid, ledger_path, &cfg, &upstream::call_messages, req);
        let _ = write_msg(&mut s, &resp);
    }
    Ok(())
}
```

`gateway/src/main.rs`:

```rust
//! gateway bin:env 装配(init.sh 注入;spec M3b §3.2)
use gateway::Config;
use std::path::Path;

fn main() {
    let upstream_url = std::env::var("RONGOS_LLM_UPSTREAM")
        .unwrap_or_else(|_| "https://api.anthropic.com/v1/messages".into());
    let api_key = std::env::var("RONGOS_ANTHROPIC_KEY").ok().filter(|s| !s.is_empty());
    let model = std::env::var("RONGOS_LLM_MODEL").unwrap_or_else(|_| "claude-sonnet-5-5".into());
    let probe = std::env::var("RONGOS_LLM_PROBE").ok().as_deref() == Some("1");
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let cfg = Config { upstream_url, api_key, model, probe };
    if let Err(e) = gateway::run(
        Path::new(abi::GATEWAY_SOCK_PATH),
        Path::new(&proc_dir),
        Path::new(gateway::ledger::LEDGER_PATH),
        cfg,
    ) {
        eprintln!("gateway: {e}");
        std::process::exit(1);
    }
}
```

`gateway/src/bin/mock-upstream.rs`:

```rust
//! mock Anthropic Messages 上游(spec M3b §3.2):固定响应+固定 usage,make test
//! 确定性判据的上游。env 可调:MOCK_TEXT/MOCK_INPUT/MOCK_OUTPUT(缺省 mock-reply/100/20)。
use std::io::{Read, Write};

fn main() {
    let text = std::env::var("MOCK_TEXT").unwrap_or_else(|_| "mock-reply".into());
    let inp: u64 = std::env::var("MOCK_INPUT").ok().and_then(|v| v.parse().ok()).unwrap_or(100);
    let outp: u64 = std::env::var("MOCK_OUTPUT").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
    let l = std::net::TcpListener::bind("127.0.0.1:8300").expect("mock bind 8300");
    loop {
        let Ok(mut s) = l.accept() else { continue };
        // 读到请求头结束即答(mock 不解析请求体;Connection: close 单响应语义)
        let mut buf = [0u8; 4096];
        let mut got = Vec::new();
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let body = serde_json::json!({
            "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock",
            "content": [{ "type": "text", "text": text }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": inp, "output_tokens": outp }
        })
        .to_string();
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = s.write_all(http.as_bytes());
    }
}
```

- [ ] **Step 4: 跑绿(容器;gateway 4 测试)+ 全量零 warning**
- [ ] **Step 5: 镜像接线(init.sh gateway/mock 段 + Makefile)**

Makefile `image` 目标两处:`cp $(RELEASE)/agentd $(RELEASE)/agsh build/fs/` 行改为含 gateway/mock-upstream 四个 bin;cpio 打包步骤之前加 key 条件拷(ANTHROPIC_API_KEY 来自宿主 env,make 自动导入):

```makefile
ifneq ($(ANTHROPIC_API_KEY),)
	printf '%s' '$(ANTHROPIC_API_KEY)' > build/fs/.anthropic_key && chmod 0600 build/fs/.anthropic_key
endif
```

init.sh 在 agentd 启动段之前插(逐字;mock 分支 + anthropic 分支 + 探针):

```sh
# M3b:gateway LLM 推理网关 + mock 上游(死≠系统重启:watch 循环拉起,账本盘上恢复)
mkdir -p /var/lib/rongos/gateway
LLM_MODE=$(sed -n 's/.*rongos_llm=\([a-z]*\).*/\1/p' /proc/cmdline)
GW_ENV=""
if [ "$LLM_MODE" = mock ]; then
  (while :; do /mock-upstream >/dev/null 2>&1; sleep 1; done) &
  GW_ENV="RONGOS_LLM_UPSTREAM=http://127.0.0.1:8300"
elif [ -f /.anthropic_key ]; then
  GW_ENV="RONGOS_ANTHROPIC_KEY=$(cat /.anthropic_key)"
fi
grep -q rongos_llm_probe=1 /proc/cmdline && GW_ENV="$GW_ENV RONGOS_LLM_PROBE=1"
(while :; do env $GW_ENV /gateway || echo "rongos: gateway died — restarting"; sleep 1; done) &
i=0; while [ ! -S /run/rongos/gateway.sock ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i+1)); done
[ -S /run/rongos/gateway.sock ] && echo "rongos: gateway ready" || echo "rongos: gateway 未就绪(LLM 诚实降级)"
```

- [ ] **Step 6: guest TLS 探针一次性实证(spec §3.7 探针②;实证后还原)**

临时在 run-qemu.sh append 加 `rongos_llm_probe=1`(或临时把 init.sh 探针 grep 行改为无条件),跑:

```bash
make image && sh tests/run-qemu.sh net_probe /tmp/rongos-probe2.log "PROBE-OK" && grep "PROBE-OK" /tmp/rongos-probe2.log
```

预期 `PROBE-OK http 401 ...` 或 `http 403`(附录 C 宿主已实测 403)。**实证后立即还原临时改动,不进提交。**

- [ ] **Step 7: 提交**

```bash
git add Cargo.toml Cargo.lock gateway Makefile image/init.sh
git commit -m "feat(m3b): gateway crate——aid 记账/账本原子持久化/双上游/SO_PEERCRED/mock-upstream,init watch 拉起"
```

---

### Task 4: 接线(agentd 通知/agsh quota_tokens/librongos llm_call/QuotaExceeded 映射)

**Files:**
- Modify: `agentd/src/server.rs`(gw_notify + 调用点 + mark_zombie 映射)
- Modify: `agentd/src/manifest.rs`(quota_tokens 合并)
- Modify: `agentd/src/procexport.rs`(tokens 显示)
- Modify: `agsh/src/lib.rs`(quota_tokens 键 + fmt_info tokens + 两个小测试)
- Modify: `librongos/src/lib.rs`(llm_call + wire 测试)
- Modify: `agentd/tests/common/mod.rs`(gw boot 夹具)+ Create: `agentd/tests/m3b_quota.rs`
- Modify: `agentd/Cargo.toml`([dev-dependencies] 加 gateway)
- Modify: `Makefile`(test-cargo 预构建两个 agent bin)

**Interfaces:**
- Consumes: Task 2 全部;Task 3 `gateway::run/Config`;Task 5 的 llm-demo/llm-loop debug 二进制(执行顺序见附录 A:T5 先行)
- Produces: `librongos::llm_call(system: &str, prompt: &str, max_tokens: u32) -> Result<LlmOutput, LlmError>`(`LlmOutput { text: String, input_tokens: u64, output_tokens: u64 }`;`LlmError { Quota, Permission, Io(String) }`——Task 5 消费);agentd spawn/adopt/kill/wall 对 gateway 的通知语义;exit(3)→QuotaExceeded 映射

- [ ] **Step 1: librongos llm_call(fake-server 测试先行,ENV_LOCK 惯用法)**

测试(加进现有 tests 模块):

```rust
    #[test]
    fn llm_call_wire_format_and_quota_mapping() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("librongos-llm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("gw.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_GATEWAY_SOCK", &sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            // 第一连:成功调用(aid 从 RONGOS_AID 自取)
            let (mut c, _) = l.accept().unwrap();
            let req: abi::GatewayRequest = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::GatewayRequest::LlmCall { aid: 8, max_tokens: 32, ref system, ref prompt }
                if system == "sys" && prompt == "hi"), "{req:?}");
            abi::write_msg(&mut c, &abi::GatewayResponse::LlmResult {
                ok: true, text: "reply".into(), input_tokens: 10, output_tokens: 2,
            }).unwrap();
            // 第二连:EAGAIN → Quota
            let (mut c, _) = l.accept().unwrap();
            let _ = abi::read_msg::<abi::GatewayRequest>(&mut c).unwrap();
            abi::write_msg(&mut c, &abi::GatewayResponse::Err { code: abi::EAGAIN, message: "quota exceeded".into() }).unwrap();
        });
        std::env::set_var(abi::ENV_AID, "8");
        let out = llm_call("sys", "hi", 32).unwrap();
        assert_eq!((out.text.as_str(), out.input_tokens, out.output_tokens), ("reply", 10, 2));
        assert_eq!(llm_call("sys", "hi", 32), Err(LlmError::Quota));
        h.join().unwrap();
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_GATEWAY_SOCK");
        // 无网关诚实失败(spec §5 场景④的单元等价):连接失败必须落 Io,绝不冒充 Quota
        std::env::set_var(abi::ENV_AID, "8");
        assert!(matches!(llm_call("s", "p", 8), Err(LlmError::Io(_))));
        std::env::remove_var(abi::ENV_AID);
        let _ = std::fs::remove_dir_all(&dir);
    }
```

实现(加进 librongos/src/lib.rs;`use abi::` 行补 GatewayRequest/GatewayResponse):

```rust
/// LLM 单轮调用结果(spec M3b §3.1)
#[derive(Debug, PartialEq)]
pub struct LlmOutput {
    pub text: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug, PartialEq)]
pub enum LlmError {
    /// EAGAIN:token 预算耗尽,网关拒绝(agent 应 exit(EXIT_QUOTA))
    Quota,
    /// EPERM:无户头/SO_PEERCRED 不符
    Permission,
    Io(String),
}

/// agent 的模型出口(spec 父文档 §5:gateway 是 LLM agent 的模型出口)。
/// aid 由库从 RONGOS_AID 自取(与 checkpoint 同构);连接失败 = gateway 缺席
/// (诚实降级面:脚本 agent 世界不受影响)。
pub fn llm_call(system: &str, prompt: &str, max_tokens: u32) -> Result<LlmOutput, LlmError> {
    install_suspend_handler();
    let aid = self_aid().ok_or_else(|| LlmError::Io("RONGOS_AID 未注入:非 agent 进程不可 llm_call".into()))?;
    let mut s = UnixStream::connect(abi::gateway_sock_path()).map_err(|e| LlmError::Io(e.to_string()))?;
    write_msg(&mut s, &GatewayRequest::LlmCall {
        aid, system: system.to_string(), prompt: prompt.to_string(), max_tokens,
    }).map_err(|e| LlmError::Io(e.to_string()))?;
    let resp: GatewayResponse = read_msg(&mut s).map_err(|e| LlmError::Io(e.to_string()))?;
    match resp {
        GatewayResponse::LlmResult { ok: true, text, input_tokens, output_tokens } => {
            Ok(LlmOutput { text, input_tokens, output_tokens })
        }
        GatewayResponse::Err { code, message } => match code {
            abi::EAGAIN => Err(LlmError::Quota),
            abi::EPERM => Err(LlmError::Permission),
            _ => Err(LlmError::Io(message)),
        },
        _ => Err(LlmError::Io("unexpected gateway response".into())),
    }
}
```

- [ ] **Step 2: agentd gw_notify + 调用点 + mark_zombie 映射**

server.rs 顶部 `use abi::` 补 `GatewayRequest`。四处接线(调用点全部**锁外**):

1. `run()` 里 `adopt_suspended(scanned)` 之前追加(scanned 被 adopt 消费所有权,先循环后 move):

```rust
    // M3b:重建条目批量开户(Register 幂等,gateway 账本在盘时原样保护)
    for (aid, e) in &scanned {
        gw_notify(GatewayRequest::Register { aid: *aid, parent: e.parent, declared: e.quota.tokens });
    }
```

2. do_spawn:`quota` 解析之后、`fork_exec` 之前插(**裁定:同步发送**——账户先于进程存在,消"首调用早于开户"竞速;gateway 单线程,Register 在上游调用间隙即时处理,阻塞仅 spawn 客户端线程且仅当 gateway 正忙于上游调用,原型接受):

```rust
    // M3b:先开户后 spawn(账户先于进程存在,消首调用竞速);同步短连接,
    // gateway 缺席即记账缺席(ENOENT 即返),LLM 世界诚实降级
    gw_notify(GatewayRequest::Register { aid, parent: spec.parent, declared: quota.tokens });
```

3. Kill 臂两分支 terminate 返回 true 后(remove_entry 调用旁同一锁外段)各加:

```rust
                gw_notify(GatewayRequest::Unregister { aid: v });
```
```rust
                gw_notify(GatewayRequest::Unregister { aid });
```

4. 两处 wall 线程闭包(do_spawn 与 resume Ok 臂)的 `terminate(...)` true 分支内各加:

```rust
                gw_notify(GatewayRequest::Unregister { aid });
```

(T7 提炼 arm_wall_timer 时两处合一,提炼函数必须携带本行——见 Task 7。resume 臂**不发** Register:gateway 账本盘上恢复 + Register 幂等,DEEP 链的余额接续不依赖重发,注释一句即可。)

`gw_notify` 函数(顶层任意位置):

```rust
/// M3b:gateway 通知(fire-and-forget 语义:失败仅串口,不重试不阻塞生命周期判定。
/// 同步短连接的原因见 do_spawn 调用点注释;读回执防半开连接噪音)
fn gw_notify(msg: GatewayRequest) {
    let sock = abi::gateway_sock_path();
    match std::os::unix::net::UnixStream::connect(&sock) {
        Ok(mut s) => {
            if let Err(e) = abi::write_msg(&mut s, &msg) {
                eprintln!("gw_notify 写失败: {e}");
            } else {
                let _ = abi::read_msg::<abi::GatewayResponse>(&mut s);
            }
        }
        Err(_) => eprintln!("gw_notify: gateway 不在(记账缺席,LLM 诚实降级)"),
    }
}
```

mark_zombie:`reason` 计算的现有逻辑(pending 优先/oom 检测)保持不动,在其后、`a.exit = Some(...)` 之前插:

```rust
    // M3b(spec §3.3):自愿退出码 3 = QuotaExceeded(ABI EXIT_QUOTA 约定;
    // 仅在无登记原因(Normal)且正常退出时映射——pending/oom 判定权不因它改变)
    if matches!(reason, ExitReason::Normal)
        && decode_sig(status).is_none()
        && decode_code(status) == Some(abi::EXIT_QUOTA)
    {
        reason = ExitReason::QuotaExceeded;
    }
```

映射的正向端到端样本 = Task 4 Step 4 的 m3b_quota ②(llm-loop DEEP 链)。

- [ ] **Step 3: manifest quota_tokens + agsh quota_tokens 键 + 两处 tokens 显示**

manifest.rs:`Manifest` 加 `pub quota_tokens: Option<u64>`(解析跟随现有字段方式);`resolve_quota` 加:

```rust
        tokens: if requested.tokens > 0 { requested.tokens } else { m.quota_tokens.unwrap_or(0) },
```

(tokens 0=不限,默认即 0,无"显式 0 覆盖默认"歧义;**不加进 resolve_spawn_quota 的 inherit 段**——tokens 继承在 gateway Register 侧做 min,agentd 只传声明值。)
procexport.rs `text` 格式串 quota 元组尾加 `,tokens={}`(参数加 `a.quota.tokens`)。
agsh/src/lib.rs 三处:`parse_spawn_rest` match 加 `"quota_tokens" => quota.tokens = v.parse().map_err(|_| format!("quota_tokens 非法: {v}"))?`;`fmt_info` quota 元组尾加 `,tokens={}`;`print_help` 配额键行改 `"  支持的配额键:quota_cpu_ms quota_mem_bytes quota_wall_ms quota_tokens"`。
agsh 测试加两个(现有 tests 模块):

```rust
    #[test]
    fn parse_spawn_rest_quota_tokens_key() {
        let opts = parse_spawn_rest("quota_tokens=130 -- hi").unwrap();
        assert_eq!(opts.quota.tokens, 130);
    }

    #[test]
    fn fmt_info_includes_tokens_in_quota_tuple() {
        let info = abi::AgentInfo {
            aid: 1, parent: 0, name: "x".into(), state: abi::AgentState::Running,
            quota: abi::Quota { cpu_ms: 1, mem_bytes: 2, wall_ms: 3, tokens: 130 }, pid: None, exit: None,
        };
        assert!(fmt_info(&info).contains("tokens=130"));
    }
```

(若 `parse_spawn_rest` 返回类型/字段名与假定的 `opts.quota.tokens` 不符,以现文件实际结构为准适配断言,判据不变:键解析进 quota.tokens、fmt_info 出现 tokens=130。)

- [ ] **Step 4: 宿主全链集成测试 m3b_quota.rs(新文件,单测试)**

`agentd/tests/common/mod.rs` 追加夹具:

```rust
/// M3b:真 gateway 夹具(fake mock 上游,固定 usage 100/20——与 mock-upstream bin 同值)。
/// proc_dir 必须与 agentd 共用:gateway 的 SO_PEERCRED 以 procexport 的 pid= 行为事实源。
#[allow(dead_code)]
pub fn boot_gateway(tmp: &std::path::Path, sock: &std::path::Path) {
    let proc_dir = tmp.join("agents");
    let ledger = tmp.join("gateway-ledger.json");
    let upstream_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut s) = stream else { continue };
                use std::io::{Read, Write};
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = serde_json::json!({
                    "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock",
                    "content": [{ "type": "text", "text": "mock-reply" }],
                    "stop_reason": "end_turn",
                    "usage": { "input_tokens": 100, "output_tokens": 20 }
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(), body
                );
                let _ = s.write_all(http.as_bytes());
            }
        });
        port
    };
    let cfg = gateway::Config {
        upstream_url: format!("http://127.0.0.1:{upstream_port}"),
        api_key: None,
        model: "mock".into(),
        probe: false,
    };
    let pd = proc_dir.clone();
    let led = ledger.clone();
    std::thread::spawn(move || gateway::run(sock, &pd, &led, cfg).unwrap());
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(sock.exists(), "gateway socket 未就绪");
}
```

(`agentd/Cargo.toml` `[dev-dependencies]` 加 `gateway = { path = "../gateway" }`;serde_json agentd 已有。)

`agentd/tests/m3b_quota.rs`(全文):

```rust
//! M3b 全链(宿主,容器):agentd + 真 gateway(假 mock 上游)+ 真二进制。
//! ① llm-demo 成功:预算 130 → exit 0,账本余 10(usage 100+20 的精确函数);
//! ② llm-loop DEEP 链:预算 110 → tick1 透支(-10)→ suspend deep(协作 checkpoint)
//!    → resume → tick2 被拒(余额 -10≤0)→ exit(3) → reason=QuotaExceeded
//!    (10f9638 同构映射的正向样本,宿主侧)。
//! ⚠️ 每测试二进制必须只含一个全栈测试(reaper waitpid(-1) 进程全局,见 common)。
mod common;

use common::{boot_gateway, boot_server, write_bundle};
use std::time::Duration;

#[test]
fn m3b_quota_full_chain() {
    let tmp = std::env::temp_dir().join(format!("rongos-m3b-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    let gw_sock = tmp.join("gateway.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);
    boot_server(&tmp);
    boot_gateway(&tmp, &gw_sock);
    let ledger_path = tmp.join("gateway-ledger.json");
    let demo_bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/llm-demo");
    let loop_bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/llm-loop");
    assert!(std::path::Path::new(demo_bin).exists(), "llm-demo debug 产物缺失(test-cargo 预构建)");
    assert!(std::path::Path::new(loop_bin).exists(), "llm-loop debug 产物缺失(test-cargo 预构建)");

    // ① 成功链
    let bundle1 = write_bundle(&tmp, "llm-demo", demo_bin);
    let aid1 = librongos::spawn(&abi::AgentSpec {
        bundle_path: bundle1,
        parent: 0,
        quota: abi::Quota { tokens: 130, ..abi::Quota::unspecified() },
        inherit: false,
        priority: 0,
        args: vec!["hello".into()],
    }).unwrap();
    let st1 = librongos::wait(aid1).unwrap();
    assert!(matches!(st1.reason, abi::ExitReason::Normal), "{st1:?}");
    assert_eq!(st1.code, Some(0));
    let led_text = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(led_text.contains(r#""remaining":10"#), "账本应余 10: {led_text}");

    // ② DEEP 链:tick1 透支 → deep → resume → tick2 被拒 → exit(3)
    let bundle2 = write_bundle(&tmp, "llm-loop", loop_bin);
    let aid2 = librongos::spawn(&abi::AgentSpec {
        bundle_path: bundle2,
        parent: 0,
        quota: abi::Quota { tokens: 110, ..abi::Quota::unspecified() },
        inherit: false,
        priority: 0,
        args: vec![],
    }).unwrap();
    // tick1 立即执行,llm-loop tick 间睡 500ms——1.5s 后必在 tick 间隙,协作窗口
    std::thread::sleep(Duration::from_millis(1500));
    librongos::suspend(aid2, true).unwrap();
    librongos::resume(aid2).unwrap();
    let st2 = librongos::wait(aid2).unwrap();
    assert_eq!(st2.code, Some(3), "余额≤0 二调应被拒 exit(3): {st2:?}");
    assert!(matches!(st2.reason, abi::ExitReason::QuotaExceeded), "{st2:?}");
    let led_text = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(led_text.contains(r#""remaining":-10"#), "透支后应 -10: {led_text}");

    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_GATEWAY_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
}
```

- [ ] **Step 5: Makefile test-cargo 预构建行**

```makefile
	docker run --rm --platform linux/amd64 -v $(CURDIR):/w \
	  -v $$HOME/.cargo/registry:/usr/local/cargo/registry -w /w $(IMAGE) sh -c \
	  'cargo build -p agent-counter -p agent-llm-demo -p agent-llm-loop --target x86_64-unknown-linux-musl --offline && cargo test --target x86_64-unknown-linux-musl --offline'
```

- [ ] **Step 6: 跑绿 + 提交**

```bash
git add agentd agsh librongos Makefile
git commit -m "feat(m3b): 接线——agentd gw_notify/Register 前置/QuotaExceeded 映射、agsh quota_tokens、librongos llm_call、宿主 DEEP 链全链测试"
```

---

### Task 5: llm-demo + llm-loop 两个 agent(执行序先行于 Task 4,见附录 A)

**Files:**
- Create: `agents/llm-demo/Cargo.toml`、`agents/llm-demo/manifest.toml`、`agents/llm-demo/src/main.rs`
- Create: `agents/llm-loop/Cargo.toml`、`agents/llm-loop/manifest.toml`、`agents/llm-loop/src/main.rs`
- Modify: `Cargo.toml`(members 加 `"agents/llm-demo"`、`"agents/llm-loop"`)
- Modify: `Makefile`(bins 循环加两个 agent)

**Interfaces:**
- Consumes: `librongos::llm_call`(Task 4)、`abi::EXIT_QUOTA`、librongos checkpoint 组(checkpoint_path/checkpoint_suspend/suspend_requested/clear_suspend_requested)
- Produces: bundle `/agents/llm-demo`(args=prompt,单轮)与 `/agents/llm-loop`(无参循环,测试被试);二者 bin 名与包名:agent-llm-demo→llm-demo、agent-llm-loop→llm-loop

- [ ] **Step 1: llm-demo 三文件(全文)**

`agents/llm-demo/manifest.toml`(spec §3.6:manifest 声明 quota.tokens,spawn 侧可覆盖):

```toml
name = "llm-demo"
entry = "agent"
quota_tokens = 1000
```

`agents/llm-demo/Cargo.toml`:

```toml
[package]
name = "agent-llm-demo"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "llm-demo"
path = "src/main.rs"

[dependencies]
abi = { workspace = true }
librongos = { workspace = true }
```

`agents/llm-demo/src/main.rs`:

```rust
//! llm-demo:单轮 LLM 演示 agent(spec M3b §3.6)。
//! args = prompt;成功打印回复与 usage,exit 0;配额拒绝 exit(3)(EXIT_QUOTA,
//! agentd 映射 QuotaExceeded);上游/连接错误 exit 1(诚实失败,不冒充配额语义)。
use librongos::LlmError;

const SYSTEM: &str = "You are a demo agent inside rongos, a research OS where agents are first-class citizens. Answer concisely.";
const MAX_TOKENS: u32 = 256;

fn main() {
    // 统一纪律(M3a counter 同款):启动首行预装 SIGUSR1 handler
    librongos::install_suspend_handler();
    let prompt = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    if prompt.is_empty() {
        eprintln!("llm-demo: 用法 <prompt>");
        std::process::exit(1);
    }
    match librongos::llm_call(SYSTEM, &prompt, MAX_TOKENS) {
        Ok(out) => {
            println!("{}", out.text);
            println!("[tokens] input={} output={}", out.input_tokens, out.output_tokens);
        }
        Err(LlmError::Quota) => {
            eprintln!("llm-demo: quota exceeded");
            std::process::exit(abi::EXIT_QUOTA);
        }
        Err(e) => {
            eprintln!("llm-demo: llm_call 失败: {e:?}");
            std::process::exit(1);
        }
    }
}
```

- [ ] **Step 2: llm-loop 三文件(全文;counter 的 LLM 版,spec §5 场景②③被试)**

`agents/llm-loop/manifest.toml`:

```toml
name = "llm-loop"
entry = "agent"
```

`agents/llm-loop/Cargo.toml`:

```toml
[package]
name = "agent-llm-loop"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "llm-loop"
path = "src/main.rs"

[dependencies]
abi = { workspace = true }
librongos = { workspace = true }
```

`agents/llm-loop/src/main.rs`:

```rust
//! llm-loop:协作式 LLM 循环 agent(测试被试;不进 README 演示)。
//! counter 的 LLM 版:每 tick 一次 llm_call,tick 间睡 500ms;SUSPEND_FLAG 置位时
//! checkpoint_suspend(tick)——DEEP 深挂起/跨重启恢复与 counter 完全同构。
//! 单轮 llm-demo 首调余额恒>0(末笔透支),永远到不了"第二次调用被拒"与
//! "协作深挂起"两个判据,故测试场景用本 agent。
use librongos::LlmError;

const SYSTEM: &str = "You are a test agent inside rongos. Answer with one short sentence.";
const MAX_TOKENS: u32 = 64;

fn main() {
    librongos::install_suspend_handler();
    // checkpoint payload = 已完成的 tick 数;恢复后从下一 tick 继续(counter 同构)
    let mut tick: u32 = std::fs::read_to_string(librongos::checkpoint_path())
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if tick > 0 {
        println!("resumed from tick {tick}");
    }
    loop {
        tick += 1;
        match librongos::llm_call(SYSTEM, &format!("call {tick}"), MAX_TOKENS) {
            Ok(out) => println!("tick {tick}: {} [tokens] in={} out={}", out.text, out.input_tokens, out.output_tokens),
            Err(LlmError::Quota) => {
                eprintln!("llm-loop: quota exceeded at tick {tick}");
                std::process::exit(abi::EXIT_QUOTA);
            }
            Err(e) => {
                eprintln!("llm-loop: llm_call 失败: {e:?}");
                std::process::exit(1);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        if librongos::suspend_requested() {
            if let Err(e) = librongos::checkpoint_suspend(&tick.to_string()) {
                eprintln!("llm-loop: checkpoint 失败: {e:?}");
            }
            librongos::clear_suspend_requested();
        }
    }
}
```

- [ ] **Step 3: Makefile bins 循环改**

`for a in echo counter longrun memhog spin parent ckpt; do` → `for a in echo counter longrun memhog spin parent ckpt llm-demo llm-loop; do`

- [ ] **Step 4: 容器跑绿(编译+全量)+ 提交**

```bash
git add Cargo.toml Makefile agents/llm-demo agents/llm-loop
git commit -m "feat(m3b): llm-demo 单轮演示 agent + llm-loop 协作测试 agent(EXIT_QUOTA 退出约定)"
```

---

### Task 6: QEMU llm_tokens 场景(三步)+ make test 收口

**Files:**
- Create: `tests/scenarios/llm_tokens.sh`
- Modify: `tests/run-qemu.sh`(append 加 `rongos_llm=mock`)
- Modify: `Makefile`(test 目标加第 8 行)

**Interfaces:**
- Consumes: Task 1 网络、Task 3 gateway/mock bins、Task 4 接线、Task 5 两个 agent
- Produces: make test 第八场景(PATTERN `reason=QuotaExceeded`,RESTART_MARK `SUSPEND-PHASE-OK`)

- [ ] **Step 1: run-qemu.sh append 行改(逐字)**

`-append "console=ttyS0 rongos_test=$SC panic=-1"` → `-append "console=ttyS0 rongos_test=$SC rongos_llm=mock panic=-1"`,行前加注释 `# M3b:测试镜像统一 mock 上游(确定性);make run 不带此键走 anthropic`。

- [ ] **Step 2: llm_tokens.sh(全文)**

```sh
#!/bin/sh
# M3b 场景:LLM 网关 mock 全链(spec M3b §5)。
# ① llm-demo 成功扣账:预算 130,usage 固定 100+20 → 账本余 10(ledger.json 精确断言;
#    回复文本与 usage 行经串口人工可见,自动判据以账本数值为准——130-120=10 即
#    usage=100/20 的精确反证,与回复断言数学等价)
# ② llm-loop 预算链:预算 130 → tick1 过(余 10)→ tick2 透支(-110,末笔透支判据)
#    → tick3 被拒(余额≤0)→ exit(3) → wait 断言 reason=QuotaExceeded
# ③ llm-loop DEEP 存活链:预算 500 → tick1(380)→ suspend deep → 重启 →
#    info 仍 deep=1、账本盘上精确接续(380)→ resume → tick2 成功(260)→ 循环至耗尽 exit 3
# 单轮 llm-demo 首调余额恒>0,到不了拒绝判据——②③用协作循环 agent llm-loop(spec §5
# 场景②"同 aid 后续调用被拒"的同构实现)。
# 记号文件以点开头(scan_suspended 拒绝非数字目录名);阶段二 pass 前清除
# (M3a Task 8 D1 教训:持久盘跨 make test 存活,残留记号会误入阶段二)。
fail() { echo "TEST-RESULT fail llm_tokens: $1"; exit 1; }
AID_FILE=/var/lib/rongos/agents/.llm_tokens_aid
LEDGER=/var/lib/rongos/gateway/ledger.json
if [ ! -f "$AID_FILE" ]; then
  # —— 阶段一 ——
  out=$(agsh -c "agent spawn /agents/llm-demo quota_tokens=130 -- hello")
  echo "$out" | grep -q "spawned aid=1" || fail "spawn: $out"
  w=$(agsh -c "agent wait 1"); echo "$w"
  echo "$w" | grep -q "code=0" || fail "① 应 exit 0: $w"
  echo "$w" | grep -q "reason=Normal" || fail "① 原因: $w"
  grep -qF '"remaining":10' "$LEDGER" || fail "① 账本应余 10: $(cat $LEDGER)"

  out=$(agsh -c "agent spawn /agents/llm-loop quota_tokens=130")
  echo "$out" | grep -q "spawned aid=2" || fail "spawn2: $out"
  w=$(agsh -c "agent wait 2"); echo "$w"
  echo "$w" | grep -q "code=3" || fail "② 应 exit 3: $w"
  echo "$w" | grep -q "reason=QuotaExceeded" || fail "② 原因: $w"
  grep -qF '"remaining":-110' "$LEDGER" || fail "② 透支后应 -110: $(cat $LEDGER)"

  out=$(agsh -c "agent spawn /agents/llm-loop quota_tokens=500")
  echo "$out" | grep -q "spawned aid=3" || fail "spawn3: $out"
  sleep 1   # tick1 完成 + 进入 tick 间睡眠,协作窗口
  agsh -c "agent suspend 3 deep" > /dev/null || fail "suspend deep"
  sleep 1
  i=$(agsh -c "agent info 3")
  echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "深档: $i"
  grep -qF '"remaining":380' "$LEDGER" || fail "③ tick1 后应 380: $(cat $LEDGER)"
  echo ok > "$AID_FILE"
  sync
  echo "TEST-RESULT SUSPEND-PHASE-OK"
  exit 0
fi
# —— 阶段二(重启后;gateway 账本与 checkpoint 均在持久盘上) ——
i=$(agsh -c "agent info 3")
echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "重启后仍深档: $i"
grep -qF '"remaining":380' "$LEDGER" || fail "重启后账本应仍 380: $(cat $LEDGER)"
agsh -c "agent resume 3" > /dev/null || fail "resume"
i=$(agsh -c "agent info 3")
echo "$i" | grep -q "state=Running" || fail "resume 状态: $i"
sleep 2   # tick2(resumed from tick 1 → call 2)完成,账本 260;串口可见 "resumed from tick 1"
grep -qF '"remaining":260' "$LEDGER" || fail "tick2 后应 260: $(cat $LEDGER)"
w=$(agsh -c "agent wait 3"); echo "$w"
echo "$w" | grep -q "reason=QuotaExceeded" || fail "③ 循环耗尽应 QuotaExceeded: $w"
rm -f "$AID_FILE"
echo "TEST-RESULT pass llm_tokens"
```

**裁定注(实现者照抄)**:resume 后 llm-loop 从 tick2 一路循环到余额耗尽 exit 3(4 次调用 × 500ms),`wait 3` 阻塞到退出,判据 reason=QuotaExceeded 确定性成立;账本 260 断言先于 wait,tick2 一完成即命中,无竞态。

- [ ] **Step 3: Makefile test 加行(第 8 场景)**

```makefile
# M3b:LLM 网关 mock 全链(三步:扣账/透支+QuotaExceeded/DEEP 跨重启账本接续)
	sh tests/run-qemu.sh llm_tokens /tmp/rongos-llm.log "reason=QuotaExceeded" SUSPEND-PHASE-OK
```

- [ ] **Step 4: 验收——make test 两遍 + cargo 全绿**

```bash
make test          # 八场景全 PASS(两遍,共享盘残留自证)
make test-cargo    # 退出码 0,≥50 测试,零 warning
```

无网关诚实失败(spec §5 场景④)不在 QEMU 场景内:杀 gateway 会被 watch 循环秒级拉起,窗口竞态不可确定性断言;其单元等价 = librongos llm_call 测试的 Io 分支(连接失败落 Io 不冒充 Quota)+ llm-demo 的 Io→exit 1 映射。

- [ ] **Step 5: 提交**

```bash
git add tests/scenarios/llm_tokens.sh tests/run-qemu.sh Makefile
git commit -m "test(m3b): llm_tokens 三步场景——扣账/透支+QuotaExceeded/DEEP 跨重启账本接续,make test 八场景"
```

---

### Task 7: polish 归并批(Display 收敛/arm_wall_timer/wall+DEEP 场景)

**Files:**
- Modify: `abi/src/lib.rs`(impl Display for AgentState)
- Modify: `agsh/src/lib.rs`(state_label 改薄)
- Modify: `agentd/src/procexport.rs`(改用 Display + 补标签测试)
- Modify: `agentd/src/server.rs`(arm_wall_timer 提炼)
- Modify: `tests/scenarios/quotas.sh`(wall+DEEP 第 4 步)

- [ ] **Step 1: abi Display(M3a Task 6 Minor-① 收口)**

abi/src/lib.rs `AgentState` 定义后:

```rust
/// 显示口径(spec M3a §3.5 字面):SUSPENDED 档带 deep 标记,其余沿用 Debug 拼写。
/// 单一事实源——agsh 与 procexport 均经 Display,措辞漂移结构上不可能(M3b polish 收口)。
impl std::fmt::Display for AgentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentState::Suspended { deep: true } => write!(f, "SUSPENDED deep=1"),
            AgentState::Suspended { deep: false } => write!(f, "SUSPENDED"),
            other => write!(f, "{other:?}"),
        }
    }
}
```

agsh `state_label` 改为 `fn state_label(s: &abi::AgentState) -> String { s.to_string() }`(现有测试判据不变);procexport `state_s` 改 `a.state.to_string()`,并在 procexport.rs 末尾补测试:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use abi::AgentInfo;

    #[test]
    fn procexport_suspended_labels_match_display() {
        // M3a Task 6 Minor-①:procexport 侧 SUSPENDED 两臂此前零测试锁定
        let dir = std::env::temp_dir().join(format!("procexp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |state| AgentInfo {
            aid: 1, parent: 0, name: "x".into(), state,
            quota: abi::Quota::default(), pid: None, exit: None,
        };
        sync(&dir, &[mk(abi::AgentState::Suspended { deep: true })]).unwrap();
        assert!(std::fs::read_to_string(dir.join("1")).unwrap().contains("state=SUSPENDED deep=1"));
        sync(&dir, &[mk(abi::AgentState::Suspended { deep: false })]).unwrap();
        assert!(std::fs::read_to_string(dir.join("1")).unwrap().contains("state=SUSPENDED\n"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
```

(若 `sync`/`AgentInfo` 可见性与假定的 `use super::*` 不符,以现文件实际导出为准适配;判据不变:deep=1 带标记、轻量档无标记。)

- [ ] **Step 2: arm_wall_timer 提炼(fix-now 复审 Minor-①;必须携带 Task 4 的 Unregister)**

server.rs 顶层加(terminate 之后):

```rust
/// wall 定时器统一挂装(do_spawn 与 DEEP resume 两处共用;12 行逐字重复的收敛)。
/// 挂装点纪律:表锁外、publish 之后;wall 打在 DEEP 条目上同为直杀,entry 同步出清。
fn arm_wall_timer(ctx: &Arc<Ctx>, aid: Aid, wall_ms: u64) {
    let ctx2 = ctx.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(wall_ms));
        if terminate(&ctx2, aid, ExitReason::WallClockExceeded) {
            gw_notify(GatewayRequest::Unregister { aid });
            crate::checkpoint::remove_entry(Path::new(crate::checkpoint::CHECKPOINT_ROOT), aid);
            publish(&ctx2);
        }
    });
}
```

do_spawn wall 段与 resume Ok 臂 wall 段各改为一行调用 `arm_wall_timer(ctx, aid, quota.wall_ms);` / `arm_wall_timer(ctx, aid, e.quota.wall_ms);`(保留各自原注释;do_spawn 处的 `if quota.wall_ms > 0` 判定保留)。

- [ ] **Step 3: quotas.sh 追加 wall+DEEP 第 4 步(10f9638 正向覆盖)**

`echo "TEST-RESULT pass quotas"` 行前插:

```sh
# M3b polish:wall 定时器打 DEEP 条目(10f9638 resume 重挂的正向样本在 M3a 缺失;
# 此处验 spawn 侧 wall 线程对 DEEP 直杀——DEEP 后到期仍须终止,code=none 为直杀签名)
out=$(agsh -c "agent spawn /agents/counter quota_wall_ms=2000")
echo "$out" | grep -q "spawned aid=4" || fail "spawn-wall-deep: $out"
sleep 1
agsh -c "agent suspend 4 deep" > /dev/null || fail "suspend deep 4"
i=$(agsh -c "agent info 4")
echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "深档 4: $i"
w=$(agsh -c "agent wait 4"); echo "$w"
echo "$w" | grep -q "reason=WallClockExceeded" || fail "DEEP wall 直杀: $w"
echo "$w" | grep -q "code=none" || fail "DEEP 直杀无退出码: $w"
```

(counter 500ms tick;wall 2000ms 自 spawn 起算,DEEP 后 ~1s 到期 → terminate DEEP 直杀 → wait 可见。)

- [ ] **Step 4: 容器全绿 + make test(八场景含 quotas 新步)+ 提交**

```bash
git add abi agsh agentd tests/scenarios/quotas.sh
git commit -m "refactor(m3b): polish——AgentState Display 单一事实源、arm_wall_timer 提炼、quotas 场景 wall+DEEP 正向覆盖"
```

---

### Task 8: 文档收口(M2/M3a 文档债 + README 演示段)

**Files:**
- Modify: `README.md`(tool 措辞改词、快速开始回放性、LLM 网关小节、场景表加行)
- Modify: `agsh/src/lib.rs`(help 补 deep 挂起协作语义一句)
- Modify: `image/init.sh`(挂载失败诊断行)
- Modify: `tests/scenarios/deep_suspend.sh`(孤儿记号恢复口令注释)

- [ ] **Step 1: README 四处(先读现状,锚点句以文件为准;新增内容用下述终稿)**

1. **tool 措辞改词**(M2 Task 12 备查):引言/能力段的"tool 系统"愿景句整体替换为实际交付句——

   > rongos 的能力面:父子/级联 agent 编排、协作检查点、DEEP 深挂起跨重启、按 aid 记账的推理网关——模型调用是系统原语;tool 调用循环等对话语义归 agent 侧,v0 不做。

2. **快速开始块回放性改写**(M2 终审 nit):命令序列按 aid 回收边界重排——每条引用 aid 的命令都在该 aid 被 wait 回收之前,或改用即时自查命令(self/info);改写后逐行可在全新 QEMU 会话顺序复跑。
3. **新增"LLM 推理网关(M3b)"小节**(置于场景/测试说明附近):

   ```markdown
   ### LLM 推理网关(M3b)

   agent 经 `librongos::llm_call()` 使用模型,gateway 按 aid 记账 token 配额:

       QEMU 内:agsh -c "agent spawn /agents/llm-demo quota_tokens=1000 -- 用一句话解释什么是 agent OS"
       → 回复全文 + [tokens] input=N output=M,exit 0;预算耗尽 exit 3(reason=QuotaExceeded)

   测试走 mock 上游(cmdline `rongos_llm=mock`,`make test` 的 llm_tokens 场景已覆盖:扣账/透支/DEEP 跨重启账本接续)。
   真实 API 演示:

       ANTHROPIC_API_KEY=sk-ant-... make run
       # key 经 build/fs/.anthropic_key(0600)进镜像;build/ 已 git-ignore,key 不入仓库、不进测试镜像
   ```

4. **测试场景表**加 llm_tokens 行(样式随现表)。

- [ ] **Step 2: agsh help 补句(print_help suspend 行注释扩展,逐字)**

```rust
    println!("agent suspend <aid> [deep]   # deep=协作深挂起:checkpoint 落盘后终止进程,跨重启可 resume(未协作 agent 会被请求本身终止——SIGUSR1 默认处置)");
```

- [ ] **Step 3: init.sh 挂载诊断行(M3a Task 1 Minor-①)**

挂载块 `/dev/vda` 探测失败或 mount 失败路径加一行:`echo "rongos: persist 挂载失败,checkpoint 深挂起跨重启不可用"`(具体形态以 init.sh 现状最小适配,不改变行为)。

- [ ] **Step 4: deep_suspend.sh 注释行(M3a Task 8 Minor-①)**

文件头注释追加一行(逐字):

```sh
# 恢复口令:阶段一偶发失败可能残留孤儿记号(记号在而 entry 不在)→ 删 build/persist-disk.img 重建裸盘。
```

- [ ] **Step 5: 全绿(容器 cargo + make test 两遍)+ 提交**

```bash
git add README.md agsh/src/lib.rs image/init.sh tests/scenarios/deep_suspend.sh
git commit -m "docs(m3b): README 演示段与措辞收口、help 协作语义句、init 挂载诊断、deep_suspend 恢复口令"
```

---

## 附录 A:派发顺序(严格串行,无合并派发)

Task 1 → Task 2 → Task 3 → **Task 5 → Task 4**(编排裁定:Task 4 的 m3b_quota 集成测试依赖 llm-demo/llm-loop debug 二进制,而 Task 5 只依赖 Task 4 的 llm_call 接口——实现顺序 5 先 4 后,Task 4 收口时带回 Makefile test-cargo 预构建行)→ Task 6 → Task 7 → Task 8 → 终审 → fix-now → fresh-clone → finishing menu。

每任务:task-brief 提取 → 派实现者 → 审查包(BASE=派发前 HEAD)→ 任务审查(gateway/接线用 opus,其余 sonnet/haiku)→ 修复环 ≤5 → 台账记账。

## 附录 B:验证速查

- **cargo 容器**(worktree 路径替换):`docker run --rm --platform linux/amd64 -v <worktree>:/w -v $HOME/.cargo/registry:/usr/local/cargo/registry -w /w rongos/build sh -c 'cargo test --target x86_64-unknown-linux-musl --offline 2>&1 | grep "test result" | grep -v "0 passed; 0 failed"'`(显示管道仅人读;闸门以 make test-cargo 退出码为准)
- **make test / make test-cargo**:闸门语义(I-1 修复后)退出码直通
- **fresh-clone**:clone → checkout 分支 → `make test-cargo`(exit 0 + 计数)+ `make test`(八场景全 PASS);Rosetta 冷构建可能 >30 分钟,后台跑(上限 2h)并清盘重跑(删 build/persist-disk.img 自愈)
- **探针复核**(一次性):`sh tests/run-qemu.sh net_probe /tmp/x.log "TEST-RESULT pass net_probe"`

## 附录 C:探针实证记录(2026-11-21,planning 阶段实测,主 checkout scratch 已回退)

- **四符号实证**:tinyconfig 下缺 `CONFIG_INET` 时 AF_INET socket 直接 "Address family not supported"(IPv4 本体,非菜单闸但同样静默缺失);`CONFIG_PACKET`(udhcpc AF_PACKET);`CONFIG_NETDEVICES`+`CONFIG_VIRTIO_NET`(菜单闸同型,eth0 绑定成功证据:virtio-pci 0000:00:03.0 + MAC 52:54:00:12:34:56)
- **布线实证**:`ifconfig lo up`+`ifconfig eth0 up` 先于 udhcpc(接口 admin-down 时 udhcpc "Network is down" 重试循环);udhcpc hook 脚本(bound/renew → ifconfig+route+resolv.conf);initramfs 无 `/tmp` `/etc`,落点须先 `mkdir -p`
- **全链实测**:DHCP OK(10.0.2.15/24)、DNS OK(slirp 10.0.2.3 解析 api.anthropic.com)、loopback httpd+wget OK、TCP443 外发 OK
- **TLS 栈实证**:ureq 3.5.2 容器 musl 静态编译通过(ring 走 musl-tools,Dockerfile 无需改);宿主真实 API 无凭据 POST → **HTTP 403**(DNS+TCP+TLS+HTTP 全通判据;401/403 均算通);`RootCerts::WebPki` 为默认(Mozilla 根内嵌,无需独立 webpki-roots crate);ureq v3 非 2xx → `Err(Error::StatusCode(code, resp))`
- **master 基线**:10f9638(M3a 已合并),cargo 40 测试零 warning,make test 七场景全 PASS
