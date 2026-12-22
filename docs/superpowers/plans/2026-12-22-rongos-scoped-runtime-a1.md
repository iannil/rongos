# RongOS A1 受限协议与默认关闭 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在不开放受限控制端点的前提下，提供独立、严格、有界的 v1 请求和响应编解码，安全读取可选配置并在真实 agentd 进程验证降级行为。

**Architecture:** 在 `agentd::scoped` 内独立定义协议和配置，不为旧 `abi::Request` 增加变体。只由二进制入口在版本参数处理后检查可选配置；现有管理服务继续使用原接口。通过 A2 的身份和撤销门禁之前，任何配置都不产生新监听器。

**Tech Stack:** Rust 2021、已有 `serde`、`serde_json`、`toml`、`libc`、`abi`，Cargo 离线锁定构建。

**Spec:** [方案 A 正式接入设计 §1–4、§7](../specs/2026-12-22-rongos-scoped-runtime-integration-design.md) · [受限控制协议](../specs/2026-12-22-rongos-scoped-control.md) · [A1–A6 总计划](2026-12-22-rongos-scoped-runtime-integration.md)

## Global Constraints

- 原管理协议、CLI、检查点 ABI 和无应用启动路径保持兼容。
- 请求和响应各限 64 KiB（含前缀），用有界缓冲区接收，验证消息未截断、声明长度等于实际正文长度、只有一个 JSON 值。
- 本阶段允许的能力上限是 `spawn`、`list`、`info`、`logs`。A1 只提供表示与校验，不执行请求，不在环境变量中存放授权。
- 不改变 `agentd/src/server.rs` 的管理路径，不挂载新 socket，不移除 `rongos-app/src/lifecycle.rs` 的 `check_activation` 拒绝。
- 未设置 `RONGOS_SCOPED_CONFIG` 时不读取新文件、不创建目录、不输出受限模式启动信息。已设置但空值属于显式配置错误。
- 仅在用户授权后于任务分支提交；下面的提交命令是提交范围，不自动推送。保留已审查的其他任务结果。

---

## 文件和任务顺序

基线 `83e7da5`。任务 1 创建 `agentd/src/scoped/mod.rs`（模块入口）和 `wire.rs`（协议类型、双向帧及测试），在 `agentd/src/lib.rs` 导出。任务 2 增加 `config.rs`（配置和平台预检），改 `agentd/src/main.rs` 并在 `agentd/tests/scoped_startup.rs` 用真实二进制回归。两个任务串行，不升级依赖，不改 Cargo.lock。新文件单独 rustfmt，既有文件不整库重排。`agentd/tests/common/mod.rs:1-10` 要求每个测试进程只运行一个进程内 server；本计划的启动测试改用独立子进程。

### Task 1: A1.1 独立 v1 帧与严格操作契约

**Files:**
- Create: `agentd/src/scoped/mod.rs`、`agentd/src/scoped/wire.rs`
- Modify: `agentd/src/lib.rs:3-15`
- Test: `agentd/src/scoped/wire.rs` 的 `#[cfg(test)]` 模块

**Interfaces:**
- Consumes: `abi::Aid = u32` 及 `abi::{EPERM,EINVAL,EAGAIN,EIO}`，只复用四字节小端编码约定，不调用上限为 16 MiB 的 `abi::read_msg`。
- Produces: `agentd::scoped::wire::{MAX_PACKET_BYTES,Request,Response,WireError,Limits,TaskRef,TaskSummary,TaskState}`。`decode_request(packet: &[u8]) -> Result<Request, WireError>`、`encode_request(value: &Request) -> Result<Vec<u8>, WireError>`，`decode_response` 和 `encode_response` 同型使用 `Response`。函数只接收完整单包，A2 的 `recvmsg` 必须先处理内核截断标志。

- [ ] **Step 1：先固定 JSON 契约，写失败测试。** 导出 `pub mod scoped;` 和 `pub mod wire;`。以下是必须接受的最小报文，按 JSON 对象语义比较，字段顺序不影响结果。每个例子都要跑 decode → encode → decode。

```jsonl
{"version":1,"request_id":"r-1","op":"list"}
{"version":1,"request_id":"r-2","op":"info","aid":7,"instance_id":"t-7"}
{"version":1,"request_id":"r-3","op":"logs","aid":7,"instance_id":"t-7","tail_lines":20}
{"version":1,"request_id":"r-4","op":"spawn","template_id":"probe","workspace_id":"w-1","run_ms":250}
{"version":1,"request_id":"r-4","result":"spawned","task":{"aid":7,"instance_id":"t-7"}}
{"version":1,"request_id":"r-1","result":"list","tasks":[{"task":{"aid":7,"instance_id":"t-7"},"state":"running"}]}
{"version":1,"request_id":"r-2","result":"info","task":{"aid":7,"instance_id":"t-7"},"state":"running","template_id":"probe","limits":{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}}
{"version":1,"request_id":"r-3","result":"logs","text":"hello","truncated":false}
{"version":1,"request_id":"r-2","result":"error","code":1}
```

```rust
#[cfg(test)]
mod tests {
    use super::*;
    fn packet(body: &[u8]) -> Vec<u8> {
        let mut p = (body.len() as u32).to_le_bytes().to_vec();
        p.extend_from_slice(body);
        p
    }
    #[test]
    fn scoped_wire_list_and_closed_fields() {
        let body = br#"{"version":1,"request_id":"r-1","op":"list"}"#;
        let req = decode_request(&packet(body)).unwrap();
        let encoded = encode_request(&req).unwrap();
        assert_eq!(decode_request(&encoded).unwrap(),req);
        for bad in [
            r#"{"version":1,"request_id":"r","op":"list","owner":1}"#,
            r#"{"version":1,"request_id":"r","op":"list","op":"info"}"#,
            r#"{"version":1,"request_id":"r","op":"wait","aid":7}"#,
            r#"{"version":1,"request_id":"r","op":"list"}{}"#,
        ] { assert!(decode_request(&packet(bad.as_bytes())).is_err()); }
        let mut padded=body.to_vec();
        padded.resize(MAX_PACKET_BYTES-4,b' ');
        assert!(decode_request(&packet(&padded)).is_ok());
        padded.push(b' ');
        assert!(decode_request(&packet(&padded)).is_err());
    }
}
```

- [ ] **Step 2：验证失败。** `cargo test --locked --offline -p agentd --lib scoped_wire_list_and_closed_fields`。首次应因缺失新函数或常量失败；不能以缺少缓存、无用过滤器或未注册模块为红测证据。
- [ ] **Step 3：实现独立、封闭的数据类型。** 用 `#[serde(tag="op", rename_all="snake_case", deny_unknown_fields)]` 和同类 `tag="result"` 的具名字段枚举。每个变体包含 `version: u8`、`request_id: String`。`List` 必须是结构体变体而非忽略额外字段的单元变体。`TaskRef { aid: abi::Aid, instance_id: String }`、`TaskSummary { task: TaskRef, state: TaskState }`、`Limits { cpu_ms: u32, mem_bytes: u64, pids_max: u32, wall_ms: u64 }` 均为闭合对象，拒绝位置数组、空值、未知字段与重复字段（含转义后同名）。不要先解析成会覆盖重名键的 `serde_json::Value`。对象专用的反序列化可用 `deserialize_map` 加 `MapAccessDeserializer` 转给派生结构。响应 `TaskState` 首版只用 `running`、`exited`，不把未决启动报为运行中。
- [ ] **Step 4：对收发双向应用同一校验。** `version == 1`；所有 `*_id` 是 1–64 字节 ASCII、首字符字母或数字、后续允许字母数字及 `._-`，不允许路径或控制符。`aid` 非零，`run_ms: u64` 正值；`tail_lines: u32` 为 1–4096。Spawn 可省略 `limits`，若给出则必须是四项正数齐备的对象，显式 null 无效；缺省编码时省略。`run_ms` 不得超过给出的 `wall_ms`。不接受 `args`、`env`、父任务、授权及挂载字段。错误响应只许上述四个 `u16` 码，无目标信息或原始输入。错误类型 `WireError` 使用固定分类，不回显载荷。Task 1 只验结构、上限和语义，不判定实际身份或模板授权。

```rust
pub const MAX_PACKET_BYTES: usize = 64 * 1024;
fn body(packet: &[u8]) -> Result<&[u8], WireError> {
    if !(5..=MAX_PACKET_BYTES).contains(&packet.len()) {return Err(WireError::Length);}
    let (prefix,payload)=packet.split_at(4);
    let n=u32::from_le_bytes(prefix.try_into().map_err(|_|WireError::Length)?);
    if n as usize != payload.len() {return Err(WireError::Length);}
    Ok(payload)
}
fn valid_id(id:&str)->bool {
    (1..=64).contains(&id.len()) && id.as_bytes()[0].is_ascii_alphanumeric()
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
```

- [ ] **Step 5：限制编码和解码。** 用 `serde_json::from_slice` 校验单一对象，原始报文中重复字段不得先折叠。编码使用定长上限缓冲区的 `&mut [u8]` 写入器，从第 4 字节开始 `serde_json::to_writer`，按实际字节数写回前缀并截断；超限返回错误而非部分包。日志按转义后 UTF-8 长度核算；不在协议层隐式截断，A3 的日志生产者负责 `truncated`。先测试 0–3 字节、空体、伪造长度、坏 UTF-8、最大合法包及多一字节，覆盖非法 variant、重复嵌套键、错误码、空 ID、数字溢出和编码端手造非法值。旧 `abi::Request` 帧与新协议互不接受。
- [ ] **Step 6：回归。** 运行以下命令，要求所有新断言和原 ABI 测试通过，记录命中数量。

```bash
cargo test --locked --offline -p agentd --lib scoped::wire
cargo test --locked --offline -p abi -p agentd --lib
rustfmt --edition 2021 --check agentd/src/scoped/wire.rs
```

- [ ] **Step 7：独立审查后提交（仅获授权时）。**

```bash
git add -- agentd/src/lib.rs agentd/src/scoped/mod.rs agentd/src/scoped/wire.rs
git diff --cached --check && git commit -m "feat(agentd): define a separate bounded scoped control protocol"
```

### Task 2: A1.2 配置可信读取、平台预检与原管理面兼容

**Files:**
- Create: `agentd/src/scoped/config.rs`、`agentd/tests/scoped_startup.rs`
- Modify: `agentd/src/scoped/mod.rs`、`agentd/src/main.rs:1-17`
- Test: `agentd/src/scoped/config.rs`、`agentd/tests/scoped_startup.rs`

**Interfaces:**
- Consumes: `std::env::var_os("RONGOS_SCOPED_CONFIG")`、`agentd::serve(sock: &Path, proc_dir: &Path, cgroup_enabled: bool) -> std::io::Result<()>`，不改变现有参数和版本输出。
- Produces: `agentd::scoped::config::preflight(path: Option<&std::ffi::OsStr>) -> Result<Option<Config>, ConfigError>`。`Ok(None)` 表示关闭，`Ok(Some(config))` 只表示离线配置和目录已核，**不表示端点就绪**。`ConfigError` 有固定可读分类；`Config` 字段如下，TOML 为闭合对象。A2 之前没有可用受限操作。

```toml
version = 1
socket_dir = "/run/rongos/scoped"
state_dir = "/var/lib/rongos/scoped"
template_dir = "/etc/rongos/scoped/templates"
max_connections = 32
max_per_principal = 4
request_timeout_ms = 3000
audit_max_bytes = 10485760
```

- [ ] **Step 1：先写配置及真实进程红测。** 新建集成测试，一个二进制内只设一个总场景，子进程按顺序启动、核验、终止并等待。通过 `env!("CARGO_BIN_EXE_agentd")` 启动，子进程 `env_clear` 后显式设 `RONGOS_SOCK`、`RONGOS_PROC_DIR`、`RONGOS_RUNTIME_STATE`、`RONGOS_GATEWAY_SOCK` 指向唯一测试根，关闭该回归夹具的 cgroup，绝不在宿主创建系统账户。用 RAII 清理子进程；等待 socket 和读写设硬超时，测试失败保留诊断。对无配置、空值、相对路径、缺文件、非 Linux 显式配置分别核验。不能仅判断 socket 文件存在，必须收到原生 List 响应。不要依赖主机任务列表为空。

```rust
#[test]
fn scoped_config_off_is_explicit() {
    assert!(matches!(preflight(None),Ok(None)));
    assert!(preflight(Some(std::ffi::OsStr::new(""))).is_err());
    assert!(preflight(Some(std::ffi::OsStr::new("relative.toml"))).is_err());
}
```

```rust
fn check_legacy(sock:&std::path::Path) {
    let mut s=std::os::unix::net::UnixStream::connect(sock).unwrap();
    let deadline=Some(std::time::Duration::from_secs(2));
    s.set_read_timeout(deadline).unwrap();
    s.set_write_timeout(deadline).unwrap();
    abi::write_msg(&mut s,&abi::Request::List).unwrap();
    assert!(matches!(abi::read_msg::<abi::Response>(&mut s).unwrap(),abi::Response::List(_)));
}
```

- [ ] **Step 2：确认旧进程忽略显式配置。** `cargo test --locked --offline -p agentd --test scoped_startup`。先运行只依赖现有二进制的红测，预期显式错误配置时缺少 `scoped:` 诊断。再加配置单测，确认缺新接口。不要把宿主权限和平台差异计为预期失败。
- [ ] **Step 3：严格解析配置。** 采用 `#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)]`。`version: u8` 仅 1，三目录为 `PathBuf`，并发项 `u32`，期限和审计容量 `u64`。拒绝缺项、重复、额外、空路径、非规范绝对路径、根目录、`.`、`..`、NUL、重复分隔符、目录重叠或互为祖先。不隐式补齐。限制 `1 ≤ max_per_principal ≤ max_connections ≤ 1024`、`1 ≤ request_timeout_ms ≤ 60000`、`4096 ≤ audit_max_bytes ≤ 1073741824`；示例非缺省值。配置文件最多 65536 字节，校验实际读入长度。A2 授权、模板定义不能混入该文件。
- [ ] **Step 4：受信路径核验。** 未设置先返回 `Ok(None)`，不读盘。非 Linux 显式配置返回 `Unsupported`。Linux 从 `/` 的目录 fd 逐段 `openat`，目录 `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`，配置只读且 `O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC`，每步对打开对象 `fstat`；目录必须 root 所有且组/其他不可写，配置必须 root 所有、单链接、普通文件、组/其他不可写。三目录须已存在；状态根禁止组或其他访问。只从验证过的 fd 读取，不在检查后按字符串重开；禁止自动创建、替换、改权限或清理旧文件。A2 开始使用时必须再次固定并检查实际对象，预检结果不构成长期授权。

```rust
use std::io::Read;
fn read_bounded(file:std::fs::File)->std::io::Result<Vec<u8>> {
    let mut data=Vec::new();
    file.take(65537).read_to_end(&mut data)?;
    if data.len()>65536 {return Err(std::io::ErrorKind::InvalidData.into());}
    Ok(data)
}
```

- [ ] **Step 5：启动路径只做预检。** `--version`、`-V` 仍优先。下段放在 `agentd::serve` 前；不能用 `?` 将受限预检失败传播成管理面启动失败。固定错误信息不打印配置内容、原始路径或密钥。A2 接入必须显式替换 `listener unavailable` 状态，不能把预检通过当作已监听。

受限配置的启动诊断只作提示，写入失败时仍须启动原管理面。不要用写入失败时会 panic 的 `eprintln!`，也不要把写入错误传播给 `main`。这条规则不适用于 A2 放行前必须落盘的授权审计。

```rust
use std::io::Write;
let config_path = std::env::var_os("RONGOS_SCOPED_CONFIG");
match agentd::scoped::config::preflight(config_path.as_deref()) {
    Ok(None) => {}
    Ok(Some(_)) => {
        let _ = writeln!(std::io::stderr().lock(), "agentd: scoped: listener unavailable");
    }
    Err(reason) => {
        let _ = writeln!(std::io::stderr().lock(), "agentd: scoped: {reason}");
    }
}
```

- [ ] **Step 5a：验证诊断管道断开。** 在启动真实子进程前关闭 stderr 管道的读端，分别传入无效配置和 Linux 隔离夹具中的合法配置。两种情况下都须在超时前收到旧 `List` 响应。另保留可写 stderr 场景，检查诊断内容和脱敏；不能通过删除诊断让测试通过。

- [ ] **Step 6：Linux 加强验证。** 在一次性、断网、非特权 Docker 容器内以容器 UID 0 建 `/root` 下独占测试根，测试可信目录成功、缺文件、父/叶符号链接、父目录可写、非普通文件、硬链接、错误 owner、过量及不规范配置。运行正版二进制：有效配置只能报告 `listener unavailable`，指定目录没有新 socket，旧 `List` 正常；拒绝情况也须检查管理面和现有同名文件未变。宿主非 root 不放宽策略；Linux root 专项可使用需显式 opt-in 的独立测试，不把未运行计作通过。测试用例及日志不在真实 `/etc`、`/run` 和 `/var/lib` 创建内容。
- [ ] **Step 7：核对兼容与回归。** `scoped_startup` 测试必须实际命中。macOS 只证明不支持时的行为；Linux 分开报告。既有全栈测试的忽略项和警告单列。

```bash
cargo test --locked --offline -p agentd --lib scoped::config
cargo test --locked --offline -p agentd --test scoped_startup
cargo test --locked --offline --workspace --no-fail-fast
make test-system-layer-without-apps test-app-bundle-lifecycle
```

- [ ] **Step 8：审查并提交（仅获授权时）。**

```bash
git add -- agentd/src/scoped/config.rs agentd/src/scoped/mod.rs agentd/src/main.rs agentd/tests/scoped_startup.rs
git diff --cached --check && git commit -m "feat(agentd): preflight optional scoped configuration without opening access"
```

## A1 完成标准

所有新增断言、旧 ABI、旧管理面和无应用验收通过；受限路径在无配置、无效配置、合法配置、非 Linux 四种状态均不开放。必须保留 `factory activation blocked: scoped agentd control is unavailable`。A1 不提供真实服务身份、授权、创建或恢复证明；实际受限 UDS 由 A2 交付。
