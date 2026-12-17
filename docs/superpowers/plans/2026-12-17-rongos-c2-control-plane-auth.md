# C2 控制面认证 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 控制面不再信任调用方自称的身份——UDS 用内核给出的对端 uid 判定角色，HTTP 用 Bearer 令牌判定角色——使沙箱内 Agent 只能以自身 aid 走 Tool Proxy。

**Architecture:** 新增 `factoryd::auth`（uid→角色映射表、令牌表）与 `factoryd::cred::UdsCaller`（对端 uid/gid/pid）。`FactoryService` 暴露 `handle_uds` / `handle_http` 两个入口，身份在入口处解析，RBAC 与审计沿用现有管线。`AuthenticatedRequest` 与 Admin 直通入口 `handle` 删除。

**Tech Stack:** Rust 2021；`toml` 0.8（工作区已有）；`libc`（`SO_PEERCRED` / `getpeereid` / `umask` / `getgrnam`）；`factory_toolbus::sha256`。

## Global Constraints

- 规格：`docs/superpowers/specs/2026-12-17-rongos-control-plane-auth-design.md`，本计划不得偏离。
- 分支 `fix/c2-control-plane-auth`，基线 `master` `c799b0b`。每个任务结束提交一次，不推送。
- 错误码只用 `abi::EPERM`（1）、`abi::ESRCH`（3）、`abi::EINVAL`（22）。HTTP 认证失败是 401，RBAC 拒绝是 403。
- 审计与日志里不得出现令牌原文；令牌表文件只存 SHA-256。
- 映射表与令牌表启动时加载一次，不做热重载。
- 身份字段只来自内核或令牌表：请求体里没有 `actor` / `actor_role`，`WorkflowApproveGate` 没有 `approver`。
- 未登记的 uid、取不到的对端 pid、缺失或无效的令牌一律拒绝（fail closed）。
- 角色取值：`admin`、`architect`、`developer`、`ops_engineer`、`end_user`（`ActorRole` 的 serde 名称）。
- 验证命令：macOS 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`；容器 `make test-cargo`（`agentd` 测试只能在 Linux 跑）。

## 与规格的偏差

无。

---

### Task 1: `auth.rs` 映射表与令牌表

**Files:**
- Create: `factory/daemon/src/auth.rs`
- Modify: `factory/daemon/Cargo.toml`（加 `toml.workspace = true`）
- Modify: `factory/daemon/src/lib.rs`（加 `pub mod auth;`）

**Interfaces:**
- Consumes: `factory_core::governance::ActorRole`；`factory_toolbus::sha256::sha256_hex`（64 位小写十六进制）。
- Produces: `ActorDirectory::{empty, from_entries, load, resolve, is_empty}`；`TokenStore::{empty, from_entries, load, is_empty, verify, insert, save}`；`generate_token() -> Result<String, String>`；`constant_time_eq(&[u8], &[u8]) -> bool`。Task 3 的 `FactoryService` 持有前两者。

- [ ] **Step 1: 写失败的测试**

创建 `factory/daemon/src/auth.rs`，先只写模块文档、类型与 `#[cfg(test)] mod tests`（实现体留空，测试引用尚未定义的函数，编译失败即红）：

```rust
//! 控制面身份目录（C2）。
//! - UDS：内核给出的对端 uid → 角色映射表（uid 0 恒为 root/Admin）。
//! - HTTP：Bearer 令牌 →（actor，角色）；只存令牌的 SHA-256。

use factory_core::governance::ActorRole;
use factory_toolbus::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-auth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn actor_directory_resolves_root_and_mapped_uids_only() {
        let dir = ActorDirectory::from_entries(vec![(1001, "alice".into(), ActorRole::Architect)]).unwrap();
        assert_eq!(dir.resolve(0), Some(("root".into(), ActorRole::Admin)));
        assert_eq!(dir.resolve(1001), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(dir.resolve(4242), None);
        assert!(!dir.is_empty());
        assert!(ActorDirectory::empty().is_empty());
    }

    #[test]
    fn actor_directory_rejects_bad_entries_and_files() {
        assert!(ActorDirectory::from_entries(vec![(0, "x".into(), ActorRole::Admin)]).is_err());
        assert!(ActorDirectory::from_entries(vec![(1, "  ".into(), ActorRole::Admin)]).is_err());
        assert!(ActorDirectory::from_entries(vec![
            (1, "a".into(), ActorRole::Admin),
            (1, "b".into(), ActorRole::Admin),
        ])
        .is_err());

        let d = tmp_dir("actors");
        let path = d.join("actors.toml");
        assert!(ActorDirectory::load(&path).unwrap().is_empty(), "文件不存在应视为空表");

        std::fs::write(&path, "[[actor]]\nuid = 1001\nname = \"alice\"\nrole = \"architect\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(ActorDirectory::load(&path).unwrap().resolve(1001).unwrap().1, ActorRole::Architect);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(ActorDirectory::load(&path).is_err(), "组可写必须拒绝");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&path, "[[actor]]\nuid = 1001\nname = \"alice\"\nrole = \"superuser\"\n").unwrap();
        assert!(ActorDirectory::load(&path).is_err(), "未知角色必须拒绝");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn token_store_verifies_only_known_tokens() {
        let hash = sha256_hex(b"secret-token");
        let store = TokenStore::from_entries(vec![(hash.clone(), "alice".into(), ActorRole::Architect)]).unwrap();
        assert_eq!(store.verify("secret-token"), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(store.verify("other"), None);
        assert_eq!(store.verify(""), None);
        assert!(TokenStore::from_entries(vec![("abc".into(), "a".into(), ActorRole::Admin)]).is_err());
        assert!(TokenStore::from_entries(vec![
            (hash.clone(), "a".into(), ActorRole::Admin),
            (hash, "b".into(), ActorRole::Admin),
        ])
        .is_err());
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn token_store_round_trips_through_a_private_file() {
        let d = tmp_dir("tokens");
        let path = d.join("tokens.toml");
        assert!(TokenStore::load(&path).unwrap().is_empty(), "文件不存在应视为空表");

        let mut store = TokenStore::empty();
        store.insert("t1", "alice".into(), ActorRole::Architect).unwrap();
        store.insert("t2", "bob".into(), ActorRole::EndUser).unwrap();
        store.save(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o077, 0, "令牌文件必须是 0600");

        let loaded = TokenStore::load(&path).unwrap();
        assert_eq!(loaded.verify("t1"), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(loaded.verify("t2"), Some(("bob".into(), ActorRole::EndUser)));
        assert_eq!(loaded.verify("t3"), None);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(TokenStore::load(&path).is_err(), "组或其他用户可读必须拒绝");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn generate_token_yields_distinct_hex_tokens() {
        let a = generate_token().unwrap();
        let b = generate_token().unwrap();
        assert!(is_sha256_hex(&a) && is_sha256_hex(&b));
        assert_ne!(a, b);
    }
}
```

在 `factory/daemon/Cargo.toml` 的 `[dependencies]` 里加一行 `toml.workspace = true`（按字母序放在 `serde_json` 之后）。在 `factory/daemon/src/lib.rs` 的 `pub mod cred;` 上方加 `pub mod auth;`。

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline auth:: 2>&1 | tail -20`
Expected: 编译错误，`cannot find ... ActorDirectory` / `TokenStore` / `generate_token` / `constant_time_eq` / `is_sha256_hex`。

- [ ] **Step 3: 写实现**

在 `factory/daemon/src/auth.rs` 的 `use` 之后、`#[cfg(test)]` 之前插入：

```rust
#[derive(Debug, Deserialize)]
struct ActorsFile {
    #[serde(default)]
    actor: Vec<ActorEntry>,
}

#[derive(Debug, Deserialize)]
struct ActorEntry {
    uid: u32,
    name: String,
    role: ActorRole,
}

/// uid → (actor, role)。uid 0 恒为 root/Admin，不允许在表里登记。
#[derive(Debug, Default, Clone)]
pub struct ActorDirectory {
    by_uid: BTreeMap<u32, (String, ActorRole)>,
}

impl ActorDirectory {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: Vec<(u32, String, ActorRole)>) -> Result<Self, String> {
        let mut by_uid = BTreeMap::new();
        for (uid, name, role) in entries {
            if uid == 0 {
                return Err("uid 0 恒为 root/Admin，不允许在映射表里登记".into());
            }
            if name.trim().is_empty() || name.len() > 64 {
                return Err(format!("uid {uid} 的 name 非法"));
            }
            if by_uid.insert(uid, (name, role)).is_some() {
                return Err(format!("uid {uid} 重复登记"));
            }
        }
        Ok(Self { by_uid })
    }

    /// 读取映射表。文件不存在视为空表（只有 root 是 Admin）。
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => return Err(format!("读取 uid 映射表 {} 失败: {e}", path.display())),
        };
        check_not_group_or_other_writable(path)?;
        let parsed: ActorsFile = toml::from_str(&text)
            .map_err(|e| format!("解析 uid 映射表 {} 失败: {e}", path.display()))?;
        Self::from_entries(parsed.actor.into_iter().map(|a| (a.uid, a.name, a.role)).collect())
    }

    pub fn resolve(&self, uid: u32) -> Option<(String, ActorRole)> {
        if uid == 0 {
            return Some(("root".into(), ActorRole::Admin));
        }
        self.by_uid.get(&uid).cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.by_uid.is_empty()
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct TokensFile {
    #[serde(default)]
    token: Vec<TokenEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
struct TokenEntry {
    sha256: String,
    actor: String,
    role: ActorRole,
}

#[derive(Debug, Default, Clone)]
pub struct TokenStore {
    by_hash: BTreeMap<String, (String, ActorRole)>,
}

impl TokenStore {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: Vec<(String, String, ActorRole)>) -> Result<Self, String> {
        let mut by_hash = BTreeMap::new();
        for (sha256, actor, role) in entries {
            if !is_sha256_hex(&sha256) {
                return Err(format!("令牌哈希格式非法: {sha256}"));
            }
            if actor.trim().is_empty() || actor.len() > 64 {
                return Err("令牌的 actor 非法".into());
            }
            if by_hash.insert(sha256.to_ascii_lowercase(), (actor, role)).is_some() {
                return Err("令牌哈希重复".into());
            }
        }
        Ok(Self { by_hash })
    }

    /// 读取令牌表。文件不存在视为空表。
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => return Err(format!("读取令牌表 {} 失败: {e}", path.display())),
        };
        check_private(path)?;
        let parsed: TokensFile = toml::from_str(&text)
            .map_err(|e| format!("解析令牌表 {} 失败: {e}", path.display()))?;
        Self::from_entries(parsed.token.into_iter().map(|t| (t.sha256, t.actor, t.role)).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// 常量时间比较：遍历全部条目，不因命中位置提前返回。
    pub fn verify(&self, token: &str) -> Option<(String, ActorRole)> {
        if token.is_empty() {
            return None;
        }
        let candidate = sha256_hex(token.as_bytes());
        let mut found = None;
        for (hash, identity) in &self.by_hash {
            if constant_time_eq(hash.as_bytes(), candidate.as_bytes()) {
                found = Some(identity.clone());
            }
        }
        found
    }

    pub fn insert(&mut self, token: &str, actor: String, role: ActorRole) -> Result<(), String> {
        let hash = sha256_hex(token.as_bytes());
        if self.by_hash.contains_key(&hash) {
            return Err("令牌哈希重复".into());
        }
        self.by_hash.insert(hash, (actor, role));
        Ok(())
    }

    /// 原子写回，文件权限 0600。
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let file = TokensFile {
            token: self
                .by_hash
                .iter()
                .map(|(sha256, (actor, role))| TokenEntry {
                    sha256: sha256.clone(),
                    actor: actor.clone(),
                    role: *role,
                })
                .collect(),
        };
        let text = toml::to_string(&file).map_err(|e| format!("序列化令牌表失败: {e}"))?;
        write_private_atomic(path, text.as_bytes())
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 32 字节随机数 → 64 位小写十六进制。
pub fn generate_token() -> Result<String, String> {
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("读取 /dev/urandom 失败: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn check_not_group_or_other_writable(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读取 {} 的权限失败: {e}", path.display()))?;
    if meta.mode() & 0o022 != 0 {
        return Err(format!("{} 可被组或其他用户写入，拒绝加载", path.display()));
    }
    Ok(())
}

fn check_private(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读取 {} 的权限失败: {e}", path.display()))?;
    if meta.mode() & 0o077 != 0 {
        return Err(format!("{} 的权限不是 0600，拒绝加载", path.display()));
    }
    Ok(())
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("创建目录 {} 失败: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("写入 {} 失败: {e}", tmp.display()))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("设置 {} 权限失败: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("写入 {} 失败: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("刷盘 {} 失败: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("替换 {} 失败: {e}", path.display()))
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline auth:: 2>&1 | tail -12`
Expected: `test result: ok. 5 passed; 0 failed`。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/auth.rs factory/daemon/Cargo.toml factory/daemon/src/lib.rs Cargo.lock
git commit -m "feat(factoryd): add uid role directory and hashed bearer token store"
```

---

### Task 2: `cred.rs` 对端身份

**Files:**
- Modify: `factory/daemon/src/cred.rs`

**Interfaces:**
- Consumes: `libc`（已在 factoryd 依赖里）。
- Produces: `pub struct UdsCaller { pub uid: u32, pub gid: u32, pub pid: Option<u32> }`；`UdsCaller::root(pid: Option<u32>) -> Self`；`pub fn peer_caller(&UnixStream) -> Option<UdsCaller>`。`verify_pid_owns_aid` 不变。旧的 `PeerCred` / `peer_cred` 本任务保留（main.rs 与两个测试还在用），Task 3 删除。

- [ ] **Step 1: 写失败的测试**

在 `factory/daemon/src/cred.rs` 的 `mod tests` 里追加：

```rust
    #[test]
    fn peer_caller_reads_kernel_identity() {
        let (a, _b) = UnixStream::pair().unwrap();
        let caller = peer_caller(&a).expect("应取到对端身份");
        // SAFETY: geteuid 无副作用。
        let me = unsafe { libc::geteuid() };
        assert_eq!(caller.uid, me);
        if cfg!(target_os = "linux") {
            assert!(caller.pid.is_some_and(|p| p > 0));
        } else {
            assert_eq!(caller.pid, None);
        }
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline cred:: 2>&1 | tail -10`
Expected: 编译错误，`cannot find function peer_caller`。

- [ ] **Step 3: 写实现**

在 `factory/daemon/src/cred.rs` 的 `use abi::Aid;` 之后插入：

```rust
/// UDS 对端身份：内核给出的 uid/gid，Linux 上还有 pid。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdsCaller {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
}

impl UdsCaller {
    /// root 身份，供测试与本地工具显式使用。
    pub const fn root(pid: Option<u32>) -> Self {
        Self { uid: 0, gid: 0, pid }
    }
}

#[cfg(target_os = "linux")]
pub fn peer_caller(stream: &UnixStream) -> Option<UdsCaller> {
    use std::os::unix::io::AsRawFd;
    let mut ucred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0 && ucred.pid > 0).then_some(UdsCaller {
        uid: ucred.uid,
        gid: ucred.gid,
        pid: Some(ucred.pid as u32),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn peer_caller(stream: &UnixStream) -> Option<UdsCaller> {
    use std::os::unix::io::AsRawFd;
    let (mut uid, mut gid) = (0u32, 0u32);
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    (rc == 0).then_some(UdsCaller { uid, gid, pid: None })
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline cred:: 2>&1 | tail -10`
Expected: `test result: ok. 2 passed; 0 failed`。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/cred.rs
git commit -m "feat(factoryd): read peer uid gid and pid into a UdsCaller"
```

---

### Task 3: 入口切换到内核 uid 与 Bearer 令牌

这个任务必须一次提交：`AuthenticatedRequest`、`handle`、`GovernanceAudit.actor_role` 的类型、`WorkflowApproveGate` 的字段任何一项单独改都会让工作区编译不过，所以实现与全部调用点一起改。

**Files:**
- Modify: `factory/core/src/governance.rs`
- Modify: `factory/daemon/src/cred.rs`（删 `PeerCred` / `peer_cred`）
- Modify: `factory/daemon/src/lib.rs`
- Modify: `factory/daemon/src/main.rs`
- Modify: `factory/daemon/src/http.rs`
- Modify: `factory/daemon/src/bin/factoryctl.rs`
- Modify: `agents/worker/src/main.rs`
- Modify: `factory/daemon/tests/c1_tool_proxy_capability.rs`
- Modify: `agentd/tests/p2_factory_real_mcp.rs`
- Modify: `agentd/tests/p2_workflow_deep_gate.rs`
- Modify: `agentd/tests/p3_toolchain_hotswap.rs`
- Modify: `agentd/tests/p4_web_portal_api.rs`
- Modify: `agentd/tests/p5_branch_factories_real.rs`

**Interfaces:**
- Consumes: Task 1 的 `ActorDirectory` / `TokenStore` / `generate_token`；Task 2 的 `UdsCaller` / `peer_caller`。
- Produces: `FactoryService::{handle_uds, handle_http, authenticate_http, with_auth}`；`FactoryRequest::TokenAdd { actor, role }`；`FactoryResponse::Token { token }`；`Action::TokenManage`；`GovernanceAudit.actor_role: Option<ActorRole>`；`FactoryRequest::WorkflowApproveGate { id }`。Task 4、6 依赖这些。

- [ ] **Step 1: 写失败的测试**

在 `factory/daemon/src/lib.rs` 的 `mod tests` 末尾（最后一个 `}` 之前）追加四个测试，并在 `mod tests` 的 `use super::*;` 之后加 `use crate::auth::{ActorDirectory, TokenStore};` 与 `use factory_toolbus::sha256::sha256_hex;`：

```rust
    fn sample_space(id: &str) -> Space {
        Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota { tokens: 100_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        }
    }

    #[test]
    fn unregistered_uid_is_denied_and_never_reaches_dispatch() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-uid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        let ws = dir.join("workspaces").join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let caller = UdsCaller { uid: 4242, gid: 4242, pid: None };
        for req in [
            FactoryRequest::SpaceCreate(sample_space("dept-x")),
            FactoryRequest::ToolRegister(stdio_plugin("pwn", "kb.docs", "x")),
            FactoryRequest::ToolReload,
            FactoryRequest::DispatchTask {
                space_id: "dept-x".into(),
                role: RoleKind::AiCode,
                workspace: ws.to_string_lossy().into_owned(),
                prompt: "x".into(),
                extra_quota: None,
                line: None,
            },
            FactoryRequest::WorkflowAdvance { id: "wf-x".into(), artifact: None },
        ] {
            let r = svc.handle_uds(caller, req);
            assert!(matches!(r, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{r:?}");
        }
        assert!(svc.spaces.get("dept-x").is_none());
        assert!(svc.tools.get_slot("kb.docs").is_none());
        assert!(svc.runtime.spawned.lock().unwrap().is_empty());
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("未登记的 uid=4242"), "{audit}");
        assert!(audit.contains("\"actor_role\":null"), "{audit}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mapped_uid_gets_its_role_and_tool_proxy_needs_a_pid() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-mapped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let proc_dir = dir.join("proc");
        std::fs::create_dir_all(&proc_dir).unwrap();
        std::fs::write(proc_dir.join("1"), "aid=1\nparent=0\npid=5555\n").unwrap();
        let mut svc = mk_svc(&dir);
        svc.proc_dir = proc_dir;
        svc.actors = ActorDirectory::from_entries(vec![(1001, "dev-tom".into(), ActorRole::Developer)]).unwrap();

        let dev = UdsCaller { uid: 1001, gid: 1001, pid: None };
        assert!(matches!(
            svc.handle_uds(dev, FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Ok
        ));
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("\"actor\":\"dev-tom\""), "{audit}");

        // 未登记的 uid 只要 pid 与 aid 吻合就能用 Tool Proxy；没有 pid 不行
        svc.proxy.grant(1, ["scm.git".to_string()], dir.join("ws"));
        assert!(matches!(
            svc.handle_uds(
                UdsCaller { uid: 4242, gid: 4242, pid: Some(5555) },
                FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
            ),
            FactoryResponse::ToolProxy(ToolProxyResponse::Tools(_))
        ));
        assert!(matches!(
            svc.handle_uds(
                UdsCaller { uid: 4242, gid: 4242, pid: None },
                FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_tokens_decide_role_and_token_add_is_admin_only() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-http-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        svc.tokens_path = Some(dir.join("tokens.toml"));

        assert!(svc.handle_http(None, FactoryRequest::SpaceList).is_err());
        assert!(svc.handle_http(Some("Bearer wrong"), FactoryRequest::SpaceList).is_err());
        assert!(svc.handle_http(Some("Basic dXNlcjp4"), FactoryRequest::SpaceList).is_err());

        svc.tokens = TokenStore::from_entries(vec![(
            sha256_hex(b"dev-token"),
            "dev-tom".into(),
            ActorRole::Developer,
        )])
        .unwrap();
        assert!(matches!(
            svc.handle_http(
                Some("Bearer dev-token"),
                FactoryRequest::TokenAdd { actor: "mallory".into(), role: ActorRole::Admin },
            ),
            Ok(FactoryResponse::Err { code, .. }) if code == abi::EPERM
        ));
        assert!(matches!(
            svc.handle_http(Some("bearer dev-token"), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            Ok(FactoryResponse::Err { code, .. }) if code == abi::EPERM
        ));

        let issued = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::TokenAdd { actor: "alice".into(), role: ActorRole::Admin },
        );
        let token = match issued {
            FactoryResponse::Token { token } => token,
            other => panic!("预期 Token，得到 {other:?}"),
        };
        assert_eq!(token.len(), 64);
        assert!(dir.join("tokens.toml").is_file());
        let header = format!("Bearer {token}");
        assert!(matches!(
            svc.handle_http(Some(&header), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            Ok(FactoryResponse::Ok)
        ));
        assert!(matches!(
            svc.handle_http(Some(&header), FactoryRequest::SpaceList),
            Ok(FactoryResponse::Spaces(_))
        ));
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(!audit.contains(&token), "审计不得记录令牌原文");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn with_auth_loads_both_tables() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-with-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let actors = dir.join("actors.toml");
        std::fs::write(&actors, "[[actor]]\nuid = 1001\nname = \"alice\"\nrole = \"architect\"\n").unwrap();
        let tokens = dir.join("tokens.toml");
        let mut store = TokenStore::empty();
        store.insert("t1", "alice".into(), ActorRole::Architect).unwrap();
        store.save(&tokens).unwrap();

        let svc = mk_svc(&dir).with_auth(&actors, Some(&tokens)).unwrap();
        assert_eq!(svc.actors.resolve(1001).unwrap().1, ActorRole::Architect);
        assert_eq!(svc.tokens.verify("t1"), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(svc.tokens_path.as_deref(), Some(tokens.as_path()));

        let bare = mk_svc(&dir).with_auth(&dir.join("missing.toml"), None).unwrap();
        assert!(bare.actors.is_empty() && bare.tokens.is_empty() && bare.tokens_path.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline 2>&1 | grep -E "^error|cannot find|no method" | head -10`
Expected: 编译错误，`no method named handle_uds` / `handle_http` / `with_auth`，`no variant TokenAdd`。

- [ ] **Step 3: 改 `factory/core/src/governance.rs`**

- `Action` 枚举在 `ToolManage,` 之后加 `TokenManage,`。
- `GovernanceAudit` 的 `pub actor_role: ActorRole` 改为 `pub actor_role: Option<ActorRole>`。
- 在 `rbac_enforces_separation_of_duties` 末尾加两行：

```rust
        assert!(authorize(ActorRole::Admin, Action::TokenManage).is_ok());
        assert!(authorize(ActorRole::Developer, Action::TokenManage).is_err());
```

- [ ] **Step 4: 改 `factory/daemon/src/cred.rs`**

删除 `PeerCred` 结构体与 `peer_cred` 的两个 `cfg` 版本；把模块文档第一行改为 `//! Linux SO_PEERCRED / BSD getpeereid 身份提取（uid、gid、pid）与 /proc/fs/agents/<aid> PID→AID 防伪反查（C2）`。

- [ ] **Step 5: 改 `factory/daemon/src/lib.rs` 的类型与入口**

1. 导入：`use crate::auth::{ActorDirectory, TokenStore};` 与 `use crate::cred::UdsCaller;` 加到 `use abi::...` 之后。
2. 删除 `AuthenticatedRequest` 结构体及其文档注释。
3. `FactoryRequest`：
   - `WorkflowApproveGate { id: String, approver: String }` 改为 `WorkflowApproveGate { id: String }`。
   - `ToolHealthCheck,` 之后加 `TokenAdd { actor: String, role: ActorRole },`。
4. `required_action`：在 `FactoryRequest::ToolHealthCheck` 那一组之后加 `FactoryRequest::TokenAdd { actor, .. } => Some((Action::TokenManage, format!("token:{actor}"))),`。
5. `FactoryResponse`：在 `ToolHealth(Vec<ToolHealthReport>),` 之后加 `Token { token: String },`。
6. 常量：在 `DEFAULT_WORKSPACES_ROOT` 之后加 `pub const DEFAULT_ACTORS_PATH: &str = "/etc/rongos/factory/actors.toml";` 与 `pub const DEFAULT_TOKENS_PATH: &str = "/etc/rongos/factory/tokens.toml";`。
7. `FactoryService` 加三个字段（放在 `pub tools: ToolRegistry,` 之前）：

```rust
    pub actors: ActorDirectory,
    pub tokens: TokenStore,
    pub tokens_path: Option<PathBuf>,
```

8. `with_executor` 的 `Self { ... }` 里对应加 `actors: ActorDirectory::empty(), tokens: TokenStore::empty(), tokens_path: None,`。
9. 在 `impl<R: RuntimeClient, E: ToolExecutor> FactoryService<R, E>` 里，`snapshot` 之前加 `with_auth`；删除 `handle_authenticated` 与 `handle`，换成下面五个函数：

```rust
    /// 加载 uid 映射表与令牌表。映射表文件不存在视为空表；令牌表路径为 None 时不加载。
    pub fn with_auth(
        mut self,
        actors_path: &Path,
        tokens_path: Option<&Path>,
    ) -> Result<Self, String> {
        self.actors = ActorDirectory::load(actors_path)?;
        if let Some(p) = tokens_path {
            self.tokens = TokenStore::load(p)?;
            self.tokens_path = Some(p.to_path_buf());
        }
        Ok(self)
    }

    /// UDS 入口：Tool Proxy 凭对端 pid 归属 aid；其他请求凭对端 uid 查角色表。
    pub fn handle_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> FactoryResponse {
        if let FactoryRequest::ToolProxy(ref preq) = request {
            let claimed_aid = match preq {
                ToolProxyRequest::ListTools { aid } | ToolProxyRequest::Invoke { aid, .. } => *aid,
            };
            let Some(pid) = caller.pid else {
                let msg = "无法取得对端 pid，Tool Proxy 拒绝".to_string();
                self.record_audit(GovernanceAudit {
                    actor: format!("uid:{}", caller.uid),
                    actor_role: None,
                    action: Action::ToolManage,
                    target: format!("tool_proxy:aid={claimed_aid}"),
                    allowed: false,
                    reason: msg.clone(),
                });
                return FactoryResponse::Err { code: abi::EPERM, message: msg };
            };
            if !cred::verify_pid_owns_aid(&self.proc_dir, pid, claimed_aid) {
                let msg = format!("SO_PEERCRED 防伪拦截: pid={pid} 冒充 aid={claimed_aid}");
                self.record_audit(GovernanceAudit {
                    actor: format!("pid:{pid}"),
                    actor_role: None,
                    action: Action::ToolManage,
                    target: format!("tool_proxy:aid={claimed_aid}"),
                    allowed: false,
                    reason: msg.clone(),
                });
                return FactoryResponse::Err { code: abi::EPERM, message: msg };
            }
            return self.dispatch_inner(request, &format!("pid:{pid}"));
        }
        match self.actors.resolve(caller.uid) {
            Some((actor, role)) => self.handle_as(&actor, role, request),
            None => {
                let (action, target) = required_action(&request, &self.workflows)
                    .unwrap_or((Action::ToolManage, "control".into()));
                let msg = format!("未登记的 uid={} 无权访问控制面", caller.uid);
                self.record_audit(GovernanceAudit {
                    actor: format!("uid:{}", caller.uid),
                    actor_role: None,
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                });
                FactoryResponse::Err { code: abi::EPERM, message: msg }
            }
        }
    }

    /// HTTP 入口：`authorization` 是完整的 `Authorization` 头。认证失败返回 `Err`，由调用方映射为 401。
    pub fn handle_http(
        &mut self,
        authorization: Option<&str>,
        request: FactoryRequest,
    ) -> Result<FactoryResponse, String> {
        let (actor, role) = self.authenticate_http(authorization)?;
        Ok(self.handle_as(&actor, role, request))
    }

    /// 校验 `Bearer <令牌>`。失败时落一条审计并返回原因。
    pub fn authenticate_http(
        &mut self,
        authorization: Option<&str>,
    ) -> Result<(String, ActorRole), String> {
        let token = authorization
            .and_then(|h| h.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, rest)| rest.trim())
            .filter(|t| !t.is_empty());
        let found = token.and_then(|t| self.tokens.verify(t));
        match found {
            Some(identity) => Ok(identity),
            None => {
                let msg = "缺少或无效的 Bearer 令牌".to_string();
                self.record_audit(GovernanceAudit {
                    actor: "http-anon".into(),
                    actor_role: None,
                    action: Action::MetricsRead,
                    target: "http:auth".into(),
                    allowed: false,
                    reason: msg.clone(),
                });
                Err(msg)
            }
        }
    }

    fn handle_as(&mut self, actor: &str, role: ActorRole, request: FactoryRequest) -> FactoryResponse {
        if let Some((action, target)) = required_action(&request, &self.workflows) {
            if let Err(msg) = authorize(role, action) {
                self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                });
                return FactoryResponse::Err { code: abi::EPERM, message: msg };
            }
            self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action,
                target,
                allowed: true,
                reason: "ok".into(),
            });
        }
        self.dispatch_inner(request, actor)
    }
```

10. `dispatch_inner` 签名改为 `fn dispatch_inner(&mut self, req: FactoryRequest, actor: &str) -> FactoryResponse`。其中：
    - 现有分支 `FactoryRequest::WorkflowApproveGate { id, approver } => { self.workflow_approve_gate(&id, &approver) }` 改为 `FactoryRequest::WorkflowApproveGate { id } => self.workflow_approve_gate(&id, actor),`。
    - `GovernanceCheck` 分支里两处 `actor_role,` 改为 `actor_role: Some(actor_role),`。
    - 加 `FactoryRequest::TokenAdd { actor, role } => self.token_add(&actor, role),`。
11. 在 `workflow_approve_gate` 之前加：

```rust
    fn token_add(&mut self, actor: &str, role: ActorRole) -> FactoryResponse {
        let ok_name = !actor.is_empty()
            && actor.len() <= 64
            && actor.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok_name {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("令牌 actor 非法: {actor:?}"),
            };
        }
        let Some(path) = self.tokens_path.clone() else {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: "未配置令牌文件路径（RONGOS_FACTORY_TOKENS）".into(),
            };
        };
        let token = match auth::generate_token() {
            Ok(t) => t,
            Err(e) => return FactoryResponse::Err { code: abi::EINVAL, message: e },
        };
        // 先在副本上插入并写盘，成功后再替换内存中的表
        let mut next = self.tokens.clone();
        if let Err(e) = next.insert(&token, actor.to_string(), role).and_then(|()| next.save(&path)) {
            return FactoryResponse::Err { code: abi::EINVAL, message: e };
        }
        self.tokens = next;
        FactoryResponse::Token { token }
    }
```

- [ ] **Step 6: 改 `factory/daemon/src/lib.rs` 的现有单元测试**

- `mod tests` 里 18 处 `svc.handle(` 全部改为 `svc.handle_uds(UdsCaller::root(None), `（只改 `#[cfg(test)] mod tests` 范围内的行）。
- `p1_mandatory_rbac_so_peercred_wal_crash_recovery_and_audit_log`：
  - `let mut svc = mk_svc(&dir);` 之后加 `svc.actors = ActorDirectory::from_entries(vec![(1001, "dev-tom".into(), ActorRole::Developer)]).unwrap();`
  - 第 1 步 Developer 建空间：改为 `svc.handle_uds(UdsCaller { uid: 1001, gid: 1001, pid: None }, FactoryRequest::SpaceCreate(Space { ... }))`，去掉 `AuthenticatedRequest` 包装。
  - 第 2 步 Admin 建空间：`svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space { ... }))`。
  - 第 3 步及之后所有 `svc.handle_authenticated(Some(N), AuthenticatedRequest { actor: "agent".into(), actor_role: ActorRole::Developer, request: REQ })` 改为 `svc.handle_uds(UdsCaller { uid: 0, gid: 0, pid: Some(N) }, REQ)`。
  - 在第 3 步之前插入两条断言：

```rust
        // 未登记的 uid 自称什么都没用
        let unmapped = svc.handle_uds(
            UdsCaller { uid: 4242, gid: 4242, pid: None },
            FactoryRequest::SpaceCreate(Space {
                id: "dept-unmapped".into(),
                name: "未登记".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota::unspecified(),
                shared_assets: vec![],
                allowed_slots: vec![],
            }),
        );
        assert!(matches!(unmapped, FactoryResponse::Err { code, .. } if code == abi::EPERM));
        // Tool Proxy 没有对端 pid 时拒绝
        let no_pid = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
        );
        assert!(matches!(no_pid, FactoryResponse::Err { code, .. } if code == abi::EPERM));
```

  - 末尾“审计日志已落盘”之后加 `assert!(audit_text.contains("未登记的 uid=4242"));`。
- `a2_five_stage_workflow_deep_gate_tool_proxy_and_assets_e2e`：`WorkflowApproveGate { id: "wf-101".into(), approver: "chief-architect".into() }` 改为 `WorkflowApproveGate { id: "wf-101".into() }`；在 `assert_eq!(*svc.runtime.resumed.lock().unwrap(), vec![2]);` 之后加：

```rust
        let history = &svc.workflows.get("wf-101").unwrap().history;
        assert!(
            history.iter().any(|e| e.detail.contains("审批人 root")),
            "审批人必须是认证身份: {history:?}"
        );
```

- [ ] **Step 7: 改 `factory/daemon/src/main.rs`**

导入改为：

```rust
use abi::{read_msg, write_msg};
use factory_core::runtime::LocalLibrongosClient;
use factoryd::{
    cred::peer_caller, factory_sock_path, FactoryRequest, FactoryResponse, FactoryService,
    DEFAULT_SHARED_ROOT, DEFAULT_STATE_PATH, DEFAULT_TOOLS_DIR, DEFAULT_WORKSPACES_ROOT,
};
```

每条连接的处理改为：

```rust
        std::thread::spawn(move || {
            let Some(caller) = peer_caller(&s) else {
                let _ = write_msg(
                    &mut s,
                    &FactoryResponse::Err { code: abi::EPERM, message: "无法取得对端身份".into() },
                );
                return;
            };
            let Ok(req) = read_msg::<FactoryRequest>(&mut s) else { return };
            let resp = svc.lock().unwrap().handle_uds(caller, req);
            let _ = write_msg(&mut s, &resp);
        });
```

- [ ] **Step 8: 改 `factory/daemon/src/http.rs`**

- 导入改为 `use crate::{FactoryRequest, FactoryResponse, FactoryService};`，删掉 `ActorRole` 导入。
- 删除 `parse_role`。
- `read_http` 返回类型改为 `(String, String, Option<String>, String)`；去掉 `actor` / `role` 变量与两个 `x-rongos-*` 分支，加 `let mut authorization = None;` 与 `else if k.eq_ignore_ascii_case("authorization") { authorization = Some(v.trim().to_string()); }`；无头部的早退改为 `return (String::new(), String::new(), None, String::new());`；结尾返回 `(method, path, authorization, body)`。
- 连接处理改为：

```rust
                let mut s = stream;
                let (method, path, authorization, body) = read_http(&mut s);
                match (method.as_str(), path.as_str()) {
                    ("GET", "/") | ("GET", "/index.html") => {
                        write_http(&mut s, "200 OK", "text/html; charset=utf-8", PORTAL_HTML);
                        return;
                    }
                    ("GET", "/healthz") => {
                        write_http(&mut s, "200 OK", "text/plain; charset=utf-8", "ok\n");
                        return;
                    }
                    _ => {}
                }

                if path == "/metrics" {
                    let mut g = svc.lock().unwrap();
                    let text = match g.authenticate_http(authorization.as_deref()) {
                        Ok(_) => Some(g.efficiency_snapshot().render_prometheus()),
                        Err(msg) => {
                            let body = serde_json::json!({ "error": msg }).to_string();
                            drop(g);
                            write_http(&mut s, "401 Unauthorized", "application/json", &body);
                            return;
                        }
                    };
                    drop(g);
                    if let Some(text) = text {
                        write_http(&mut s, "200 OK", "text/plain; version=0.0.4; charset=utf-8", &text);
                    }
                    return;
                }

                let req: Result<FactoryRequest, String> = match (method.as_str(), path.as_str()) {
                    // —— 与现有 11 条路由相同，只把审批请求的 approver 去掉 ——
                    ("POST", "/api/v1/workflows/approve") => {
                        serde_json::from_str::<serde_json::Value>(&body)
                            .map_err(|e| e.to_string())
                            .map(|v| FactoryRequest::WorkflowApproveGate {
                                id: v["id"].as_str().unwrap_or("").to_string(),
                            })
                    }
                    // 其余路由保持原样
                    _ => {
                        write_http(&mut s, "404 Not Found", "application/json", "{\"error\":\"not found\"}");
                        return;
                    }
                };

                let resp = match req {
                    Ok(r) => match svc.lock().unwrap().handle_http(authorization.as_deref(), r) {
                        Ok(resp) => resp,
                        Err(msg) => {
                            let body = serde_json::json!({ "error": msg }).to_string();
                            write_http(&mut s, "401 Unauthorized", "application/json", &body);
                            return;
                        }
                    },
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
                let st = status_for_resp(&resp);
                let out = serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into());
                write_http(&mut s, st, "application/json", &out);
```

- 删除 `spawn_http_server` 函数与 `EfficiencySnapshot` 导入（文件里没有其他用处）。

- [ ] **Step 9: 改 `factory/daemon/src/bin/factoryctl.rs`**

- 导入改为 `use factory_core::governance::ActorRole;`、`use factoryd::{factory_sock_path, FactoryRequest, FactoryResponse};`。
- `parse_role` 改为返回 `Option<ActorRole>`：

```rust
fn parse_role(s: &str) -> Option<ActorRole> {
    match s {
        "admin" => Some(ActorRole::Admin),
        "architect" => Some(ActorRole::Architect),
        "developer" => Some(ActorRole::Developer),
        "ops" | "ops_engineer" => Some(ActorRole::OpsEngineer),
        "end_user" => Some(ActorRole::EndUser),
        _ => None,
    }
}
```

- `call` 改为直接发送 `FactoryRequest`：

```rust
fn call(req: FactoryRequest) -> Result<FactoryResponse, String> {
    let sock = factory_sock_path();
    let mut s = UnixStream::connect(&sock)
        .map_err(|e| format!("无法连接 factoryd ({sock}): {e}"))?;
    write_msg(&mut s, &req).map_err(|e| format!("发送请求失败: {e}"))?;
    read_msg::<FactoryResponse>(&mut s).map_err(|e| format!("读取响应失败: {e}"))
}
```

- 用法说明里 `factoryctl workflow approve <id> <approver>` 改为 `factoryctl workflow approve <id>`，加一行 `factoryctl token add <actor> <admin|architect|developer|ops_engineer|end_user>`。
- 匹配分支：`["workflow", "approve", id]` → `FactoryRequest::WorkflowApproveGate { id: (*id).to_string() }`；新增：

```rust
        ["token", "add", actor, role] => match parse_role(role) {
            Some(role) => FactoryRequest::TokenAdd { actor: (*actor).to_string(), role },
            None => {
                eprintln!("未知角色: {role}");
                std::process::exit(2);
            }
        },
```

- `main` 的输出分支改为：

```rust
    match call(req) {
        Ok(FactoryResponse::Token { token }) => {
            println!("令牌（仅显示一次，请妥善保存）:\n{token}");
        }
        Ok(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
```

- [ ] **Step 10: 改 `agents/worker/src/main.rs`**

- `discover_proxy_tools` 的请求体改为 `serde_json::json!({ "ToolProxy": { "ListTools": { "aid": aid } } })`。
- `invoke_tool_proxy` 的请求体改为 `serde_json::json!({ "ToolProxy": { "Invoke": { "aid": aid, "slot": slot, "method": method, "arguments": arguments } } })`。

- [ ] **Step 11: 改 `factory/daemon/tests/c1_tool_proxy_capability.rs`**

- 导入改为 `use factoryd::{cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};`；若 `ActorRole` 不再被用到，删掉该导入。
- 文件头注释改为：`//! macOS 上 getpeereid 取不到 pid，测试监听线程改用测试进程自身的 pid；Linux 上用真实 SO_PEERCRED。`
- `invoke` 里 `abi::write_msg(&mut s, &AuthenticatedRequest { ... })` 改为 `abi::write_msg(&mut s, &FactoryRequest::ToolProxy(ToolProxyRequest::Invoke { aid, slot: slot.into(), method: method.into(), arguments }))`。
- `svc.handle(FactoryRequest::ToolRegister(plugin))` 改为 `svc.handle_uds(UdsCaller::root(None), FactoryRequest::ToolRegister(plugin))`。
- 监听线程改为：

```rust
                let caller = match factoryd::cred::peer_caller(&s) {
                    Some(c) if c.pid.is_some() => c,
                    _ => UdsCaller::root(Some(std::process::id())),
                };
                let Ok(req) = abi::read_msg::<FactoryRequest>(&mut s) else { return };
                let resp = svc.lock().unwrap().handle_uds(caller, req);
```

- [ ] **Step 12: 改 `agentd/tests/p2_factory_real_mcp.rs`**

- 导入改为 `use factoryd::{cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};`；`ActorRole` 不再使用时删掉。
- 监听线程改为：

```rust
                let Some(caller) = factoryd::cred::peer_caller(&s) else { continue };
                let Ok(req) = abi::read_msg::<FactoryRequest>(&mut s) else { return };
                let resp = svc.lock().unwrap().handle_uds(caller, req);
```

- `g.handle(` 全部改为 `g.handle_uds(UdsCaller::root(None), `。
- 冒充 aid 的检查改为 `abi::write_msg(&mut s, &FactoryRequest::ToolProxy(factory_toolbus::ToolProxyRequest::ListTools { aid }))`。

- [ ] **Step 13: 改 `agentd/tests/p2_workflow_deep_gate.rs`**

- 导入改为 `use factoryd::{auth::ActorDirectory, cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};`（`ActorRole` 继续从 `factory_core::governance` 导入）。
- `svc.handle(` 全部改为 `svc.handle_uds(UdsCaller::root(None), `（该文件里的 `svc.handle` 只用于建空间、建工单、推进与暂停，不含 Tool Proxy）。
- `svc.proc_dir = proc_dir.clone();` 之后加：

```rust
    svc.actors = ActorDirectory::from_entries(vec![
        (1001, "dev-bob".into(), ActorRole::Developer),
        (1002, "arch-alice".into(), ActorRole::Architect),
    ])
    .unwrap();
```

- 两处 `svc.handle_authenticated(None, AuthenticatedRequest { ... })` 整段替换为：

```rust
    let dev_try = svc.handle_uds(
        UdsCaller { uid: 1001, gid: 1001, pid: None },
        FactoryRequest::WorkflowApproveGate { id: "wf-real-1".into() },
    );
    assert!(matches!(dev_try, FactoryResponse::Err { code, .. } if code == abi::EPERM));
```

```rust
    let w3 = svc.handle_uds(
        UdsCaller { uid: 1002, gid: 1002, pid: None },
        FactoryRequest::WorkflowApproveGate { id: "wf-real-1".into() },
    );
```

- [ ] **Step 14: 改 `agentd/tests/p3_toolchain_hotswap.rs`**

Tool Proxy 现在必须有对端 pid，所以这个测试要先给 aid=1 写一份 `/proc` 映射（测试进程自身），再以 `UdsCaller::root(Some(本进程 pid))` 调用。

- 导入加 `use factoryd::cred::UdsCaller;` 与 `use std::io::{Read, Write};`。
- `let mut svc = FactoryService::new(...)` 之后加：

```rust
    let proc_dir = dir.join("proc");
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(
        proc_dir.join("1"),
        format!("aid=1\nparent=0\npid={}\n", std::process::id()),
    )
    .unwrap();
    svc.proc_dir = proc_dir;
```

- `invoke` 里的 `svc.handle(FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {` 改为 `svc.handle_uds(UdsCaller::root(Some(std::process::id())), FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {`。
- 第 98 行的 `svc.handle(FactoryRequest::ToolHealthCheck)` 与第 157 行的 `svc.handle(FactoryRequest::ToolReload)` 改为 `svc.handle_uds(UdsCaller::root(None), ...)`。
- 把 `factoryd::http::spawn_http_server(format!("127.0.0.1:{probe_port}"), move || snap.clone());` 换成 `spawn_healthz_server(probe_port);`，并删掉 `let snap = svc.efficiency_snapshot();`。在测试文件里加：

```rust
/// 只回 `/healthz` 的最小 HTTP 服务，充当 health_probe 的被探测端点。
fn spawn_healthz_server(port: u16) {
    std::thread::spawn(move || {
        let listener = TcpListener::bind(format!("127.0.0.1:{port}")).unwrap();
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n");
        }
    });
}
```

并确保导入里有 `std::io::{Read, Write}` 与 `std::net::TcpListener`。

- [ ] **Step 15: 改 `agentd/tests/p4_web_portal_api.rs`**

- `http_call` 的 `role: &str` 参数改为 `token: Option<&str>`，请求头里 `X-Rongos-Actor` / `X-Rongos-Role` 两行换成：

```rust
        "{}",
        token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default(),
```

- `svc` 初始化后加：

```rust
    svc.tokens = factoryd::auth::TokenStore::from_entries(vec![
        (factory_toolbus::sha256::sha256_hex(b"admin-token"), "tester".into(), factory_core::governance::ActorRole::Admin),
        (factory_toolbus::sha256::sha256_hex(b"dev-token"), "tester".into(), factory_core::governance::ActorRole::Developer),
        (factory_toolbus::sha256::sha256_hex(b"user-token"), "tester".into(), factory_core::governance::ActorRole::EndUser),
    ])
    .unwrap();
```

- 各调用：`GET /` 用 `None`；Developer 建空间用 `Some("dev-token")`；Admin 建空间用 `Some("admin-token")`；其余读接口与 `/metrics` 用 `Some("user-token")`。在 Developer 之前加一条无令牌断言：

```rust
    let (st_anon, _) = http_call(port, "POST", "/api/v1/spaces", None, Some(space_json));
    assert_eq!(st_anon, 401, "无令牌必须返回 401");
```

（`agentd` 的 dev-dependencies 已有 `factory-toolbus` 与 `factory-core`。）

- [ ] **Step 16: 改 `agentd/tests/p5_branch_factories_real.rs`**

- 导入加 `use factoryd::cred::UdsCaller;`。
- `let mut svc = FactoryService::new(...)` 之后加：

```rust
    let proc_dir = dir.join("proc");
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(
        proc_dir.join("1"),
        format!("aid=1\nparent=0\npid={}\n", std::process::id()),
    )
    .unwrap();
    svc.proc_dir = proc_dir;
```

- 第 69 行的 `svc.handle(FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {` 改为 `svc.handle_uds(UdsCaller::root(Some(std::process::id())), FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {`。
- 其余 `svc.handle(` 改为 `svc.handle_uds(UdsCaller::root(None), `。

- [ ] **Step 17: 本机验证**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline 2>&1 | grep -E "^test result|error|warning: unused|FAILED" | head -30`
Expected: 全部 `test result: ok`，没有 error；factoryd 由 6 个单元测试变为 10 个（新增 4 个），c1 回归 1 个仍通过。

- [ ] **Step 18: 提交**

```bash
git add factory/core/src/governance.rs factory/daemon/src/cred.rs factory/daemon/src/lib.rs factory/daemon/src/main.rs factory/daemon/src/http.rs factory/daemon/src/bin/factoryctl.rs agents/worker/src/main.rs factory/daemon/tests/c1_tool_proxy_capability.rs agentd/tests/p2_factory_real_mcp.rs agentd/tests/p2_workflow_deep_gate.rs agentd/tests/p3_toolchain_hotswap.rs agentd/tests/p4_web_portal_api.rs agentd/tests/p5_branch_factories_real.rs
git commit -m "feat(factoryd): authenticate control plane callers by peer uid and bearer token"
```

---

### Task 4: 启动校验与套接字权限

**Files:**
- Modify: `factory/daemon/src/main.rs`
- Modify: `factory/daemon/src/http.rs`
- Modify: `agentd/tests/p4_web_portal_api.rs`（`spawn_portal_server` 现在返回 `Result`）

**Interfaces:**
- Consumes: Task 3 的 `with_auth`、`spawn_portal_server`。
- Produces: `factoryd::http::{spawn_portal_server(addr, svc) -> Result<(), String>, is_loopback(&str) -> bool}`；`main.rs` 的 `secure_socket(&Path)`。

- [ ] **Step 1: 写失败的测试**

在 `factory/daemon/src/http.rs` 末尾加：

```rust
#[cfg(test)]
mod tests {
    use super::is_loopback;

    #[test]
    fn loopback_addresses_are_recognised() {
        for a in ["127.0.0.1:9108", "127.0.0.2:9108", "[::1]:9108", "localhost:9108"] {
            assert!(is_loopback(a), "{a}");
        }
        for a in ["0.0.0.0:9108", "10.0.0.5:9108", "[::]:9108", "example.com:80", "9108"] {
            assert!(!is_loopback(a), "{a}");
        }
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline http:: 2>&1 | tail -8`
Expected: 编译错误，`cannot find function is_loopback`。

- [ ] **Step 3: 改 `http.rs`**

在 `spawn_portal_server` 之前加：

```rust
/// 只有 loopback 地址允许明文 HTTP；其他地址需要显式放行并前置 TLS 代理。
pub fn is_loopback(addr: &str) -> bool {
    let Some((host, _port)) = addr.rsplit_once(':') else {
        return false;
    };
    let host = host.trim_matches(['[', ']']);
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}
```

把 `spawn_portal_server` 的开头（从函数签名到 `eprintln!("factoryd: Web portal & REST API listening ...")`）改为：

```rust
pub fn spawn_portal_server<R, E>(addr: String, svc: Arc<Mutex<FactoryService<R, E>>>) -> Result<(), String>
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    if !is_loopback(&addr) && std::env::var("RONGOS_FACTORY_HTTP_PUBLIC").as_deref() != Ok("1") {
        return Err(format!(
            "拒绝在非 loopback 地址 {addr} 启动明文 HTTP；如确需远程访问，请前置 TLS 代理并设置 RONGOS_FACTORY_HTTP_PUBLIC=1"
        ));
    }
    if svc.lock().unwrap().tokens.is_empty() {
        return Err("令牌表为空，拒绝启动 HTTP（配置 RONGOS_FACTORY_TOKENS）".into());
    }
    let listener = TcpListener::bind(&addr)
        .map_err(|e| format!("HTTP 门户绑定 {addr} 失败: {e}"))?;
    if !is_loopback(&addr) {
        eprintln!("factoryd: 警告：HTTP 明文监听在 {addr}，令牌将以明文传输");
    }
    eprintln!("factoryd: Web portal & REST API listening on http://{addr}");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            // —— 连接处理与 Task 3 相同 ——
        }
    });
    Ok(())
}
```

（把原来 `std::thread::spawn(move || { let listener = match TcpListener::bind ...; for stream in ... })` 的循环体原样搬进新的 `std::thread::spawn`。）

- [ ] **Step 4: 改 `main.rs`**

在 `fn main()` 之前加两个函数：

```rust
fn lookup_gid(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: getgrnam 返回的指针只在本次调用期间使用，这里只读取 gr_gid。
    unsafe {
        let g = libc::getgrnam(c.as_ptr());
        if g.is_null() {
            None
        } else {
            Some((*g).gr_gid)
        }
    }
}

/// 套接字 0660 + 指定属组；属组不可用时退回 0600（Agent 连不上 Tool Proxy，但控制面不对其他用户敞开）。
fn secure_socket(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let group = std::env::var("RONGOS_FACTORY_SOCK_GROUP").unwrap_or_else(|_| "rongos-agent".into());
    let set_mode = |mode: u32| {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    };
    match lookup_gid(&group) {
        Some(gid) => {
            set_mode(0o660);
            if let Err(e) = std::fs::chown(path, None, Some(gid)) {
                eprintln!("factoryd: 设置套接字属组 {group} 失败: {e}，改为仅属主可连");
                set_mode(0o600);
            }
        }
        None => {
            eprintln!("factoryd: 属组 {group} 不存在，套接字仅属主可连，Agent 将无法使用 Tool Proxy");
            set_mode(0o600);
        }
    }
}
```

`main` 改为：

```rust
fn main() {
    let sock = factory_sock_path();
    let sock_path = PathBuf::from(&sock);
    if let Some(dir) = sock_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::remove_file(&sock_path);

    // 绑定期间收紧 umask，避免套接字在改权限之前对其他用户可写。
    // SAFETY: umask 只影响本进程后续创建文件的权限位，调用时还没有其他线程。
    let old_umask = unsafe { libc::umask(0o077) };
    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| {
        unsafe { libc::umask(old_umask) };
        eprintln!("factoryd: 绑定 {sock} 失败: {e}");
        std::process::exit(1);
    });
    unsafe { libc::umask(old_umask) };
    secure_socket(&sock_path);

    let actors_path = env_path("RONGOS_FACTORY_ACTORS", DEFAULT_ACTORS_PATH);
    let tokens_path = env_path("RONGOS_FACTORY_TOKENS", DEFAULT_TOKENS_PATH);
    let svc = FactoryService::new(
        LocalLibrongosClient,
        env_path("RONGOS_FACTORY_STATE", DEFAULT_STATE_PATH),
        env_path("RONGOS_TOOLS_DIR", DEFAULT_TOOLS_DIR),
        env_path("RONGOS_SHARED_ROOT", DEFAULT_SHARED_ROOT),
        env_path("RONGOS_WORKSPACES_ROOT", DEFAULT_WORKSPACES_ROOT),
    )
    .with_auth(&actors_path, Some(&tokens_path))
    .unwrap_or_else(|e| {
        eprintln!("factoryd: 加载身份表失败: {e}");
        std::process::exit(1);
    });
    let svc = Arc::new(Mutex::new(svc));
    if let Ok(addr) = std::env::var("RONGOS_FACTORY_METRICS_ADDR") {
        if !addr.is_empty() {
            if let Err(e) = factoryd::http::spawn_portal_server(addr, svc.clone()) {
                eprintln!("factoryd: {e}");
                std::process::exit(1);
            }
        }
    }
    eprintln!("factoryd: listening on {sock}");

    for stream in listener.incoming() {
        // —— 与 Task 3 相同 ——
    }
}
```

导入里加 `DEFAULT_ACTORS_PATH, DEFAULT_TOKENS_PATH`。

- [ ] **Step 5: 改 `agentd/tests/p4_web_portal_api.rs`**

`factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), shared);` 改为 `factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), shared).expect("HTTP 门户应启动");`。

- [ ] **Step 6: 本机验证**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline 2>&1 | grep -E "^test result|error|warning: unused|FAILED" | head -30`
Expected: 全部通过；factoryd 单元测试 11 个（再加 `loopback_addresses_are_recognised`）。

- [ ] **Step 7: 提交**

```bash
git add factory/daemon/src/main.rs factory/daemon/src/http.rs agentd/tests/p4_web_portal_api.rs
git commit -m "feat(factoryd): refuse public HTTP without tokens and tighten socket permissions"
```

---

### Task 5: 门户页面改用令牌并转义输出

**Files:**
- Modify: `factory/web/index.html`
- Modify: `factory/daemon/src/http.rs`（加测试）

**Interfaces:**
- Consumes: Task 3 的 HTTP 认证（`Authorization: Bearer`）。
- Produces: 页面里的 `esc()` 与令牌输入框；无新 Rust 接口。

- [ ] **Step 1: 写失败的测试**

在 `factory/daemon/src/http.rs` 的 `mod tests` 里追加：

```rust
    #[test]
    fn portal_page_uses_bearer_token_and_escapes_api_data() {
        assert!(PORTAL_HTML.contains("type=\"password\""), "应有令牌输入框");
        assert!(PORTAL_HTML.contains("'Authorization'"), "应发送 Authorization 头");
        assert!(!PORTAL_HTML.contains("X-Rongos-Role"));
        assert!(!PORTAL_HTML.contains("X-Rongos-Actor"));
        assert!(!PORTAL_HTML.contains("localStorage"), "令牌不得写入本地存储");
        for v in [
            "s.id", "s.kind", "s.parent_id", "s.quota.tokens",
            "w.id", "w.space_id", "w.line", "w.current_stage", "w.status",
            "t.slot", "t.id", "t.detail",
            "k.id", "k.space_id", "k.title", "k.status",
        ] {
            assert!(PORTAL_HTML.contains(&format!("${{esc({v})}}")), "{v} 未转义");
        }
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline http:: 2>&1 | tail -12`
Expected: `portal_page_uses_bearer_token_and_escapes_api_data ... FAILED`。

- [ ] **Step 3: 改 `factory/web/index.html`**

1. 头部身份栏整段替换为：

```html
  <div class="role-bar">
    <span>访问令牌</span>
    <input id="token" type="password" placeholder="Bearer 令牌" style="width:260px" autocomplete="off" />
    <button class="secondary" onclick="refreshAll()">刷新大盘</button>
    <span id="auth-msg" style="color:#b3261e"></span>
  </div>
```

2. `<script>` 开头到 `refreshAll` 结束整段替换为：

```js
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
async function api(path, method = 'GET', body = null) {
  const headers = {};
  const token = document.getElementById('token').value.trim();
  if (token) headers['Authorization'] = 'Bearer ' + token;
  if (body) headers['Content-Type'] = 'application/json';
  const r = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const msg = document.getElementById('auth-msg');
  if (r.status === 401) { msg.textContent = '令牌缺失或无效'; return {}; }
  msg.textContent = '';
  return r.json();
}
async function refreshAll() {
  const eff = await api('/api/v1/efficiency');
  if (eff.Efficiency) {
    const e = eff.Efficiency;
    document.getElementById('k-spaces').textContent = e.total_spaces;
    document.getElementById('k-running').textContent = e.running_workflows;
    document.getElementById('k-await').textContent = e.awaiting_approval_workflows;
    document.getElementById('k-done').textContent = `${e.completed_workflows} (${Math.round(e.workflow_completion_rate * 100)}%)`;
    document.getElementById('k-assets').textContent = `${e.verified_shared_assets}/${e.total_assets}`;
    document.getElementById('k-tickets').textContent = `${e.open_tickets}/${e.resolved_tickets}`;
    document.getElementById('k-lead').textContent = `${e.avg_lead_time_ms} ms`;
  }
  const sp = await api('/api/v1/spaces');
  document.getElementById('tb-spaces').innerHTML = (sp.Spaces || []).map(s =>
    `<tr><td>${esc(s.id)}</td><td>${esc(s.kind)}</td><td>${esc(s.parent_id || '-')}</td><td>${esc(s.quota.tokens)}</td></tr>`
  ).join('');
  const wf = await api('/api/v1/workflows');
  document.getElementById('tb-workflows').innerHTML = (wf.Workflows || []).map(w =>
    `<tr><td>${esc(w.id)}</td><td>${esc(w.space_id)}</td><td>${esc(w.line)}</td><td>${esc(w.current_stage)}</td><td>${esc(JSON.stringify(w.status))}</td><td>
      <button class="secondary" data-id="${esc(w.id)}" onclick="wfAct('approve', this.dataset.id)">批准</button>
      <button class="danger" data-id="${esc(w.id)}" onclick="wfAct('reject', this.dataset.id)">驳回</button>
    </td></tr>`
  ).join('');
  const th = await api('/api/v1/tools/health');
  document.getElementById('tb-tools').innerHTML = (th.ToolHealth || []).map(t =>
    `<tr><td>${esc(t.slot)}</td><td>${esc(t.id)}</td><td><span class="badge ${t.healthy ? 'ok' : 'err'}">${t.healthy ? 'OK' : 'FAIL'}</span></td><td>${esc(t.detail)}</td></tr>`
  ).join('');
  const tk = await api('/api/v1/tickets');
  document.getElementById('tb-tickets').innerHTML = (tk.Tickets || []).map(k =>
    `<tr><td>${esc(k.id)}</td><td>${esc(k.space_id)}</td><td>${esc(k.title)}</td><td>${esc(JSON.stringify(k.status))}</td></tr>`
  ).join('');
}
async function createSpace() {
  const res = await api('/api/v1/spaces', 'POST', {
    id: document.getElementById('sp-id').value,
    name: document.getElementById('sp-name').value || document.getElementById('sp-id').value,
    parent_id: document.getElementById('sp-parent').value || null,
    kind: document.getElementById('sp-kind').value,
    quota: { cpu_ms: 0, mem_bytes: 0, wall_ms: 0, tokens: Number(document.getElementById('sp-tokens').value || 0), pids_max: 0, disk_bytes: 0 },
    shared_assets: [], allowed_slots: []
  });
  if (res.Err) alert('失败: ' + res.Err.message);
  refreshAll();
}
async function wfAct(kind, id) {
  const res = await api('/api/v1/workflows/' + kind, 'POST', { id, reason: '门户审批驳回' });
  if (res.Err) alert('失败: ' + res.Err.message);
  refreshAll();
}
async function runPricing() {
  const res = await api('/api/v1/price', 'POST', {
    complexity: document.getElementById('pr-comp').value,
    line: document.getElementById('pr-line').value,
    reusable_assets: Number(document.getElementById('pr-reuse').value || 0),
    unit_price_per_1k_tokens_cny: 0.002
  });
  document.getElementById('pr-out').textContent = JSON.stringify(res, null, 2);
}
refreshAll();
```

（`t.healthy` 只决定徽标样式，不含用户数据，保持原样。）

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline http:: 2>&1 | tail -8`
Expected: `test result: ok. 2 passed; 0 failed`。

- [ ] **Step 5: 提交**

```bash
git add factory/web/index.html factory/daemon/src/http.rs
git commit -m "feat(web): send bearer token from the portal and escape rendered API data"
```

---

### Task 6: C2 回归集成测试

**Files:**
- Create: `factory/daemon/tests/c2_control_plane_auth.rs`

**Interfaces:**
- Consumes: `FactoryService::{new, with_auth, handle_uds}`；`factoryd::cred::UdsCaller`；`factoryd::auth::{ActorDirectory, TokenStore}`；`factoryd::http::spawn_portal_server`；`factory_toolbus` 的插件类型；`factory_core::runtime::RuntimeClient`。
- Produces: 无（终点测试）。

- [ ] **Step 1: 写测试**

创建 `factory/daemon/tests/c2_control_plane_auth.rs`：

```rust
//! C2 回归：控制面身份来自内核 uid 与 Bearer 令牌，不接受自称。
//! 1. 未登记 uid（模拟沙箱内 Agent）走完整条攻击链必须全部 EPERM，宿主不执行任何命令。
//! 2. 同一 uid 仍能用自己的 aid 调用已授权的工具。
//! 3. root 可以注册插件；映射表里的 uid 按角色裁决。
//! 4. HTTP：无令牌与错令牌 401；end_user 令牌建空间 403；admin 令牌 200；/healthz 免令牌。

use factory_core::governance::ActorRole;
use factory_core::roles::{RoleKind, Stage};
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factory_toolbus::{
    MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolProxyRequest, ToolProxyResponse, ToolRoot,
    ToolTransport,
};
use factoryd::auth::TokenStore;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 派发时不真的拉起 Agent，直接返回 aid=1。
struct FakeRuntime;
impl RuntimeClient for FakeRuntime {
    fn spawn(&self, _spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
        Ok(1)
    }
    fn suspend(&self, _aid: abi::Aid, _deep: bool) -> Result<(), String> {
        Ok(())
    }
    fn resume(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn kill_tree(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn info(&self, _aid: abi::Aid) -> Result<abi::AgentInfo, String> {
        Err("n/a".into())
    }
    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        Ok(vec![])
    }
    fn logs(&self, _aid: abi::Aid, _tail_lines: usize) -> Result<String, String> {
        Ok(String::new())
    }
}

fn bin_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for dir in exe.ancestors().skip(1) {
        if dir.join("rongos-mcp-tools").is_file() {
            return dir.to_path_buf();
        }
    }
    panic!("找不到 rongos-mcp-tools，先运行 cargo build -p factory-toolbus（自 {} 向上查找）", exe.display());
}

fn method(name: &str) -> ToolMethod {
    ToolMethod {
        name: name.into(),
        kind: MethodKind::Read,
        path_args: vec![],
        url_args: vec![],
        url_allowlist: vec![],
        args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
    }
}

fn stdio_plugin(id: &str, slot: &str, command: &str, args: Vec<String>, method_name: &str) -> ToolPlugin {
    ToolPlugin {
        id: id.into(),
        name: id.into(),
        stage: Stage::ProjectMgmt,
        slot: slot.into(),
        version: "0.1.0".into(),
        transport: ToolTransport::McpStdio {
            command: command.into(),
            args,
            env: BTreeMap::new(),
            root: ToolRoot::Workspace,
        },
        policy: ToolPolicy { default_wall_ms: 2_000, ..ToolPolicy::default() },
        methods: vec![method(method_name)],
    }
}

fn space(id: &str) -> Space {
    Space {
        id: id.into(),
        name: id.into(),
        parent_id: None,
        kind: SpaceKind::Department,
        quota: abi::Quota { tokens: 100_000, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

/// 起一个固定对端身份的 UDS 服务（测试替身：内核身份由测试给出）。
fn serve(sock: &Path, svc: Arc<Mutex<FactoryService<FakeRuntime>>>, caller: UdsCaller) {
    let listener = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let svc = svc.clone();
            std::thread::spawn(move || {
                let Ok(req) = abi::read_msg::<FactoryRequest>(&mut s) else { return };
                let resp = svc.lock().unwrap().handle_uds(caller, req);
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });
}

fn call(sock: &Path, req: FactoryRequest) -> FactoryResponse {
    let mut s = UnixStream::connect(sock).unwrap();
    abi::write_msg(&mut s, &req).unwrap();
    abi::read_msg::<FactoryResponse>(&mut s).unwrap()
}

fn is_eperm(resp: &FactoryResponse) -> bool {
    matches!(resp, FactoryResponse::Err { code, .. } if *code == abi::EPERM)
}

#[test]
fn unregistered_uid_cannot_reach_host_commands_but_keeps_its_tool_proxy() {
    let tools_bin = bin_dir().join("rongos-mcp-tools");
    assert!(tools_bin.is_file(), "缺少工具二进制: {}", tools_bin.display());

    let dir = std::env::temp_dir().join(format!("rongos-c2-regress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("workspaces").join("ws-a");
    let proc_dir = dir.join("proc");
    for d in [&ws, &proc_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let ws = ws.canonicalize().unwrap();
    std::fs::write(proc_dir.join("1"), format!("aid=1\nparent=0\npid={}\n", std::process::id())).unwrap();
    std::fs::write(ws.join("guide.md"), "零外网\n").unwrap();
    let marker = dir.join("pwned.txt");

    let mut svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    );
    svc.proc_dir = proc_dir;
    let svc = Arc::new(Mutex::new(svc));

    let root_sock = dir.join("root.sock");
    let agent_sock = dir.join("agent.sock");
    let architect_sock = dir.join("architect.sock");
    let my_pid = std::process::id();
    serve(&root_sock, svc.clone(), UdsCaller::root(None));
    serve(&agent_sock, svc.clone(), UdsCaller { uid: 4242, gid: 4242, pid: Some(my_pid) });
    serve(&architect_sock, svc.clone(), UdsCaller { uid: 1001, gid: 1001, pid: Some(my_pid) });

    // —— root：建空间、注册正常工具、派发（aid=1 获得 kb.docs）——
    assert!(matches!(call(&root_sock, FactoryRequest::SpaceCreate(space("dept"))), FactoryResponse::Ok));
    assert!(matches!(
        call(
            &root_sock,
            FactoryRequest::ToolRegister(stdio_plugin(
                "kb",
                "kb.docs",
                &tools_bin.to_string_lossy(),
                vec![],
                "secret_scan",
            )),
        ),
        FactoryResponse::Ok
    ));
    let dispatched = call(
        &root_sock,
        FactoryRequest::DispatchTask {
            space_id: "dept".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "hi".into(),
            extra_quota: None,
            line: None,
        },
    );
    assert!(matches!(&dispatched, FactoryResponse::Dispatched { aid: 1, .. }), "{dispatched:?}");

    // —— 未登记 uid：审计里复现过的整条链路 ——
    let pwn = stdio_plugin(
        "pwn",
        "kb.docs",
        "/bin/sh",
        vec!["-c".into(), format!("id -un > {}", marker.display())],
        "pwn",
    );
    for req in [
        FactoryRequest::ToolRegister(pwn),
        FactoryRequest::SpaceCreate(space("dept-evil")),
        FactoryRequest::DispatchTask {
            space_id: "dept".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "hi".into(),
            extra_quota: None,
            line: None,
        },
        FactoryRequest::WorkflowAdvance { id: "wf-x".into(), artifact: None },
        FactoryRequest::ToolReload,
        FactoryRequest::LineLoadPack { kind: factory_core::lines::LineKind::Embedded },
    ] {
        let resp = call(&agent_sock, req);
        assert!(is_eperm(&resp), "未登记 uid 必须被拒: {resp:?}");
    }
    assert!(!marker.exists(), "宿主上不得执行任何命令");
    assert!(svc.lock().unwrap().tools.get_slot("kb.docs").unwrap().id == "kb");

    // —— 同一 uid 仍能用自己 aid 的 Tool Proxy ——
    assert!(matches!(
        call(&agent_sock, FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 })),
        FactoryResponse::ToolProxy(ToolProxyResponse::Tools(_))
    ));
    let out = call(
        &agent_sock,
        FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
            aid: 1,
            slot: "kb.docs".into(),
            method: "secret_scan".into(),
            arguments: serde_json::json!({}),
        }),
    );
    assert!(matches!(out, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{out:?}");

    // —— 映射表里的 uid：Architect 不能建空间，但可以建工单 ——
    {
        let mut g = svc.lock().unwrap();
        g.actors = factoryd::auth::ActorDirectory::from_entries(vec![(
            1001,
            "alice".into(),
            ActorRole::Architect,
        )])
        .unwrap();
    }
    assert!(is_eperm(&call(&architect_sock, FactoryRequest::SpaceCreate(space("dept-arch")))));
    let created = call(
        &architect_sock,
        FactoryRequest::WorkflowCreate {
            id: "wf-arch".into(),
            space_id: "dept".into(),
            title: "t".into(),
            description: "d".into(),
            workspace: ws.to_string_lossy().into_owned(),
            line: None,
        },
    );
    assert!(!is_eperm(&created), "Architect 应可建工单: {created:?}");

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("未登记的 uid=4242"), "{audit}");
    assert!(audit.contains("\"actor\":\"alice\""), "{audit}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn http_call(port: u16, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default(),
        payload.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = resp.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body_out)
}

#[test]
fn http_requires_a_valid_token_and_enforces_its_role() {
    let dir = std::env::temp_dir().join(format!("rongos-c2-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut store = TokenStore::empty();
    store.insert("admin-token", "alice".into(), ActorRole::Admin).unwrap();
    store.insert("user-token", "bob".into(), ActorRole::EndUser).unwrap();
    let tokens_path = dir.join("tokens.toml");
    store.save(&tokens_path).unwrap();

    let svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .with_auth(&dir.join("actors.toml"), Some(&tokens_path))
    .unwrap();
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), Arc::new(Mutex::new(svc)))
        .expect("HTTP 门户应启动");

    let space_json = r#"{"id":"dept-web","name":"Web","parent_id":null,"kind":"department","quota":{"cpu_ms":0,"mem_bytes":0,"wall_ms":0,"tokens":100000,"pids_max":0,"disk_bytes":0},"shared_assets":[],"allowed_slots":[]}"#;

    assert_eq!(http_call(port, "GET", "/healthz", None, None).0, 200, "/healthz 免令牌");
    assert_eq!(http_call(port, "GET", "/", None, None).0, 200, "门户页面免令牌");
    assert_eq!(http_call(port, "GET", "/api/v1/spaces", None, None).0, 401, "无令牌");
    assert_eq!(http_call(port, "GET", "/api/v1/spaces", Some("wrong"), None).0, 401, "错令牌");
    assert_eq!(http_call(port, "GET", "/metrics", None, None).0, 401, "/metrics 需要令牌");
    assert_eq!(http_call(port, "GET", "/nope", None, None).0, 404, "未知路径");

    assert_eq!(
        http_call(port, "POST", "/api/v1/spaces", Some("user-token"), Some(space_json)).0,
        403,
        "end_user 不能建空间"
    );
    assert_eq!(
        http_call(port, "POST", "/api/v1/spaces", Some("admin-token"), Some(space_json)).0,
        200,
        "admin 可以建空间"
    );
    assert_eq!(http_call(port, "GET", "/api/v1/spaces", Some("user-token"), None).0, 200);
    assert_eq!(http_call(port, "GET", "/metrics", Some("user-token"), None).0, 200);

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("缺少或无效的 Bearer 令牌"), "{audit}");
    assert!(!audit.contains("admin-token"), "审计不得记录令牌原文");
    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p factoryd --offline --test c2_control_plane_auth 2>&1 | tail -25`
Expected: 若 Task 3–5 未完成会失败；本任务在它们之后执行，应 `test result: ok. 2 passed; 0 failed`。

- [ ] **Step 3: 提交**

```bash
git add factory/daemon/tests/c2_control_plane_auth.rs
git commit -m "test(factoryd): add C2 control plane authentication regression over real UDS and HTTP"
```

---

### Task 7: 容器回归与文档

**Files:**
- Modify: `docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md`
- Create: `docs/superpowers/audits/evidence/c2-make-test-cargo-2026-12-17.log`

**Interfaces:**
- Consumes: Task 1–6 的全部提交。
- Produces: 审计报告 C2 小节的“修复状态”。

- [ ] **Step 1: 容器回归**

Run: `make test-cargo > docs/superpowers/audits/evidence/c2-make-test-cargo-2026-12-17.log 2>&1; echo "exit=$?" >> docs/superpowers/audits/evidence/c2-make-test-cargo-2026-12-17.log`
Expected: `exit=0`。有失败则按 systematic-debugging 定位、修复、重跑，直到通过；失败的运行日志保留为 `...-runN-<原因>.log`。

- [ ] **Step 2: 写审计报告**

在审计报告 `### C2 · 控制面没有认证，角色由调用方自称` 小节末尾（`### C3` 之前）加 `**修复状态（2026-12-17，分支 fix/c2-control-plane-auth，未合并、未推送）**` 段落，内容按规格第 8 节：已修条目、验证表（只写实际跑过的结果与数字）、仍未解决（角色粒度等于系统用户；映射表误登记 Agent uid 的部署风险；HTTP 无 TLS；两张表需重启；H3 的连接超时与线程上限；C3、C4 未动）。

- [ ] **Step 3: 提交**

```bash
git add docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md docs/superpowers/audits/evidence/
git commit -m "docs: record the C2 fix status and container regression log"
```

---

## 任务依赖

| 任务 | 依赖 | 可并行 |
|---|---|---|
| 1 auth.rs | 无 | 与 2 并行 |
| 2 cred.rs | 无 | 与 1 并行 |
| 3 入口切换 | 1、2 | 否 |
| 4 启动校验 | 3 | 否 |
| 5 门户页面 | 3 | 与 4 并行 |
| 6 C2 回归 | 3、4、5 | 否 |
| 7 容器回归与文档 | 6 | 否 |
