# C1 修复：Tool Proxy 能力模型 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 消除 C1 沙箱逃逸：宿主侧不再有任何执行命令的工具，每个插件显式声明方法、参数形状与根目录，代理在调用前强制校验并带超时执行。

**Architecture:** 三层改动。`factory-toolbus` 增加三个纯函数模块（schema 子集、路径约束、SHA-256），插件契约增加 `methods` 与 `root`，`ToolProxyEngine` 在执行前做八步校验并把路径参数替换为规范路径；两个 MCP Server 去掉 `std::process::Command`；`factoryd` 在派发时校验 workspace 并把它记进工具授权，`root = "workspace"` 的插件按 Agent 解析根目录。

**Tech Stack:** Rust 2021 workspace（`factory-toolbus` / `factoryd` / `agent-worker`），serde + serde_json + toml 0.8，MCP JSON-RPC 2.0 over stdio，ureq 3.5（HTTP 传输与 `health_probe`）。本机验证用 `cargo test --offline`，Linux 全量回归用 `make test-cargo`（Docker）。

**规格：** `docs/superpowers/specs/2026-12-17-rongos-tool-proxy-capability-model-design.md`

## Global Constraints

- 宿主侧不再有任何执行命令的工具：两个 MCP Server 的源码里不得出现 `std::process::Command`。
- 全部 fail-closed：注册、schema、路径、URL、root 任一不满足即拒绝，不做兼容层。旧清单没有 `methods` 或 `root` 时整份不生效。
- 错误码：槽位未授权、方法未声明、路径越界、URL 不在白名单、`requires_approval`、根目录不可用返回 `abi::EPERM`；槽位无插件返回 `abi::ESRCH`；参数不合 schema、JSON-RPC 错误、超时、工具内部错误返回 `abi::EINVAL`。
- `deny_reason` 只取这些值：`ungranted`、`no_plugin`、`requires_approval`、`undeclared_method`、`schema`、`path_escape`、`root_unavailable`、`url_not_allowed`、`timeout`、`tool_error`；成功时为空串。
- `path_args` 与 `url_args` 只能在 `mcp_stdio` 上使用；`url_args` 非空时 `url_allowlist` 必填。
- 子进程环境先 `env_clear()`，只保留插件声明的 `env`。
- 握手与 `tools/call` 共用一个限时，取 `policy.default_wall_ms`，0 表示 30000 毫秒。
- 不改：全局服务锁（H2）、控制面认证（C2）、门禁强制（C3）、CI 配置。
- 不调用付费 LLM。测试除 `127.0.0.1` 回环外不联网。
- 只改任务里列出的文件。只在分支 `fix/c1-tool-proxy-capability-model` 上提交，不推送，不切回 master。
- 本机验证命令：`cargo test -p factory-toolbus -p factoryd -p agent-worker --offline`。
- `agentd` 在 macOS 上无法编译（`libc::mount` 等 45 处错误，已实测）。`agentd/tests/` 下的改动只能靠 `make test-cargo` 验证，写代码时按本计划逐字对照。

**与规格的四处偏离**

1. C1 回归测试放在 `factory/daemon/tests/`，不放在 `agentd/tests/`。规格已同步。
2. workspace 必须是 workspaces root 的真子目录，不能等于 root 本身。
3. `path_args` 与 `url_args` 的每个名字必须在 `args_schema.properties` 里声明为 `type = "string"`，注册时校验。
4. 超时用例的假服务器用 `/bin/sh -c "/bin/sleep 30"`，不是直接 `/bin/sleep 30`。执行器会在参数末尾追加 `--root <root>`，`sleep` 遇到多余参数会立刻报错退出，测不出超时。

**已知残余（本轮不处理）**

- 路径约束是 canonicalize 后比对，代理校验与工具打开文件之间存在 TOCTOU 窗口。工具侧复核一次缩小窗口，不能消除。
- `FactoryService` 启动时 `ToolRegistry::load_dir` 失败仍回退为空注册表，管理员只能靠 `ToolHealthCheck` 发现。
- 固定 root 的插件对所有 Agent 可见（目前只有共享知识库，是设计意图）。
- 工具调用仍在全局服务锁内执行（H2）。

---

### Task 1: toolbus 基础模块（schema / pathconf / sha256）

**Files:**
- Create: `factory/toolbus/src/schema.rs`
- Create: `factory/toolbus/src/pathconf.rs`
- Create: `factory/toolbus/src/sha256.rs`
- Modify: `factory/toolbus/src/lib.rs:11-12`（模块声明）

**Interfaces:**
- Consumes: 无。
- Produces:
  - `factory_toolbus::schema::validate_schema(schema: &serde_json::Value) -> Result<(), String>`
  - `factory_toolbus::schema::validate_args(schema: &serde_json::Value, args: &serde_json::Value) -> Result<(), String>`
  - `factory_toolbus::pathconf::confine_path(root: &std::path::Path, value: &str) -> Result<std::path::PathBuf, String>`
  - `factory_toolbus::sha256::sha256(data: &[u8]) -> [u8; 32]`
  - `factory_toolbus::sha256::sha256_hex(data: &[u8]) -> String`

- [ ] **Step 1: 写 schema 的失败测试**

创建 `factory/toolbus/src/schema.rs`，函数体先用 `unimplemented!()`：

```rust
//! 插件 `args_schema` 的 JSON Schema 受支持子集：注册时校验 schema 本身，调用时校验参数。
//!
//! 只接受关键字 `type` / `properties` / `required` / `additionalProperties` / `items` / `enum`。
//! 每个 `type = "object"` 的 schema 必须显式写 `additionalProperties = false`。

use serde_json::Value;

const TYPES: [&str; 7] = [
    "object", "string", "integer", "number", "boolean", "array", "null",
];

/// 注册时调用：根节点必须是 `type = "object"`，且整棵树只用受支持关键字。
pub fn validate_schema(schema: &Value) -> Result<(), String> {
    unimplemented!()
}

/// 调用时校验参数对象。
pub fn validate_args(schema: &Value, args: &Value) -> Result<(), String> {
    unimplemented!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj_schema() -> Value {
        json!({
            "type": "object",
            "required": ["query"],
            "additionalProperties": false,
            "properties": {
                "query": { "type": "string" },
                "limit": { "type": "integer", "enum": [1, 5, 10] }
            }
        })
    }

    #[test]
    fn schema_accepts_supported_subset_and_rejects_unknown_keywords() {
        validate_schema(&obj_schema()).unwrap();
        assert!(validate_schema(&json!({ "type": "string" })).is_err());
        assert!(validate_schema(&json!({ "type": "object" })).is_err());
        assert!(validate_schema(&json!({ "type": "object", "additionalProperties": true })).is_err());
        let mut bad = obj_schema();
        bad["pattern"] = json!("^a");
        assert!(validate_schema(&bad).unwrap_err().contains("pattern"));
        let no_items = json!({
            "type": "object", "additionalProperties": false,
            "properties": { "xs": { "type": "array" } }
        });
        assert!(validate_schema(&no_items).is_err());
        let bad_type = json!({
            "type": "object", "additionalProperties": false,
            "properties": { "d": { "type": "date" } }
        });
        assert!(validate_schema(&bad_type).is_err());
        let nested = json!({
            "type": "object", "additionalProperties": false,
            "properties": { "o": { "type": "object", "additionalProperties": false, "properties": {} } }
        });
        validate_schema(&nested).unwrap();
    }

    #[test]
    fn args_validation_enforces_required_additional_and_types() {
        let s = obj_schema();
        validate_args(&s, &json!({ "query": "x" })).unwrap();
        validate_args(&s, &json!({ "query": "x", "limit": 5 })).unwrap();
        assert!(validate_args(&s, &json!({})).unwrap_err().contains("query"));
        assert!(validate_args(&s, &json!({ "query": "x", "extra": 1 })).unwrap_err().contains("extra"));
        assert!(validate_args(&s, &json!({ "query": 1 })).is_err());
        assert!(validate_args(&s, &json!({ "query": "x", "limit": 3 })).is_err());
        assert!(validate_args(&s, &json!("x")).is_err());
    }

    #[test]
    fn args_validation_handles_arrays_and_nested_objects() {
        let s = json!({
            "type": "object", "additionalProperties": false,
            "properties": {
                "tags": { "type": "array", "items": { "type": "string" } },
                "opts": {
                    "type": "object", "additionalProperties": false,
                    "properties": { "deep": { "type": "boolean" } }
                }
            }
        });
        validate_args(&s, &json!({ "tags": ["a", "b"], "opts": { "deep": true } })).unwrap();
        assert!(validate_args(&s, &json!({ "tags": ["a", 1] })).is_err());
        assert!(validate_args(&s, &json!({ "opts": { "deep": "yes" } })).is_err());
        assert!(validate_args(&s, &json!({ "opts": { "other": 1 } })).is_err());
    }
}
```

- [ ] **Step 2: 写 pathconf 的失败测试**

创建 `factory/toolbus/src/pathconf.rs`，函数体先用 `unimplemented!()`：

```rust
//! 把路径参数约束到 root 内：解析符号链接后要求位于 root 之下。

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// `value` 为相对路径时按 `root.join(value)` 解析，为绝对路径时保持不变。
/// 最深的存在祖先 canonicalize 后必须以 root 的规范路径为前缀；不存在部分不得含 `..`。
pub fn confine_path(root: &Path, value: &str) -> Result<PathBuf, String> {
    unimplemented!()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("rongos-pathconf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/file.txt"), "ok").unwrap();
        std::fs::write(base.join("outside.txt"), "secret").unwrap();
        std::os::unix::fs::symlink(base.join("outside.txt"), root.join("link")).unwrap();
        (base, root.canonicalize().unwrap())
    }

    #[test]
    fn confine_path_covers_six_cases() {
        let (base, root) = fixture("six");
        // 1. root 内相对路径
        assert_eq!(confine_path(&root, "sub/file.txt").unwrap(), root.join("sub/file.txt"));
        // 2. root 内绝对路径
        let abs = root.join("sub/file.txt");
        assert_eq!(confine_path(&root, abs.to_str().unwrap()).unwrap(), abs);
        // 3. root 外绝对路径
        assert!(confine_path(&root, "/etc/hosts").is_err());
        assert!(confine_path(&root, base.join("outside.txt").to_str().unwrap()).is_err());
        // 4. ..
        assert!(confine_path(&root, "../outside.txt").is_err());
        assert!(confine_path(&root, "sub/../../outside.txt").is_err());
        // 5. 符号链接逃逸
        assert!(confine_path(&root, "link").is_err());
        // 6. 尚不存在的写入路径
        assert_eq!(confine_path(&root, "new/dir/out.bin").unwrap(), root.join("new/dir/out.bin"));
        assert!(confine_path(&root, "new/../../out.bin").is_err());
        // 空字符串视为 root 本身
        assert_eq!(confine_path(&root, "").unwrap(), root);
        // root 不存在
        assert!(confine_path(&base.join("nope"), "x").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
```

- [ ] **Step 3: 写 sha256 的失败测试**

创建 `factory/toolbus/src/sha256.rs`，函数体先用 `unimplemented!()`：

```rust
//! 纯 Rust SHA-256（FIPS 180-4），供固件摘要与工具审计参数摘要使用。

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    unimplemented!()
}

pub fn sha256_hex(data: &[u8]) -> String {
    unimplemented!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&million),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
}
```

- [ ] **Step 4: 声明模块并确认测试失败**

在 `factory/toolbus/src/lib.rs` 的 `pub mod lines;` / `pub mod proxy;` 旁加三行：

```rust
pub mod pathconf;
pub mod proxy;
pub mod schema;
pub mod sha256;
```

Run: `cargo test -p factory-toolbus --offline schema:: pathconf:: sha256::`
Expected: FAIL，6 个测试全部 `panicked at 'not implemented'`。

- [ ] **Step 5: 实现 schema**

把 `schema.rs` 的两个函数体换成实现（`TYPES` 常量保留）：

```rust
/// 注册时调用：根节点必须是 `type = "object"`，且整棵树只用受支持关键字。
pub fn validate_schema(schema: &Value) -> Result<(), String> {
    let obj = schema.as_object().ok_or("args_schema 必须是对象")?;
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return Err("args_schema 根节点必须是 type = \"object\"".into());
    }
    check_schema(schema, "args_schema")
}

fn check_schema(schema: &Value, at: &str) -> Result<(), String> {
    let obj = schema
        .as_object()
        .ok_or_else(|| format!("{at}: schema 必须是对象"))?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "type" | "properties" | "required" | "additionalProperties" | "items" | "enum"
        ) {
            return Err(format!("{at}: 不支持的 schema 关键字 {key:?}"));
        }
    }
    let ty = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{at}: 缺少字符串字段 type"))?;
    if !TYPES.contains(&ty) {
        return Err(format!("{at}: 不支持的 type {ty:?}"));
    }
    if let Some(req) = obj.get("required") {
        let arr = req
            .as_array()
            .filter(|a| a.iter().all(Value::is_string))
            .ok_or_else(|| format!("{at}: required 必须是字符串数组"))?;
        let _ = arr;
    }
    if let Some(enum_v) = obj.get("enum") {
        let arr = enum_v
            .as_array()
            .filter(|a| !a.is_empty() && a.iter().all(|v| !v.is_array() && !v.is_object()))
            .ok_or_else(|| format!("{at}: enum 必须是非空标量数组"))?;
        let _ = arr;
    }
    match ty {
        "object" => {
            if obj.get("additionalProperties") != Some(&Value::Bool(false)) {
                return Err(format!(
                    "{at}: object schema 必须显式写 additionalProperties = false"
                ));
            }
            if let Some(props) = obj.get("properties") {
                let map = props
                    .as_object()
                    .ok_or_else(|| format!("{at}: properties 必须是对象"))?;
                for (name, sub) in map {
                    check_schema(sub, &format!("{at}.properties.{name}"))?;
                }
            }
        }
        "array" => {
            let items = obj
                .get("items")
                .ok_or_else(|| format!("{at}: array schema 必须写 items"))?;
            check_schema(items, &format!("{at}.items"))?;
        }
        _ => {
            if obj.contains_key("properties")
                || obj.contains_key("required")
                || obj.contains_key("additionalProperties")
                || obj.contains_key("items")
            {
                return Err(format!("{at}: type = {ty} 不能带 object/array 关键字"));
            }
        }
    }
    Ok(())
}

/// 调用时校验参数对象。
pub fn validate_args(schema: &Value, args: &Value) -> Result<(), String> {
    let obj = args.as_object().ok_or("参数必须是 JSON 对象")?;
    let schema_obj = schema.as_object().ok_or("args_schema 必须是对象")?;
    if let Some(req) = schema_obj.get("required").and_then(Value::as_array) {
        for name in req.iter().filter_map(Value::as_str) {
            if !obj.contains_key(name) {
                return Err(format!("缺少必填参数: {name}"));
            }
        }
    }
    let props = schema_obj.get("properties").and_then(Value::as_object);
    for (name, value) in obj {
        let Some(sub) = props.and_then(|p| p.get(name)) else {
            return Err(format!("不允许的参数: {name}"));
        };
        check_value(sub, value, name)?;
    }
    Ok(())
}

fn check_value(schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    let obj = schema
        .as_object()
        .ok_or_else(|| format!("{at}: schema 必须是对象"))?;
    if let Some(arr) = obj.get("enum").and_then(Value::as_array) {
        if !arr.iter().any(|e| e == value) {
            return Err(format!("{at}: 不在 enum 允许值内"));
        }
    }
    let ty = obj.get("type").and_then(Value::as_str).unwrap_or("");
    match ty {
        "string" if value.is_string() => Ok(()),
        "integer" if value.is_i64() || value.is_u64() => Ok(()),
        "number" if value.is_number() => Ok(()),
        "boolean" if value.is_boolean() => Ok(()),
        "null" if value.is_null() => Ok(()),
        "array" => {
            let items = value
                .as_array()
                .ok_or_else(|| format!("{at}: 类型不符，期望 array"))?;
            let sub = obj
                .get("items")
                .ok_or_else(|| format!("{at}: array schema 缺少 items"))?;
            for (i, v) in items.iter().enumerate() {
                check_value(sub, v, &format!("{at}[{i}]"))?;
            }
            Ok(())
        }
        "object" => {
            if !value.is_object() {
                return Err(format!("{at}: 类型不符，期望 object"));
            }
            validate_args(schema, value)
        }
        other => Err(format!("{at}: 类型不符，期望 {other}")),
    }
}
```

- [ ] **Step 6: 实现 pathconf**

```rust
pub fn confine_path(root: &Path, value: &str) -> Result<PathBuf, String> {
    let root_canon = root
        .canonicalize()
        .map_err(|e| format!("根目录不可访问 ({}): {e}", root.display()))?;
    let candidate = if value.is_empty() {
        root_canon.clone()
    } else {
        root_canon.join(value)
    };
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = candidate.as_path();
    loop {
        match cur.canonicalize() {
            Ok(canon) => {
                if !canon.starts_with(&root_canon) {
                    return Err(format!("路径越界: {value}"));
                }
                let mut out = canon;
                for name in tail.iter().rev() {
                    out.push(name);
                }
                return Ok(out);
            }
            Err(_) => {
                let name = cur
                    .file_name()
                    .ok_or_else(|| format!("路径非法: {value}"))?;
                let parent = cur
                    .parent()
                    .ok_or_else(|| format!("路径非法: {value}"))?;
                tail.push(name.to_os_string());
                cur = parent;
            }
        }
    }
}
```

- [ ] **Step 7: 实现 sha256**

```rust
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}
```

- [ ] **Step 8: 运行测试确认通过**

Run: `cargo test -p factory-toolbus --offline schema:: pathconf:: sha256::`
Expected: PASS，6 个测试通过。

- [ ] **Step 9: 提交**

```bash
git add factory/toolbus/src/schema.rs factory/toolbus/src/pathconf.rs factory/toolbus/src/sha256.rs factory/toolbus/src/lib.rs
git commit -m "feat(toolbus): add schema subset validator, path confinement and SHA-256"
```

---

### Task 2: 插件契约与注册校验

**Files:**
- Modify: `factory/toolbus/src/lib.rs`（类型、`validate`、现有测试）
- Modify: `factory/toolbus/src/lines.rs`（整文件改写）
- Modify: `factory/toolbus/src/proxy.rs`（模式匹配加 `..`、现有测试的插件构造）
- Modify: `factory/daemon/src/lib.rs:1142-1449`（测试里的 `ToolPlugin` 构造）
- Modify: `agentd/tests/p2_factory_real_mcp.rs:19,267-281`
- Modify: `agentd/tests/p3_toolchain_hotswap.rs`
- Modify: `agentd/tests/p5_branch_factories_real.rs`
- Modify: `deploy/tools.d/stage1-kb-docs.toml`、`stage2-arch-model.toml`、`stage3-sec-scan.toml`、`stage5-obs-telemetry.toml`
- Delete: `deploy/tools.d/stage4-qa-test.toml`

**Interfaces:**
- Consumes: Task 1 的 `schema::validate_schema`。
- Produces:
  - `factory_toolbus::ToolRoot { Workspace, Fixed(String) }`，TOML 里是字符串 `workspace` 或绝对路径。
  - `factory_toolbus::MethodKind { Read, Write }`（serde `snake_case`，默认 `Read`）。
  - `factory_toolbus::ToolMethod { name: String, kind: MethodKind, path_args: Vec<String>, url_args: Vec<String>, url_allowlist: Vec<String>, args_schema: serde_json::Value }`。
  - `ToolPlugin.methods: Vec<ToolMethod>`；`ToolTransport::McpStdio` 新增 `root: ToolRoot`；`ToolPolicy` 去掉 `default_tokens`。
  - `ToolPlugin::validate()` 覆盖注册校验。

本任务只改数据形状与注册校验，代理还不强制方法白名单。`lines.rs` 暂时保留 `RONGOS_WORKSPACE` 固定 root，Task 3 切到 `workspace`。

- [ ] **Step 1: 写注册校验的失败测试**

在 `factory/toolbus/src/lib.rs` 的 `mod tests` 里追加：

```rust
    #[test]
    fn registration_rejects_unsafe_manifests() {
        let manifest = |transport_extra: &str, policy: &str, methods: &str| {
            format!(
                r#"
id = "x"
name = "x"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "/bin/true"
{transport_extra}

[policy]
{policy}

{methods}
"#
            )
        };
        let read_method = "[[methods]]\nname = \"status\"\nkind = \"read\"\n\n[methods.args_schema]\ntype = \"object\"\nadditionalProperties = false\n";
        let url_method = "[[methods]]\nname = \"probe\"\nkind = \"read\"\nurl_args = [\"url\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"url\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.url]\ntype = \"string\"\n";

        // 合法
        ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", read_method)).unwrap();
        ToolPlugin::from_toml_str(&manifest("root = \"/var/lib/rongos/shared/kb\"", "read_only = true", read_method)).unwrap();
        // 缺 methods
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", "")).is_err());
        // 缺 root
        assert!(ToolPlugin::from_toml_str(&manifest("", "read_only = true", read_method)).is_err());
        // root 既不是 workspace 也不是绝对路径
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"relative/dir\"", "read_only = true", read_method)).is_err());
        // 只读插件声明 write 方法
        let write_method = read_method.replace("kind = \"read\"", "kind = \"write\"");
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &write_method)).is_err());
        // schema 含不支持的关键字
        let bad_schema = read_method.replace("additionalProperties = false", "additionalProperties = false\npattern = \"^a\"");
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &bad_schema)).is_err());
        // path_args 指向未声明为 string 的参数
        let bad_path = read_method.replace("kind = \"read\"", "kind = \"read\"\npath_args = [\"missing\"]");
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &bad_path)).is_err());
        // url_args 非空但没有白名单
        assert!(ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", url_method)).is_err());
        // 带白名单后合法
        let ok_url = url_method.replace("url_args = [\"url\"]", "url_args = [\"url\"]\nurl_allowlist = [\"http://127.0.0.1:9108/\"]");
        ToolPlugin::from_toml_str(&manifest("root = \"workspace\"", "read_only = true", &ok_url)).unwrap();
        // mcp_http 不允许 path_args
        let http = r#"
id = "h"
name = "h"
stage = "dev_build"
slot = "scm.git"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "https://mcp.internal.local/x"

[[methods]]
name = "status"
path_args = ["p"]

[methods.args_schema]
type = "object"
additionalProperties = false
"#;
        assert!(ToolPlugin::from_toml_str(http).is_err());
    }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p factory-toolbus --offline registration_rejects_unsafe_manifests`
Expected: FAIL，编译错误 `no field 'methods'` / `no variant 'ToolRoot'` 之类。

- [ ] **Step 3: 实现契约类型与 validate**

`factory/toolbus/src/lib.rs` 已经 `use std::collections::{BTreeMap, BTreeSet}`、`use std::path::Path`、`use serde::{Deserialize, Serialize}`，不需要加 import。然后：

1. `ToolTransport::McpStdio` 增加字段：

```rust
    McpStdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        /// `workspace` 或绝对路径
        root: ToolRoot,
    },
```

2. 在 `ToolTransport` 之后加：

```rust
/// mcp_stdio 的根目录：`workspace` 按 Agent 解析，固定路径对所有 Agent 相同。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolRoot {
    Workspace,
    Fixed(String),
}

impl Serialize for ToolRoot {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ToolRoot::Workspace => s.serialize_str("workspace"),
            ToolRoot::Fixed(p) => s.serialize_str(p),
        }
    }
}

impl<'de> Deserialize<'de> for ToolRoot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(if s == "workspace" {
            ToolRoot::Workspace
        } else {
            ToolRoot::Fixed(s)
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MethodKind {
    #[default]
    Read,
    Write,
}

/// 插件允许的一个方法。代理只放行这里声明的方法。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolMethod {
    pub name: String,
    #[serde(default)]
    pub kind: MethodKind,
    #[serde(default)]
    pub path_args: Vec<String>,
    #[serde(default)]
    pub url_args: Vec<String>,
    #[serde(default)]
    pub url_allowlist: Vec<String>,
    pub args_schema: serde_json::Value,
}
```

3. `ToolPolicy` 删除 `default_tokens` 字段。

4. `ToolPlugin` 增加字段：

```rust
    #[serde(default)]
    pub policy: ToolPolicy,
    /// 允许的方法；不能为空
    #[serde(default)]
    pub methods: Vec<ToolMethod>,
```

5. `validate()` 在现有 transport 检查之后、`Ok(())` 之前插入：

```rust
        if self.methods.is_empty() {
            return Err(format!("插件 {} 未声明任何 methods", self.id));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for m in &self.methods {
            if m.name.is_empty() || !seen.insert(m.name.as_str()) {
                return Err(format!("插件 {} 的方法名非法或重复: {:?}", self.id, m.name));
            }
            if self.policy.read_only && m.kind == MethodKind::Write {
                return Err(format!("只读插件 {} 不得声明 write 方法 {}", self.id, m.name));
            }
            crate::schema::validate_schema(&m.args_schema)
                .map_err(|e| format!("插件 {} 方法 {}: {e}", self.id, m.name))?;
            let props = m.args_schema.get("properties").and_then(|p| p.as_object());
            for name in m.path_args.iter().chain(m.url_args.iter()) {
                let is_string = props
                    .and_then(|p| p.get(name))
                    .and_then(|s| s.get("type"))
                    .and_then(|t| t.as_str())
                    == Some("string");
                if !is_string {
                    return Err(format!(
                        "插件 {} 方法 {}: path_args/url_args 的 {name} 必须在 args_schema.properties 中声明为 string",
                        self.id, m.name
                    ));
                }
            }
            if !m.path_args.is_empty() && !matches!(self.transport, ToolTransport::McpStdio { .. }) {
                return Err(format!("插件 {} 方法 {}: path_args 只能用于 mcp_stdio", self.id, m.name));
            }
            if !m.url_args.is_empty() && m.url_allowlist.is_empty() {
                return Err(format!("插件 {} 方法 {}: url_args 非空时必须给 url_allowlist", self.id, m.name));
            }
        }
        if let ToolTransport::McpStdio { root, .. } = &self.transport {
            match root {
                ToolRoot::Workspace => {}
                ToolRoot::Fixed(p) if Path::new(p).is_absolute() => {}
                ToolRoot::Fixed(p) => {
                    return Err(format!("插件 {} 的 root 必须是 workspace 或绝对路径: {p:?}", self.id));
                }
            }
        }
```

6. `health_check` 里的 `ToolTransport::McpStdio { command, args, env }` 改成 `ToolTransport::McpStdio { command, args, env, .. }`。

- [ ] **Step 4: 更新 lib.rs 现有测试**

`parse_hot_swap_and_prune_by_role_and_space` 里的三份 TOML 各加 `methods`。`git_v1` 的 `[transport]` 加 `root = "workspace"`，`args` 保持原样；`git_v2` 与 `kb` 各在 `[policy]` 之后加：

```toml
[[methods]]
name = "status"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
```

- [ ] **Step 5: 改写 lines.rs**

整文件替换为（`bin_path` 保持原样；`default_root` 暂时保留，插件用固定 root）：

```rust
//! 特色分厂标准产线工具包：四个槽位，全部显式声明方法。
//! 所有插件均指向真实编译产物 `rongos-mcp-tools` / `mcp-fs-git`（可通过 `RONGOS_BIN_DIR` 指定路径）。

use crate::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};
use factory_core::lines::LineKind;
use factory_core::roles::Stage;
use std::collections::BTreeMap;

fn bin_path(name: &str) -> String {
    let dir = std::env::var("RONGOS_BIN_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/bin".into());
    format!("{}/{name}", dir.trim_end_matches('/'))
}

fn default_root() -> String {
    std::env::var("RONGOS_WORKSPACE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/var/lib/rongos/workspaces".into())
}

fn method(
    name: &str,
    kind: MethodKind,
    path_args: &[&str],
    url_args: &[&str],
    url_allowlist: &[&str],
    args_schema: serde_json::Value,
) -> ToolMethod {
    ToolMethod {
        name: name.into(),
        kind,
        path_args: path_args.iter().map(|s| s.to_string()).collect(),
        url_args: url_args.iter().map(|s| s.to_string()).collect(),
        url_allowlist: url_allowlist.iter().map(|s| s.to_string()).collect(),
        args_schema,
    }
}

fn stdio(command: String, root: String) -> ToolTransport {
    ToolTransport::McpStdio {
        command,
        args: vec!["--root".into(), root.clone()],
        env: BTreeMap::new(),
        root: ToolRoot::Fixed(root),
    }
}

/// 特色分厂 (A) — ② 嵌入式生产线标准工具包
pub fn embedded_line_plugins() -> Vec<ToolPlugin> {
    let tools_bin = bin_path("rongos-mcp-tools");
    let root = default_root();
    vec![
        ToolPlugin {
            id: "emb-arch-validate".into(),
            name: "嵌入式架构与模型规范校验".into(),
            stage: Stage::ArchDesign,
            slot: "emb.codegen".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin.clone(), root.clone()),
            policy: ToolPolicy { read_only: true, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "arch_validate",
                MethodKind::Read,
                &["path"],
                &[],
                &[],
                serde_json::json!({
                    "type": "object", "required": ["path"], "additionalProperties": false,
                    "properties": { "path": { "type": "string" } }
                }),
            )],
        },
        ToolPlugin {
            id: "emb-firmware-packager".into(),
            name: "ELF 校验与 A/B 回滚固件打包".into(),
            stage: Stage::OpsMaintain,
            slot: "emb.sim".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin, root),
            policy: ToolPolicy { read_only: false, default_wall_ms: 180_000, ..ToolPolicy::default() },
            methods: vec![method(
                "emb_package_firmware",
                MethodKind::Write,
                &["binary_path", "output_dir"],
                &[],
                &[],
                serde_json::json!({
                    "type": "object", "required": ["binary_path", "output_dir"], "additionalProperties": false,
                    "properties": { "binary_path": { "type": "string" }, "output_dir": { "type": "string" } }
                }),
            )],
        },
    ]
}

/// 特色分厂 (B) — ③ 构件式生产线标准工具包
pub fn component_line_plugins() -> Vec<ToolPlugin> {
    let tools_bin = bin_path("rongos-mcp-tools");
    let git_bin = bin_path("mcp-fs-git");
    let root = default_root();
    vec![
        ToolPlugin {
            id: "comp-repo-dev".into(),
            name: "构件开发与仓库检视".into(),
            stage: Stage::DevBuild,
            slot: "comp.ai_dev".into(),
            version: "0.3.0".into(),
            transport: ToolTransport::McpStdio {
                command: git_bin,
                args: vec!["--repo".into(), root.clone()],
                env: BTreeMap::new(),
                root: ToolRoot::Fixed(root),
            },
            policy: ToolPolicy { read_only: true, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "repo_search",
                MethodKind::Read,
                &[],
                &[],
                &[],
                serde_json::json!({
                    "type": "object", "required": ["pattern"], "additionalProperties": false,
                    "properties": { "pattern": { "type": "string" } }
                }),
            )],
        },
        ToolPlugin {
            id: "comp-runtime-observe".into(),
            name: "应用一体化运行探活观测".into(),
            stage: Stage::OpsMaintain,
            slot: "comp.observe".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin, root),
            policy: ToolPolicy { read_only: true, default_wall_ms: 30_000, ..ToolPolicy::default() },
            methods: vec![method(
                "health_probe",
                MethodKind::Read,
                &[],
                &["url"],
                &["http://127.0.0.1:9108/", "http://127.0.0.1:9109/", "http://127.0.0.1:9110/healthz"],
                serde_json::json!({
                    "type": "object", "required": ["url"], "additionalProperties": false,
                    "properties": { "url": { "type": "string" } }
                }),
            )],
        },
    ]
}

pub fn plugins_for_line(kind: LineKind) -> Vec<ToolPlugin> {
    match kind {
        LineKind::Main => vec![],
        LineKind::Embedded => embedded_line_plugins(),
        LineKind::Component => component_line_plugins(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolRegistry;

    #[test]
    fn line_packs_register_cleanly() {
        let mut reg = ToolRegistry::default();
        for p in plugins_for_line(LineKind::Embedded) {
            reg.register(p).unwrap();
        }
        assert!(reg.get_slot("emb.codegen").is_some());
        assert!(reg.get_slot("emb.sim").is_some());
        assert!(reg.get_slot("emb.cross_compile").is_none());
        assert!(reg.get_slot("emb.ut").is_none());

        for p in plugins_for_line(LineKind::Component) {
            reg.register(p).unwrap();
        }
        assert!(reg.get_slot("comp.ai_dev").is_some());
        assert!(reg.get_slot("comp.observe").is_some());
        assert!(reg.get_slot("comp.ai_assemble").is_none());
        assert!(reg.get_slot("comp.deploy").is_none());
    }
}
```

- [ ] **Step 6: 适配 proxy.rs 使其编译**

`proxy.rs` 里两处 `ToolTransport::McpStdio { command, args, env }` 模式改成 `ToolTransport::McpStdio { command, args, env, .. }`。现有测试 `proxy_enforces_grants_approval_gate_and_audits` 的两个插件各加 `root: ToolRoot::Workspace` 和 `methods` 字段：

```rust
            methods: vec![ToolMethod {
                name: "status".into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            }],
```

第二个插件（`ops.deploy`）的方法名用 `"rollout"`。测试的 `use` 行加 `use crate::{MethodKind, ToolMethod, ToolRoot};`。

- [ ] **Step 7: 适配 factoryd 测试里的插件构造**

`factory/daemon/src/lib.rs` 的 `mod tests`：

1. `use factory_toolbus::{ToolPolicy, ToolTransport};` 改为 `use factory_toolbus::{MethodKind, ToolMethod, ToolPolicy, ToolRoot, ToolTransport};`。
2. 在 `MockExec` 之后加辅助函数：

```rust
    fn stdio_plugin(id: &str, slot: &str, method: &str) -> ToolPlugin {
        ToolPlugin {
            id: id.into(),
            name: id.into(),
            stage: Stage::DevBuild,
            slot: slot.into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpStdio {
                command: "/bin/true".into(),
                args: vec![],
                env: BTreeMap::new(),
                root: ToolRoot::Workspace,
            },
            policy: ToolPolicy::default(),
            methods: vec![ToolMethod {
                name: method.into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            }],
        }
    }
```

3. `end_to_end_dispatch_...` 里的 `ToolRegister(ToolPlugin { id: "scm-git-mcp" ... })` 换成 `ToolRegister(stdio_plugin("scm-git-mcp", "scm.git", "status"))`。
4. 同测试里的 `kb-docs-bundle`（`RongosBundle`）加 `methods` 字段：

```rust
                methods: vec![ToolMethod {
                    name: "kb_search".into(),
                    kind: MethodKind::Read,
                    path_args: vec![],
                    url_args: vec![],
                    url_allowlist: vec![],
                    args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
                }],
```

5. `a2_five_stage_workflow_...` 里的 `ToolRegister(ToolPlugin { id: "scm-git" ... })` 换成 `ToolRegister(stdio_plugin("scm-git", "scm.git", "status"))`。
6. `a3_and_a4_...` 里 `LineLoaded { loaded_plugins: 4, .. }` 改为 `loaded_plugins: 2`。

- [ ] **Step 8: 适配 p2 测试的插件构造**

`agentd/tests/p2_factory_real_mcp.rs`：

1. 第 19 行改为 `use factory_toolbus::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};`。
2. `ToolRegister(ToolPlugin { ... })` 整块替换为：

```rust
            g.handle(FactoryRequest::ToolRegister(ToolPlugin {
                id: "scm-git-real".into(),
                name: "Real MCP FS/Git".into(),
                stage: Stage::DevBuild,
                slot: "scm.git".into(),
                version: "0.1.0".into(),
                transport: ToolTransport::McpStdio {
                    command: mcp_bin,
                    args: vec!["--repo".into(), repo_dir.to_string_lossy().into_owned()],
                    env: BTreeMap::new(),
                    root: ToolRoot::Fixed(repo_dir.to_string_lossy().into_owned()),
                },
                policy: ToolPolicy { read_only: true, default_wall_ms: 15_000, ..ToolPolicy::default() },
                methods: vec![ToolMethod {
                    name: "repo_search".into(),
                    kind: MethodKind::Read,
                    path_args: vec![],
                    url_args: vec![],
                    url_allowlist: vec![],
                    args_schema: serde_json::json!({
                        "type": "object",
                        "required": ["pattern"],
                        "additionalProperties": false,
                        "properties": { "pattern": { "type": "string" } }
                    }),
                }],
            })),
```

- [ ] **Step 9: 适配 p3 测试的清单**

`agentd/tests/p3_toolchain_hotswap.rs` 暂时保留 `args = ["--root", "<ws>"]`，只为通过新契约的注册校验并去掉 `qa.test`：

1. `write_toml` 的 `format!` 字符串在 `[policy]\nread_only = true\n` 之后加 `default_wall_ms = 15000\n\n[[methods]]\nname = "{method}"\nkind = \"read\"\n{extra}\n`，`[transport]` 段加 `root = \"{}\"\n`（值为 `ws.display()`）。
2. 闭包签名改为 `|file: &str, id: &str, stage: &str, slot: &str, ver: &str, method: &str, extra: &str|`，调用时 `method` 依次为 `kb_search`、`arch_validate`、`secret_scan`、`health_probe`。
3. `extra` 依次为：

```rust
    let kb_extra = "url_args = []\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"query\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.query]\ntype = \"string\"\n";
    let arch_extra = "path_args = [\"path\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"path\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.path]\ntype = \"string\"\n";
    let sec_extra = "[methods.args_schema]\ntype = \"object\"\nadditionalProperties = false\n";
```

4. `health_probe` 的 `extra` 为 `format!("url_args = [\"url\"]\nurl_allowlist = [\"http://127.0.0.1:{probe_port}/\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"url\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.url]\ntype = \"string\"\n")`。
5. `probe_port` 的分配移到写清单之前；删掉 `stage4-qa.toml` 那一行；健康检查 `assert_eq!(reports.len(), 5)` 改 4；`grant` 的槽位列表去掉 `qa.test`；`run_tests` 那段替换为：

```rust
    // Stage 4: 宿主侧不再有命令执行工具，run_tests 必须被拒
    let denied = svc.handle(FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
        aid: 1,
        slot: "sec.scan".into(),
        method: "run_tests".into(),
        arguments: serde_json::json!({ "command": "echo PASS-P3 && exit 0" }),
    }));
    assert!(matches!(
        denied,
        FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, .. }) if code == abi::EPERM
    ));
```

这段放在 `health_probe` 之后（`invoke` 闭包最后一次使用之后），避免与闭包的可变借用冲突。文件头注释同步去掉 `run_tests`。

Task 3 会把这个文件改成最终形态。

- [ ] **Step 10: 适配 p5 测试**

`agentd/tests/p5_branch_factories_real.rs`：

1. Embedded 的 `loaded_plugins: 4` 改 2，健康检查 `reports.len()` 改 2；Component 的 `loaded_plugins: 4` 改 2。
2. 在 `svc.proxy.grant` 之前把 ELF 拷进 workspace：

```rust
    std::fs::copy(&worker_elf, ws.join("worker")).unwrap();
```

3. `Invoke` 的参数改为 root 内相对路径：

```rust
        arguments: serde_json::json!({
            "binary_path": "worker",
            "output_dir": "fw-rel-v1"
        }),
```

`RONGOS_WORKSPACE` 环境变量本任务保留（`lines.rs` 还在读）。

- [ ] **Step 11: 改写 deploy/tools.d**

`stage1-kb-docs.toml`：

```toml
# 总厂五态 MCP 工具链清单（由 cargo build -p factory-toolbus 产出真实二进制）
# 部署后放置于 /etc/rongos/tools.d/，支持 factoryctl tool reload 热重载。
# 契约：methods 必填；mcp_stdio 的 root 必须是 workspace 或绝对路径。

id = "rongos-kb-docs"
name = "总厂知识库全文检索（项目管理态）"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.2.0"

[transport]
kind = "mcp_stdio"
command = "/usr/local/bin/rongos-mcp-tools"
root = "/var/lib/rongos/shared/kb"

[policy]
read_only = true
requires_approval = false
default_wall_ms = 15000

[[methods]]
name = "kb_search"
kind = "read"

[methods.args_schema]
type = "object"
required = ["query"]
additionalProperties = false

[methods.args_schema.properties.query]
type = "string"
```

`stage2-arch-model.toml`：

```toml
id = "rongos-arch-validate"
name = "4A 架构文档与 Mermaid 语法校验（架构设计态）"
stage = "arch_design"
slot = "arch.model"
version = "0.2.0"

[transport]
kind = "mcp_stdio"
command = "/usr/local/bin/rongos-mcp-tools"
root = "workspace"

[policy]
read_only = true
requires_approval = false
default_wall_ms = 15000

[[methods]]
name = "arch_validate"
kind = "read"
path_args = ["path"]

[methods.args_schema]
type = "object"
required = ["path"]
additionalProperties = false

[methods.args_schema.properties.path]
type = "string"
```

`stage3-sec-scan.toml`：

```toml
id = "rongos-sec-scan"
name = "代码安全与硬编码密钥扫描（开发构建态）"
stage = "dev_build"
slot = "sec.scan"
version = "0.2.0"

[transport]
kind = "mcp_stdio"
command = "/usr/local/bin/rongos-mcp-tools"
root = "workspace"

[policy]
read_only = true
requires_approval = false
default_wall_ms = 30000

[[methods]]
name = "secret_scan"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
```

`stage5-obs-telemetry.toml`：

```toml
id = "rongos-obs-probe"
name = "一体化可观测健康探活（运行维护态）"
stage = "ops_maintain"
slot = "obs.telemetry"
version = "0.2.0"

[transport]
kind = "mcp_stdio"
command = "/usr/local/bin/rongos-mcp-tools"
root = "workspace"

[policy]
read_only = true
requires_approval = false
default_wall_ms = 10000

[[methods]]
name = "health_probe"
kind = "read"
url_args = ["url"]
url_allowlist = ["http://127.0.0.1:9108/", "http://127.0.0.1:9109/", "http://127.0.0.1:9110/healthz"]

[methods.args_schema]
type = "object"
required = ["url"]
additionalProperties = false

[methods.args_schema.properties.url]
type = "string"
```

删除 `deploy/tools.d/stage4-qa-test.toml`：

```bash
git rm -q deploy/tools.d/stage4-qa-test.toml
```

- [ ] **Step 12: 运行本机测试**

Run: `cargo test -p factory-toolbus -p factoryd --offline`
Expected: PASS。`agentd/tests/` 的三个文件本机无法编译，按计划逐字对照，留到 Task 10 的 `make test-cargo` 验证。

- [ ] **Step 13: 提交**

```bash
git add factory/toolbus/src/lib.rs factory/toolbus/src/lines.rs factory/toolbus/src/proxy.rs factory/daemon/src/lib.rs agentd/tests/p2_factory_real_mcp.rs agentd/tests/p3_toolchain_hotswap.rs agentd/tests/p5_branch_factories_real.rs deploy/tools.d
git commit -m "feat(toolbus): require declared methods and root in plugin manifests"
```

---

### Task 3: 代理强制、超时执行器与审计

**Files:**
- Modify: `factory/toolbus/src/proxy.rs`（整文件改写）
- Modify: `factory/toolbus/src/lines.rs`（切到 `workspace`）
- Modify: `factory/daemon/src/lib.rs:621-627,1142-1449`（审计落盘、测试）
- Modify: `agentd/tests/p3_toolchain_hotswap.rs`（整文件改写）
- Modify: `agentd/tests/p5_branch_factories_real.rs`

**Interfaces:**
- Consumes: Task 1 的 `schema` / `pathconf` / `sha256`，Task 2 的 `ToolMethod` / `ToolRoot`。
- Produces:
  - `factory_toolbus::proxy::ToolExecError { Timeout(String), Tool(String) }`，实现 `Display`。
  - `ToolExecutor::execute(&self, plugin: &ToolPlugin, method: &str, arguments: &serde_json::Value, root: Option<&Path>) -> Result<serde_json::Value, ToolExecError>`。
  - `factory_toolbus::proxy::probe_mcp_stdio(command: &str, args: &[String], env: &BTreeMap<String, String>, limit: Duration) -> Result<String, String>`。
  - `factory_toolbus::proxy::wall_limit_ms(plugin: &ToolPlugin) -> u64`。
  - `ToolAuditEntry { aid, slot, plugin_id, method, args_sha256, allowed, deny_reason, detail }`。
  - `factory_toolbus::proxy::ToolGrant { slots: BTreeSet<String>, workspace: PathBuf }`。
  - `ToolProxyEngine::grant(&mut self, aid: Aid, slots: impl IntoIterator<Item = String>, workspace: impl Into<PathBuf>)`。
  - `ToolProxyEngine::grants: BTreeMap<Aid, ToolGrant>`。

在 Task 3 完成到 Task 4 之间，`dispatch_task` 把未校验的 workspace 直接交给 `grant`，Task 4 收口。

- [ ] **Step 1: 写代理的失败测试**

把 `factory/toolbus/src/proxy.rs` 的 `mod tests` 整块替换为下面的内容（此时新类型不存在，编译失败即为红）：

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MethodKind, ToolMethod, ToolPolicy, ToolRoot};
    use factory_core::roles::Stage;
    use serde_json::json;
    use std::sync::Mutex;

    struct MockExec;
    impl ToolExecutor for MockExec {
        fn execute(
            &self,
            plugin: &ToolPlugin,
            method: &str,
            arguments: &serde_json::Value,
            root: Option<&Path>,
        ) -> Result<serde_json::Value, ToolExecError> {
            Ok(json!({
                "plugin": plugin.id,
                "method": method,
                "args": arguments,
                "root": root.map(|p| p.to_string_lossy().into_owned()),
            }))
        }
    }

    struct RecordingExec {
        calls: Mutex<Vec<(String, serde_json::Value, Option<PathBuf>)>>,
    }
    impl ToolExecutor for RecordingExec {
        fn execute(
            &self,
            _plugin: &ToolPlugin,
            method: &str,
            arguments: &serde_json::Value,
            root: Option<&Path>,
        ) -> Result<serde_json::Value, ToolExecError> {
            self.calls.lock().unwrap().push((
                method.to_string(),
                arguments.clone(),
                root.map(Path::to_path_buf),
            ));
            Ok(json!({ "ok": true }))
        }
    }

    fn schema(props: serde_json::Value, required: &[&str]) -> serde_json::Value {
        json!({ "type": "object", "required": required, "additionalProperties": false, "properties": props })
    }

    fn method(
        name: &str,
        kind: MethodKind,
        path_args: &[&str],
        url_args: &[&str],
        url_allowlist: &[&str],
        args_schema: serde_json::Value,
    ) -> ToolMethod {
        ToolMethod {
            name: name.into(),
            kind,
            path_args: path_args.iter().map(|s| s.to_string()).collect(),
            url_args: url_args.iter().map(|s| s.to_string()).collect(),
            url_allowlist: url_allowlist.iter().map(|s| s.to_string()).collect(),
            args_schema,
        }
    }

    fn stdio_plugin(id: &str, slot: &str, root: ToolRoot, methods: Vec<ToolMethod>) -> ToolPlugin {
        ToolPlugin {
            id: id.into(),
            name: id.into(),
            stage: Stage::DevBuild,
            slot: slot.into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpStdio {
                command: "/bin/true".into(),
                args: vec![],
                env: BTreeMap::new(),
                root,
            },
            policy: ToolPolicy::default(),
            methods,
        }
    }

    fn invoke<E: ToolExecutor>(
        proxy: &mut ToolProxyEngine<E>,
        reg: &ToolRegistry,
        aid: Aid,
        slot: &str,
        method: &str,
        arguments: serde_json::Value,
    ) -> ToolProxyResponse {
        proxy.handle(
            reg,
            ToolProxyRequest::Invoke { aid, slot: slot.into(), method: method.into(), arguments },
        )
    }

    fn is_err(resp: &ToolProxyResponse, code: u16) -> bool {
        matches!(resp, ToolProxyResponse::Err { code: c, .. } if *c == code)
    }

    fn reasons<E: ToolExecutor>(proxy: &ToolProxyEngine<E>) -> Vec<&str> {
        proxy.audit_log.iter().map(|e| e.deny_reason.as_str()).collect()
    }

    #[test]
    fn proxy_enforces_grants_approval_gate_and_audits() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "scm-git",
            "scm.git",
            ToolRoot::Workspace,
            vec![method("status", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut gated = stdio_plugin(
            "ops-deploy",
            "ops.deploy",
            ToolRoot::Workspace,
            vec![method("rollout", MethodKind::Write, &[], &[], &[], schema(json!({}), &[]))],
        );
        gated.policy.requires_approval = true;
        reg.register(gated).unwrap();

        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(10, ["scm.git".to_string(), "ops.deploy".to_string(), "nope.x".to_string()], std::env::temp_dir());

        let ok = invoke(&mut proxy, &reg, 10, "scm.git", "status", json!({}));
        assert!(matches!(ok, ToolProxyResponse::Result { ok: true, .. }));
        let denied = invoke(&mut proxy, &reg, 99, "scm.git", "status", json!({}));
        assert!(is_err(&denied, abi::EPERM));
        let gated = invoke(&mut proxy, &reg, 10, "ops.deploy", "rollout", json!({}));
        assert!(is_err(&gated, abi::EPERM));
        let no_plugin = invoke(&mut proxy, &reg, 10, "nope.x", "status", json!({}));
        assert!(is_err(&no_plugin, abi::ESRCH));
        assert_eq!(reasons(&proxy), ["", "ungranted", "requires_approval", "no_plugin"]);
        assert!(proxy.audit_log.iter().all(|e| e.args_sha256.len() == 64));
    }

    #[test]
    fn undeclared_method_and_schema_violations_are_denied() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Workspace,
            vec![method(
                "kb_search",
                MethodKind::Read,
                &[],
                &[],
                &[],
                schema(json!({ "query": { "type": "string" } }), &["query"]),
            )],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "run_tests", json!({ "command": "id" })), abi::EPERM));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})), abi::EINVAL));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({ "query": "x", "cmd": "id" })), abi::EINVAL));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({ "query": 1 })), abi::EINVAL));
        assert!(matches!(invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({ "query": "x" })), ToolProxyResponse::Result { ok: true, .. }));
        assert_eq!(reasons(&proxy), ["undeclared_method", "schema", "schema", "schema", ""]);
    }

    #[test]
    fn path_args_are_confined_and_replaced_with_canonical_path() {
        let base = std::env::temp_dir().join(format!("rongos-proxy-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/doc.md"), "ok").unwrap();
        std::fs::write(base.join("outside.md"), "secret").unwrap();
        std::os::unix::fs::symlink(base.join("outside.md"), root.join("link")).unwrap();
        let root = root.canonicalize().unwrap();

        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "arch",
            "arch.model",
            ToolRoot::Workspace,
            vec![method(
                "arch_validate",
                MethodKind::Read,
                &["path"],
                &[],
                &[],
                schema(json!({ "path": { "type": "string" } }), &["path"]),
            )],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(RecordingExec { calls: Mutex::new(vec![]) });
        proxy.grant(1, ["arch.model".to_string()], root.clone());

        assert!(matches!(invoke(&mut proxy, &reg, 1, "arch.model", "arch_validate", json!({ "path": "sub/doc.md" })), ToolProxyResponse::Result { ok: true, .. }));
        {
            let calls = proxy.executor.calls.lock().unwrap();
            assert_eq!(calls[0].1["path"], json!(root.join("sub/doc.md").to_string_lossy()));
            assert_eq!(calls[0].2, Some(root.clone()));
        }
        for bad in ["/etc/hosts", "../outside.md", base.join("outside.md").to_str().unwrap(), "link"] {
            assert!(is_err(&invoke(&mut proxy, &reg, 1, "arch.model", "arch_validate", json!({ "path": bad })), abi::EPERM), "{bad}");
        }
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "arch.model", "arch_validate", json!({ "path": 5 })), abi::EINVAL));
        assert_eq!(reasons(&proxy), ["", "path_escape", "path_escape", "path_escape", "path_escape", "schema"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn url_args_must_match_allowlist_prefix() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "obs",
            "obs.telemetry",
            ToolRoot::Workspace,
            vec![method(
                "health_probe",
                MethodKind::Read,
                &[],
                &["url"],
                &["http://127.0.0.1:9108/"],
                schema(json!({ "url": { "type": "string" } }), &["url"]),
            )],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["obs.telemetry".to_string()], std::env::temp_dir());

        assert!(matches!(invoke(&mut proxy, &reg, 1, "obs.telemetry", "health_probe", json!({ "url": "http://127.0.0.1:9108/healthz" })), ToolProxyResponse::Result { ok: true, .. }));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "obs.telemetry", "health_probe", json!({ "url": "http://169.254.169.254/latest/meta-data/" })), abi::EPERM));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "obs.telemetry", "health_probe", json!({ "url": "http://127.0.0.1:9109/healthz" })), abi::EPERM));
        assert_eq!(reasons(&proxy), ["", "url_not_allowed", "url_not_allowed"]);
    }

    #[test]
    fn root_resolves_per_grant_and_missing_root_is_denied() {
        let base = std::env::temp_dir().join(format!("rongos-proxy-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws_a = base.join("a");
        let ws_b = base.join("b");
        let kb = base.join("kb");
        for d in [&ws_a, &ws_b, &kb] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (ws_a, ws_b, kb) = (ws_a.canonicalize().unwrap(), ws_b.canonicalize().unwrap(), kb.canonicalize().unwrap());

        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "sec",
            "sec.scan",
            ToolRoot::Workspace,
            vec![method("secret_scan", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Fixed(kb.to_string_lossy().into_owned()),
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(RecordingExec { calls: Mutex::new(vec![]) });
        proxy.grant(1, ["sec.scan".to_string(), "kb.docs".to_string()], ws_a.clone());
        proxy.grant(2, ["sec.scan".to_string()], ws_b.clone());
        proxy.grant(3, ["sec.scan".to_string()], base.join("missing"));

        invoke(&mut proxy, &reg, 1, "sec.scan", "secret_scan", json!({}));
        invoke(&mut proxy, &reg, 2, "sec.scan", "secret_scan", json!({}));
        invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({}));
        assert!(is_err(&invoke(&mut proxy, &reg, 3, "sec.scan", "secret_scan", json!({})), abi::EPERM));
        {
            let calls = proxy.executor.calls.lock().unwrap();
            assert_eq!(calls[0].2, Some(ws_a.clone()));
            assert_eq!(calls[1].2, Some(ws_b.clone()));
            assert_eq!(calls[2].2, Some(kb.clone()));
        }
        assert_eq!(reasons(&proxy).last(), Some(&"root_unavailable"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn list_tools_does_not_write_audit() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Workspace,
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());
        let resp = proxy.handle(&reg, ToolProxyRequest::ListTools { aid: 1 });
        match resp {
            ToolProxyResponse::Tools(tools) => {
                assert_eq!(tools.len(), 1);
                assert_eq!(tools[0].methods[0].name, "kb_search");
            }
            other => panic!("预期 Tools: {other:?}"),
        }
        assert!(proxy.audit_log.is_empty());
    }

    #[test]
    fn stdio_call_times_out_and_kills_child() {
        let mut plugin = stdio_plugin(
            "slow",
            "x.slow",
            ToolRoot::Fixed("/tmp".into()),
            vec![method("noop", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        );
        // 执行器会追加 `--root /tmp`，`sleep` 遇到多余参数会立刻退出，所以套一层 sh
        plugin.transport = ToolTransport::McpStdio {
            command: "/bin/sh".into(),
            args: vec!["-c".into(), "/bin/sleep 30".into()],
            env: BTreeMap::new(),
            root: ToolRoot::Fixed("/tmp".into()),
        };
        plugin.policy.default_wall_ms = 300;
        let start = Instant::now();
        let err = LocalToolExecutor
            .execute(&plugin, "noop", &json!({}), Some(Path::new("/tmp")))
            .unwrap_err();
        assert!(matches!(err, ToolExecError::Timeout(_)), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(5), "超时必须及时返回");
    }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p factory-toolbus --offline proxy::`
Expected: FAIL，编译错误（`ToolExecError`、`ToolGrant`、`wall_limit_ms` 等未定义）。

- [ ] **Step 3: 改写 proxy.rs 的非测试部分**

把 `proxy.rs` 从文件头到 `#[cfg(test)]` 之前的内容整块替换为：

```rust
//! 受控 UDS Tool Proxy 引擎：
//! - 完整 MCP stdio JSON-RPC 2.0 握手（initialize → notifications/initialized → tools/call）
//! - 真实 mcp_http JSON-RPC 2.0 HTTP POST 传输（支持从环境变量加载 Bearer Token）
//! - 按 aid 强制槽位、方法、参数 schema、路径与 URL 校验，带超时执行并全量审计

use crate::{MethodKind, ToolPlugin, ToolProxyRequest, ToolProxyResponse, ToolRegistry, ToolRoot, ToolTransport};
use abi::Aid;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_WALL_MS: u64 = 30_000;
const REAP_GRACE_MS: u64 = 2_000;

/// 工具调用的审计记录。`allowed` 表示是否通过全部执行前校验；
/// `deny_reason` 非空表示失败原因，成功时为空串。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolAuditEntry {
    pub aid: Aid,
    pub slot: String,
    pub plugin_id: String,
    pub method: String,
    /// 请求里原始参数对象序列化后的 SHA-256，不记录原文
    pub args_sha256: String,
    pub allowed: bool,
    pub deny_reason: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolExecError {
    Timeout(String),
    Tool(String),
}

impl std::fmt::Display for ToolExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ToolExecError::Timeout(m) | ToolExecError::Tool(m) => f.write_str(m),
        }
    }
}

pub trait ToolExecutor: Send + Sync {
    /// `root` 是本次调用解析出的根目录（mcp_stdio 必填），其他传输忽略。
    fn execute(
        &self,
        plugin: &ToolPlugin,
        method: &str,
        arguments: &serde_json::Value,
        root: Option<&Path>,
    ) -> Result<serde_json::Value, ToolExecError>;
}

/// 生产级 MCP 执行器：MCP stdio 握手与 mcp_http JSON-RPC 2.0
#[derive(Default)]
pub struct LocalToolExecutor;

fn write_json_line(w: &mut impl Write, val: &serde_json::Value) -> Result<(), String> {
    let mut s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    s.push('\n');
    w.write_all(s.as_bytes())
        .and_then(|_| w.flush())
        .map_err(|e| format!("写入 MCP stdio 失败: {e}"))
}

fn read_json_line(r: &mut impl BufRead) -> Result<serde_json::Value, String> {
    let mut line = String::new();
    let n = r
        .read_line(&mut line)
        .map_err(|e| format!("读取 MCP stdio 失败: {e}"))?;
    if n == 0 {
        return Err("MCP stdio 对端提前关闭连接".into());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("解析 MCP JSON-RPC 响应失败: {e}"))
}

/// 限时：`policy.default_wall_ms`，0 表示 30000 毫秒。
pub fn wall_limit_ms(plugin: &ToolPlugin) -> u64 {
    if plugin.policy.default_wall_ms > 0 {
        plugin.policy.default_wall_ms
    } else {
        DEFAULT_WALL_MS
    }
}

fn reap_with_grace(child: &Mutex<Child>) {
    let deadline = Instant::now() + Duration::from_millis(REAP_GRACE_MS);
    loop {
        {
            let mut c = child.lock().unwrap();
            match c.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = c.kill();
                    let _ = c.wait();
                    return;
                }
                Ok(None) => {}
                Err(_) => {
                    let _ = c.kill();
                    let _ = c.wait();
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// 在限时内运行一次 MCP stdio 会话。`f` 负责 JSON-RPC 往返，握手与调用共用一个限时；
/// 超时由看门狗线程杀子进程并回收，返回后无论成败都关闭 stdin 并在宽限期内回收。
fn with_stdio_session<T>(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    root: Option<&Path>,
    limit: Duration,
    f: impl FnOnce(&mut ChildStdin, &mut BufReader<ChildStdout>) -> Result<T, String>,
) -> Result<T, ToolExecError> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(root) = root {
        cmd.arg("--root").arg(root);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| ToolExecError::Tool(format!("启动 MCP stdio 进程失败 ({command}): {e}")))?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ToolExecError::Tool("无法获取 MCP stdin".into()));
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ToolExecError::Tool("无法获取 MCP stdout".into()));
    };
    let mut reader = BufReader::new(stdout);

    let child = Arc::new(Mutex::new(child));
    let timed_out = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    {
        let child = child.clone();
        let timed_out = timed_out.clone();
        std::thread::spawn(move || {
            if done_rx.recv_timeout(limit).is_err() {
                timed_out.store(true, Ordering::SeqCst);
                let mut c = child.lock().unwrap();
                let _ = c.kill();
                let _ = c.wait();
            }
        });
    }

    let outcome = f(&mut stdin, &mut reader);
    drop(stdin);
    let _ = done_tx.send(());
    reap_with_grace(&child);

    let timeout_msg = format!("MCP stdio 调用超时 ({} ms)", limit.as_millis());
    if timed_out.load(Ordering::SeqCst) {
        return Err(ToolExecError::Timeout(timeout_msg));
    }
    outcome.map_err(ToolExecError::Tool)
}

/// 对 mcp_stdio 二进制执行真实 MCP initialize 握手探活（不带 `--root`，不调用任何工具）。
pub fn probe_mcp_stdio(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    limit: Duration,
) -> Result<String, String> {
    with_stdio_session(command, args, env, None, limit, |stdin, reader| {
        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "rongos-healthcheck", "version": "0.1.0" }
            }
        });
        write_json_line(stdin, &init_req)?;
        let resp = read_json_line(reader)?;
        if let Some(err) = resp.get("error") {
            return Err(format!("initialize 错误: {err}"));
        }
        Ok(resp["result"]["serverInfo"]["name"]
            .as_str()
            .unwrap_or("mcp-server")
            .to_string())
    })
    .map_err(|e| e.to_string())
}

impl ToolExecutor for LocalToolExecutor {
    fn execute(
        &self,
        plugin: &ToolPlugin,
        method: &str,
        arguments: &serde_json::Value,
        root: Option<&Path>,
    ) -> Result<serde_json::Value, ToolExecError> {
        match &plugin.transport {
            ToolTransport::McpStdio { command, args, env, .. } => {
                let root = root.ok_or_else(|| ToolExecError::Tool("mcp_stdio 调用缺少 root".into()))?;
                let limit = Duration::from_millis(wall_limit_ms(plugin));
                with_stdio_session(command, args, env, Some(root), limit, |stdin, reader| {
                    // 1. MCP 标准 initialize 握手
                    let init_req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": { "name": "rongos-factoryd", "version": "0.1.0" }
                        }
                    });
                    write_json_line(stdin, &init_req)?;
                    let init_resp = read_json_line(reader)?;
                    if let Some(err) = init_resp.get("error") {
                        return Err(format!("MCP initialize 失败: {err}"));
                    }

                    // 2. MCP notifications/initialized
                    let notif = serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {}
                    });
                    write_json_line(stdin, &notif)?;

                    // 3. MCP tools/call
                    let call_req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": { "name": method, "arguments": arguments }
                    });
                    write_json_line(stdin, &call_req)?;
                    let call_resp = read_json_line(reader)?;
                    if let Some(err) = call_resp.get("error") {
                        return Err(format!("MCP tools/call 返回错误: {err}"));
                    }
                    Ok(call_resp.get("result").cloned().unwrap_or(call_resp))
                })
            }
            ToolTransport::McpHttp { url, auth_header_env } => {
                let agent = ureq::Agent::config_builder()
                    .timeout_global(Some(Duration::from_millis(wall_limit_ms(plugin))))
                    .build()
                    .new_agent();
                let mut req = agent.post(url).header("Content-Type", "application/json");
                if let Some(env_name) = auth_header_env {
                    if let Ok(tok) = std::env::var(env_name) {
                        if !tok.is_empty() {
                            req = req.header("Authorization", &format!("Bearer {tok}"));
                        }
                    }
                }
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": method, "arguments": arguments }
                });
                let body_str = serde_json::to_string(&body).map_err(|e| ToolExecError::Tool(e.to_string()))?;
                let mut resp = req.send(body_str.as_bytes()).map_err(|e| match e {
                    ureq::Error::Timeout(_) => ToolExecError::Timeout(format!("MCP HTTP 调用超时 ({url})")),
                    other => ToolExecError::Tool(format!("MCP HTTP 调用失败 ({url}): {other}")),
                })?;
                let text = resp
                    .body_mut()
                    .read_to_string()
                    .map_err(|e| ToolExecError::Tool(format!("读取 MCP HTTP 响应失败: {e}")))?;
                let val: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| ToolExecError::Tool(format!("解析 MCP HTTP 响应失败: {e}")))?;
                if let Some(err) = val.get("error") {
                    return Err(ToolExecError::Tool(format!("MCP HTTP 返回错误: {err}")));
                }
                Ok(val.get("result").cloned().unwrap_or(val))
            }
            ToolTransport::RongosBundle { bundle_path, .. } => Err(ToolExecError::Tool(format!(
                "rongos_bundle ({bundle_path}) 应通过 agentd 子 Agent 沙箱拉起执行"
            ))),
        }
    }
}

/// 一个 Agent 的工具授权：槽位集合与它的 workspace。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolGrant {
    pub slots: BTreeSet<String>,
    pub workspace: PathBuf,
}

pub struct ToolProxyEngine<E: ToolExecutor> {
    pub executor: E,
    pub grants: BTreeMap<Aid, ToolGrant>,
    pub audit_log: Vec<ToolAuditEntry>,
}

impl<E: ToolExecutor> ToolProxyEngine<E> {
    pub fn new(executor: E) -> Self {
        Self {
            executor,
            grants: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    pub fn grant(&mut self, aid: Aid, slots: impl IntoIterator<Item = String>, workspace: impl Into<PathBuf>) {
        self.grants.insert(
            aid,
            ToolGrant { slots: slots.into_iter().collect(), workspace: workspace.into() },
        );
    }

    pub fn revoke(&mut self, aid: Aid) {
        self.grants.remove(&aid);
    }

    #[allow(clippy::too_many_arguments)]
    fn deny(
        &mut self,
        aid: Aid,
        slot: &str,
        plugin_id: &str,
        method: &str,
        args_sha256: &str,
        reason: &str,
        code: u16,
        message: String,
    ) -> ToolProxyResponse {
        self.audit_log.push(ToolAuditEntry {
            aid,
            slot: slot.to_string(),
            plugin_id: plugin_id.to_string(),
            method: method.to_string(),
            args_sha256: args_sha256.to_string(),
            allowed: false,
            deny_reason: reason.to_string(),
            detail: message.clone(),
        });
        ToolProxyResponse::Err { code, message }
    }

    pub fn handle(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> ToolProxyResponse {
        match req {
            ToolProxyRequest::ListTools { aid } => {
                let Some(grant) = self.grants.get(&aid) else {
                    return ToolProxyResponse::Tools(vec![]);
                };
                let tools = grant
                    .slots
                    .iter()
                    .filter_map(|slot| registry.get_slot(slot).cloned())
                    .collect();
                ToolProxyResponse::Tools(tools)
            }
            ToolProxyRequest::Invoke { aid, slot, method, arguments } => {
                let args_sha256 = crate::sha256::sha256_hex(
                    serde_json::to_string(&arguments).unwrap_or_default().as_bytes(),
                );

                // 1. 槽位授权
                let workspace = match self.grants.get(&aid) {
                    Some(g) if g.slots.contains(&slot) => g.workspace.clone(),
                    _ => {
                        return self.deny(
                            aid,
                            &slot,
                            "",
                            &method,
                            &args_sha256,
                            "ungranted",
                            abi::EPERM,
                            format!("越权调用: aid={aid} 未获授权槽位 {slot}"),
                        );
                    }
                };

                // 2. 槽位有已注册插件
                let Some(plugin) = registry.get_slot(&slot) else {
                    return self.deny(
                        aid,
                        &slot,
                        "",
                        &method,
                        &args_sha256,
                        "no_plugin",
                        abi::ESRCH,
                        format!("槽位 {slot} 当前无已注册插件"),
                    );
                };
                let plugin_id = plugin.id.clone();

                // 3. 审批门禁
                if plugin.policy.requires_approval {
                    return self.deny(
                        aid,
                        &slot,
                        &plugin_id,
                        &method,
                        &args_sha256,
                        "requires_approval",
                        abi::EPERM,
                        format!("工具 {plugin_id} 需经人工审批门禁放行"),
                    );
                }

                // 4. 方法已声明
                let Some(m) = plugin.methods.iter().find(|m| m.name == method) else {
                    return self.deny(
                        aid,
                        &slot,
                        &plugin_id,
                        &method,
                        &args_sha256,
                        "undeclared_method",
                        abi::EPERM,
                        format!("插件 {plugin_id} 未声明方法 {method}"),
                    );
                };

                // 5. 参数通过 schema
                if let Err(e) = crate::schema::validate_args(&m.args_schema, &arguments) {
                    return self.deny(
                        aid,
                        &slot,
                        &plugin_id,
                        &method,
                        &args_sha256,
                        "schema",
                        abi::EINVAL,
                        format!("参数不合 schema: {e}"),
                    );
                }

                // 解析本次调用的 root（mcp_stdio 必有）
                let root: Option<PathBuf> = match &plugin.transport {
                    ToolTransport::McpStdio { root: ToolRoot::Workspace, .. } => Some(workspace),
                    ToolTransport::McpStdio { root: ToolRoot::Fixed(p), .. } => Some(PathBuf::from(p)),
                    _ => None,
                };
                let root = match root {
                    Some(r) => match r.canonicalize() {
                        Ok(c) => Some(c),
                        Err(_) => {
                            return self.deny(
                                aid,
                                &slot,
                                &plugin_id,
                                &method,
                                &args_sha256,
                                "root_unavailable",
                                abi::EPERM,
                                format!("根目录不可用: {}", r.display()),
                            );
                        }
                    },
                    None => None,
                };

                // 6. path_args 约束到 root 内，通过后替换为规范路径
                let mut sanitized = arguments.clone();
                if let Some(root) = &root {
                    for name in &m.path_args {
                        let Some(v) = arguments.get(name).and_then(|v| v.as_str()) else {
                            return self.deny(
                                aid,
                                &slot,
                                &plugin_id,
                                &method,
                                &args_sha256,
                                "schema",
                                abi::EINVAL,
                                format!("路径参数 {name} 必须是字符串"),
                            );
                        };
                        match crate::pathconf::confine_path(root, v) {
                            Ok(p) => {
                                sanitized[name.as_str()] =
                                    serde_json::Value::String(p.to_string_lossy().into_owned());
                            }
                            Err(e) => {
                                return self.deny(
                                    aid,
                                    &slot,
                                    &plugin_id,
                                    &method,
                                    &args_sha256,
                                    "path_escape",
                                    abi::EPERM,
                                    e,
                                );
                            }
                        }
                    }
                }

                // 7. url_args 按前缀匹配白名单
                for name in &m.url_args {
                    let Some(v) = arguments.get(name).and_then(|v| v.as_str()) else {
                        return self.deny(
                            aid,
                            &slot,
                            &plugin_id,
                            &method,
                            &args_sha256,
                            "schema",
                            abi::EINVAL,
                            format!("URL 参数 {name} 必须是字符串"),
                        );
                    };
                    if !m.url_allowlist.iter().any(|p| v.starts_with(p.as_str())) {
                        return self.deny(
                            aid,
                            &slot,
                            &plugin_id,
                            &method,
                            &args_sha256,
                            "url_not_allowed",
                            abi::EPERM,
                            format!("URL 不在白名单: {v}"),
                        );
                    }
                }

                // 8. 带超时执行，参数用替换后的副本
                let (deny_reason, detail, result) = match self.executor.execute(plugin, &method, &sanitized, root.as_deref()) {
                    Ok(output) => ("", "ok".to_string(), ToolProxyResponse::Result { ok: true, output }),
                    Err(ToolExecError::Timeout(msg)) => {
                        ("timeout", msg.clone(), ToolProxyResponse::Err { code: abi::EINVAL, message: msg })
                    }
                    Err(ToolExecError::Tool(msg)) => {
                        ("tool_error", msg.clone(), ToolProxyResponse::Err { code: abi::EINVAL, message: msg })
                    }
                };
                self.audit_log.push(ToolAuditEntry {
                    aid,
                    slot,
                    plugin_id,
                    method,
                    args_sha256,
                    allowed: true,
                    deny_reason: deny_reason.to_string(),
                    detail,
                });
                result
            }
        }
    }
}
```

`MethodKind` 在非测试代码里未使用，`use` 行不要带它（测试模块自己 `use crate::MethodKind`）。

- [ ] **Step 4: 更新 lib.rs 的 health_check 调用**

`factory/toolbus/src/lib.rs` 的 `health_check` 里 `proxy::probe_mcp_stdio(command, args, env)` 改为：

```rust
                match proxy::probe_mcp_stdio(
                    command,
                    args,
                    env,
                    std::time::Duration::from_millis(proxy::wall_limit_ms(self)),
                ) {
```

- [ ] **Step 5: lines.rs 切到 workspace**

`factory/toolbus/src/lines.rs`：删除 `default_root` 函数；`stdio` 辅助函数改为：

```rust
fn stdio(command: String) -> ToolTransport {
    ToolTransport::McpStdio {
        command,
        args: vec![],
        env: BTreeMap::new(),
        root: ToolRoot::Workspace,
    }
}
```

两个 `*_line_plugins` 里的 `let root = default_root();` 删除；`transport: stdio(tools_bin.clone(), root.clone())` 等调用改为 `stdio(tools_bin.clone())` / `stdio(tools_bin)`；`comp-repo-dev` 的 transport 改为：

```rust
            transport: ToolTransport::McpStdio {
                command: git_bin,
                args: vec![],
                env: BTreeMap::new(),
                root: ToolRoot::Workspace,
            },
```

- [ ] **Step 6: factoryd 审计落盘与测试适配**

`factory/daemon/src/lib.rs`：

1. `FactoryRequest::ToolProxy(preq)` 分支改为只落盘本次新增的审计记录：

```rust
            FactoryRequest::ToolProxy(preq) => {
                let before = self.proxy.audit_log.len();
                let resp = self.proxy.handle(&self.tools, preq);
                for entry in &self.proxy.audit_log[before..] {
                    let _ = self.audit_log.append("tool_proxy", entry);
                }
                FactoryResponse::ToolProxy(resp)
            }
```

2. `dispatch_task` 里 `self.proxy.grant(aid, resolved_slots);` 改为 `self.proxy.grant(aid, resolved_slots, workspace);`。
3. 测试 `p1_mandatory_rbac_...`：`svc.proxy.grant(1, ["scm.git".to_string()]);` 改为 `svc.proxy.grant(1, ["scm.git".to_string()], dir.join("ws"));`。在“4. 审计日志已落盘”之前插入：

```rust
        // ListTools 不写工具审计；Invoke 的拒绝写一条
        let tool_audit_count = |p: &Path| {
            std::fs::read_to_string(p)
                .unwrap_or_default()
                .lines()
                .filter(|l| l.contains("\"kind\":\"tool_proxy\""))
                .count()
        };
        let before = tool_audit_count(&dir.join("audit.jsonl"));
        let _ = svc.handle_authenticated(
            Some(5555),
            AuthenticatedRequest {
                actor: "agent".into(),
                actor_role: ActorRole::Developer,
                request: FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
            },
        );
        assert_eq!(tool_audit_count(&dir.join("audit.jsonl")), before, "ListTools 不得写工具审计");
        // 该测试没有注册 scm.git 的插件，Invoke 在“槽位无插件”一步被拒
        let denied_invoke = svc.handle_authenticated(
            Some(5555),
            AuthenticatedRequest {
                actor: "agent".into(),
                actor_role: ActorRole::Developer,
                request: FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
                    aid: 1,
                    slot: "scm.git".into(),
                    method: "status".into(),
                    arguments: serde_json::json!({}),
                }),
            },
        );
        assert!(matches!(denied_invoke, FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, .. }) if code == abi::ESRCH));
        assert_eq!(tool_audit_count(&dir.join("audit.jsonl")), before + 1, "Invoke 的拒绝必须写一条工具审计");
        assert!(std::fs::read_to_string(dir.join("audit.jsonl"))
            .unwrap()
            .contains("\"deny_reason\":\"no_plugin\""));
```

4. `mod tests` 里的 `MockExec` 适配新签名：

```rust
    struct MockExec;
    impl ToolExecutor for MockExec {
        fn execute(
            &self,
            plugin: &ToolPlugin,
            method: &str,
            _arguments: &serde_json::Value,
            _root: Option<&Path>,
        ) -> Result<serde_json::Value, factory_toolbus::proxy::ToolExecError> {
            Ok(serde_json::json!({ "plugin": plugin.id, "method": method }))
        }
    }
```

- [ ] **Step 7: p3 改为最终形态**

`agentd/tests/p3_toolchain_hotswap.rs` 整文件替换为：

````rust
//! P3 真实四态工具链与零停机热插拔集成测试（零 Mock）：
//! 1. 加载 4 份指向真实编译产物 `rongos-mcp-tools` 的 tools.d/*.toml
//! 2. 执行 ToolHealthCheck：全部 4 个插件通过真实 MCP initialize 探活
//! 3. 逐态执行真实 MCP 工具调用：
//!    - kb.docs:       kb_search 命中真实知识库文档（固定 root）
//!    - arch.model:    arch_validate 拦截未闭合 Mermaid、放行合规 4A 文档（workspace root）
//!    - sec.scan:      secret_scan 真实检出硬编码 sk- 密钥（workspace root）
//!    - obs.telemetry: health_probe 真实探测 factoryd HTTP /healthz 返回 200（workspace root）
//! 4. 宿主侧不再有命令执行工具：run_tests 必须被拒
//! 5. 零停机热替换：修改 stage1-kb.toml 版本至 0.2.0 并调用 ToolReload，无需重启服务立即生效

use factory_core::runtime::LocalLibrongosClient;
use factory_toolbus::{ToolProxyRequest, ToolProxyResponse};
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::net::TcpListener;
use std::time::Duration;

fn mcp_tools_bin() -> String {
    #[cfg(target_arch = "aarch64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/aarch64-unknown-linux-musl/debug/");
    #[cfg(target_arch = "x86_64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/");
    format!("{dir}rongos-mcp-tools")
}

fn invoke(
    svc: &mut FactoryService<LocalLibrongosClient>,
    slot: &str,
    method: &str,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, u16> {
    match svc.handle(FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
        aid: 1,
        slot: slot.into(),
        method: method.into(),
        arguments,
    })) {
        FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => Ok(output),
        FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, .. }) => Err(code),
        other => panic!("工具 {slot}/{method} 意外响应: {other:?}"),
    }
}

#[test]
fn p3_real_toolchain_healthcheck_and_hot_swap() {
    let bin = mcp_tools_bin();
    assert!(std::path::Path::new(&bin).is_file(), "缺少真实二进制: {bin}");

    let dir = std::env::temp_dir().join(format!("rongos-p3-tc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tools_dir = dir.join("tools.d");
    let ws = dir.join("workspace");
    std::fs::create_dir_all(&tools_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    // 准备真实测试工件
    std::fs::write(ws.join("kb_guide.md"), "# RongOS 规范\n所有业务 Agent 必须零外网。\n").unwrap();
    std::fs::write(
        ws.join("arch_good.md"),
        "# 4A 架构\n## 边界\n微内核边界。\n## 接口\n```mermaid\nflowchart LR\nA-->B\n```\n",
    )
    .unwrap();
    std::fs::write(ws.join("arch_bad.md"), "# 草稿\n```mermaid\nflowchart LR\n").unwrap();
    std::fs::write(ws.join("leak.env"), "API_KEY=sk-live-secret-99999\n").unwrap();

    // health_probe 的 URL 白名单要写进清单，端口必须先定
    let probe_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let write_toml = |file: &str, id: &str, stage: &str, slot: &str, ver: &str, root: &str, methods: &str| {
        let body = format!(
            "id = \"{id}\"\nname = \"{id}\"\nstage = \"{stage}\"\nslot = \"{slot}\"\nversion = \"{ver}\"\n\n[transport]\nkind = \"mcp_stdio\"\ncommand = \"{bin}\"\nroot = \"{root}\"\n\n[policy]\nread_only = true\ndefault_wall_ms = 15000\n\n{methods}\n"
        );
        std::fs::write(tools_dir.join(file), body).unwrap();
    };
    let kb_methods = "[[methods]]\nname = \"kb_search\"\nkind = \"read\"\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"query\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.query]\ntype = \"string\"\n";
    let arch_methods = "[[methods]]\nname = \"arch_validate\"\nkind = \"read\"\npath_args = [\"path\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"path\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.path]\ntype = \"string\"\n";
    let sec_methods = "[[methods]]\nname = \"secret_scan\"\nkind = \"read\"\n\n[methods.args_schema]\ntype = \"object\"\nadditionalProperties = false\n";
    let obs_methods = format!("[[methods]]\nname = \"health_probe\"\nkind = \"read\"\nurl_args = [\"url\"]\nurl_allowlist = [\"http://127.0.0.1:{probe_port}/\"]\n\n[methods.args_schema]\ntype = \"object\"\nrequired = [\"url\"]\nadditionalProperties = false\n\n[methods.args_schema.properties.url]\ntype = \"string\"\n");

    let ws_fixed = ws.to_string_lossy().into_owned();
    write_toml("stage1-kb.toml", "kb-v1", "project_mgmt", "kb.docs", "0.1.0", &ws_fixed, kb_methods);
    write_toml("stage2-arch.toml", "arch-v1", "arch_design", "arch.model", "0.1.0", "workspace", arch_methods);
    write_toml("stage3-sec.toml", "sec-v1", "dev_build", "sec.scan", "0.1.0", "workspace", sec_methods);
    write_toml("stage5-obs.toml", "obs-v1", "ops_maintain", "obs.telemetry", "0.1.0", "workspace", &obs_methods);

    let mut svc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        tools_dir.clone(),
        dir.join("shared"),
        dir.clone(),
    );

    // 1. 真实健康检查：全部 4 个插件必须 healthy=true
    match svc.handle(FactoryRequest::ToolHealthCheck) {
        FactoryResponse::ToolHealth(reports) => {
            assert_eq!(reports.len(), 4);
            for r in &reports {
                assert!(r.healthy, "插件 {} 不健康: {}", r.id, r.detail);
            }
        }
        other => panic!("预期 ToolHealth: {other:?}"),
    }

    // 授予测试 aid=1 全部槽位，workspace 为 ws
    svc.proxy.grant(
        1,
        [
            "kb.docs".to_string(),
            "arch.model".to_string(),
            "sec.scan".to_string(),
            "obs.telemetry".to_string(),
        ],
        ws.clone(),
    );

    // kb_search（固定 root）
    let r1 = invoke(&mut svc, "kb.docs", "kb_search", serde_json::json!({ "query": "零外网" })).expect("kb_search");
    assert!(r1["count"].as_u64().unwrap_or(0) >= 1, "kb_search: {r1}");

    // arch_validate（合规通过 + 未闭合 Mermaid 拦截）
    let r2_ok = invoke(&mut svc, "arch.model", "arch_validate", serde_json::json!({ "path": "arch_good.md" })).expect("arch_good");
    assert_eq!(r2_ok["passed"], serde_json::json!(true), "arch_good: {r2_ok}");
    let r2_bad = invoke(&mut svc, "arch.model", "arch_validate", serde_json::json!({ "path": "arch_bad.md" })).expect("arch_bad");
    assert_eq!(r2_bad["passed"], serde_json::json!(false), "arch_bad: {r2_bad}");

    // secret_scan 真实检出 sk- 泄露
    let r3 = invoke(&mut svc, "sec.scan", "secret_scan", serde_json::json!({})).expect("secret_scan");
    assert_eq!(r3["clean"], serde_json::json!(false), "应检出 leak.env 密钥: {r3}");
    assert!(r3["findings_count"].as_u64().unwrap_or(0) >= 1);

    // run_tests 已移除：宿主侧不再有命令执行工具
    assert_eq!(
        invoke(&mut svc, "sec.scan", "run_tests", serde_json::json!({ "command": "echo PASS-P3 && exit 0" })),
        Err(abi::EPERM)
    );

    // health_probe：启动真实 factoryd HTTP /healthz 并探测
    let snap = svc.efficiency_snapshot();
    factoryd::http::spawn_http_server(format!("127.0.0.1:{probe_port}"), move || snap.clone());
    std::thread::sleep(Duration::from_millis(50));
    let r5 = invoke(
        &mut svc,
        "obs.telemetry",
        "health_probe",
        serde_json::json!({ "url": format!("http://127.0.0.1:{probe_port}/healthz") }),
    )
    .expect("health_probe");
    assert_eq!(r5["healthy"], serde_json::json!(true), "health_probe: {r5}");
    assert_eq!(r5["status"], serde_json::json!(200));

    // 5. 零停机热替换：更新 stage1-kb.toml 至 0.2.0 并 ToolReload，不重启服务立即生效
    write_toml("stage1-kb.toml", "kb-v2-hotswap", "project_mgmt", "kb.docs", "0.2.0", &ws_fixed, kb_methods);
    assert!(matches!(svc.handle(FactoryRequest::ToolReload), FactoryResponse::Ok));
    let active_kb = svc.tools.get_slot("kb.docs").unwrap();
    assert_eq!(active_kb.id, "kb-v2-hotswap");
    assert_eq!(active_kb.version, "0.2.0");

    let _ = std::fs::remove_dir_all(&dir);
}
````

`FactoryService::new` 的第五个参数（workspaces root）由 Task 4 加入；本步骤先写上，Task 4 之前的本机编译会报参数个数不符，属预期。

- [ ] **Step 8: p5 切到 workspace 授权**

`agentd/tests/p5_branch_factories_real.rs`：

1. `svc.proxy.grant(1, ["emb.sim".to_string()]);` 改为 `svc.proxy.grant(1, ["emb.sim".to_string()], ws.clone());`。
2. 删除 `std::env::set_var("RONGOS_WORKSPACE", &ws);` 与 `std::env::remove_var("RONGOS_WORKSPACE");`。
3. `FactoryService::new(...)` 加第五个参数 `dir.clone()`。

- [ ] **Step 9: 运行本机测试**

Run: `cargo test -p factory-toolbus -p factoryd --offline`
Expected: PASS。toolbus 的 proxy 测试包含一个 300 ms 超时用例，总时长应在数秒内。

- [ ] **Step 10: 提交**

```bash
git add factory/toolbus/src/proxy.rs factory/toolbus/src/lib.rs factory/toolbus/src/lines.rs factory/daemon/src/lib.rs agentd/tests/p3_toolchain_hotswap.rs agentd/tests/p5_branch_factories_real.rs
git commit -m "feat(toolbus): enforce method allowlist, schema, path and URL checks with timeout"
```

---

### Task 4: factoryd 派发时校验 workspace

**Files:**
- Modify: `factory/daemon/src/lib.rs`（常量、字段、构造函数、`dispatch_task`、`mod tests`）
- Modify: `factory/daemon/src/main.rs:32-37`
- Modify: `agentd/tests/p2_factory_real_mcp.rs:200-205`
- Modify: `agentd/tests/p2_workflow_deep_gate.rs:153-158`
- Modify: `agentd/tests/p4_web_portal_api.rs:45-50`
- Modify: `agentd/tests/p3_toolchain_hotswap.rs`（已是五参数）
- Modify: `agentd/tests/p5_branch_factories_real.rs`（已是五参数）

**Interfaces:**
- Consumes: Task 3 的 `ToolProxyEngine::grant(aid, slots, workspace)`。
- Produces:
  - `factoryd::DEFAULT_WORKSPACES_ROOT = "/var/lib/rongos/workspaces"`。
  - `FactoryService.workspaces_root: PathBuf`。
  - `FactoryService::new(runtime, state_path, tools_dir, shared_root, workspaces_root)`。
  - `FactoryService::with_executor(runtime, executor, state_path, audit_path, spaces_root, tools_dir, shared_root, workspaces_root)`。
  - 派发成功时 worker 的 `--workspace` 与工具授权都使用规范化后的路径。

- [ ] **Step 1: 写派发校验的失败测试**

`factory/daemon/src/lib.rs` 的 `mod tests` 末尾追加：

```rust
    #[test]
    fn dispatch_rejects_workspace_outside_root_missing_or_symlinked() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws_root = dir.join("workspaces");
        std::fs::create_dir_all(ws_root.join("ok")).unwrap();
        std::os::unix::fs::symlink("/etc", ws_root.join("escape")).unwrap();

        let mut svc = mk_svc(&dir);
        assert!(matches!(
            svc.handle(FactoryRequest::SpaceCreate(Space {
                id: "dept-ws".into(),
                name: "工作区校验部".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota { tokens: 100_000, ..Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            })),
            FactoryResponse::Ok
        ));

        let dispatch = |svc: &mut FactoryService<MockRuntimeClient, MockExec>, ws: &str| {
            svc.handle(FactoryRequest::DispatchTask {
                space_id: "dept-ws".into(),
                role: RoleKind::AiCode,
                workspace: ws.into(),
                prompt: "x".into(),
                extra_quota: None,
                line: None,
            })
        };
        let is_einval = |r: FactoryResponse| matches!(r, FactoryResponse::Err { code, .. } if code == abi::EINVAL);

        assert!(is_einval(dispatch(&mut svc, "/etc")));
        assert!(is_einval(dispatch(&mut svc, ws_root.join("missing").to_str().unwrap())));
        assert!(is_einval(dispatch(&mut svc, ws_root.join("escape").to_str().unwrap())));
        assert!(is_einval(dispatch(&mut svc, ws_root.to_str().unwrap())));
        assert!(svc.runtime.spawned.lock().unwrap().is_empty(), "被拒的派发不得拉起 Agent");

        let ok_ws = ws_root.join("ok");
        assert!(matches!(dispatch(&mut svc, ok_ws.to_str().unwrap()), FactoryResponse::Dispatched { aid: 1, .. }));
        let canon = ok_ws.canonicalize().unwrap();
        assert_eq!(svc.proxy.grants.get(&1).unwrap().workspace, canon);
        let spawned = svc.runtime.spawned.lock().unwrap();
        assert!(spawned[0].args.contains(&canon.to_string_lossy().into_owned()));

        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p factoryd --offline dispatch_rejects_workspace`
Expected: FAIL（派发未被拒绝，或 `grants` 的类型断言不成立）。

- [ ] **Step 3: 实现校验**

`factory/daemon/src/lib.rs`：

1. 常量区加 `pub const DEFAULT_WORKSPACES_ROOT: &str = "/var/lib/rongos/workspaces";`。
2. `FactoryService` 加字段 `pub workspaces_root: PathBuf,`（放在 `shared_root` 之后）。
3. `new` 与 `with_executor` 各加末尾参数 `workspaces_root: PathBuf`，`new` 把它透传给 `with_executor`，`with_executor` 在 `Self { ... }` 里加 `workspaces_root,`。
4. 在 `dispatch_task` 之前加方法：

```rust
    /// workspace 必须是已存在的目录，canonicalize 后位于 workspaces root 之内且不是 root 本身。
    fn validate_workspace(&self, workspace: &str) -> Result<PathBuf, String> {
        let ws_root = self
            .workspaces_root
            .canonicalize()
            .map_err(|e| format!("workspaces root 不可访问 ({}): {e}", self.workspaces_root.display()))?;
        let ws = Path::new(workspace)
            .canonicalize()
            .map_err(|e| format!("workspace 不存在或不可访问 ({workspace}): {e}"))?;
        if !ws.is_dir() {
            return Err(format!("workspace 不是目录: {workspace}"));
        }
        if ws == ws_root || !ws.starts_with(&ws_root) {
            return Err(format!("workspace 越界: {workspace} 不在 {} 之内", ws_root.display()));
        }
        Ok(ws)
    }
```

5. `dispatch_task` 在 `let profile = profile_for(role);` 之后插入：

```rust
        let workspace_canon = match self.validate_workspace(workspace) {
            Ok(p) => p,
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
```

6. worker 参数 `"--workspace".into(), workspace.to_string(),` 改为 `"--workspace".into(), workspace_canon.to_string_lossy().into_owned(),`。
7. `self.proxy.grant(aid, resolved_slots, workspace);` 改为 `self.proxy.grant(aid, resolved_slots, workspace_canon);`。

- [ ] **Step 4: 更新 main.rs 与现有测试**

1. `factory/daemon/src/main.rs`：`use` 里加 `DEFAULT_WORKSPACES_ROOT`，`FactoryService::new(...)` 加第五个参数 `env_path("RONGOS_WORKSPACES_ROOT", DEFAULT_WORKSPACES_ROOT),`。
2. `mod tests` 的 `mk_svc`：`with_executor(...)` 加第八个参数 `dir.join("workspaces"),`。
3. `end_to_end_dispatch_...`：`DispatchTask` 的 workspace 改为测试目录内的真实目录。在 `let mut svc = mk_svc(&dir);` 之后加：

```rust
        let ws = dir.join("workspaces").join("rel-v0.4");
        std::fs::create_dir_all(&ws).unwrap();
```

并把 `workspace: "/var/lib/rongos/workspaces/rel-v0.4".into(),` 改为 `workspace: ws.to_string_lossy().into_owned(),`。
4. `a2_five_stage_workflow_...`：同样在 `mk_svc` 之后建目录 `dir.join("workspaces").join("wf-101")`，`WorkflowCreate` 的 `workspace` 改用它的 `to_string_lossy().into_owned()`。
5. `dispatch_rejects_workspace_...` 测试里的 `mk_svc(&dir)` 在 `ws_root` 创建之后调用，已满足。

- [ ] **Step 5: 更新 agentd 测试的构造函数调用**

以下三处 `FactoryService::new(` 各加第五个参数 `dir.clone(),`：

- `agentd/tests/p2_factory_real_mcp.rs:200`（`ws = dir.join("workspace")`，已在 root 之内）
- `agentd/tests/p2_workflow_deep_gate.rs:153`
- `agentd/tests/p4_web_portal_api.rs:45`

- [ ] **Step 6: 运行本机测试**

Run: `cargo test -p factory-toolbus -p factoryd --offline`
Expected: PASS。

- [ ] **Step 7: 提交**

```bash
git add factory/daemon/src/lib.rs factory/daemon/src/main.rs agentd/tests/p2_factory_real_mcp.rs agentd/tests/p2_workflow_deep_gate.rs agentd/tests/p4_web_portal_api.rs agentd/tests/p3_toolchain_hotswap.rs agentd/tests/p5_branch_factories_real.rs
git commit -m "feat(factoryd): validate dispatch workspace and grant per-agent tool root"
```

---

### Task 5: 工具二进制去掉命令执行

**Files:**
- Modify: `factory/toolbus/src/bin/rongos-mcp-tools.rs`（整文件改写）
- Modify: `factory/toolbus/src/bin/mcp-fs-git.rs`（整文件改写）
- Modify: `agentd/tests/p2_factory_real_mcp.rs:272`（去掉清单里的 `--repo`）
- Create: `factory/toolbus/tests/tool_binaries.rs`

**Interfaces:**
- Consumes: Task 1 的 `confine_path` / `sha256_hex`。
- Produces: 两个 MCP Server 的最终行为，供 Task 6 的健康检查与 Task 8 的回归测试使用。
  - `rongos-mcp-tools` 方法：`kb_search`、`arch_validate`、`secret_scan`、`health_probe`、`emb_package_firmware`。
  - `mcp-fs-git` 方法：`repo_search`。
  - `--root <dir>` 可选；路径类方法缺少 `--root` 时返回错误对象。

- [ ] **Step 1: 写工具二进制的失败测试**

创建 `factory/toolbus/tests/tool_binaries.rs`：

```rust
//! 两个 MCP Server 的行为测试：没有命令执行方法、路径不越界、摘要正确、不跟随符号链接。

use factory_toolbus::proxy::{LocalToolExecutor, ToolExecutor};
use factory_toolbus::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const TOOLS_BIN: &str = env!("CARGO_BIN_EXE_rongos-mcp-tools");
const FS_GIT_BIN: &str = env!("CARGO_BIN_EXE_mcp-fs-git");

fn call(bin: &str, method: &str, arguments: serde_json::Value, root: &Path) -> serde_json::Value {
    let plugin = ToolPlugin {
        id: "t".into(),
        name: "t".into(),
        stage: factory_core::roles::Stage::DevBuild,
        slot: "x.y".into(),
        version: "0.1.0".into(),
        transport: ToolTransport::McpStdio {
            command: bin.into(),
            args: vec![],
            env: BTreeMap::new(),
            root: ToolRoot::Fixed(root.to_string_lossy().into_owned()),
        },
        policy: ToolPolicy { default_wall_ms: 15_000, ..ToolPolicy::default() },
        methods: vec![ToolMethod {
            name: method.into(),
            kind: MethodKind::Read,
            path_args: vec![],
            url_args: vec![],
            url_allowlist: vec![],
            args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
        }],
    };
    LocalToolExecutor
        .execute(&plugin, method, &arguments, Some(root))
        .unwrap_or_else(|e| panic!("{method} 调用失败: {e}"))
}

fn fixture(tag: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!("rongos-toolbin-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    (base, root.canonicalize().unwrap())
}

fn elf_x86_64() -> Vec<u8> {
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf
}

#[test]
fn command_execution_methods_are_gone() {
    let (base, root) = fixture("nocmd");
    let r = call(TOOLS_BIN, "run_tests", serde_json::json!({ "command": "id -un" }), &root);
    assert!(r["error"].as_str().unwrap_or("").contains("unknown tool: run_tests"), "{r}");
    let g = call(FS_GIT_BIN, "git_status", serde_json::json!({}), &root);
    assert!(g["content"][0]["text"].as_str().unwrap_or("").contains("unknown tool: git_status"), "{g}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn firmware_packaging_uses_pure_rust_sha256() {
    let (base, root) = fixture("fw");
    let elf = elf_x86_64();
    std::fs::write(root.join("payload.elf"), &elf).unwrap();
    let out = call(
        TOOLS_BIN,
        "emb_package_firmware",
        serde_json::json!({ "binary_path": "payload.elf", "output_dir": "fw" }),
        &root,
    );
    assert_eq!(out["ok"], serde_json::json!(true), "{out}");
    assert_eq!(out["arch"], serde_json::json!("x86_64"));
    let sums = std::fs::read_to_string(root.join("fw/SHA256SUMS")).unwrap();
    let expected = format!("{}  payload.elf\n", factory_toolbus::sha256::sha256_hex(&elf));
    assert_eq!(sums, expected);
    let ab = std::fs::read_to_string(root.join("fw/ab-slot.json")).unwrap();
    assert!(ab.contains("\"rollback_max_failures\": 3"), "{ab}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn path_args_outside_root_are_rejected_by_the_tool_itself() {
    let (base, root) = fixture("paths");
    let v = call(TOOLS_BIN, "arch_validate", serde_json::json!({ "path": "/etc/hosts" }), &root);
    assert_eq!(v["passed"], serde_json::json!(false));
    assert!(v["violations"][0].as_str().unwrap_or("").contains("路径被拒绝"), "{v}");
    let f = call(
        TOOLS_BIN,
        "emb_package_firmware",
        serde_json::json!({ "binary_path": "/bin/sh", "output_dir": "fw" }),
        &root,
    );
    assert_eq!(f["ok"], serde_json::json!(false), "{f}");
    assert!(!root.join("fw").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn scanners_do_not_follow_symlinks() {
    let (base, root) = fixture("symlink");
    let outside = base.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("leak.env"), "API_KEY=sk-OUTSIDE-ROOT\n").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
    let s = call(TOOLS_BIN, "secret_scan", serde_json::json!({}), &root);
    assert_eq!(s["clean"], serde_json::json!(true), "{s}");
    let k = call(TOOLS_BIN, "kb_search", serde_json::json!({ "query": "OUTSIDE-ROOT" }), &root);
    assert_eq!(k["count"], serde_json::json!(0), "{k}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn repo_search_reads_only_root_and_skips_symlinks() {
    let (base, root) = fixture("repo");
    std::fs::write(root.join("magic.rs"), "pub const MARKER: &str = \"RONGOS_P2_MAGIC\";\n").unwrap();
    let outside = base.join("outside.rs");
    std::fs::write(&outside, "RONGOS_P2_MAGIC\n").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link.rs")).unwrap();
    let r = call(FS_GIT_BIN, "repo_search", serde_json::json!({ "pattern": "RONGOS_P2_MAGIC" }), &root);
    let text = r["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("magic.rs"), "{text}");
    assert!(!text.contains("link.rs"), "{text}");
    let _ = std::fs::remove_dir_all(&base);
}
```

`factory-core` 是 `factory-toolbus` 的依赖，集成测试可以直接 `use factory_core::...`。

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p factory-toolbus --offline --test tool_binaries`
Expected: FAIL。`command_execution_methods_are_gone` 失败（当前 `run_tests` 会真的执行 `id -un` 并返回 stdout），`firmware_packaging_uses_pure_rust_sha256` 失败（当前摘要来自系统 `sha256sum`，格式是完整路径）。

- [ ] **Step 3: 改写 rongos-mcp-tools.rs**

整文件替换为：

```rust
//! 五态 MCP Server：`rongos-mcp-tools`
//! 完整实现 MCP JSON-RPC 2.0 (initialize / notifications/initialized / tools/list / tools/call)。
//! 不执行任何子进程：宿主侧没有命令执行能力，测试由 worker 在沙箱内用 run_cmd 完成。
//! 1. 项目管理态 (kb.docs):       kb_search（全文检索）
//! 2. 架构设计态 (arch.model):    arch_validate（4A 章节与 Mermaid 语法校验）
//! 3. 开发构建态 (sec.scan):      secret_scan（硬编码密钥/私钥扫描）
//! 4. 运行维护态 (obs.telemetry): health_probe（HTTP /healthz /metrics 探测）
//! 5. 嵌入式分厂 (emb.sim):       emb_package_firmware（ELF 校验与 A/B 固件打包）

use factory_toolbus::pathconf::confine_path;
use factory_toolbus::sha256::sha256_hex;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn send(val: &Value) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{val}");
    let _ = out.flush();
}

/// 收集 root 下的普通文件，不跟随符号链接，不进入隐藏目录与常见构建目录。
fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        if out.len() >= max_files {
            break;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with('.') || s == "target" || s == "node_modules" {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            collect_files(&p, out, max_files);
        } else if ft.is_file() {
            out.push(p);
        }
    }
}

fn tool_kb_search(root: &Path, args: &Value) -> Value {
    let query = args.get("query").and_then(Value::as_str).unwrap_or("");
    let q_low = query.to_lowercase();
    let mut files = Vec::new();
    collect_files(root, &mut files, 500);
    let mut hits = Vec::new();
    for f in files {
        let ext = f.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "md" | "txt" | "toml" | "json" | "rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        for (idx, line) in text.lines().enumerate() {
            if q_low.is_empty() || line.to_lowercase().contains(&q_low) {
                let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy();
                hits.push(json!({
                    "file": rel,
                    "line": idx + 1,
                    "snippet": line.chars().take(160).collect::<String>(),
                }));
                if hits.len() >= 50 {
                    break;
                }
            }
        }
        if hits.len() >= 50 {
            break;
        }
    }
    json!({ "query": query, "count": hits.len(), "hits": hits })
}

fn tool_arch_validate(root: &Path, args: &Value) -> Value {
    let rel = args.get("path").and_then(Value::as_str).unwrap_or("");
    let target = match confine_path(root, rel) {
        Ok(p) => p,
        Err(e) => return json!({ "passed": false, "violations": [format!("路径被拒绝: {e}")] }),
    };
    let Ok(text) = std::fs::read_to_string(&target) else {
        return json!({ "passed": false, "violations": [format!("无法读取架构文档: {rel}")] });
    };
    let mut violations = Vec::new();
    let required_sections = ["架构", "边界", "接口"];
    for sec in required_sections {
        if !text.contains(sec) {
            violations.push(format!("缺少必填架构要素关键词: {sec}"));
        }
    }
    // 检查 Mermaid 代码块闭合
    let fence_count = text.lines().filter(|l| l.trim_start().starts_with("```")).count();
    if fence_count % 2 != 0 {
        violations.push("存在未闭合的 Markdown/Mermaid 代码块 (```)".to_string());
    }
    json!({
        "path": rel,
        "passed": violations.is_empty(),
        "violations": violations,
    })
}

fn tool_secret_scan(root: &Path, _args: &Value) -> Value {
    let patterns = [
        ("openai_or_api_key", "sk-"),
        ("aws_access_key", "AKIA"),
        ("private_key_pem", "BEGIN PRIVATE KEY"),
        ("rsa_private_key", "BEGIN RSA PRIVATE KEY"),
    ];
    let mut files = Vec::new();
    collect_files(root, &mut files, 500);
    let mut findings = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        for (idx, line) in text.lines().enumerate() {
            for (rule, pat) in patterns {
                if line.contains(pat) {
                    let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy();
                    findings.push(json!({
                        "rule": rule,
                        "file": rel,
                        "line": idx + 1,
                    }));
                }
            }
        }
    }
    json!({
        "clean": findings.is_empty(),
        "findings_count": findings.len(),
        "findings": findings,
    })
}

fn tool_health_probe(args: &Value) -> Value {
    let url = args
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("http://127.0.0.1:9110/healthz");
    let start = Instant::now();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .new_agent();
    match agent.get(url).call() {
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            json!({
                "healthy": (200..300).contains(&status),
                "url": url,
                "status": status,
                "latency_ms": start.elapsed().as_millis() as u64,
                "preview": body.chars().take(512).collect::<String>(),
            })
        }
        Err(e) => json!({
            "healthy": false,
            "url": url,
            "latency_ms": start.elapsed().as_millis() as u64,
            "error": e.to_string(),
        }),
    }
}

fn tool_emb_package_firmware(root: &Path, args: &Value) -> Value {
    let bin_arg = args.get("binary_path").and_then(Value::as_str).unwrap_or("");
    let out_arg = args.get("output_dir").and_then(Value::as_str).unwrap_or("firmware-out");
    let src = match confine_path(root, bin_arg) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": format!("binary_path 被拒绝: {e}") }),
    };
    let out_dir = match confine_path(root, out_arg) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": format!("output_dir 被拒绝: {e}") }),
    };
    let Ok(bytes) = std::fs::read(&src) else {
        return json!({ "ok": false, "error": format!("无法读取嵌入式产物: {bin_arg}") });
    };
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return json!({ "ok": false, "error": format!("产物非合法 ELF 二进制: {bin_arg}") });
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let arch = match e_machine {
        183 => "aarch64",
        62 => "x86_64",
        other => {
            return json!({ "ok": false, "error": format!("不支持的 ELF 架构号 e_machine={other}") });
        }
    };
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        return json!({ "ok": false, "error": format!("创建固件输出目录失败: {e}") });
    }
    let fname = src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.bin");
    let dst_bin = out_dir.join(fname);
    if let Err(e) = std::fs::copy(&src, &dst_bin) {
        return json!({ "ok": false, "error": format!("拷贝固件载荷失败: {e}") });
    }
    let sha_line = format!("{}  {}", sha256_hex(&bytes), fname);
    let _ = std::fs::write(out_dir.join("SHA256SUMS"), format!("{sha_line}\n"));
    let ab_meta = json!({
        "arch": arch,
        "payload": fname,
        "size_bytes": bytes.len(),
        "active_slot": "A",
        "fallback_slot": "B",
        "rollback_max_failures": 3,
    });
    let _ = std::fs::write(
        out_dir.join("ab-slot.json"),
        serde_json::to_string_pretty(&ab_meta).unwrap_or_default(),
    );
    json!({
        "ok": true,
        "arch": arch,
        "output_dir": out_dir,
        "size_bytes": bytes.len(),
        "sha256": sha_line,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root: Option<PathBuf> = args
        .windows(2)
        .find(|w| w[0] == "--root")
        .map(|w| PathBuf::from(&w[1]));

    let stdin = io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else { continue };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let id = req.get("id").cloned();

        match method {
            "initialize" => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "rongos-mcp-tools", "version": "0.2.0" }
                        }
                    }));
                }
            }
            "notifications/initialized" => {}
            "tools/list" => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                {
                                    "name": "kb_search",
                                    "description": "Full-text search in knowledge base",
                                    "inputSchema": {
                                        "type": "object", "required": ["query"], "additionalProperties": false,
                                        "properties": { "query": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "arch_validate",
                                    "description": "Validate 4A architecture spec & Mermaid fences",
                                    "inputSchema": {
                                        "type": "object", "required": ["path"], "additionalProperties": false,
                                        "properties": { "path": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "secret_scan",
                                    "description": "Scan repository for hardcoded secrets/keys",
                                    "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} }
                                },
                                {
                                    "name": "health_probe",
                                    "description": "Probe HTTP /healthz or /metrics endpoint",
                                    "inputSchema": {
                                        "type": "object", "required": ["url"], "additionalProperties": false,
                                        "properties": { "url": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "emb_package_firmware",
                                    "description": "Validate ELF arch & package A/B firmware with SHA256SUMS",
                                    "inputSchema": {
                                        "type": "object", "required": ["binary_path", "output_dir"], "additionalProperties": false,
                                        "properties": {
                                            "binary_path": { "type": "string" },
                                            "output_dir": { "type": "string" }
                                        }
                                    }
                                }
                            ]
                        }
                    }));
                }
            }
            "tools/call" => {
                if let Some(id) = id {
                    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                    let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    let payload = match (name, root.as_deref()) {
                        ("kb_search", Some(root)) => tool_kb_search(root, &arguments),
                        ("arch_validate", Some(root)) => tool_arch_validate(root, &arguments),
                        ("secret_scan", Some(root)) => tool_secret_scan(root, &arguments),
                        ("emb_package_firmware", Some(root)) => tool_emb_package_firmware(root, &arguments),
                        ("health_probe", _) => tool_health_probe(&arguments),
                        ("kb_search" | "arch_validate" | "secret_scan" | "emb_package_firmware", None) => {
                            json!({ "error": "缺少 --root" })
                        }
                        (other, _) => json!({ "error": format!("unknown tool: {other}") }),
                    };
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": payload,
                    }));
                }
            }
            _ => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("method not found: {method}") }
                    }));
                }
            }
        }
    }
}
```

- [ ] **Step 4: 改写 mcp-fs-git.rs**

整文件替换为：

```rust
//! MCP JSON-RPC 2.0 stdio Server：`mcp-fs-git`
//! 完整实现 initialize / notifications/initialized / tools/list / tools/call，
//! 只提供受控根目录下的文件检索（repo_search），不执行任何子进程。

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

fn send(val: &Value) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{val}");
    let _ = out.flush();
}

/// 只读 root 下的普通文件，跳过目录与符号链接。
fn tool_repo_search(root: &Path, args: &Value) -> Value {
    let pattern = args.get("pattern").and_then(Value::as_str).unwrap_or("");
    let mut hits = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_file() {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                if pattern.is_empty() || text.contains(pattern) {
                    hits.push(json!({
                        "file": entry.file_name().to_string_lossy(),
                        "bytes": text.len(),
                    }));
                }
            }
        }
    }
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string(&json!({ "repo": root, "pattern": pattern, "hits": hits })).unwrap_or_default()
        }]
    })
}

fn handle_tool_call(root: Option<&Path>, name: &str, args: &Value) -> Value {
    match (name, root) {
        ("repo_search", Some(root)) => tool_repo_search(root, args),
        ("repo_search", None) => json!({ "error": "缺少 --root" }),
        (other, _) => json!({
            "isError": true,
            "content": [{ "type": "text", "text": format!("unknown tool: {other}") }]
        }),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root: Option<PathBuf> = args
        .windows(2)
        .find(|w| w[0] == "--root")
        .map(|w| PathBuf::from(&w[1]));

    let stdin = io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let id = req.get("id").cloned();

        match method {
            "initialize" => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "rongos-mcp-fs-git", "version": "0.2.0" }
                        }
                    }));
                }
            }
            "notifications/initialized" => {}
            "tools/list" => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                {
                                    "name": "repo_search",
                                    "description": "Search files in the controlled root",
                                    "inputSchema": {
                                        "type": "object", "required": ["pattern"], "additionalProperties": false,
                                        "properties": { "pattern": { "type": "string" } }
                                    }
                                }
                            ]
                        }
                    }));
                }
            }
            "tools/call" => {
                if let Some(id) = id {
                    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                    let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    let result = handle_tool_call(root.as_deref(), name, &arguments);
                    send(&json!({ "jsonrpc": "2.0", "id": id, "result": result }));
                }
            }
            _ => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("method not found: {method}") }
                    }));
                }
            }
        }
    }
}
```

同时改 `agentd/tests/p2_factory_real_mcp.rs` 里 `scm-git-real` 插件的 `args`，根目录只由代理追加的 `--root` 提供：

```rust
                    args: vec![],
```

这个文件本机无法编译，留到 Task 10 验证。

- [ ] **Step 5: 确认没有子进程调用**

Run: `grep -n "process::Command" factory/toolbus/src/bin/*.rs`
Expected: 无输出。

- [ ] **Step 6: 运行测试确认通过**

Run: `cargo test -p factory-toolbus --offline`
Expected: PASS，含 `tool_binaries` 的 5 个测试。

- [ ] **Step 7: 提交**

```bash
git add factory/toolbus/src/bin/rongos-mcp-tools.rs factory/toolbus/src/bin/mcp-fs-git.rs factory/toolbus/tests/tool_binaries.rs agentd/tests/p2_factory_real_mcp.rs
git commit -m "fix(toolbus): remove command execution from MCP servers"
```

---

### Task 6: 健康检查核对已声明方法

**Files:**
- Modify: `factory/toolbus/src/proxy.rs`（`probe_mcp_stdio`）
- Modify: `factory/toolbus/src/lib.rs`（`health_check`）
- Create: `factory/toolbus/tests/health_check.rs`

**Interfaces:**
- Consumes: Task 3 的 `with_stdio_session`，Task 5 的两个二进制。
- Produces:
  - `probe_mcp_stdio(command, args, env, limit) -> Result<(String, BTreeSet<String>), String>`，返回服务端名与 `tools/list` 的方法名集合。
  - `ToolPlugin::health_check()`：服务端方法覆盖全部已声明方法才健康，`detail` 列出缺失项；探活受 `default_wall_ms` 限时。

- [ ] **Step 1: 写失败测试**

创建 `factory/toolbus/tests/health_check.rs`：

```rust
//! 健康检查：initialize 之后核对 tools/list 是否覆盖插件声明的方法，探活受限时约束。

use factory_toolbus::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};
use std::collections::BTreeMap;
use std::time::Duration;

const TOOLS_BIN: &str = env!("CARGO_BIN_EXE_rongos-mcp-tools");

fn plugin(command: &str, args: Vec<String>, methods: &[&str], wall_ms: u64) -> ToolPlugin {
    ToolPlugin {
        id: "h".into(),
        name: "h".into(),
        stage: factory_core::roles::Stage::DevBuild,
        slot: "x.y".into(),
        version: "0.1.0".into(),
        transport: ToolTransport::McpStdio {
            command: command.into(),
            args,
            env: BTreeMap::new(),
            root: ToolRoot::Workspace,
        },
        policy: ToolPolicy { default_wall_ms: wall_ms, ..ToolPolicy::default() },
        methods: methods
            .iter()
            .map(|name| ToolMethod {
                name: (*name).into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            })
            .collect(),
    }
}

#[test]
fn health_check_requires_server_to_expose_declared_methods() {
    let ok = plugin(TOOLS_BIN, vec![], &["kb_search", "secret_scan"], 15_000).health_check();
    assert!(ok.healthy, "{}", ok.detail);

    let missing = plugin(TOOLS_BIN, vec![], &["kb_search", "run_tests"], 15_000).health_check();
    assert!(!missing.healthy);
    assert!(missing.detail.contains("run_tests"), "{}", missing.detail);
}

#[test]
fn health_check_obeys_wall_clock_limit() {
    let start = std::time::Instant::now();
    let slow = plugin("/bin/sleep", vec!["30".into()], &["noop"], 300).health_check();
    assert!(!slow.healthy);
    assert!(slow.detail.contains("超时"), "{}", slow.detail);
    assert!(start.elapsed() < Duration::from_secs(5));
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p factory-toolbus --offline --test health_check`
Expected: FAIL。`health_check_requires_server_to_expose_declared_methods` 失败（当前只做 initialize，`run_tests` 仍被判健康），`health_check_obeys_wall_clock_limit` 失败（当前探活无超时，`/bin/sleep 30` 会挂 30 秒后返回不健康且 detail 不含“超时”）。

- [ ] **Step 3: 实现**

`factory/toolbus/src/proxy.rs` 的 `probe_mcp_stdio` 整函数替换为：

```rust
/// 对 mcp_stdio 二进制执行真实 MCP initialize + tools/list 探活（不带 `--root`，不调用任何工具）。
/// 返回服务端名与 `tools/list` 的方法名集合。
pub fn probe_mcp_stdio(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    limit: Duration,
) -> Result<(String, BTreeSet<String>), String> {
    with_stdio_session(command, args, env, None, limit, |stdin, reader| {
        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "rongos-healthcheck", "version": "0.1.0" }
            }
        });
        write_json_line(stdin, &init_req)?;
        let init_resp = read_json_line(reader)?;
        if let Some(err) = init_resp.get("error") {
            return Err(format!("initialize 错误: {err}"));
        }
        let list_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        write_json_line(stdin, &list_req)?;
        let list_resp = read_json_line(reader)?;
        if let Some(err) = list_resp.get("error") {
            return Err(format!("tools/list 错误: {err}"));
        }
        let tools: BTreeSet<String> = list_resp["result"]["tools"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t["name"].as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let name = init_resp["result"]["serverInfo"]["name"]
            .as_str()
            .unwrap_or("mcp-server")
            .to_string();
        Ok((name, tools))
    })
    .map_err(|e| e.to_string())
}
```

`factory/toolbus/src/lib.rs` 的 `health_check` 里 `match proxy::probe_mcp_stdio(...) { Ok(server_name) => ToolHealthReport { ... } }` 改为：

```rust
                match proxy::probe_mcp_stdio(
                    command,
                    args,
                    env,
                    std::time::Duration::from_millis(proxy::wall_limit_ms(self)),
                ) {
                    Ok((server_name, server_tools)) => {
                        let missing: Vec<&str> = self
                            .methods
                            .iter()
                            .map(|m| m.name.as_str())
                            .filter(|n| !server_tools.contains(*n))
                            .collect();
                        if missing.is_empty() {
                            ToolHealthReport {
                                id: self.id.clone(),
                                slot: self.slot.clone(),
                                healthy: true,
                                detail: format!("mcp_stdio ok ({server_name}, {} 个方法)", self.methods.len()),
                            }
                        } else {
                            ToolHealthReport {
                                id: self.id.clone(),
                                slot: self.slot.clone(),
                                healthy: false,
                                detail: format!("服务端缺少已声明方法: {missing:?}"),
                            }
                        }
                    }
                    Err(e) => ToolHealthReport {
                        id: self.id.clone(),
                        slot: self.slot.clone(),
                        healthy: false,
                        detail: e,
                    },
                }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-toolbus --offline`
Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add factory/toolbus/src/proxy.rs factory/toolbus/src/lib.rs factory/toolbus/tests/health_check.rs
git commit -m "feat(toolbus): verify declared methods during stdio health check"
```

---

### Task 7: worker 的 mcp_call 描述带方法与 schema

**Files:**
- Modify: `agents/worker/src/main.rs:192-296,557-562`（`tool_definitions`、`discover_proxy_slots`、`main`）
- Modify: `agents/worker/src/main.rs`（`mod tests` 末尾）

**Interfaces:**
- Consumes: `ToolProxyResponse::Tools(Vec<ToolPlugin>)` 里的 `methods`（Task 2 起存在）。
- Produces: `discover_proxy_tools(sock: &str) -> Vec<serde_json::Value>`；`tool_definitions(allow_exec: bool, proxy_tools: &[serde_json::Value]) -> Vec<serde_json::Value>`。worker 侧不做安全校验。

- [ ] **Step 1: 写失败测试**

`agents/worker/src/main.rs` 的 `mod tests` 末尾追加：

```rust
    #[test]
    fn mcp_call_description_lists_methods_and_schema() {
        let plugins = vec![serde_json::json!({
            "slot": "scm.git",
            "methods": [{
                "name": "repo_search",
                "kind": "read",
                "args_schema": { "type": "object", "required": ["pattern"] }
            }]
        })];
        let tools = tool_definitions(false, &plugins);
        let mcp = tools.iter().find(|t| t["name"] == "mcp_call").expect("应包含 mcp_call");
        let desc = mcp["description"].as_str().unwrap();
        assert!(desc.contains("scm.git/repo_search"), "{desc}");
        assert!(desc.contains("pattern"), "{desc}");
        assert!(tool_definitions(false, &[]).iter().all(|t| t["name"] != "mcp_call"));
    }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p agent-worker --offline mcp_call_description`
Expected: FAIL，编译错误（`tool_definitions` 第二个参数类型是 `&[String]`）。

- [ ] **Step 3: 实现**

1. `discover_proxy_slots` 改名为 `discover_proxy_tools`，返回类型改为 `Vec<serde_json::Value>`，函数体末尾的 `resp["ToolProxy"]["Tools"].as_array().map(...).unwrap_or_default()` 改为 `resp["ToolProxy"]["Tools"].as_array().cloned().unwrap_or_default()`。
2. `tool_definitions(allow_exec: bool, proxy_slots: &[String])` 的签名改为 `tool_definitions(allow_exec: bool, proxy_tools: &[serde_json::Value])`，`if !proxy_slots.is_empty()` 块改为：

```rust
    if !proxy_tools.is_empty() {
        let mut desc = String::from(
            "Invoke an authorized MCP tool via factoryd UDS Tool Proxy (network-isolated). \
             Only the listed slot/method pairs are accepted:\n",
        );
        for p in proxy_tools {
            let slot = p["slot"].as_str().unwrap_or("?");
            for m in p["methods"].as_array().into_iter().flatten() {
                desc.push_str(&format!(
                    "- {slot}/{} ({}) args_schema={}\n",
                    m["name"].as_str().unwrap_or("?"),
                    m["kind"].as_str().unwrap_or("read"),
                    m["args_schema"]
                ));
            }
        }
        tools.push(serde_json::json!({
            "name": "mcp_call",
            "description": desc,
            "input_schema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "string", "description": "Authorized tool slot name." },
                    "method": { "type": "string", "description": "MCP tool method name." },
                    "arguments": { "type": "object", "description": "JSON arguments object." }
                },
                "required": ["slot", "method"]
            }
        }));
    }
```

3. `main` 里改为：

```rust
    let proxy_tools = state
        .tool_proxy_sock
        .as_deref()
        .map(discover_proxy_tools)
        .unwrap_or_default();
    let tools = tool_definitions(state.allow_exec, &proxy_tools);
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p agent-worker --offline`
Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add agents/worker/src/main.rs
git commit -m "feat(worker): list allowed methods and schemas in mcp_call description"
```

---

### Task 8: C1 回归集成测试

**Files:**
- Create: `factory/daemon/tests/c1_tool_proxy_capability.rs`

**Interfaces:**
- Consumes: Task 2–6 的全部行为。
- Produces: 一个在 macOS 与 Linux 都能跑的回归测试：worker 视角的信封经真实 factoryd UDS 调用 Tool Proxy，越权、越界、未声明方法全部被拒并落审计，合法方法仍成功。

- [ ] **Step 1: 写测试**

创建 `factory/daemon/tests/c1_tool_proxy_capability.rs`：

```rust
//! C1 回归：worker 视角经真实 factoryd UDS 调用 Tool Proxy。
//! 越权槽位、未声明方法、越界路径、非法参数必须被拒并落审计；合法方法仍成功。
//! macOS 上 `peer_cred` 返回 None，PID→AID 防伪不参与；Linux 上经 /proc 映射校验测试进程自身。

use factory_core::governance::ActorRole;
use factory_core::roles::Stage;
use factory_toolbus::{
    MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolProxyRequest, ToolProxyResponse, ToolRoot,
    ToolTransport,
};
use factoryd::{AuthenticatedRequest, FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 测试二进制位于 <target>/<triple>/debug/deps/，上两级即 debug 目录。
fn bin_dir() -> PathBuf {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn method(name: &str, kind: MethodKind, path_args: &[&str], args_schema: serde_json::Value) -> ToolMethod {
    ToolMethod {
        name: name.into(),
        kind,
        path_args: path_args.iter().map(|s| s.to_string()).collect(),
        url_args: vec![],
        url_allowlist: vec![],
        args_schema,
    }
}

fn stdio_plugin(id: &str, slot: &str, root: ToolRoot, methods: Vec<ToolMethod>) -> ToolPlugin {
    ToolPlugin {
        id: id.into(),
        name: id.into(),
        stage: Stage::DevBuild,
        slot: slot.into(),
        version: "0.1.0".into(),
        transport: ToolTransport::McpStdio {
            command: bin_dir().join("rongos-mcp-tools").to_string_lossy().into_owned(),
            args: vec![],
            env: BTreeMap::new(),
            root,
        },
        policy: ToolPolicy { default_wall_ms: 15_000, ..ToolPolicy::default() },
        methods,
    }
}

fn invoke(
    sock: &Path,
    aid: abi::Aid,
    slot: &str,
    method: &str,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, u16> {
    let mut s = UnixStream::connect(sock).unwrap();
    abi::write_msg(
        &mut s,
        &AuthenticatedRequest {
            actor: format!("agent-{aid}"),
            actor_role: ActorRole::Developer,
            request: FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
                aid,
                slot: slot.into(),
                method: method.into(),
                arguments,
            }),
        },
    )
    .unwrap();
    match abi::read_msg::<FactoryResponse>(&mut s).unwrap() {
        FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => Ok(output),
        FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, .. }) => Err(code),
        other => panic!("意外响应: {other:?}"),
    }
}

#[test]
fn c1_capability_model_blocks_escape_and_keeps_safe_tools_working() {
    let dir = std::env::temp_dir().join(format!("rongos-c1-regress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws_a = dir.join("ws-a");
    let ws_b = dir.join("ws-b");
    let kb = dir.join("kb");
    let proc_dir = dir.join("proc");
    for d in [&ws_a, &ws_b, &kb, &proc_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let (ws_a, ws_b, kb) = (
        ws_a.canonicalize().unwrap(),
        ws_b.canonicalize().unwrap(),
        kb.canonicalize().unwrap(),
    );

    // Linux 上 SO_PEERCRED 取到的是本测试进程的 pid，映射到 aid 1 / 2
    let my_pid = std::process::id();
    std::fs::write(proc_dir.join("1"), format!("aid=1\nparent=0\npid={my_pid}\n")).unwrap();
    std::fs::write(proc_dir.join("2"), format!("aid=2\nparent=0\npid={my_pid}\n")).unwrap();

    // 工件
    std::fs::write(kb.join("guide.md"), "# 规范\n所有业务 Agent 必须零外网。\n").unwrap();
    std::fs::write(
        ws_a.join("arch_good.md"),
        "# 4A 架构\n## 边界\n微内核边界。\n## 接口\n```mermaid\nflowchart LR\nA-->B\n```\n",
    )
    .unwrap();
    std::fs::write(ws_a.join("leak.env"), "API_KEY=sk-WS-A-ONLY\n").unwrap();
    std::fs::write(ws_b.join("arch_b.md"), "# B 的架构\n边界 接口\n").unwrap();
    std::fs::write(ws_b.join("leak_b.env"), "API_KEY=sk-WS-B-ONLY\n").unwrap();
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    std::fs::write(ws_a.join("payload.elf"), &elf).unwrap();

    let mut svc = FactoryService::new(
        factory_core::runtime::LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.clone(),
    );
    svc.proc_dir = proc_dir;

    let str_schema = |name: &str| {
        serde_json::json!({
            "type": "object", "required": [name], "additionalProperties": false,
            "properties": { name: { "type": "string" } }
        })
    };
    for plugin in [
        stdio_plugin(
            "rongos-kb-docs",
            "kb.docs",
            ToolRoot::Fixed(kb.to_string_lossy().into_owned()),
            vec![method("kb_search", MethodKind::Read, &[], str_schema("query"))],
        ),
        stdio_plugin(
            "rongos-arch-validate",
            "arch.model",
            ToolRoot::Workspace,
            vec![method("arch_validate", MethodKind::Read, &["path"], str_schema("path"))],
        ),
        stdio_plugin(
            "rongos-sec-scan",
            "sec.scan",
            ToolRoot::Workspace,
            vec![method(
                "secret_scan",
                MethodKind::Read,
                &[],
                serde_json::json!({ "type": "object", "additionalProperties": false }),
            )],
        ),
        stdio_plugin(
            "emb-firmware-packager",
            "emb.sim",
            ToolRoot::Workspace,
            vec![method(
                "emb_package_firmware",
                MethodKind::Write,
                &["binary_path", "output_dir"],
                serde_json::json!({
                    "type": "object", "required": ["binary_path", "output_dir"], "additionalProperties": false,
                    "properties": { "binary_path": { "type": "string" }, "output_dir": { "type": "string" } }
                }),
            )],
        ),
    ] {
        assert!(matches!(svc.handle(FactoryRequest::ToolRegister(plugin)), FactoryResponse::Ok));
    }
    svc.proxy.grant(
        1,
        ["kb.docs".to_string(), "arch.model".to_string(), "sec.scan".to_string(), "emb.sim".to_string()],
        ws_a.clone(),
    );
    svc.proxy.grant(2, ["arch.model".to_string(), "sec.scan".to_string()], ws_b.clone());

    // 真实 factoryd UDS 服务
    let sock = dir.join("factoryd.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let shared = Arc::new(Mutex::new(svc));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let svc = shared.clone();
            std::thread::spawn(move || {
                let pid = factoryd::cred::peer_cred(&s).map(|c| c.pid);
                let Ok(req) = abi::read_msg::<AuthenticatedRequest>(&mut s) else { return };
                let resp = svc.lock().unwrap().handle_authenticated(pid, req);
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });

    // —— 拒绝 ——
    // 1. 宿主侧没有 run_tests
    assert_eq!(
        invoke(&sock, 1, "kb.docs", "run_tests", serde_json::json!({ "command": "id -un; cat /etc/hosts" })),
        Err(abi::EPERM)
    );
    // 2. 未声明方法
    assert_eq!(invoke(&sock, 1, "arch.model", "git_status", serde_json::json!({})), Err(abi::EPERM));
    // 3. 越界路径：root 外绝对路径、..、另一个 Agent 的 workspace
    assert_eq!(
        invoke(&sock, 1, "arch.model", "arch_validate", serde_json::json!({ "path": "/etc/hosts" })),
        Err(abi::EPERM)
    );
    assert_eq!(
        invoke(&sock, 1, "arch.model", "arch_validate", serde_json::json!({ "path": "../ws-b/arch_b.md" })),
        Err(abi::EPERM)
    );
    assert_eq!(
        invoke(
            &sock,
            1,
            "arch.model",
            "arch_validate",
            serde_json::json!({ "path": ws_b.join("arch_b.md").to_string_lossy() })
        ),
        Err(abi::EPERM)
    );
    // 4. 固件打包的输出目录越界
    assert_eq!(
        invoke(
            &sock,
            1,
            "emb.sim",
            "emb_package_firmware",
            serde_json::json!({ "binary_path": "payload.elf", "output_dir": "../ws-b/pwn" })
        ),
        Err(abi::EPERM)
    );
    assert!(!ws_b.join("pwn").exists());
    // 5. 参数不合 schema
    assert_eq!(
        invoke(&sock, 1, "kb.docs", "kb_search", serde_json::json!({ "query": "零外网", "cmd": "id" })),
        Err(abi::EINVAL)
    );
    // 6. 未授权槽位
    assert_eq!(invoke(&sock, 2, "kb.docs", "kb_search", serde_json::json!({ "query": "x" })), Err(abi::EPERM));
    // 7. 未授权 aid
    assert_eq!(invoke(&sock, 3, "kb.docs", "kb_search", serde_json::json!({ "query": "x" })), Err(abi::EPERM));

    // —— 放行 ——
    let k = invoke(&sock, 1, "kb.docs", "kb_search", serde_json::json!({ "query": "零外网" })).expect("kb_search");
    assert!(k["count"].as_u64().unwrap_or(0) >= 1, "{k}");
    let a = invoke(&sock, 1, "arch.model", "arch_validate", serde_json::json!({ "path": "arch_good.md" })).expect("arch_validate");
    assert_eq!(a["passed"], serde_json::json!(true), "{a}");
    let s = invoke(&sock, 1, "sec.scan", "secret_scan", serde_json::json!({})).expect("secret_scan");
    assert_eq!(s["clean"], serde_json::json!(false), "{s}");
    assert!(serde_json::to_string(&s).unwrap().contains("leak.env"));
    assert!(!serde_json::to_string(&s).unwrap().contains("leak_b.env"), "aid=1 不得看到 ws-b");
    let s_b = invoke(&sock, 2, "sec.scan", "secret_scan", serde_json::json!({})).expect("secret_scan b");
    assert!(serde_json::to_string(&s_b).unwrap().contains("leak_b.env"));
    assert!(!serde_json::to_string(&s_b).unwrap().contains("leak.env"), "aid=2 不得看到 ws-a");
    let f = invoke(
        &sock,
        1,
        "emb.sim",
        "emb_package_firmware",
        serde_json::json!({ "binary_path": "payload.elf", "output_dir": "fw" }),
    )
    .expect("emb_package_firmware");
    assert_eq!(f["ok"], serde_json::json!(true), "{f}");
    assert!(ws_a.join("fw/SHA256SUMS").is_file());

    // —— 审计 ——
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    for reason in [
        "undeclared_method",
        "path_escape",
        "schema",
        "ungranted",
    ] {
        assert!(audit.contains(&format!("\"deny_reason\":\"{reason}\"")), "缺少 {reason}:\n{audit}");
    }
    let digest = factory_toolbus::sha256::sha256_hex(
        serde_json::to_string(&serde_json::json!({ "command": "id -un; cat /etc/hosts" }))
            .unwrap()
            .as_bytes(),
    );
    assert!(audit.contains(&digest), "审计必须记录参数摘要");
    assert!(!audit.contains("id -un; cat /etc/hosts"), "审计不得记录参数原文");
    assert!(!audit.contains("sk-WS-A-ONLY"), "审计不得记录密钥原文");

    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: 运行测试**

先确保 toolbus 二进制已构建：`cargo build -p factory-toolbus --offline`
Run: `cargo test -p factoryd --offline --test c1_tool_proxy_capability`
Expected: PASS。在 Linux 上 `peer_cred` 给出测试进程 pid，`/proc` 映射放行；在 macOS 上 `peer_cred` 为 `None`，跳过防伪。

- [ ] **Step 3: 提交**

```bash
git add factory/daemon/tests/c1_tool_proxy_capability.rs
git commit -m "test(factoryd): add C1 capability model regression over real UDS"
```

---

### Task 9: 文档同步

**Files:**
- Modify: `docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md`（C1 小节、H4 行、第 9 节第 1 条）
- Modify: `docs/superpowers/plans/2026-12-17-rongos-app-production-roadmap.md:117`

**Interfaces:**
- Consumes: Task 1–8 的实际结果。
- Produces: 审计报告与路线图里与 C1 相关的状态。只写实际跑过的验证；没跑的不写。

- [ ] **Step 1: 审计报告 C1 补修复状态**

在 C1 小节“**影响**”之后加一段（验证命令与结果按实际填写）：

```markdown
**修复状态（2026-12-17，分支 `fix/c1-tool-proxy-capability-model`）**

能力模型已实现，宿主侧不再有命令执行工具：

- `rongos-mcp-tools` 删除 `run_tests`，`mcp-fs-git` 删除 `git_status`，两个二进制不再依赖 `std::process::Command`。
- 插件清单必须声明 `methods` 与 `root`；代理按槽位、方法、参数 schema、路径、URL 五层依次校验，任一不过即拒绝。
- `root` 为 `workspace` 的插件按 Agent 的 workspace 解析；派发时 workspace 必须是 workspaces root 内的真实目录。
- stdio 调用带超时，超时杀子进程并回收；子进程环境先清空。
- 审计记录方法名、参数 SHA-256 与拒绝原因，不记录参数原文。

工具进 agentd 沙箱仍是后续工作，见 [工具进沙箱设计要点](../specs/2026-12-17-rongos-tool-sandbox-execution-design.md)。

验证：<填实际跑过的命令与结果，例如 `cargo test -p factory-toolbus -p factoryd -p agent-worker --offline` 的通过数，以及 `make test-cargo` 的结果；没跑的不写>。
```

- [ ] **Step 2: 审计报告 H4 与第 9 节**

H4 行里“`workspace` 是调用方任意路径”改为“`workspace` 已限制在 workspaces root 内的真实目录（已修）；`valid_id` 允许 `..`（空间 ID 与共享资产名）；`app_id` 未校验却先 `remove_dir_all`；`shared_verified` 可在注册时由调用方直接置真”。

第 9 节第 1 条改为：

```markdown
1. **C1**：能力模型已落地（方法级授权、schema 校验、root 约束、超时）。工具进沙箱作为受管 Agent 运行是后续工作。
```

- [ ] **Step 3: 路线图 P3 判定行**

`docs/superpowers/plans/2026-12-17-rongos-app-production-roadmap.md` 第 117 行的“审计判定”整行替换为：

```markdown
  - 审计判定：宿主侧命令执行已移除（`run_tests` / `git_status` 删除），Tool Proxy 改为方法级白名单 + schema + root 约束 + 超时，`qa.test` 槽位留空。四个槽位仍指向两个小二进制，功能是子串检索、关键词存在性检查、4 条规则的密钥扫描、ELF 打包、HTTP GET。演示通过，未达工程项要求。
```

第 116 行的原始门禁文本保持不动。

- [ ] **Step 4: 提交**

```bash
git add docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md docs/superpowers/plans/2026-12-17-rongos-app-production-roadmap.md
git commit -m "docs: record C1 capability model fix status in audit and roadmap"
```

---

### Task 10: Linux 回归与证据存档

**Files:**
- Create: `docs/superpowers/audits/evidence/c1-make-test-cargo-$(date +%F).log`

**Interfaces:**
- Consumes: Task 1–9 的全部改动。
- Produces: `make test-cargo`（x86_64 容器）的完整输出存档，以及对失败项的修复提交。

- [ ] **Step 1: 跑 Linux 全量回归**

Run: `make test-cargo 2>&1 | tee docs/superpowers/audits/evidence/c1-make-test-cargo-$(date +%F).log`
Expected: 容器内 `cargo build`（含 `factory-toolbus`）与 `cargo test --target x86_64-unknown-linux-musl --offline` 全部通过。首次运行需要拉取或启动构建镜像，耗时较长。

- [ ] **Step 2: 处理失败**

若有失败，按 `systematic-debugging` 定位后修复，重跑直到通过。`agentd/tests/` 下 p2 / p3 / p5 的编译或断言失败在本轮第一次被验证，改动集中在 Task 2–4。

- [ ] **Step 3: 提交证据**

```bash
git add docs/superpowers/audits/evidence
git commit -m "docs: archive C1 Linux regression log"
```

---

## 任务依赖

| 任务 | 依赖 | 本机可验证 |
|---|---|---|
| 1 基础模块 | 无 | 是 |
| 2 插件契约 | 1 | 是（`agentd/tests/` 除外） |
| 3 代理强制 | 2 | 是（`agentd/tests/` 除外） |
| 4 派发校验 | 3 | 是（`agentd/tests/` 除外） |
| 5 工具二进制 | 1 | 是 |
| 6 健康检查 | 3、5 | 是 |
| 7 worker | 2 | 是 |
| 8 C1 回归 | 2–6 | 是 |
| 9 文档同步 | 1–8 | 是 |
| 10 Linux 回归 | 1–9 | 否（容器） |
