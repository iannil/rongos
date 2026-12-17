# rongos 组装脚本注入与宿主执行修复（C4）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让应用组装路径只产出文件、不在宿主执行任何命令，并把会拼进路径、脚本与挂载点的每个标识符都过白名单。

**Architecture:** 在 `factory-core` 新增 `ids` 模块统一做白名单校验；资产注册强制 `shared_verified = false`；`assembler` 重写为"临时目录组装 + 静态校验 + 原子替换"，删除 `std::process::Command`；`factoryd` 把落盘组装改为先校验蓝图与空间再组装，并对只读挂载源做越界检查。

**Tech Stack:** Rust 1.97.1；workspace 依赖 `serde`、`serde_json`、`libc`、`toml`、`ureq`；`factory-core` 只依赖 `abi`、`librongos`、`serde`、`serde_json`。

**Spec:** `docs/superpowers/specs/2026-12-17-rongos-c4-assembly-script-injection-design.md`

## Global Constraints

- 宿主侧不得有任何执行命令的路径：`factory/core/src` 全目录不得出现 `std::process::Command`。每个任务结束时运行 `grep -rn "process::Command" factory/core/src`，输出必须为空。
- `factory-core` 不新增依赖。
- 注释、错误信息用中文，风格随现有代码（`//!` 模块文档、`#[cfg(test)] mod tests`）。
- 本机验证命令：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`。`agentd` 的测试只在 Linux 编译，本机不跑；容器门禁是 `make test-cargo`。
- 分支 `fix/c4-assembly-script-injection`，从 `fix/c3-approval-gate-enforcement` 的 `c208a7c`（含 C4 规格）创建。不合并、不推送。
- 每个任务结束提交一次，提交信息用 `feat(...)` / `test(...)` / `docs:` 前缀，不加任何署名行。
- 不调用付费的真实 LLM 服务做验证。
- 规格里写"assembler 单测（新增测试模块）"，本计划改为集成测试文件 `factory/core/tests/assembler_hardening.rs`，覆盖内容相同，原因是重写整个文件时测试不必写两遍。

## File Structure

| 文件 | 职责 |
|---|---|
| `factory/core/src/ids.rs`（新增） | 标识符、版本、相对路径三个白名单函数 |
| `factory/core/src/space.rs` | 空间 ID 与共享资产名改用 `is_safe_id` |
| `factory/core/src/assets.rs` | 资产注册校验三项字段、拒绝重复 ID、强制未晋升 |
| `factory/core/src/lines.rs` | `AssemblyError`、`ComponentSummary`、清单 `components` 字段、蓝图校验 |
| `factory/core/src/assembler.rs` | 静态组装、原子替换，不执行命令 |
| `factory/core/tests/assembler_hardening.rs`（新增） | 组装路径回归 |
| `factory/daemon/src/lib.rs` | `AssemblyExecute`、空间存在性、空间目录与只读挂载检查 |
| `factory/daemon/tests/c4_assembly_hardening.rs`（新增） | 控制面回归 |
| `agentd/tests/p5_branch_factories_real.rs` | 适配新请求与新断言 |

---

### Task 1: 标识符白名单模块

**Files:**
- Create: `factory/core/src/ids.rs`
- Modify: `factory/core/src/lib.rs`（在 `pub mod governance;` 之后加一行）

**Interfaces:**
- Consumes: 无。
- Produces: `factory_core::ids::is_safe_id(s: &str, max: usize) -> bool`、`is_safe_version(s: &str, max: usize) -> bool`、`is_safe_rel_path(s: &str, max_segments: usize) -> bool`。后续任务全部依赖这三个签名。

- [ ] **Step 1: 建模块骨架与测试**

在 `factory/core/src/lib.rs` 的 `pub mod governance;` 之后加一行：

```rust
pub mod ids;
```

新建 `factory/core/src/ids.rs`，内容为三个返回 `false` 的桩函数加测试模块：

```rust
//! 标识符白名单（C4）：所有会拼进路径、脚本或挂载点的名字都必须先过这里。

pub fn is_safe_id(_s: &str, _max: usize) -> bool {
    false
}

pub fn is_safe_version(_s: &str, _max: usize) -> bool {
    false
}

pub fn is_safe_rel_path(_s: &str, _max_segments: usize) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_ids_reject_traversal_and_shell_metacharacters() {
        for ok in ["a", "0", "a1", "rel-v0.4", "a.b_c-d", "biz-sensor"] {
            assert!(is_safe_id(ok, 48), "应接受: {ok:?}");
        }
        for bad in [
            "", "..", ".", "a..b", "-x", ".x", "_x", "A", "aB", "a/b", "a\"b", "a b", "a$(b)",
            "a`b", "a\\b", "a;b", "é",
        ] {
            assert!(!is_safe_id(bad, 48), "应拒绝: {bad:?}");
        }
        assert!(is_safe_id(&"a".repeat(48), 48));
        assert!(!is_safe_id(&"a".repeat(49), 48));
    }

    #[test]
    fn safe_versions_reject_traversal_and_separators() {
        for ok in ["1.2.0", "0.1.0", "0.1.0-rc1+build.2", "V2"] {
            assert!(is_safe_version(ok, 32), "应接受: {ok:?}");
        }
        for bad in ["", "..", "v 1", ".1", "1/2", "1..2", "1\"", "1$(x)", "-1"] {
            assert!(!is_safe_version(bad, 32), "应拒绝: {bad:?}");
        }
        assert!(is_safe_version(&"1".repeat(32), 32));
        assert!(!is_safe_version(&"1".repeat(33), 32));
    }

    #[test]
    fn safe_rel_paths_require_safe_segments() {
        for ok in ["components", "components/biz-sensor", "a/b/c"] {
            assert!(is_safe_rel_path(ok, 8), "应接受: {ok:?}");
        }
        for bad in [
            "", "../etc", "/abs", "a//b", "a/", "a/../b", "a b", "a/.hidden", "a/b/c/d/e/f/g/h/i",
        ] {
            assert!(!is_safe_rel_path(bad, 8), "应拒绝: {bad:?}");
        }
    }
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `cargo test -p factory-core --offline ids::`

Expected: FAIL。三个测试都在 `assert!(is_safe_id(ok, 48), "应接受: ...")` 处失败，因为桩函数返回 `false`。

- [ ] **Step 3: 实现三个函数**

把 `factory/core/src/ids.rs` 里的三个桩函数替换为：

```rust
/// 标识符：首字节 [a-z0-9]，其余 [a-z0-9._-]，不含 ".."，长度 1..=max（按字节）。
pub fn is_safe_id(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    if !b[1..]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
    {
        return false;
    }
    !s.contains("..")
}

/// 版本：首字节 [A-Za-z0-9]，其余 [A-Za-z0-9._+-]，不含 ".."，长度 1..=max。
pub fn is_safe_version(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() {
        return false;
    }
    if !b[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+'))
    {
        return false;
    }
    !s.contains("..")
}

/// 相对路径：按 '/' 切分，每段都是 is_safe_id(_, 48)，段数 1..=max_segments。
pub fn is_safe_rel_path(s: &str, max_segments: usize) -> bool {
    let mut n = 0usize;
    for seg in s.split('/') {
        if !is_safe_id(seg, 48) {
            return false;
        }
        n += 1;
    }
    n >= 1 && n <= max_segments
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `cargo test -p factory-core --offline`

Expected: PASS。`factory-core` 原有测试加 3 个新测试全部通过。

- [ ] **Step 5: 提交**

```bash
git add factory/core/src/ids.rs factory/core/src/lib.rs
git commit -m "feat(factory-core): add identifier whitelists for ids, versions and relative paths"
```

---

### Task 2: 空间 ID 与共享资产名过白名单

**Files:**
- Modify: `factory/core/src/space.rs`（删除 `valid_id`，改用 `is_safe_id`；测试模块加一个测试）

**Interfaces:**
- Consumes: `factory_core::ids::is_safe_id`（Task 1）。
- Produces: `SpaceStore::create` 拒绝 `..`、`.`、`a/b`、`a..b`、大写、带引号或空格的 ID 与共享资产名。

- [ ] **Step 1: 写失败的测试**

在 `factory/core/src/space.rs` 的 `mod tests` 末尾（`space_store_atomic_roundtrip` 之后）加：

```rust
    #[test]
    fn space_ids_and_shared_asset_names_reject_traversal() {
        let mut store = SpaceStore::default();
        for bad in ["..", ".", "a/b", "a..b", "A", "a b", "a\"b"] {
            assert!(
                store.create(mk_space(bad, None, SpaceKind::Department, 1000)).is_err(),
                "应拒绝空间 ID: {bad:?}"
            );
            let mut sp = mk_space("dept-ok", None, SpaceKind::Department, 1000);
            sp.shared_assets = vec![bad.into()];
            assert!(store.create(sp).is_err(), "应拒绝共享资产名: {bad:?}");
        }
        assert!(store.create(mk_space("dept-ok", None, SpaceKind::Department, 1000)).is_ok());
    }
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `cargo test -p factory-core --offline space::`

Expected: FAIL。`space_ids_and_shared_asset_names_reject_traversal` 在 `应拒绝空间 ID: ".."` 处失败，因为现有 `valid_id` 接受 `..`。

- [ ] **Step 3: 改用 `is_safe_id`**

在 `factory/core/src/space.rs`：

1. 在 `use abi::Quota;` 之后加一行：

```rust
use crate::ids::is_safe_id;
```

2. 删除整个 `valid_id` 函数（第 39–45 行）：

```rust
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
}
```

3. `create` 里的两处调用改为：

```rust
        if !is_safe_id(&space.id, 48) {
            return Err(format!("非法空间 ID: {:?}", space.id));
        }
```

```rust
        for asset in &space.shared_assets {
            if !is_safe_id(asset, 48) {
                return Err(format!("非法共享资产名: {asset:?}"));
            }
        }
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `cargo test -p factory-core --offline`

Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add factory/core/src/space.rs
git commit -m "fix(factory-core): reject traversal and metacharacters in space ids and shared asset names"
```

---

### Task 3: 资产注册校验三项字段、拒绝重复、禁止自封晋升

**Files:**
- Modify: `factory/core/src/assets.rs`（`register` 与测试模块）

**Interfaces:**
- Consumes: `factory_core::ids::{is_safe_id, is_safe_version, is_safe_rel_path}`（Task 1）。
- Produces: `AssetCatalog::register(&mut self, asset: AssetRecord) -> Result<(), String>`，签名不变；行为变为：ID、版本、相对路径都过白名单；ID 已存在返回 `Err`；存入的记录 `shared_verified` 恒为 false。

- [ ] **Step 1: 写失败的测试**

在 `factory/core/src/assets.rs` 的 `mod tests` 末尾加：

```rust
    #[test]
    fn register_rejects_unsafe_fields_duplicates_and_self_verification() {
        let mut cat = AssetCatalog::default();
        let rec = |id: &str, version: &str, rel_path: &str| AssetRecord {
            id: id.into(),
            kind: AssetKind::Component,
            name: "n".into(),
            version: version.into(),
            rel_path: rel_path.into(),
            source_line: "component".into(),
            shared_verified: true,
            tags: vec![],
        };
        for (id, version, rel) in [
            ("a\"b", "1.0.0", "components/a"),
            ("a/b", "1.0.0", "components/a"),
            ("..", "1.0.0", "components/a"),
            ("comp-a", "1..0", "components/a"),
            ("comp-a", "1 0", "components/a"),
            ("comp-a", "1.0.0", "../etc"),
            ("comp-a", "1.0.0", "/abs"),
            ("comp-a", "1.0.0", "components/../a"),
            ("comp-a", "1.0.0", ""),
        ] {
            assert!(
                cat.register(rec(id, version, rel)).is_err(),
                "应拒绝: {id:?} {version:?} {rel:?}"
            );
            assert!(cat.assets.is_empty(), "被拒的记录不得入库: {id:?}");
        }

        cat.register(rec("comp-a", "1.0.0", "components/comp-a")).unwrap();
        assert!(!cat.assets["comp-a"].shared_verified, "注册不得自封已晋升");
        assert!(cat.register(rec("comp-a", "1.0.0", "components/comp-a")).is_err(), "重复 ID 必须被拒");
        assert_eq!(cat.assets.len(), 1);
        assert!(cat.promote("comp-a").unwrap().shared_verified);
    }
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `cargo test -p factory-core --offline assets::`

Expected: FAIL。新测试在第一个 `应拒绝: "a\"b" ...` 处失败，因为现有 `register` 只查 ID 长度与相对路径。

- [ ] **Step 3: 实现**

在 `factory/core/src/assets.rs`：

1. 在 `use serde::{Deserialize, Serialize};` 之后加一行：

```rust
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
```

2. 把 `register` 整个函数替换为：

```rust
    pub fn register(&mut self, mut asset: AssetRecord) -> Result<(), String> {
        if !is_safe_id(&asset.id, 64) {
            return Err(format!("非法资产 ID: {:?}", asset.id));
        }
        if !is_safe_version(&asset.version, 32) {
            return Err(format!("非法资产版本: {:?}", asset.version));
        }
        if !is_safe_rel_path(&asset.rel_path, 8) {
            return Err(format!("非法共享资产相对路径: {:?}", asset.rel_path));
        }
        if self.assets.contains_key(&asset.id) {
            return Err(format!("资产已存在: {}", asset.id));
        }
        // 是否已晋升只能由 `promote` 决定，注册时一律为未晋升
        asset.shared_verified = false;
        self.assets.insert(asset.id.clone(), asset);
        Ok(())
    }
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `cargo test -p factory-core --offline`

Expected: PASS。原有 `register_search_and_promote_branch_asset` 也通过（它注册的第一条记录相对路径是 `../etc`，仍被拒）。

- [ ] **Step 5: 提交**

```bash
git add factory/core/src/assets.rs
git commit -m "fix(factory-core): validate asset fields, reject duplicate ids and self-verification"
```

---

### Task 4: 组装蓝图校验与类型（`AssemblyError`、`ComponentSummary`）

**Files:**
- Modify: `factory/core/src/lines.rs`
- Modify: `factory/core/src/assembler.rs`（一行编译适配）
- Modify: `factory/daemon/src/lib.rs`（草稿预览的错误码映射）

**Interfaces:**
- Consumes: `factory_core::ids::is_safe_id`（Task 1）。
- Produces:
  - `factory_core::lines::AssemblyError { NotFound(String), Invalid(String) }`，实现 `Display` 与 `std::error::Error`。
  - `factory_core::lines::ComponentSummary { id: String, version: String, files: u64, bytes: u64 }`（`Serialize`、`Deserialize`、`Clone`、`Debug`、`PartialEq`、`Eq`）。
  - `DeploymentManifest` 新增 `#[serde(default)] pub components: Vec<ComponentSummary>`。
  - `AssemblyPlan::build_deployment(&self, catalog: &AssetCatalog, require_verified: bool) -> Result<DeploymentManifest, AssemblyError>`。

- [ ] **Step 1: 写失败的测试**

在 `factory/core/src/lines.rs` 的 `mod tests` 末尾加：

```rust
    #[test]
    fn build_deployment_rejects_unsafe_ids_wrong_kind_duplicates_and_reports_not_found() {
        let mut cat = AssetCatalog::default();
        let comp = |id: &str| AssetRecord {
            id: id.into(),
            kind: AssetKind::Component,
            name: id.into(),
            version: "1.0.0".into(),
            rel_path: format!("components/{id}"),
            source_line: "component".into(),
            shared_verified: false,
            tags: vec![],
        };
        cat.register(comp("biz-a")).unwrap();
        cat.register(comp("biz-b")).unwrap();
        let mut doc = comp("doc-1");
        doc.kind = AssetKind::Dataset;
        cat.register(doc).unwrap();

        let plan = |app_id: &str, space_id: &str, ids: &[&str]| AssemblyPlan {
            app_id: app_id.into(),
            space_id: space_id.into(),
            line: LineKind::Component,
            component_asset_ids: ids.iter().map(|s| s.to_string()).collect(),
            target: DeployTarget::EdgeArm64,
        };

        let invalid = |r: Result<DeploymentManifest, AssemblyError>| {
            matches!(r, Err(AssemblyError::Invalid(_)))
        };
        let not_found = |r: Result<DeploymentManifest, AssemblyError>| {
            matches!(r, Err(AssemblyError::NotFound(_)))
        };

        assert!(invalid(plan("../../evil", "rel-v0.4", &["biz-a"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "..", &["biz-a"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &[]).build_deployment(&cat, false)));
        assert!(not_found(plan("app", "rel-v0.4", &["nope"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &["doc-1"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &["biz-a", "biz-a"]).build_deployment(&cat, false)));
        assert!(invalid(plan("app", "rel-v0.4", &["biz-a"]).build_deployment(&cat, true)));

        let m = plan("app", "rel-v0.4", &["biz-a", "biz-b"]).build_deployment(&cat, false).unwrap();
        assert!(m.components.is_empty());
        assert_eq!(m.resolved_assets.len(), 2);
    }
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `cargo test -p factory-core --offline lines::`

Expected: FAIL，编译错误：`cannot find type AssemblyError in this scope`。

- [ ] **Step 3: 实现 `lines.rs`**

把 `factory/core/src/lines.rs` 从 `use crate::assets::AssetCatalog;` 到 `build_deployment` 结束（第 6–103 行）替换为：

```rust
use crate::assets::{AssetCatalog, AssetKind};
use crate::ids::is_safe_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LineKind {
    Main,
    Embedded,
    Component,
}

impl LineKind {
    pub fn as_label(self) -> &'static str {
        match self {
            LineKind::Main => "main",
            LineKind::Embedded => "embedded",
            LineKind::Component => "component",
        }
    }
}

/// 云边端统一部署目标（自然衔接 rongos v0.3.0 的多形态交付能力）
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeployTarget {
    /// 云端标准 Linux 服务器（systemd + cgroup v2）
    CloudLinux,
    /// 边缘 ARM64 板卡（RPi5 / RK3588，RO rootfs + GPT A/B 回滚）
    EdgeArm64,
    /// 终端 x86_64 PC（UEFI 单文件镜像直启）
    TerminalPcUefi,
}

impl DeployTarget {
    pub fn supports_ab_rollback(self) -> bool {
        matches!(self, DeployTarget::EdgeArm64 | DeployTarget::TerminalPcUefi)
    }
}

/// 组装蓝图与组装的错误：构件资产不存在是 NotFound，其余是 Invalid
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssemblyError {
    NotFound(String),
    Invalid(String),
}

impl std::fmt::Display for AssemblyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssemblyError::NotFound(m) | AssemblyError::Invalid(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AssemblyError {}

/// 组装时实际复制进产物的构件摘要
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ComponentSummary {
    pub id: String,
    pub version: String,
    pub files: u64,
    pub bytes: u64,
}

/// 特色分厂 (B) 应用组装蓝图：从构件库选择业务构件/集成构件/数据集拼装目标应用
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssemblyPlan {
    pub app_id: String,
    pub space_id: String,
    pub line: LineKind,
    pub component_asset_ids: Vec<String>,
    pub target: DeployTarget,
}

/// 云边端统一部署描述符
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeploymentManifest {
    pub app_id: String,
    pub space_id: String,
    pub line: LineKind,
    pub target: DeployTarget,
    pub ab_rollback: bool,
    pub resolved_assets: Vec<String>,
    pub metrics_endpoint: String,
    /// 落盘组装时填入每个构件的版本、文件数与字节数；草稿预览为空
    #[serde(default)]
    pub components: Vec<ComponentSummary>,
}

impl AssemblyPlan {
    /// 校验组装蓝图引用的全部构件在共享资源库中存在，且按需检查是否已通过总厂质量验证
    pub fn build_deployment(
        &self,
        catalog: &AssetCatalog,
        require_verified: bool,
    ) -> Result<DeploymentManifest, AssemblyError> {
        if !is_safe_id(&self.app_id, 64) {
            return Err(AssemblyError::Invalid(format!("非法 app_id: {:?}", self.app_id)));
        }
        if !is_safe_id(&self.space_id, 48) {
            return Err(AssemblyError::Invalid(format!("非法 space_id: {:?}", self.space_id)));
        }
        if self.component_asset_ids.is_empty() {
            return Err(AssemblyError::Invalid("组装蓝图至少需要引用一个构件资产".into()));
        }
        let mut resolved = Vec::with_capacity(self.component_asset_ids.len());
        let mut seen = BTreeSet::new();
        for id in &self.component_asset_ids {
            let rec = catalog
                .assets
                .get(id)
                .ok_or_else(|| AssemblyError::NotFound(format!("构件资产不存在: {id}")))?;
            if !seen.insert(id.as_str()) {
                return Err(AssemblyError::Invalid(format!("构件资产重复引用: {id}")));
            }
            if rec.kind != AssetKind::Component {
                return Err(AssemblyError::Invalid(format!("资产 {id} 不是构件，不能用于组装")));
            }
            if require_verified && !rec.shared_verified {
                return Err(AssemblyError::Invalid(format!(
                    "构件资产 {id} 尚未通过总厂「组件集成及共享」验证，禁止用于正式组装发布"
                )));
            }
            resolved.push(format!("{}@{} ({})", rec.id, rec.version, rec.rel_path));
        }
        Ok(DeploymentManifest {
            app_id: self.app_id.clone(),
            space_id: self.space_id.clone(),
            line: self.line,
            target: self.target,
            ab_rollback: self.target.supports_ab_rollback(),
            resolved_assets: resolved,
            metrics_endpoint: "/metrics".into(),
            components: Vec::new(),
        })
    }
}
```

- [ ] **Step 4: 适配 `assembler.rs` 与 `factoryd`，让工作区能编译**

1. `factory/core/src/assembler.rs` 里 `assemble_and_verify` 的第一行改为：

```rust
    let manifest = plan.build_deployment(catalog, require_verified).map_err(|e| e.to_string())?;
```

2. `factory/daemon/src/lib.rs` 第 14 行的导入改为：

```rust
use factory_core::lines::{AssemblyError, AssemblyPlan, DeploymentManifest, LineKind};
```

3. `factory/daemon/src/lib.rs` 的 `AssemblyBuildDeployment` 分支改为：

```rust
            FactoryRequest::AssemblyBuildDeployment { plan, require_verified } => {
                match plan.build_deployment(&self.assets, require_verified) {
                    Ok(manifest) => FactoryResponse::Deployment(manifest),
                    Err(AssemblyError::NotFound(msg)) => {
                        FactoryResponse::Err { code: abi::ESRCH, message: msg }
                    }
                    Err(AssemblyError::Invalid(msg)) => {
                        FactoryResponse::Err { code: abi::EINVAL, message: msg }
                    }
                }
            }
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `cargo test -p factory-core -p factoryd --offline`

Expected: PASS。`factory-core` 与 `factoryd`（单元测试与 C1、C2、C3 回归）全部通过。

- [ ] **Step 6: 提交**

```bash
git add factory/core/src/lines.rs factory/core/src/assembler.rs factory/daemon/src/lib.rs
git commit -m "feat(factory-core): validate assembly plans and report not-found assets as a distinct error"
```

---

### Task 5: 组装重写为静态产出与原子替换

**Files:**
- Create: `factory/core/tests/assembler_hardening.rs`
- Modify: `factory/core/src/assembler.rs`（整文件替换）
- Modify: `factory/daemon/src/lib.rs`（请求改名、调用新函数、错误码映射、注册响应返回入库记录）
- Modify: `agentd/tests/p5_branch_factories_real.rs`（适配新请求，能编译）

**Interfaces:**
- Consumes: `AssemblyError`、`ComponentSummary`、`DeploymentManifest`（Task 4）；`is_safe_id`、`is_safe_version`、`is_safe_rel_path`（Task 1）。
- Produces:
  - `factory_core::assembler::assemble(plan: &AssemblyPlan, catalog: &AssetCatalog, shared_root: &Path, dist_root: &Path) -> Result<AssemblyResult, AssemblyError>`。
  - `factory_core::assembler::AssemblyResult { output_dir: String, manifest: DeploymentManifest }`。
  - `factoryd::FactoryRequest::AssemblyExecute { plan: AssemblyPlan }`（取代 `AssemblyExecuteAndVerify`）。
  - `factoryd` 内部自由函数 `assembly_err(err: AssemblyError) -> FactoryResponse`。

- [ ] **Step 1: 写失败的集成测试**

新建 `factory/core/tests/assembler_hardening.rs`：

```rust
//! C4 回归：组装只产出文件，不在宿主执行任何命令；标识符过白名单；
//! 旧产物在失败时保留、成功时原子替换；符号链接与未晋升构件被拒。

use factory_core::assembler::assemble;
use factory_core::assets::{AssetCatalog, AssetKind, AssetRecord};
use factory_core::lines::{
    AssemblyError, AssemblyPlan, ComponentSummary, DeployTarget, DeploymentManifest, LineKind,
};
use std::path::PathBuf;

struct Env {
    dir: PathBuf,
    shared: PathBuf,
    dist: PathBuf,
    catalog: AssetCatalog,
}

fn new_env(name: &str) -> Env {
    let dir = std::env::temp_dir().join(format!("rongos-assembler-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let shared = dir.join("shared");
    let dist = dir.join("dist");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::create_dir_all(&dist).unwrap();
    Env { dir, shared, dist, catalog: AssetCatalog::default() }
}

fn record(id: &str, rel_path: &str) -> AssetRecord {
    AssetRecord {
        id: id.into(),
        kind: AssetKind::Component,
        name: id.into(),
        version: "1.0.0".into(),
        rel_path: rel_path.into(),
        source_line: "component".into(),
        shared_verified: false,
        tags: vec![],
    }
}

fn plan(ids: &[&str]) -> AssemblyPlan {
    AssemblyPlan {
        app_id: "edge-iot-hub".into(),
        space_id: "proj-a".into(),
        line: LineKind::Component,
        component_asset_ids: ids.iter().map(|s| s.to_string()).collect(),
        target: DeployTarget::EdgeArm64,
    }
}

/// 建一个只有 hook.sh 的构件目录
fn component_dir(env: &Env, id: &str, hook: &str) {
    let dir = env.shared.join("components").join(id);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hook.sh"), hook).unwrap();
}

/// 注册构件并晋升
fn promote(env: &mut Env, id: &str) {
    env.catalog.register(record(id, &format!("components/{id}"))).unwrap();
    env.catalog.promote(id).unwrap();
}

fn is_invalid(err: AssemblyError) -> bool {
    matches!(err, AssemblyError::Invalid(_))
}

#[test]
fn assembles_a_static_package_and_never_runs_it() {
    let mut e = new_env("static");
    let marker = e.dir.join("marker");
    let hook = format!("#!/bin/sh\ntouch {}\n", marker.display());
    let hook_len = hook.len() as u64;
    component_dir(&e, "biz-sensor", &hook);
    std::fs::write(e.shared.join("components/biz-sensor/data.bin"), vec![7u8; 100]).unwrap();
    promote(&mut e, "biz-sensor");

    let res = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    let out = PathBuf::from(&res.output_dir);
    assert!(out.join("run.sh").is_file());
    assert!(out.join("deployment.manifest.json").is_file());
    assert!(out.join("components/biz-sensor/hook.sh").is_file());
    assert!(out.join("components/biz-sensor/data.bin").is_file());
    assert_eq!(
        res.manifest.components,
        vec![ComponentSummary {
            id: "biz-sensor".into(),
            version: "1.0.0".into(),
            files: 2,
            bytes: hook_len + 100,
        }]
    );
    assert!(!marker.exists(), "宿主不得执行构件脚本");

    let run = std::fs::read_to_string(out.join("run.sh")).unwrap();
    assert!(run.contains("sh \"$DIR/components/biz-sensor/hook.sh\" \"$MODE\""), "{run}");
    assert!(run.contains("app_healthy=edge-iot-hub target=EdgeArm64 ab_rollback=true"), "{run}");

    let on_disk: DeploymentManifest =
        serde_json::from_str(&std::fs::read_to_string(out.join("deployment.manifest.json")).unwrap()).unwrap();
    assert_eq!(on_disk, res.manifest);
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn injected_asset_id_is_rejected_even_when_it_bypassed_register() {
    let mut e = new_env("inject");
    let evil_id = "x\"; touch pwned; echo \"";
    component_dir(&e, "evil", "#!/bin/sh\n");
    // 绕过 register 直接写目录，模拟被篡改的状态快照
    let mut rec = record(evil_id, "components/evil");
    rec.shared_verified = true;
    e.catalog.assets.insert(evil_id.into(), rec);

    let err = assemble(&plan(&[evil_id]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "带引号的资产 ID 必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    assert!(!e.dir.join("pwned").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn app_id_traversal_creates_nothing_outside_the_dist_root() {
    let mut e = new_env("traversal");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    let mut p = plan(&["biz-sensor"]);
    p.app_id = "../../evil".into();

    let err = assemble(&p, &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "穿越的 app_id 必须被拒");
    assert!(!e.dir.parent().unwrap().join("evil").exists());
    assert!(!e.dist.join("evil").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn failed_reassembly_keeps_the_old_package_and_success_replaces_it() {
    let mut e = new_env("atomic");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    let res = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    let out = PathBuf::from(&res.output_dir);
    std::fs::write(out.join("old.txt"), "old").unwrap();

    // 第二个构件已晋升但物理目录缺失：失败时旧产物原样保留
    promote(&mut e, "integ-mqtt");
    let err = assemble(&plan(&["biz-sensor", "integ-mqtt"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "构件目录缺失必须报错");
    assert_eq!(std::fs::read_to_string(out.join("old.txt")).unwrap(), "old");
    assert!(out.join("run.sh").is_file());
    assert!(!e.dist.join(".edge-iot-hub.tmp").exists(), "临时目录必须清理");

    // 补上目录后成功：旧产物被整体替换
    component_dir(&e, "integ-mqtt", "#!/bin/sh\n");
    let res = assemble(&plan(&["biz-sensor", "integ-mqtt"]), &e.catalog, &e.shared, &e.dist).unwrap();
    assert!(!out.join("old.txt").exists());
    assert_eq!(res.manifest.components.len(), 2);
    assert!(out.join("components/integ-mqtt/hook.sh").is_file());
    assert!(!e.dist.join(".edge-iot-hub.old").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn symlinks_and_unverified_components_are_rejected() {
    // 构件内含符号链接
    let mut e = new_env("symlink");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    std::os::unix::fs::symlink("/etc/passwd", e.shared.join("components/biz-sensor/leak")).unwrap();
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "构件内的符号链接必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);

    // 构件根是符号链接
    let mut e = new_env("symlink-root");
    let real = e.dir.join("elsewhere");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("hook.sh"), "#!/bin/sh\n").unwrap();
    std::fs::create_dir_all(e.shared.join("components")).unwrap();
    std::os::unix::fs::symlink(&real, e.shared.join("components/biz-sensor")).unwrap();
    promote(&mut e, "biz-sensor");
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "构件根是符号链接必须被拒");
    let _ = std::fs::remove_dir_all(&e.dir);

    // 未晋升
    let mut e = new_env("unverified");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    e.catalog.register(record("biz-sensor", "components/biz-sensor")).unwrap();
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "未晋升构件必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `cargo test -p factory-core --offline --test assembler_hardening`

Expected: FAIL，编译错误：`cannot find function assemble in module factory_core::assembler`。

- [ ] **Step 3: 重写 `assembler.rs`**

把 `factory/core/src/assembler.rs` 整个文件替换为：

```rust
//! 特色分厂 (B) 构件组装与云边端部署打包（C4）：
//! - 只产出文件，不执行任何命令（健康检查由受管 Agent 在沙箱内完成）
//! - 复制构件不跟随符号链接，复制前后文件数与字节数一致
//! - 先在临时目录组装，全部成功后原子替换旧产物

use crate::assets::AssetCatalog;
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use crate::lines::{AssemblyError, AssemblyPlan, ComponentSummary, DeploymentManifest};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssemblyResult {
    pub output_dir: String,
    pub manifest: DeploymentManifest,
}

/// 已通过校验的构件源目录
struct Source {
    id: String,
    version: String,
    dir: PathBuf,
}

/// 统计目录里的常规文件数与总字节数；遇到符号链接或特殊文件即报错
fn scan_dir(root: &Path) -> Result<(u64, u64), String> {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let rd = std::fs::read_dir(root)
        .map_err(|e| format!("读取目录失败 ({}): {e}", root.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("读取目录项失败 ({}): {e}", root.display()))?;
        let p = entry.path();
        let ft = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("读取文件属性失败 ({}): {e}", p.display()))?
            .file_type();
        if ft.is_dir() {
            let (f, b) = scan_dir(&p)?;
            files += f;
            bytes += b;
        } else if ft.is_file() {
            files += 1;
            bytes += entry
                .metadata()
                .map_err(|e| format!("读取文件属性失败 ({}): {e}", p.display()))?
                .len();
        } else {
            return Err(format!("构件含符号链接或特殊文件，拒绝组装: {}", p.display()));
        }
    }
    Ok((files, bytes))
}

/// 递归复制目录；只复制目录与常规文件，符号链接与特殊文件一律报错
fn copy_dir_strict(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("创建目标目录失败 ({}): {e}", dst.display()))?;
    let rd = std::fs::read_dir(src)
        .map_err(|e| format!("读取构件源目录失败 ({}): {e}", src.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("读取目录项失败 ({}): {e}", src.display()))?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        let ft = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("读取文件属性失败 ({}): {e}", p.display()))?
            .file_type();
        if ft.is_dir() {
            copy_dir_strict(&p, &target)?;
        } else if ft.is_file() {
            std::fs::copy(&p, &target)
                .map_err(|e| format!("拷贝构件文件失败 ({}): {e}", p.display()))?;
        } else {
            return Err(format!("构件含符号链接或特殊文件，拒绝组装: {}", p.display()));
        }
    }
    Ok(())
}

/// 物理组装构件、生成入口脚本与云边端部署描述符。只产出文件，不执行任何命令。
pub fn assemble(
    plan: &AssemblyPlan,
    catalog: &AssetCatalog,
    shared_root: &Path,
    dist_root: &Path,
) -> Result<AssemblyResult, AssemblyError> {
    let mut manifest = plan.build_deployment(catalog, true)?;
    let shared_canon = shared_root.canonicalize().map_err(|e| {
        AssemblyError::Invalid(format!("共享资源库不可访问 ({}): {e}", shared_root.display()))
    })?;
    let dist_canon = dist_root.canonicalize().map_err(|e| {
        AssemblyError::Invalid(format!("组装输出目录不可访问 ({}): {e}", dist_root.display()))
    })?;
    if !dist_canon.is_dir() {
        return Err(AssemblyError::Invalid(format!(
            "组装输出目录不是目录: {}",
            dist_canon.display()
        )));
    }

    // 构件源目录：记录字段过白名单，物理目录是真实目录且仍在共享根内
    let mut sources = Vec::with_capacity(plan.component_asset_ids.len());
    for id in &plan.component_asset_ids {
        let rec = catalog
            .assets
            .get(id)
            .ok_or_else(|| AssemblyError::NotFound(format!("构件资产不存在: {id}")))?;
        if rec.id != *id
            || !is_safe_id(&rec.id, 64)
            || !is_safe_version(&rec.version, 32)
            || !is_safe_rel_path(&rec.rel_path, 8)
        {
            return Err(AssemblyError::Invalid(format!("资产记录含非法字段，拒绝组装: {id}")));
        }
        let src = shared_canon.join(&rec.rel_path);
        let ft = std::fs::symlink_metadata(&src)
            .map_err(|e| {
                AssemblyError::Invalid(format!("构件物理目录不存在 ({}): {e}", src.display()))
            })?
            .file_type();
        if !ft.is_dir() {
            return Err(AssemblyError::Invalid(format!(
                "构件物理目录不存在或是符号链接: {}",
                src.display()
            )));
        }
        let canon = src.canonicalize().map_err(|e| {
            AssemblyError::Invalid(format!("构件物理目录不可访问 ({}): {e}", src.display()))
        })?;
        if canon == shared_canon || !canon.starts_with(&shared_canon) {
            return Err(AssemblyError::Invalid(format!(
                "构件目录越出共享资源库: {}",
                src.display()
            )));
        }
        sources.push(Source { id: rec.id.clone(), version: rec.version.clone(), dir: canon });
    }

    let app_dir = dist_canon.join(&plan.app_id);
    let tmp = dist_canon.join(format!(".{}.tmp", plan.app_id));
    let old = dist_canon.join(format!(".{}.old", plan.app_id));

    // 上次运行在两次 rename 之间崩溃：把旧产物放回去
    if std::fs::symlink_metadata(&old).is_ok() {
        if std::fs::symlink_metadata(&app_dir).is_err() {
            std::fs::rename(&old, &app_dir).map_err(|e| {
                AssemblyError::Invalid(format!("恢复旧产物失败 ({}): {e}", old.display()))
            })?;
        } else {
            std::fs::remove_dir_all(&old).map_err(|e| {
                AssemblyError::Invalid(format!("清理残留旧产物失败 ({}): {e}", old.display()))
            })?;
        }
    }
    if std::fs::symlink_metadata(&tmp).is_ok() {
        std::fs::remove_dir_all(&tmp).map_err(|e| {
            AssemblyError::Invalid(format!("清理残留临时目录失败 ({}): {e}", tmp.display()))
        })?;
    }

    // 在临时目录里组装
    let built = (|| -> Result<Vec<ComponentSummary>, AssemblyError> {
        let comp_root = tmp.join("components");
        std::fs::create_dir_all(&comp_root).map_err(|e| {
            AssemblyError::Invalid(format!("创建组装目录失败 ({}): {e}", comp_root.display()))
        })?;
        let mut summaries = Vec::with_capacity(sources.len());
        let mut run_script = String::from(
            "#!/bin/sh\nset -e\nMODE=\"${1:-run}\"\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n",
        );
        for src in &sources {
            let (files, bytes) = scan_dir(&src.dir).map_err(AssemblyError::Invalid)?;
            if files == 0 {
                return Err(AssemblyError::Invalid(format!(
                    "构件目录为空，禁止组装空构件: {}",
                    src.id
                )));
            }
            let dst = comp_root.join(&src.id);
            copy_dir_strict(&src.dir, &dst).map_err(AssemblyError::Invalid)?;
            let (copied_files, copied_bytes) = scan_dir(&dst).map_err(AssemblyError::Invalid)?;
            if (copied_files, copied_bytes) != (files, bytes) {
                return Err(AssemblyError::Invalid(format!(
                    "构件复制前后不一致 ({}): 源 {files} 个文件 {bytes} 字节，目标 {copied_files} 个文件 {copied_bytes} 字节",
                    src.id
                )));
            }
            let hook = dst.join("hook.sh");
            if hook.is_file() {
                std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).map_err(
                    |e| {
                        AssemblyError::Invalid(format!(
                            "设置 hook.sh 可执行权限失败 ({}): {e}",
                            hook.display()
                        ))
                    },
                )?;
                run_script.push_str(&format!(
                    "sh \"$DIR/components/{}/hook.sh\" \"$MODE\"\n",
                    src.id
                ));
            } else {
                run_script.push_str(&format!(
                    "echo \"component_loaded={} version={}\"\n",
                    src.id, src.version
                ));
            }
            summaries.push(ComponentSummary {
                id: src.id.clone(),
                version: src.version.clone(),
                files,
                bytes,
            });
        }
        run_script.push_str(&format!(
            "echo \"app_healthy={} target={:?} ab_rollback={}\"\n",
            plan.app_id, plan.target, manifest.ab_rollback
        ));
        let entry = tmp.join("run.sh");
        std::fs::write(&entry, &run_script).map_err(|e| {
            AssemblyError::Invalid(format!("写入 run.sh 失败 ({}): {e}", entry.display()))
        })?;
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).map_err(|e| {
            AssemblyError::Invalid(format!("设置 run.sh 可执行权限失败 ({}): {e}", entry.display()))
        })?;
        Ok(summaries)
    })();
    let summaries = match built {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    manifest.components = summaries;

    let wrote = (|| -> Result<(), AssemblyError> {
        let json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| AssemblyError::Invalid(format!("序列化部署描述符失败: {e}")))?;
        std::fs::write(tmp.join("deployment.manifest.json"), json)
            .map_err(|e| AssemblyError::Invalid(format!("写入 deployment.manifest.json 失败: {e}")))
    })();
    if let Err(e) = wrote {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }

    // 原子替换：旧产物先挪开，新产物就位后再删旧产物
    let swapped = (|| -> Result<(), AssemblyError> {
        match std::fs::symlink_metadata(&app_dir) {
            Ok(md) => {
                if !md.file_type().is_dir() {
                    return Err(AssemblyError::Invalid(format!(
                        "旧产物不是目录，拒绝替换: {}",
                        app_dir.display()
                    )));
                }
                std::fs::rename(&app_dir, &old).map_err(|e| {
                    AssemblyError::Invalid(format!("移开旧产物失败 ({}): {e}", app_dir.display()))
                })?;
                if let Err(e) = std::fs::rename(&tmp, &app_dir) {
                    let _ = std::fs::rename(&old, &app_dir);
                    return Err(AssemblyError::Invalid(format!(
                        "替换旧产物失败，已恢复 ({}): {e}",
                        app_dir.display()
                    )));
                }
                let _ = std::fs::remove_dir_all(&old);
            }
            Err(_) => {
                std::fs::rename(&tmp, &app_dir).map_err(|e| {
                    AssemblyError::Invalid(format!("就位组装产物失败 ({}): {e}", app_dir.display()))
                })?;
            }
        }
        Ok(())
    })();
    if let Err(e) = swapped {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }

    Ok(AssemblyResult {
        output_dir: app_dir.to_string_lossy().into_owned(),
        manifest,
    })
}
```

- [ ] **Step 4: 运行组装回归，确认通过**

Run: `cargo test -p factory-core --offline`

Expected: PASS。`factory-core` 单元测试与 `assembler_hardening` 的 5 个测试全部通过。

Run: `grep -rn "process::Command" factory/core/src`

Expected: 无输出。

- [ ] **Step 5: 适配 `factoryd`**

在 `factory/daemon/src/lib.rs`：

1. 第 10 行导入改为：

```rust
use factory_core::assembler::{assemble, AssemblyResult};
```

2. 请求枚举里 `AssemblyExecuteAndVerify` 的定义（第 175–180 行）替换为：

```rust
    /// P5: 物理组装构件、生成入口脚本与部署描述符（只产出文件，不在宿主执行）
    AssemblyExecute {
        plan: AssemblyPlan,
    },
```

3. `required_action` 里对应的两行改为：

```rust
        FactoryRequest::AssemblyBuildDeployment { plan, .. }
        | FactoryRequest::AssemblyExecute { plan } => {
            Some((Action::ApproveOpsGate, format!("deploy:{}", plan.app_id)))
        }
```

4. 在 `fn default_true()` 之后加自由函数：

```rust
/// 组装错误到控制面错误码的映射：构件资产不存在是 ESRCH，其余是 EINVAL
fn assembly_err(err: AssemblyError) -> FactoryResponse {
    match err {
        AssemblyError::NotFound(msg) => FactoryResponse::Err { code: abi::ESRCH, message: msg },
        AssemblyError::Invalid(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
    }
}
```

5. `dispatch_inner` 的 `AssemblyBuildDeployment` 分支改为：

```rust
            FactoryRequest::AssemblyBuildDeployment { plan, require_verified } => {
                match plan.build_deployment(&self.assets, require_verified) {
                    Ok(manifest) => FactoryResponse::Deployment(manifest),
                    Err(err) => assembly_err(err),
                }
            }
```

6. `dispatch_inner` 的 `AssemblyExecuteAndVerify` 分支替换为：

```rust
            FactoryRequest::AssemblyExecute { plan } => {
                let dist_root = self.spaces_root.join(&plan.space_id).join("dist");
                if !dist_root.exists() {
                    if let Err(e) = std::fs::DirBuilder::new().mode(0o750).create(&dist_root) {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("创建组装输出目录失败 ({}): {e}", dist_root.display()),
                        };
                    }
                }
                match assemble(&plan, &self.assets, &self.shared_root, &dist_root) {
                    Ok(res) => FactoryResponse::Assembled(res),
                    Err(err) => assembly_err(err),
                }
            }
```

7. `AssetRegister` 分支的最后一行改为返回入库后的记录（注册时自封的 `shared_verified` 已被置为 false，响应不能回显调用方传的值）：

```rust
                let stored = self.assets.assets.get(&asset.id).cloned();
                FactoryResponse::Asset(stored.unwrap_or(asset))
```

- [ ] **Step 6: 适配 `p5`，让它能编译**

在 `agentd/tests/p5_branch_factories_real.rs`：

1. 文件头里描述组装的那两行（第 8–9 行，`AssemblyExecuteAndVerify` 与 `并真实执行 run.sh --healthcheck ...`）改为：

```rust
//!    - 在另一项目空间下执行 AssemblyExecute -> 产出真实 run.sh + deployment.manifest.json
//!      （宿主不执行产物；健康检查由受管 Agent 在沙箱内完成）
```

2. "未晋升前禁止正式组装"那段的整个 `assert!` 改为：

```rust
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssemblyExecute { plan: plan.clone() }),
        FactoryResponse::Err { code, .. } if code == abi::EINVAL
    ));
```

3. 晋升后的请求与断言改为：

```rust
    match svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssemblyExecute { plan }) {
        FactoryResponse::Assembled(res) => {
            assert!(res.manifest.ab_rollback);
            assert!(PathBuf::from(&res.output_dir).join("deployment.manifest.json").is_file());
        }
        other => panic!("真实构件组装失败: {other:?}"),
    }
```

- [ ] **Step 7: 运行本机测试，确认通过**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: PASS。`p5` 不在本机编译范围内，由 Task 8 的容器门禁覆盖。

- [ ] **Step 8: 提交**

```bash
git add factory/core/src/assembler.rs factory/core/tests/assembler_hardening.rs factory/daemon/src/lib.rs agentd/tests/p5_branch_factories_real.rs
git commit -m "fix(factory-core): assemble statically with atomic replace and never execute on the host"
```

---

### Task 6: factoryd 落盘组装与只读挂载的边界检查

**Files:**
- Modify: `factory/daemon/src/lib.rs`（`ensure_space_dir`、`AssemblyExecute` 分支、`dispatch_task` 的 `ro_mounts`、测试辅助 `mk_svc` 与一个单元测试）
- Modify: `agentd/tests/p5_branch_factories_real.rs`（建空间、新断言）

**Interfaces:**
- Consumes: `assemble`、`assembly_err`（Task 5）；`factory_core::ids::is_safe_id`（Task 1）。
- Produces:
  - `FactoryService::ensure_space_dir(&self, space_id: &str) -> Result<PathBuf, String>`，返回空间目录的规范路径。
  - `AssemblyExecute` 的行为：蓝图非法或未晋升 → EINVAL；空间不存在 → ESRCH；构件资产不存在 → ESRCH。
  - `dispatch_task` 的行为：声明的共享资产目录不存在或越界 → EINVAL。

- [ ] **Step 1: 写失败的单元测试**

在 `factory/daemon/src/lib.rs` 的 `mod tests` 里，`end_to_end_dispatch_applies_three_tier_quota_labels_mounts_and_tool_pruning` 之后加：

```rust
    #[test]
    fn dispatch_is_refused_while_a_declared_shared_asset_is_missing() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-c4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        let ws = dir.join("workspaces").join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "dept-m".into(),
                name: "挂载部门".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota { tokens: 100_000, ..Quota::unspecified() },
                shared_assets: vec!["standards".into()],
                allowed_slots: vec![],
            })),
            FactoryResponse::Ok
        ));

        let dispatch = || FactoryRequest::DispatchTask {
            space_id: "dept-m".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "hi".into(),
            extra_quota: None,
            line: None,
        };
        assert!(
            matches!(svc.handle_uds(UdsCaller::root(None), dispatch()), FactoryResponse::Err { code, .. } if code == abi::EINVAL),
            "共享资产目录不存在时必须拒绝派发"
        );
        std::fs::create_dir_all(dir.join("shared").join("standards")).unwrap();
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), dispatch()),
            FactoryResponse::Dispatched { aid: 1, .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `cargo test -p factoryd --offline dispatch_is_refused`

Expected: FAIL。当前 `dispatch_task` 不检查挂载源，共享资产目录不存在也照样派发，测试在第一个 `assert!` 处失败。

- [ ] **Step 3: 实现只读挂载检查**

在 `factory/daemon/src/lib.rs`：

1. 在 `use factory_core::governance::{authorize, Action, ActorRole, GovernanceAudit};` 之后加一行：

```rust
use factory_core::ids::is_safe_id;
```

2. `dispatch_task` 里构造 `ro_mounts` 的那段（`let ro_mounts: Vec<MountSpec> = assets.into_iter()...collect();`）替换为：

```rust
        let mut ro_mounts: Vec<MountSpec> = Vec::with_capacity(assets.len());
        if !assets.is_empty() {
            let shared_canon = match self.shared_root.canonicalize() {
                Ok(p) => p,
                Err(e) => {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("共享资源库不可访问 ({}): {e}", self.shared_root.display()),
                    }
                }
            };
            for asset in assets {
                if !is_safe_id(&asset, 48) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("非法共享资产名: {asset:?}"),
                    };
                }
                let src = self.shared_root.join(&asset);
                let src_canon = match src.canonicalize() {
                    Ok(p) => p,
                    Err(e) => {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("共享资产目录不存在或不可访问 ({}): {e}", src.display()),
                        }
                    }
                };
                if src_canon == shared_canon || !src_canon.starts_with(&shared_canon) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("共享资产目录越界: {}", src.display()),
                    };
                }
                ro_mounts.push(MountSpec {
                    source: src_canon.to_string_lossy().into_owned(),
                    target: format!("/mnt/rongos/{asset}"),
                });
            }
        }
```

- [ ] **Step 4: 调整测试辅助与既有单元测试**

1. `mod tests` 的 `mk_svc` 里 `PathBuf::from("/var/lib/rongos/shared")` 改为 `dir.join("shared")`。

2. `end_to_end_dispatch_applies_three_tier_quota_labels_mounts_and_tool_pruning` 在 `std::fs::create_dir_all(&ws).unwrap();` 之后加两行：

```rust
        std::fs::create_dir_all(dir.join("shared").join("standards")).unwrap();
        std::fs::create_dir_all(dir.join("shared").join("components")).unwrap();
```

- [ ] **Step 5: 实现空间目录检查与落盘组装检查**

1. `ensure_space_dir` 整个函数替换为：

```rust
    fn ensure_space_dir(&self, space_id: &str) -> Result<PathBuf, String> {
        if !is_safe_id(space_id, 48) {
            return Err(format!("非法空间 ID: {space_id:?}"));
        }
        let dir = self.space_physical_dir(space_id);
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(&dir)
                .map_err(|e| format!("创建空间物理目录失败 ({}): {e}", dir.display()))?;
        }
        let root = self
            .spaces_root
            .canonicalize()
            .map_err(|e| format!("空间根目录不可访问 ({}): {e}", self.spaces_root.display()))?;
        let canon = dir
            .canonicalize()
            .map_err(|e| format!("空间物理目录不可访问 ({}): {e}", dir.display()))?;
        if canon == root || !canon.starts_with(&root) {
            return Err(format!(
                "空间物理目录越界: {} 不在 {} 之内",
                canon.display(),
                root.display()
            ));
        }
        Ok(canon)
    }
```

2. `dispatch_inner` 的 `AssemblyExecute` 分支替换为：

```rust
            FactoryRequest::AssemblyExecute { plan } => {
                // 先校验蓝图（不碰磁盘）：非法或未晋升是 EINVAL，构件资产不存在是 ESRCH
                if let Err(err) = plan.build_deployment(&self.assets, true) {
                    return assembly_err(err);
                }
                if self.spaces.get(&plan.space_id).is_none() {
                    return FactoryResponse::Err {
                        code: abi::ESRCH,
                        message: format!("空间不存在: {}", plan.space_id),
                    };
                }
                let dist_root = match self.ensure_space_dir(&plan.space_id) {
                    Ok(dir) => dir.join("dist"),
                    Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
                if !dist_root.exists() {
                    if let Err(e) = std::fs::DirBuilder::new().mode(0o750).create(&dist_root) {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("创建组装输出目录失败 ({}): {e}", dist_root.display()),
                        };
                    }
                }
                match assemble(&plan, &self.assets, &self.shared_root, &dist_root) {
                    Ok(res) => FactoryResponse::Assembled(res),
                    Err(err) => assembly_err(err),
                }
            }
```

- [ ] **Step 6: 运行本机测试，确认通过**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: PASS。`factoryd` 单元测试（含两个挂载相关测试）与 C1、C2、C3 回归全部通过。

- [ ] **Step 7: 更新 `p5` 的语义**

在 `agentd/tests/p5_branch_factories_real.rs`：

1. 导入行 `use factory_core::lines::{AssemblyPlan, DeployTarget, LineKind};` 之后加一行：

```rust
use factory_core::space::{Space, SpaceKind};
```

2. 在 `let plan = AssemblyPlan {` 之前加建空间的两段：

```rust
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
            id: "dept-reuse".into(),
            name: "复用部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: abi::Quota { tokens: 100_000, ..abi::Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        })),
        FactoryResponse::Ok
    ));
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
            id: "proj-reuse-b".into(),
            name: "复用项目 B".into(),
            parent_id: Some("dept-reuse".into()),
            kind: SpaceKind::Project,
            quota: abi::Quota { tokens: 50_000, ..abi::Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        })),
        FactoryResponse::Ok
    ));
```

3. 两个构件的 `hook.sh` 改为各带一行写标记文件（证明宿主没有执行）：

```rust
    let marker = dir.join("host-executed.marker");
    std::fs::write(
        c1_dir.join("hook.sh"),
        format!("#!/bin/sh\necho \"BIZ_SENSOR_OK:$1\"\ntouch {}\n", marker.display()),
    )
    .unwrap();
    std::fs::write(
        c2_dir.join("hook.sh"),
        format!("#!/bin/sh\necho \"INTEG_MQTT_OK:$1\"\ntouch {}\n", marker.display()),
    )
    .unwrap();
```

4. 晋升后组装的断言改为：

```rust
        FactoryResponse::Assembled(res) => {
            assert!(res.manifest.ab_rollback);
            assert_eq!(res.manifest.components.len(), 2);
            assert_eq!(res.manifest.components[0].id, "biz-sensor");
            assert_eq!(res.manifest.components[0].files, 1);
            assert_eq!(res.manifest.components[1].id, "integ-mqtt");
            let out = PathBuf::from(&res.output_dir);
            let run = std::fs::read_to_string(out.join("run.sh")).unwrap();
            assert!(run.contains("sh \"$DIR/components/biz-sensor/hook.sh\" \"$MODE\""), "{run}");
            assert!(run.contains("sh \"$DIR/components/integ-mqtt/hook.sh\" \"$MODE\""), "{run}");
            assert!(run.contains("app_healthy=edge-iot-hub target=EdgeArm64 ab_rollback=true"), "{run}");
            assert!(out.join("deployment.manifest.json").is_file());
            assert!(!marker.exists(), "宿主不得执行构件脚本");
        }
```

- [ ] **Step 8: 提交**

```bash
git add factory/daemon/src/lib.rs agentd/tests/p5_branch_factories_real.rs
git commit -m "fix(factoryd): require a known space for assembly and confine shared asset mounts"
```

---

### Task 7: 控制面 C4 回归测试

**Files:**
- Create: `factory/daemon/tests/c4_assembly_hardening.rs`

**Interfaces:**
- Consumes: `FactoryRequest::AssemblyExecute`、`AssemblyRegister` 响应返回入库记录、`assembly_err` 的错误码映射（Task 5、Task 6）。
- Produces: 无（测试）。

- [ ] **Step 1: 写测试文件**

新建 `factory/daemon/tests/c4_assembly_hardening.rs`：

```rust
//! C4 回归：组装路径不在宿主执行命令；标识符过白名单；晋升门禁不可自封。

use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::governance::ActorRole;
use factory_core::lines::{AssemblyPlan, DeployTarget, LineKind};
use factory_core::roles::RoleKind;
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factoryd::auth::ActorDirectory;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::path::{Path, PathBuf};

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
    fn wait(&self, _aid: abi::Aid) -> Result<abi::ExitStatus, String> {
        Err("n/a".into())
    }
}

const DEV: u32 = 1001;
const ARCH: u32 = 1002;
const OPS: u32 = 1003;

fn new_service(dir: &Path) -> FactoryService<FakeRuntime> {
    let mut svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    );
    svc.actors = ActorDirectory::from_entries(vec![
        (DEV, "dev-bob".into(), ActorRole::Developer),
        (ARCH, "arch-alice".into(), ActorRole::Architect),
        (OPS, "ops-olive".into(), ActorRole::OpsEngineer),
    ])
    .unwrap();
    svc
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-c4-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    std::fs::create_dir_all(dir.join("workspaces").join("ws")).unwrap();
    dir
}

fn call(svc: &mut FactoryService<FakeRuntime>, uid: u32, req: FactoryRequest) -> FactoryResponse {
    svc.handle_uds(UdsCaller { uid, gid: uid, pid: None }, req)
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

fn asset(id: &str, version: &str, rel_path: &str, shared_verified: bool) -> AssetRecord {
    AssetRecord {
        id: id.into(),
        kind: AssetKind::Component,
        name: id.into(),
        version: version.into(),
        rel_path: rel_path.into(),
        source_line: "component".into(),
        shared_verified,
        tags: vec![],
    }
}

fn plan(space_id: &str) -> AssemblyPlan {
    AssemblyPlan {
        app_id: "edge-iot-hub".into(),
        space_id: space_id.into(),
        line: LineKind::Component,
        component_asset_ids: vec!["biz-sensor".into()],
        target: DeployTarget::EdgeArm64,
    }
}

fn err_code(resp: &FactoryResponse) -> Option<u16> {
    match resp {
        FactoryResponse::Err { code, .. } => Some(*code),
        _ => None,
    }
}

#[test]
fn self_verified_registration_cannot_assemble_until_promoted_and_host_runs_nothing() {
    let dir = tmp("gate");
    let marker = dir.join("host-executed.marker");
    let comp = dir.join("shared/components/biz-sensor");
    std::fs::create_dir_all(&comp).unwrap();
    std::fs::write(comp.join("hook.sh"), format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();

    let mut svc = new_service(&dir);
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(space("dept-a"))),
        FactoryResponse::Ok
    ));

    // Developer 注册时自称已晋升：存下来必须是未晋升
    match call(
        &mut svc,
        DEV,
        FactoryRequest::AssetRegister(asset("biz-sensor", "1.0.0", "components/biz-sensor", true)),
    ) {
        FactoryResponse::Asset(rec) => assert!(!rec.shared_verified, "注册不得自封已晋升"),
        other => panic!("注册应成功: {other:?}"),
    }

    // 未晋升：落盘组装被拒
    let resp = call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: plan("dept-a") });
    assert_eq!(err_code(&resp), Some(abi::EINVAL), "{resp:?}");

    // 只有 Architect 能晋升
    let resp = call(&mut svc, DEV, FactoryRequest::AssetPromote { id: "biz-sensor".into() });
    assert_eq!(err_code(&resp), Some(abi::EPERM), "{resp:?}");
    assert!(matches!(
        call(&mut svc, ARCH, FactoryRequest::AssetPromote { id: "biz-sensor".into() }),
        FactoryResponse::Asset(_)
    ));

    match call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: plan("dept-a") }) {
        FactoryResponse::Assembled(res) => {
            let out = PathBuf::from(&res.output_dir);
            assert_eq!(res.manifest.components.len(), 1);
            assert_eq!(res.manifest.components[0].id, "biz-sensor");
            assert_eq!(res.manifest.components[0].files, 1);
            let run = std::fs::read_to_string(out.join("run.sh")).unwrap();
            assert!(run.contains("sh \"$DIR/components/biz-sensor/hook.sh\" \"$MODE\""), "{run}");
            assert!(out.join("deployment.manifest.json").is_file());
        }
        other => panic!("晋升后组装应成功: {other:?}"),
    }
    assert!(!marker.exists(), "宿主不得执行构件脚本");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unsafe_identifiers_are_rejected_and_unknown_space_is_not_found() {
    let dir = tmp("ids");
    let mut svc = new_service(&dir);
    for (id, version, rel) in [
        ("x\"; touch pwned; echo \"", "1.0.0", "components/x"),
        ("../evil", "1.0.0", "components/biz-sensor"),
        ("biz-sensor", "1..0", "components/biz-sensor"),
        ("biz-sensor", "1.0.0", "../etc"),
        ("biz-sensor", "1.0.0", "/abs"),
    ] {
        let resp = call(&mut svc, DEV, FactoryRequest::AssetRegister(asset(id, version, rel, false)));
        assert_eq!(err_code(&resp), Some(abi::EINVAL), "应拒绝 {id:?} {version:?} {rel:?}: {resp:?}");
    }

    // 非法 app_id
    let evil = AssemblyPlan { app_id: "../../evil".into(), ..plan("dept-a") };
    let resp = call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: evil });
    assert_eq!(err_code(&resp), Some(abi::EINVAL), "{resp:?}");
    assert!(!dir.join("spaces").join("evil").exists());

    // 合法构件晋升后，组装到不存在的空间 -> ESRCH
    let comp = dir.join("shared/components/biz-sensor");
    std::fs::create_dir_all(&comp).unwrap();
    std::fs::write(comp.join("hook.sh"), "#!/bin/sh\n").unwrap();
    assert!(matches!(
        call(&mut svc, DEV, FactoryRequest::AssetRegister(asset("biz-sensor", "1.0.0", "components/biz-sensor", false))),
        FactoryResponse::Asset(_)
    ));
    assert!(matches!(
        call(&mut svc, ARCH, FactoryRequest::AssetPromote { id: "biz-sensor".into() }),
        FactoryResponse::Asset(_)
    ));
    let resp = call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: plan("no-such-space") });
    assert_eq!(err_code(&resp), Some(abi::ESRCH), "{resp:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dispatch_is_refused_while_a_declared_shared_asset_is_missing() {
    let dir = tmp("mounts");
    let mut svc = new_service(&dir);
    let mut dept = space("dept-m");
    dept.shared_assets = vec!["standards".into()];
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(dept)),
        FactoryResponse::Ok
    ));

    let ws = dir.join("workspaces").join("ws");
    let dispatch = || FactoryRequest::DispatchTask {
        space_id: "dept-m".into(),
        role: RoleKind::AiReq,
        workspace: ws.to_string_lossy().into_owned(),
        prompt: "hi".into(),
        extra_quota: None,
        line: None,
    };
    let resp = call(&mut svc, DEV, dispatch());
    assert_eq!(err_code(&resp), Some(abi::EINVAL), "共享资产目录不存在时必须拒绝派发: {resp:?}");
    std::fs::create_dir_all(dir.join("shared/standards")).unwrap();
    assert!(matches!(call(&mut svc, DEV, dispatch()), FactoryResponse::Dispatched { aid: 1, .. }));
    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p factoryd --offline --test c4_assembly_hardening`

Expected: PASS，3 个测试通过。这是对 Task 1–6 已实现行为的回归；若失败，说明前面的实现有缺口，修实现而不是放宽测试。

- [ ] **Step 3: 提交**

```bash
git add factory/daemon/tests/c4_assembly_hardening.rs
git commit -m "test(factoryd): add C4 regression for static assembly, identifier whitelists and promotion gate"
```

---

### Task 8: 全量回归、审计报告与记忆

**Files:**
- Modify: `docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md`
- Create: `docs/superpowers/audits/evidence/c4-make-test-cargo-2026-12-17.log`
- Modify: `/Users/rong.zhu/.claude/projects/-Users-rong-zhu-Code-zhurong-rongos/memory/rongos-app-layer-audit.md`
- Modify: `/Users/rong.zhu/.claude/projects/-Users-rong-zhu-Code-zhurong-rongos/memory/MEMORY.md`

**Interfaces:**
- Consumes: Task 1–7 的全部改动。
- Produces: 无代码。

- [ ] **Step 1: 本机全量回归**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: PASS。记下各 crate 的通过数，后面写进审计报告。

Run: `grep -rn "process::Command" factory/core/src`

Expected: 无输出。

- [ ] **Step 2: 容器门禁**

Run:

```bash
make test-cargo > docs/superpowers/audits/evidence/c4-make-test-cargo-2026-12-17.log 2>&1; echo "exit=$?"
```

Expected: `exit=0`，日志末尾是 `test result: ok`，0 失败，`p5_real_embedded_firmware_packager_and_component_assembly_e2e` 在通过列表里。若失败，保留这份日志为 `c4-make-test-cargo-2026-12-17-run1-failed.log`，修问题后重跑并覆盖正式日志。

Run: `grep -n "test result\|FAILED\|panicked" docs/superpowers/audits/evidence/c4-make-test-cargo-2026-12-17.log | tail -20`

Expected: 每一行 `test result` 都是 `ok.`，没有 `FAILED`。

- [ ] **Step 3: 更新审计报告**

在 `docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md`：

1. 三个状态句改为：
   - 第 97 行附近：`C2、C3 已修（见各自小节），C4 未动。` → `C2、C3、C4 已修（见各自小节）。`
   - 第 144 行附近：`C3 已修（见 C3 小节），C4 未动。` → `C3、C4 已修（见各自小节）。`
   - 第 191 行附近：`C4 未动；H2、H3 未动。` → `C4 已修（见 C4 小节）；H2、H3 未动。`
2. 在 C3 小节之后、`## 5. 高危问题` 之前新增小节（数字用 Step 1、Step 2 实际跑出的结果，不确定的不要写）：

```markdown
### C4 · 组装脚本注入与宿主执行

**修复状态（2026-12-17，分支 `fix/c4-assembly-script-injection`，基线 `fix/c3-approval-gate-enforcement` `c208a7c`，未合并、未推送）**

已修：

- factoryd 宿主不再执行任何命令：`assemble_and_verify` 里的 `/bin/sh run.sh --healthcheck` 删除，组装只产出 `run.sh`、`deployment.manifest.json` 与 `components/`。
- 空间 ID、共享资产名、资产 ID、版本、资产相对路径、`app_id`、`plan.space_id` 统一过白名单（`factory/core/src/ids.rs`），不含 `..`、`/`、引号等 shell 元字符；组装时对引用的记录再校验一次。
- 资产注册时 `shared_verified` 恒为 false，只能经 `AssetPromote` 置真；重复的资产 ID 被拒；`AssemblyExecute` 不再接受 `require_verified`，落盘组装一律要求已晋升。
- 复制构件不跟随符号链接；复制前后文件数与字节数一致；清单记下每个构件的版本、文件数、字节数。
- 重复组装先在 `.{app_id}.tmp` 里完成，再原子替换；失败时旧产物原样保留。
- 落盘组装要求空间已存在（否则 ESRCH）；空间目录与只读挂载源都要求规范路径仍在各自的根目录内，共享资产目录不存在时拒绝派发。

验证（均为实际运行）：

| 验证 | 结果 |
|---|---|
| macOS 本机：`factory-core`、`factory-toolbus`、`factoryd`、`agent-worker` | 填 Step 1 的实际通过数 |
| Linux 容器 `make test-cargo`（x86_64-unknown-linux-musl） | 填 Step 2 的实际通过数、失败数、忽略数与 exit 码 |
| 组装回归（`factory/core/tests/assembler_hardening.rs`） | 静态产出且构件脚本的标记文件不存在；绕过注册注入的资产 ID 被拒；穿越的 `app_id` 不产生目录；失败时旧产物保留、成功时替换；符号链接与未晋升构件被拒 |
| 控制面回归（`factory/daemon/tests/c4_assembly_hardening.rs`） | 自封已晋升的注册被存为未晋升且组装被拒，Architect 晋升后 OpsEngineer 组装成功，宿主没有产生标记文件；非法 ID、版本、相对路径在注册时被拒，非法 `app_id` 被拒，未知空间 ESRCH；共享资产目录不存在时派发被拒 |
| 真实环境（`agentd/tests/p5_branch_factories_real.rs`，容器内） | 两个构件晋升后组装成功，构件摘要、`run.sh` 内容与清单文件正确，宿主没有产生标记文件 |

日志在 `evidence/c4-make-test-cargo-2026-12-17.log`。

仍未解决：

- 组装产物从未被执行过，"可运行"未经证实；沙箱内健康检查未做。
- 构件内容无哈希校验，复制后被篡改不在本轮范围。
- `hook.sh` 仍是构件自带的任意代码；以后谁执行 `run.sh`，谁就要在沙箱里执行。
- 状态快照是直接反序列化的：旧快照里自封的 `shared_verified: true` 与非法 ID 不会被清理，非法 ID 在使用时拒绝，自封的已晋升标记保留。
- `AssetPromote` 仍只有权限检查，没有质量验证前置条件。
- 检查与使用之间仍有 TOCTOU 窗口。
- H1–H3 未动。

行为变化：组装不再证明产物可运行，`healthcheck_passed` 与 `healthcheck_output` 消失；未晋升构件不能落盘组装；同一资产 ID 不能重复注册；注册请求里的 `shared_verified: true` 被存成 false；空间声明的共享资产目录不存在或越界时派发被拒。
```

3. H4 行（第 202 行附近）改为：

```markdown
| H4 | `valid_id` 允许 `..`（空间 ID 与共享资产名）；`app_id` 未校验却先 `remove_dir_all`；`workspace` 已限制在 workspaces root 内的真实目录（已修）；`shared_verified` 可在注册时由调用方直接置真 —— 四项均已修，见 C4 小节 | `space.rs:39`、`assembler.rs:50`、`lib.rs:793`、`assets.rs:21` |
```

4. M3 里 `组装与 hook.sh 以 factoryd 身份在宿主运行（assembler.rs:101）。` 改为 `组装不再在宿主运行（已修，见 C4 小节）。`

- [ ] **Step 4: 更新记忆**

1. `/Users/rong.zhu/.claude/projects/-Users-rong-zhu-Code-zhurong-rongos/memory/rongos-app-layer-audit.md`：
   - frontmatter 的 `description` 改为：`应用层(factory/*)生产就绪审计 2026-12-17 结论 NO-GO;C1 已修(已合入本地 master c799b0b,未推送);C2 已修(分支 fix/c2-control-plane-auth,未合并未推送);C3 已修(分支 fix/c3-approval-gate-enforcement,未合并未推送);C4 已修(分支 fix/c4-assembly-script-injection,未合并未推送);报告与已校准路线图位置`
   - 在 C3 段之后加一段（数字用实际结果）：

```markdown
**C4 已修（2026-12-17）**：分支 `fix/c4-assembly-script-injection`，基线 `fix/c3-approval-gate-enforcement` `c208a7c`（C3 分支上多一个 C4 规格提交），未合并、未推送。factoryd 宿主不再执行组装产物；空间 ID、共享资产名、资产 ID、版本、相对路径、`app_id` 统一过白名单（`factory/core/src/ids.rs`）；注册时 `shared_verified` 恒为 false 且拒绝重复 ID，落盘组装一律要求已晋升；复制不跟随符号链接并校验前后文件数与字节数；临时目录组装后原子替换。验证：macOS 本机 N 个测试通过；Linux 容器 `make test-cargo` M 通过 0 失败。残余：产物从未被执行；无哈希校验；旧状态快照里自封的已晋升标记不清理；`AssetPromote` 无质量验证前置条件。
```

   - `How to apply` 段里 `C2、C3 两个分支都未合并未推送` 改为 `C2、C3、C4 三个分支都未合并未推送`。

2. `/Users/rong.zhu/.claude/projects/-Users-rong-zhu-Code-zhurong-rongos/memory/MEMORY.md` 的最后一行改为：

```markdown
- [rongos 应用层审计](rongos-app-layer-audit.md) — 2026-12-17 factory/* NO-GO;C1 已修(已合入本地 master c799b0b,未推送 origin);C2 已修(分支 fix/c2-control-plane-auth,未合并未推送);C3 已修(分支 fix/c3-approval-gate-enforcement,未合并未推送,容器 174 通过);C4 已修(分支 fix/c4-assembly-script-injection,未合并未推送);P6 未开始;路线图已按审计校准
```

- [ ] **Step 5: 提交**

```bash
git add docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md docs/superpowers/audits/evidence/c4-make-test-cargo-2026-12-17.log
git commit -m "docs: record the C4 fix status and container regression log"
```

记忆文件不在仓库里，不提交。

- [ ] **Step 6: 最终核对**

Run: `git status --short && git log --oneline fix/c3-approval-gate-enforcement..HEAD`

Expected: 工作区只有 `.DS_Store` 与 `.agents/` 这些原有的未跟踪文件；提交列表是 Task 1–8 各一次，外加计划文件本身。
