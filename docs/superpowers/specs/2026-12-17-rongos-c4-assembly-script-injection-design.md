# rongos 组装脚本注入与宿主执行修复设计（C4）

> 日期：2026-12-17  
> 分支：`fix/c4-assembly-script-injection`（基线 `fix/c3-approval-gate-enforcement` `44afbaa`）  
> 关联：[应用层生产就绪审计](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md) C4 · [C3 审批门禁设计](2026-12-17-rongos-c3-approval-gate-enforcement-design.md)  
> 状态：设计已确认，待实现

---

## 1. 问题

应用组装路径（`factory/core/src/assembler.rs` 与 `factory/daemon/src/lib.rs`）有四类缺陷：

1. **宿主执行**：组装完成后，factoryd 以自身身份在宿主执行 `/bin/sh run.sh --healthcheck`。构件自带的 `hook.sh` 是任意代码，等于给宿主开了一条命令执行路径。
2. **脚本注入**：资产 ID 与版本未经校验就拼进 `run.sh`（`sh "$DIR/components/{id}/hook.sh"`、`echo "component_loaded={id} version={version}"`）。带引号或 `$()` 的 ID 可以改写脚本内容。
3. **路径穿越与破坏**：`app_id` 未校验就 `dist_root.join(app_id)` 并 `remove_dir_all`；`SpaceStore` 的 `valid_id` 允许 `..`；资产相对路径只查 `..` 子串与前导 `/`，复制时跟随符号链接。
4. **晋升门禁可自封**：`AssetCatalog::register` 直接存调用方给的 `shared_verified`；`require_verified: false` 可以绕过正式组装的晋升检查。

既定约束：宿主侧不再有任何执行命令的工具。沙箱内的健康检查本轮不做。

## 2. 目标与非目标

**目标**

- factoryd 宿主不执行任何命令；组装只产出文件。
- 拼进 `run.sh` 的每个值都先过白名单，路径参数加引号。
- `app_id`、`plan.space_id`、空间 ID、共享资产名、资产 ID、版本、资产相对路径统一严格校验。
- 重复组装先在临时目录里完成，再原子替换；失败时旧产物原样保留。
- 复制构件不跟随符号链接，复制前后文件数与字节数一致。
- `shared_verified` 只能经 `AssetPromote` 置真；正式落盘组装一律要求已晋升。

**非目标**

- 沙箱内健康检查（以后由受管 Agent 执行）。
- 构件内容的 SHA-256 校验与版本兼容检查。
- 状态文件迁移：旧快照里的非法记录不清理，只在再次使用时拒绝。
- H1–H3 及其余 H4 项。
- 改动底座 agentd。

## 3. 标识符白名单

新增 `factory/core/src/ids.rs`，在 `factory/core/src/lib.rs` 里 `pub mod ids;`。

```rust
/// 标识符：首字节 [a-z0-9]，其余 [a-z0-9._-]，不含 ".."，长度 1..=max（按字节）
pub fn is_safe_id(s: &str, max: usize) -> bool;

/// 版本：首字节 [A-Za-z0-9]，其余 [A-Za-z0-9._+-]，不含 ".."，长度 1..=max
pub fn is_safe_version(s: &str, max: usize) -> bool;

/// 相对路径：按 '/' 切分，每段都是 is_safe_id(_, 48)，段数 1..=max_segments
pub fn is_safe_rel_path(s: &str, max_segments: usize) -> bool
```

由此排除：`..`、`.`、前导 `.` 或 `-`、空段、`/`、引号、`$`、反引号、空格、反斜杠、大写（标识符）、非 ASCII。

| 位置 | 校验 |
|---|---|
| `SpaceStore::create`：空间 ID | `is_safe_id(_, 48)`，取代 `valid_id` |
| `SpaceStore::create`：共享资产名 | `is_safe_id(_, 48)` |
| `AssetCatalog::register`：资产 ID | `is_safe_id(_, 64)` |
| `AssetCatalog::register`：版本 | `is_safe_version(_, 32)` |
| `AssetCatalog::register`：相对路径 | `is_safe_rel_path(_, 8)` |
| `AssemblyPlan::build_deployment`：`app_id` | `is_safe_id(_, 64)` |
| `AssemblyPlan::build_deployment`：`space_id` | `is_safe_id(_, 48)` |

使用点再校验（状态快照是直接反序列化的，不经过 `register` 与 `create`）：

- `assemble` 对每条引用的资产记录重跑 ID、版本、相对路径校验。
- `FactoryService::ensure_space_dir` 对空间 ID 过 `is_safe_id(_, 48)`。
- `dispatch_task` 对每个共享资产名过 `is_safe_id(_, 48)`。

## 4. 资产目录

`AssetCatalog::register`：

- 三项校验见上表。
- 资产 ID 已存在时返回 `Err("资产已存在: {id}")`，不再静默覆盖。
- 无论调用方传什么，`shared_verified` 恒置为 false。

`promote` 不变，是唯一把 `shared_verified` 置真的入口。

## 5. 组装

### 5.1 类型

`factory/core/src/lines.rs`：

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssemblyError {
    NotFound(String), // 构件资产不存在
    Invalid(String),  // 其余全部
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ComponentSummary {
    pub id: String,
    pub version: String,
    pub files: u64,
    pub bytes: u64,
}
```

`DeploymentManifest` 新增 `#[serde(default)] pub components: Vec<ComponentSummary>`；草稿预览（`AssemblyBuildDeployment`）返回空列表。

`build_deployment` 的返回类型改为 `Result<DeploymentManifest, AssemblyError>`，新增两项校验：

- 引用的资产 `kind` 必须是 `AssetKind::Component`，否则 `Invalid`。
- `component_asset_ids` 不得有重复项，否则 `Invalid`。

`factory/core/src/assembler.rs`：

```rust
pub struct AssemblyResult {
    pub output_dir: String,
    pub manifest: DeploymentManifest, // components 字段带每个构件的版本、文件数、字节数
}

pub fn assemble(
    plan: &AssemblyPlan,
    catalog: &AssetCatalog,
    shared_root: &Path,
    dist_root: &Path,
) -> Result<AssemblyResult, AssemblyError>
```

`assemble_and_verify` 与 `AssemblyResult` 的 `healthcheck_passed`、`healthcheck_output` 删除。构件摘要通过 `result.manifest.components` 读取。

### 5.2 步骤

1. `manifest = plan.build_deployment(catalog, true)?`。
2. 对每条引用记录重跑 `is_safe_id(id, 64)`、`is_safe_version(version, 32)`、`is_safe_rel_path(rel_path, 8)`，否则 `Invalid`。
3. `shared_canon = shared_root.canonicalize()`（失败为 `Invalid`）。每个构件源目录 `shared_canon.join(rel_path)`：
   - `symlink_metadata` 必须是目录（构件根是符号链接就拒绝）；
   - `canonicalize` 后必须以 `shared_canon` 为前缀。
4. `dist_root` 的 `symlink_metadata` 必须是真实目录（是符号链接就拒绝），再 `dist_canon = dist_root.canonicalize()`，必须是已存在的目录。`app_dir`、`tmp`、`old` 都由 `dist_canon.join(..)` 得到。
5. 崩溃恢复与清理（名字固定，factoryd 对同一服务串行处理请求）：
   - `old = .{app_id}.old` 存在而 `app_dir` 不存在：`rename(old, app_dir)` 恢复；
   - `old` 与 `app_dir` 同时存在：`remove_dir_all(old)`；
   - `tmp = .{app_id}.tmp` 存在：`remove_dir_all(tmp)`。
6. 在 `tmp` 里组装：
   - `tmp/components/{id}/` 逐个复制构件。复制用 `symlink_metadata` 判定条目类型：目录递归，常规文件 `std::fs::copy`，符号链接与其它特殊文件一律 `Invalid`。
   - 构件文件带 setuid/setgid/sticky 位则拒绝；其余文件复制后权限归一为 `源权限 & 0o755`（`hook.sh` 仍置 0755）。
   - 复制前扫描源目录得到（文件数，字节数），为 0 则 `Invalid`（禁止空构件）。
   - 复制后重新扫描目标目录，文件数与字节数必须与复制前相等，否则 `Invalid`。
   - 构件的 `hook.sh` 存在时置 0755。
   - 写 `tmp/run.sh`（0755）与 `tmp/deployment.manifest.json`（`manifest.components` 已填好）。
7. 原子替换：
   - `app_dir` 存在（按 `symlink_metadata`）但不是真实目录：`Invalid`，不触碰。
   - `app_dir` 存在：`rename(app_dir, old)`；`rename(tmp, app_dir)` 失败时 `rename(old, app_dir)` 改回并返回 `Invalid`；成功后 `remove_dir_all(old)`（清理失败只泄漏目录，不报错）。
   - `app_dir` 不存在：`rename(tmp, app_dir)`。
8. 任何一步失败都 `remove_dir_all(tmp)`，旧产物不动。返回 `AssemblyResult`，不执行任何东西。

### 5.3 `run.sh` 模板

```sh
#!/bin/sh
set -e
MODE="${1:-run}"
DIR="$(cd "$(dirname "$0")" && pwd)"
sh "$DIR/components/biz-sensor/hook.sh" "$MODE"
echo "component_loaded=integ-mqtt version=1.0.0"
echo "app_healthy=edge-iot-hub target=EdgeArm64 ab_rollback=true"
```

- 有 `hook.sh` 的构件一行 `sh "$DIR/components/{id}/hook.sh" "$MODE"`。
- 没有的构件一行 `echo "component_loaded={id} version={version}"`。
- 末行 `echo "app_healthy={app_id} target={target:?} ab_rollback={ab_rollback}"`。

所有插入值都过了白名单，不含 `"`、`$`、反引号、反斜杠；路径参数仍在双引号内。

## 6. factoryd

### 6.1 请求

- `AssemblyExecuteAndVerify { plan, require_verified }` 改名 `AssemblyExecute { plan }`，不再接受 `require_verified`。
- `AssemblyBuildDeployment { plan, require_verified }` 不变，作草稿预览。
- 两者的 `required_action` 仍是 `(Action::ApproveOpsGate, "deploy:{app_id}")`。

### 6.2 落盘组装

`AssemblyExecute` 的处理顺序：

1. `plan.build_deployment(&self.assets, true)`：失败时 `NotFound → ESRCH`，`Invalid → EINVAL`。这一步不碰磁盘。
2. `plan.space_id` 过 `is_safe_id(_, 48)`，否则 EINVAL。
3. `self.spaces.get(&plan.space_id)` 为 `None` → ESRCH。
4. `ensure_space_dir(&plan.space_id)` → `space_dir.join("dist")`，不存在时以 0750 创建。
5. `assemble(&plan, &self.assets, &self.shared_root, &dist_root)`，错误映射同第 1 步。

### 6.3 空间目录

`ensure_space_dir` 加两项检查：

- 空间 ID 过 `is_safe_id(_, 48)`。
- 创建后 `spaces_root.canonicalize()` 与 `dir.canonicalize()` 都成功，且 `dir` 的规范路径以 `spaces_root` 的规范路径为前缀、且不等于它。返回规范路径。

### 6.4 只读挂载

`dispatch_task` 构造 `ro_mounts` 时，对每个共享资产名：

- 过 `is_safe_id(_, 48)`，否则 EINVAL；
- `shared_root.join(name)` 必须存在，`canonicalize` 后以 `shared_root` 的规范路径为前缀且不等于它，否则 EINVAL；
- `MountSpec.source` 用规范路径。

资产列表为空时不做任何检查（不要求 `shared_root` 存在）。

## 7. 错误与行为变化

| 情况 | 结果 |
|---|---|
| 标识符非法、构件未晋升、构件类型不对、构件重复引用、有符号链接、复制前后不一致、构件目录为空、旧产物不是目录 | EINVAL |
| 构件含 setuid/setgid 文件 | EINVAL |
| `dist` 是符号链接 | EINVAL |
| 空间不存在、构件资产不存在 | ESRCH |
| 权限不足 | EPERM（不变） |

行为变化：

- 组装不再证明产物可运行；`healthcheck_passed` 与 `healthcheck_output` 消失。
- 未晋升构件不能落盘组装。
- 同一资产 ID 不能重复注册。
- 注册请求里的 `shared_verified: true` 被存成 false。
- 从 WAL 重放的 `AssetRegister` 记录同样被置为 false，随后重放的 `AssetPromote` 再置真；WAL 里没有晋升记录的资产重启后变为未晋升。
- 空间声明的共享资产目录不存在或是越界符号链接时，派发被拒绝（EINVAL），不再交给 agentd。
- 空间 ID 的白名单检查放在 `ensure_space_dir`：旧状态里的非法空间 ID 在建空间与落盘组装时被拒。派发不使用空间物理目录，只把 ID 写进标签，不受影响。
- 从 WAL 重放时被当前校验拒绝的记录会被跳过并打印一行日志。

## 8. 测试

**`factory/core/src/ids.rs` 单测**：`is_safe_id` 接受 `a`、`a1`、`rel-v0.4`、`a.b_c-d`；拒绝空、超长、`..`、`.`、`a..b`、`-x`、`.x`、`A`、`a/b`、`a"b`、`a b`、`a$(b)`、`é`。`is_safe_version` 接受 `1.2.0`、`0.1.0-rc1+build.2`；拒绝 `..`、`v 1`、`.1`、`1/2`。`is_safe_rel_path` 接受 `components/biz-sensor`；拒绝 `../etc`、`/abs`、`a//b`、`a/`、空。

**`space.rs` 单测**：创建空间拒绝 `..`、`.`、`a/b`、`a..b`、`A`；共享资产名同样被拒。

**`assets.rs` 单测**：非法 ID、版本、相对路径被拒；重复 ID 被拒；传 `shared_verified: true` 仍存为 false，`promote` 后为 true。

**`lines.rs` 单测**：`app_id` 或 `space_id` 非法被拒；引用非 `Component` 资产被拒；重复引用被拒；资产不存在返回 `NotFound`；未晋升返回 `Invalid`。

**`assembler.rs` 单测**（新增测试模块）：

- 正常组装：产物含 `run.sh`、`deployment.manifest.json`、`components/{id}/…`；`manifest.components` 的版本、文件数、字节数正确；`run.sh` 含带引号的 hook 行。
- 宿主不执行：构件 `hook.sh` 内容为 `touch <marker>`，组装成功后 marker 不存在。
- 注入：绕过 `register` 直接往 `catalog.assets` 插入带引号的 ID，组装返回 `Invalid`，`run.sh` 不存在，标记文件不存在。
- 穿越：`app_id = "../../evil"` 返回 `Invalid`，`dist_root` 之外不产生目录。
- 原子替换：已有产物含 `old.txt`；第二次组装因构件目录缺失而失败时 `old.txt` 仍在；第三次成功时 `old.txt` 消失、新产物就位。
- 符号链接：构件内含符号链接、构件根是符号链接，两种都返回 `Invalid`。
- 未晋升构件返回 `Invalid`。

**`factory/daemon/tests/c4_assembly_hardening.rs`**（新增，经 `handle_uds`）：

- Developer 注册构件时自称 `shared_verified: true` → 查询为 false → OpsEngineer 组装 EINVAL → Architect 晋升 → OpsEngineer 组装成功返回 `Assembled`。
- 非法资产 ID、版本、相对路径在注册时被拒（EINVAL）。
- 组装到不存在的空间返回 ESRCH。
- 构件 `hook.sh` 写 `touch <marker>`，组装成功后 marker 不存在。
- 空间声明的共享资产目录不存在时派发被拒（EINVAL）；目录存在时正常派发。

**`agentd/tests/p5_branch_factories_real.rs` 更新**：请求改为 `AssemblyExecute { plan }`；去掉 `healthcheck_*` 断言；断言两个构件摘要、`run.sh` 含 `sh "$DIR/components/biz-sensor/hook.sh" "$MODE"`、manifest 文件存在、marker 不存在。

**`factory/daemon/src/lib.rs` 单测更新**：`end_to_end_dispatch_applies_three_tier_quota_labels_mounts_and_tool_pruning` 声明了共享资产 `standards` 与 `components`，而 `mk_svc` 的 `shared_root` 指向不存在的 `/var/lib/rongos/shared`；改为在该测试里使用临时共享根并创建这两个目录。

## 9. 验收

- 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 全绿。
- 容器 `make test-cargo` 全绿，日志存入 `docs/superpowers/audits/evidence/`。
- 审计报告补 C4 修复状态，只写实际跑过的结果。

## 10. 残余风险

- 组装产物从未被执行过，"可运行"未经证实；沙箱内健康检查未做。
- 构件内容无哈希校验，复制后被篡改不在本轮范围。
- `hook.sh` 仍是构件自带的任意代码；以后谁执行 `run.sh`，谁就要在沙箱里执行。
- 状态快照（`factory.state.json`，0600）是直接反序列化的：旧快照里自封的 `shared_verified: true` 与非法 ID 不会被清理，非法 ID 在使用时拒绝，自封的已晋升标记保留。能写这个文件的人本来就能改一切状态。
- `AssetPromote` 仍只有权限检查，没有质量验证前置条件。
- 检查与使用之间仍有 TOCTOU 窗口。
- H1–H3 未动。
