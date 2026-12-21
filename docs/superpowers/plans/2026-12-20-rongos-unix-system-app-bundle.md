# RongOS Unix 系统层与 macOS 风格应用 Bundle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 保持内核与系统层严格遵循 Unix 哲学，同时为应用层交付 macOS 风格的 App Bundle、可选启用、能力授权、插件发现、事务升级与回滚能力。

**Architecture:** 系统层继续由 `agentd`、`gateway`、`agsh`、`librongos` 和 `rongos-model` 组成，应用层新增独立的 `rongos-app` 管理器。应用以不可变 `<Name>.app/Contents` Bundle 交付，注册表只保存索引和生命周期状态，`factoryd` 通过共享 Rust 库发现已启用的应用插件。应用服务通过声明式 manifest 转换为受控 systemd 配置，禁止 Bundle 携带任意安装脚本。

**Tech Stack:** Rust 2021 Cargo workspace、serde、serde_json、toml、Rust `plist` 解析库、Unix Domain Socket、systemd unit、JSONL、SHA-256、shell integration tests。

**Spec:** `docs/superpowers/specs/2026-12-20-rongos-unix-system-app-bundle-architecture.md`

## Global Constraints

- 内核层只提供进程、文件、文件描述符、pipe、socket、signal、权限、调度、资源限制和隔离机制。
- 系统层组件保持单一职责，`agentd` 不解析应用业务，`gateway` 不解析应用审批或工作流。
- 系统层状态使用文件、目录、Unix Socket、stdin/stdout/stderr、JSONL 和退出码表达。
- 应用 Bundle 内容位于 `Contents/`，运行时不得向 Bundle 内容目录写入配置、缓存、日志或 checkpoint。
- 应用数据、缓存、日志、运行态和管理员配置分别位于 `/var/lib/rongos/apps/<app-id>`、`/var/cache/rongos/apps/<app-id>`、`/var/log/rongos/apps/<app-id>`、`/run/rongos/apps/<app-id>` 和 `/etc/rongos/apps/<app-id>`。
- 应用层主要交付格式是 `<Name>.app` 和离线 `<Name>.rapp`，`.deb`、`.rpm`、tarball 和 raw image 只用于系统层交付。
- App Bundle 默认不自动启动，不自动取得网络、宿主目录、常驻服务或系统配置修改权限。
- 应用服务不得携带 `preinstall`、`postinstall` 或任意 shell hook。
- 应用工具必须通过 `agentd`、`gateway`、Tool Proxy、MCP 或受控外部适配器运行。
- 所有注册表和版本切换写入使用临时文件、`sync_all`、权限收紧和原子 `rename`。
- 不改变现有 `abi`、`librongos`、`agentd`、`gateway` 的系统原语语义。
- 每个任务结束前运行该任务列出的验证命令。未运行的测试不能写入通过结论。

## 文件结构与职责

| 文件或目录 | 职责 |
|---|---|
| `rongos-app/src/manifest.rs` | 解析和校验 `Info.plist` 与 Rust manifest 类型 |
| `rongos-app/src/bundle.rs` | 校验 Bundle 布局、入口、架构、摘要和只读内容 |
| `rongos-app/src/capability.rs` | 能力名称、授权级别和能力检查 |
| `rongos-app/src/paths.rs` | 应用内容、配置、数据、缓存、日志和运行态路径 |
| `rongos-app/src/registry.rs` | 注册表加载、原子保存、版本引用和应用状态 |
| `rongos-app/src/service.rs` | 将声明式服务转换为受控 systemd unit |
| `rongos-app/src/lifecycle.rs` | register、verify、install、enable、disable、launch、stop、remove、upgrade、rollback |
| `rongos-app/src/main.rs` | `rongos-app` CLI 命令解析和退出码 |
| `rongos-app/tests/` | Bundle、注册表、权限、生命周期和回滚集成测试 |
| `factory/daemon/src/apps.rs` | factoryd 对已启用 App Bundle 的发现和插件快照 |
| `factory/toolbus/src/apps.rs` | 从 App Bundle 读取 Tool/MCP 插件声明 |
| `apps/*/*.app/Contents/Info.plist` | 仓库内应用 Bundle manifest 样例 |
| `packaging/build-rongos-app.sh` | 组装 `.app` Bundle，不执行应用安装逻辑 |
| `packaging/build-rongos-rapp.sh` | 生成离线 `.rapp` 分发容器 |
| `deploy/systemd/rongos-app@.service` | 受控应用服务模板 |
| `deploy/install-factory.sh` | 迁移为注册或安装 `factory.app` 的兼容入口 |

---

### Task 1: 建立 `rongos-app` Bundle 模型和校验库

**Files:**
- Modify: `Cargo.toml`
- Create: `rongos-app/Cargo.toml`
- Create: `rongos-app/src/lib.rs`
- Create: `rongos-app/src/error.rs`
- Create: `rongos-app/src/manifest.rs`
- Create: `rongos-app/src/bundle.rs`
- Create: `rongos-app/src/capability.rs`
- Create: `rongos-app/src/paths.rs`
- Create: `rongos-app/tests/manifest_validation.rs`

**Interfaces:**
- Produces `rongos_app::manifest::AppManifest` with fields `id`, `name`, `version`, `package_type`, `architectures`, `main_executable`, `capabilities`, `dependencies`, `conflicts`, `services`, `tools`, `agents`, `skills`, `rules`, `config_schema`, `health_check`, `default_quota`, `content_digest`, and `signature`.
- Produces `rongos_app::bundle::Bundle::open(path: &Path) -> Result<Bundle, AppError>`.
- Produces `Bundle::manifest(&self) -> &AppManifest`, `Bundle::executable_path(&self) -> Result<PathBuf, AppError>`, and `Bundle::verify(&self, host_arch: &str) -> Result<VerifiedBundle, AppError>`.
- Produces `CapabilityName::parse(&str) -> Result<CapabilityName, AppError>` and `CapabilityGrant::allows(&self, requested: &CapabilityName) -> bool`.

- [ ] **Step 1: Add the workspace member and minimal crate manifest**

  Add `"rongos-app"` to the workspace members. Add only the workspace dependencies required for serialization, property-list parsing, SHA-256 and filesystem operations.

- [ ] **Step 2: Write failing manifest tests**

  Add tests for a valid `Contents/Info.plist`, missing required fields, unsupported `CFBundlePackageType`, unsafe executable paths, duplicate capabilities, invalid architecture names, and an application service containing a forbidden install hook.

- [ ] **Step 3: Implement manifest parsing and validation**

  Parse `Contents/Info.plist` with the Rust property-list parser. Reject missing required fields, absolute executable paths, `..` components, unknown capability authorization levels, duplicate service names and any `preinstall`, `postinstall` or shell hook field.

- [ ] **Step 4: Implement Bundle layout and architecture checks**

  Require `Contents/Info.plist`, `Contents/MacOS/<entry>`, and a directory path ending in `.app`. Resolve the entry only under the Bundle root. Check the host architecture against `RongOSArchitectures` before installation.

- [ ] **Step 5: Implement digest validation**

  Hash declared executable and plugin files with SHA-256. Compare the result to `RongOSContentDigest` when present. Return a typed verification error with the file-relative path and expected/actual digest.

- [ ] **Step 6: Run the focused test suite**

  Run: `cargo test -p rongos-app --offline`

  Expected: manifest and Bundle validation tests pass. Do not proceed if the crate does not compile without modifying unrelated crates.

- [ ] **Step 7: Commit the isolated library change**

  ```sh
  git add Cargo.toml rongos-app
  git commit -m "feat(app): add RongOS App Bundle manifest validation"
  ```

### Task 2: Implement application paths and atomic registry

**Files:**
- Create: `rongos-app/src/paths.rs` tests if not already present
- Create: `rongos-app/src/registry.rs`
- Create: `rongos-app/tests/registry_recovery.rs`
- Create: `rongos-app/tests/path_isolation.rs`

**Interfaces:**
- Produces `AppPaths::for_id(root: &Path, app_id: &str) -> Result<AppPaths, AppError>`.
- Produces `AppRegistry::load(path: &Path) -> Result<AppRegistry, AppError>`.
- Produces `AppRegistry::register(&mut self, record: AppRecord) -> Result<(), AppError>`.
- Produces `AppRegistry::set_enabled(&mut self, app_id: &str, enabled: bool) -> Result<(), AppError>`.
- Produces `AppRegistry::set_current_version(&mut self, app_id: &str, version: &str) -> Result<(), AppError>`.
- Produces `AppRegistry::save_atomic(&self, path: &Path) -> Result<(), AppError>`.

- [ ] **Step 1: Write registry recovery tests**

  Test round-trip registration, duplicate App ID rejection, unsafe App ID rejection, atomic save, truncated registry handling, version switching, disabled state persistence, and preserving an old registry when a new write fails.

- [ ] **Step 2: Write path isolation tests**

  Test that App ID values cannot escape the application root, data/config/cache/log/runtime paths are separate, and a Bundle path cannot equal any mutable data path.

- [ ] **Step 3: Implement path derivation**

  Implement `AppPaths` with the exact roots from the spec. Require safe App IDs and return all paths without creating directories during pure path calculation.

- [ ] **Step 4: Implement registry serialization**

  Define `AppRecord` with App ID, Bundle path, version, architecture, enabled state, service state, digest, signature status, install/update timestamps and data/config paths.

- [ ] **Step 5: Implement atomic writes and strict recovery**

  Write to a unique sibling temporary file, set mode `0600`, call `sync_all`, rename atomically, and return an error when an existing registry is malformed. Do not silently replace malformed state with an empty registry.

- [ ] **Step 6: Run focused tests**

  Run: `cargo test -p rongos-app --offline registry recovery path`

  Expected: registry and path isolation tests pass with no data written outside the temporary test root.

- [ ] **Step 7: Commit the registry change**

  ```sh
  git add rongos-app/src/registry.rs rongos-app/src/paths.rs rongos-app/tests
  git commit -m "feat(app): add isolated application registry and data paths"
  ```

### Task 3: Add capability authorization and controlled service rendering

**Files:**
- Modify: `rongos-app/src/capability.rs`
- Create: `rongos-app/src/service.rs`
- Create: `deploy/systemd/rongos-app@.service`
- Create: `rongos-app/tests/capability_policy.rs`
- Create: `rongos-app/tests/service_rendering.rs`

**Interfaces:**
- Produces `CapabilityPolicy::from_manifest(&AppManifest) -> Result<CapabilityPolicy, AppError>`.
- Produces `CapabilityPolicy::authorize(&self, capability: &str, approval: ApprovalContext) -> Result<(), AppError>`.
- Produces `ServiceUnit::render(app: &AppManifest, service: &AppService, paths: &AppPaths) -> Result<String, AppError>`.

- [ ] **Step 1: Write capability policy tests**

  Cover `automatic`, `admin_approval`, `user_confirmation`, `sandbox_only`, `gateway_only`, and `read_only`. Verify an application with `network.external` cannot start without explicit approval and an application with `network.gateway` receives only the gateway socket path.

- [ ] **Step 2: Write service rendering tests**

  Verify the generated unit sets a non-root user when declared, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, explicit `ReadWritePaths`, application-specific logs and runtime directories, and no arbitrary shell interpreter.

- [ ] **Step 3: Implement capability authorization**

  Keep capability policy separate from `factoryd` RBAC. The app manager evaluates Bundle declarations and approval records. A Bundle cannot grant itself `admin_approval` or `automatic` status.

- [ ] **Step 4: Implement declarative unit rendering**

  Generate a service unit from executable and typed arguments only. Reject shell metacharacters in executable paths and arguments. Do not accept an install hook or command string that is passed to `/bin/sh -c`.

- [ ] **Step 5: Add the systemd template**

  Keep the template generic and use an environment file plus a generated drop-in for the validated Bundle values. Do not modify `agentd` or `gateway` units.

- [ ] **Step 6: Run focused tests**

  Run: `cargo test -p rongos-app --offline capability service`

  Expected: all capability and rendered-unit assertions pass, including rejection tests.

- [ ] **Step 7: Commit the service boundary**

  ```sh
  git add rongos-app/src/capability.rs rongos-app/src/service.rs rongos-app/tests deploy/systemd/rongos-app@.service
  git commit -m "feat(app): enforce capabilities and declarative service units"
  ```

### Task 4: Implement `rongos-app` lifecycle commands

**Files:**
- Create: `rongos-app/src/lifecycle.rs`
- Modify: `rongos-app/src/main.rs`
- Modify: `rongos-app/src/lib.rs`
- Create: `rongos-app/tests/lifecycle.rs`
- Create: `rongos-app/tests/upgrade_rollback.rs`

**Interfaces:**
- Produces `Lifecycle::register(bundle_path: &Path) -> Result<AppRecord, AppError>`.
- Produces `Lifecycle::verify(app_id: &str) -> Result<VerifiedBundle, AppError>`.
- Produces `Lifecycle::install(app_id: &str) -> Result<(), AppError>`.
- Produces `Lifecycle::enable(app_id: &str)`, `disable`, `launch`, `stop`, and `remove` methods.
- Produces `Lifecycle::upgrade(bundle_path: &Path) -> Result<UpgradeResult, AppError>`.
- Produces `Lifecycle::rollback(app_id: &str) -> Result<RollbackResult, AppError>`.

- [ ] **Step 1: Write CLI parsing tests**

  Verify every command has a deterministic exit code, missing arguments fail without changing the registry, and `install` does not imply `enable` or `launch`.

- [ ] **Step 2: Write lifecycle integration tests**

  In a temporary root, register a valid Bundle, verify it, install it, confirm the data directories exist separately, enable it, disable it, remove it, and confirm application data remains after removal.

- [ ] **Step 3: Write upgrade and rollback tests**

  Install version `1.0.0`, install version `1.1.0` with a passing health check, switch the current version, then install a Bundle whose health check fails. Assert that the registry points back to `1.1.0` and both failed Bundle and diagnostics remain available.

- [ ] **Step 4: Implement lifecycle operations**

  Use the Bundle validator, registry, path manager, capability policy and service renderer. Keep each operation transactional and make the order explicit: register, verify, install, configure, enable, launch.

- [ ] **Step 5: Implement CLI output modes**

  Provide human-readable output by default and `--jsonl` for machine composition. Emit one event per lifecycle transition with App ID, version, operation, status and error code. Never print token or secret contents.

- [ ] **Step 6: Run focused tests**

  Run: `cargo test -p rongos-app --offline`

  Run: `cargo run -p rongos-app --offline -- --help`

  Expected: lifecycle integration tests pass and the CLI help lists all commands from the specification.

- [ ] **Step 7: Commit the lifecycle implementation**

  ```sh
  git add rongos-app/src rongos-app/tests
  git commit -m "feat(app): add optional Bundle lifecycle management"
  ```

### Task 5: Build `.app` and `.rapp` distribution artifacts

**Files:**
- Create: `apps/factory/Contents/Info.plist`
- Create: `apps/toolsvc/Contents/Info.plist`
- Create: `apps/portal/Contents/Info.plist`
- Create: `apps/factory/README.md`
- Create: `apps/toolsvc/README.md`
- Create: `apps/portal/README.md`
- Create: `packaging/build-rongos-app.sh`
- Create: `packaging/build-rongos-rapp.sh`
- Create: `packaging/tests/app_bundle_smoke.sh`
- Modify: `Makefile`

**Interfaces:**
- `make app-bundle APP=factory ARCH=x86_64 VERSION=...` creates a validated `factory.app` directory.
- `make app-image APP=factory ARCH=x86_64 VERSION=...` creates a signed or digest-pinned `.rapp` archive.
- `packaging/build-rongos-app.sh` accepts explicit output, binary, version and architecture paths and never executes application code.

- [ ] **Step 1: Define factory, toolsvc and portal manifests**

  The factory Bundle declares `factoryd` and `factoryctl` as application executables and declares only the capabilities it needs. The toolsvc Bundle declares its MCP service and knowledge data root. The portal Bundle declares static Web resources and does not receive system service permissions by default.

- [ ] **Step 2: Write Bundle assembly smoke tests**

  Verify each generated Bundle contains `Contents/Info.plist`, the declared executable, no mutable data directory, no install hook, a valid digest and the requested architecture.

- [ ] **Step 3: Implement Bundle assembly**

  Copy binaries and resources into `Contents`, set executable modes, generate the manifest and write a digest file. Use a temporary output directory and atomically rename the completed Bundle into place.

- [ ] **Step 4: Implement `.rapp` creation**

  Package one or more validated Bundles into a deterministic archive. Include a top-level manifest listing Bundle IDs, versions, architectures and digests. Do not run install scripts during archive creation.

- [ ] **Step 5: Add Make targets**

  Add targets for `app-bundle`, `app-image` and `test-app-bundles` without changing the existing system image or system package targets.

- [ ] **Step 6: Run packaging verification**

  Run: `bash -n packaging/build-rongos-app.sh packaging/build-rongos-rapp.sh packaging/tests/app_bundle_smoke.sh`

  Run: `make test-app-bundles`

  Expected: the three application Bundles validate on the host architecture and no generated file is written into `/etc`, `/var/lib` or `/usr`.

- [ ] **Step 7: Commit distribution support**

  ```sh
  git add apps packaging Makefile
  git commit -m "feat(packaging): add RongOS App Bundle and offline app image"
  ```

### Task 6: Integrate App Bundle discovery with factoryd and toolbus

**Files:**
- Create: `factory/daemon/src/apps.rs`
- Create: `factory/toolbus/src/apps.rs`
- Modify: `factory/daemon/src/lib.rs`
- Modify: `factory/daemon/Cargo.toml`
- Modify: `factory/toolbus/src/lib.rs`
- Modify: `factory/toolbus/Cargo.toml`
- Create: `factory/daemon/tests/app_discovery.rs`
- Create: `factory/toolbus/tests/app_plugin_discovery.rs`

**Interfaces:**
- Produces `AppDiscovery::load_registry(path: &Path) -> Result<Vec<EnabledApp>, AppError>`.
- Produces `AppDiscovery::plugins_for_app(app: &EnabledApp) -> Result<Vec<ToolPlugin>, AppError>`.
- Produces `FactoryService::reload_enabled_apps() -> Result<AppReloadReport, FactoryError>`.
- Produces `ToolRegistry::load_enabled_apps(apps: &[EnabledApp]) -> Result<(), ToolError>`.

- [ ] **Step 1: Write discovery tests**

  Create temporary registries containing enabled and disabled apps. Assert that only enabled apps with valid Bundle digests and matching architecture are loaded. Assert that invalid or disabled apps do not alter the active tool registry.

- [ ] **Step 2: Implement shared App discovery**

  Reuse the `rongos-app` library for manifest and digest verification. Do not duplicate Bundle path or capability parsing in `factoryd`.

- [ ] **Step 3: Load App-declared tools and MCP services**

  Convert only validated App declarations into existing `ToolPlugin` objects. Preserve the current tool method schema, path root, URL allowlist, timeout and audit behavior.

- [ ] **Step 4: Add explicit reload operation**

  Add an application-level reload command that reloads enabled Apps without restarting `agentd` or `gateway`. Keep running Agent permissions unchanged until their existing authorization lifecycle ends.

- [ ] **Step 5: Add app state to audit records**

  Include App ID, App version and plugin ID in Tool Proxy and factory audit entries. Do not record secret contents or raw bearer tokens.

- [ ] **Step 6: Run integration tests**

  Run: `cargo test -p factory-toolbus -p factoryd --offline`

  Expected: existing factory tests remain green and new discovery tests prove disabled or invalid Apps cannot activate tools.

- [ ] **Step 7: Commit application discovery**

  ```sh
  git add factory/daemon factory/toolbus
  git commit -m "feat(factory): discover tools from enabled App Bundles"
  ```

### Task 7: Migrate factory installation to App Bundle registration

**Files:**
- Modify: `deploy/install-factory.sh`
- Create: `deploy/install-app.sh`
- Create: `deploy/uninstall-app.sh`
- Modify: `deploy/systemd/rongos-factoryd.service`
- Modify: `deploy/systemd/rongos-toolsvc.service`
- Create: `deploy/tests/app_install_migration.sh`
- Modify: `deploy/README.md`

**Interfaces:**
- `deploy/install-app.sh <path.app>` calls `rongos-app register`, `verify`, and `install` without enabling the application.
- `deploy/uninstall-app.sh <app-id>` disables and removes the Bundle while leaving `/var/lib/rongos/apps/<app-id>` intact.
- `deploy/install-factory.sh` remains a compatibility wrapper for existing system installs and delegates application registration to `rongos-app`.

- [ ] **Step 1: Write migration tests**

  Run the installer in a temporary `PREFIX`, `ETC`, `VAR`, `OPT` and `SYSTEMD_DIR`. Assert that the factory Bundle is registered, system services are not silently enabled by application registration, and old data remains during uninstall.

- [ ] **Step 2: Add explicit application installer**

  Implement `deploy/install-app.sh` with strict shell settings, architecture checks, explicit paths, no secret output and no application execution during install.

- [ ] **Step 3: Convert the factory installer**

  Keep existing system prerequisite checks for system-level installation, then build or locate the App Bundle and call `rongos-app install`. Remove direct copying of application binaries into generic system paths for the new path.

- [ ] **Step 4: Add systemd service separation**

  Keep `rongos-agentd.service`, `rongos-gateway.service` and `rongos-llama.service` as system-level units. Register factory and toolsvc services from their App Bundle declarations through the controlled service renderer.

- [ ] **Step 5: Add uninstall behavior**

  Disable application services, unregister the Bundle and preserve application data. Require a separate explicit data removal command for destructive cleanup.

- [ ] **Step 6: Run shell verification**

  Run: `bash -n deploy/install-app.sh deploy/uninstall-app.sh deploy/install-factory.sh deploy/tests/app_install_migration.sh`

  Run: `bash deploy/tests/app_install_migration.sh`

  Expected: installation, registration, disabling and data preservation pass in a temporary root without touching the host installation.

- [ ] **Step 7: Commit migration support**

  ```sh
  git add deploy/install-app.sh deploy/uninstall-app.sh deploy/install-factory.sh deploy/systemd deploy/tests deploy/README.md
  git commit -m "refactor(deploy): install factory applications as Bundles"
  ```

### Task 8: Add CLI parity and Unix-layer regression gates

**Files:**
- Modify: `factory/daemon/src/bin/factoryctl.rs`
- Create: `tests/scenarios/app_bundle_lifecycle.sh`
- Create: `tests/scenarios/system_layer_without_apps.sh`
- Modify: `Makefile`
- Modify: `CONTEXT.md`
- Modify: `REQUIREMENTS.md`
- Modify: `README.zh-CN.md`
- Modify: `CHANGELOG.md`

**Interfaces:**
- `factoryctl` must expose the same core application operations that the Portal uses.
- `make test-app-bundle-lifecycle` runs registration, verification, install, enable, disable, upgrade, rollback and uninstall in an isolated root.
- `make test-system-layer-without-apps` boots or starts the system layer without application registry or Portal files and verifies system health commands.

- [ ] **Step 1: Inventory Portal operations**

  Enumerate every current Portal write operation and map it to a `factoryctl` command. Add a test that fails when a Portal write operation has no CLI equivalent.

- [ ] **Step 2: Add CLI parity tests**

  Verify space, workflow, asset, tool, audit, model and application operations can be invoked without the Portal. Use JSONL output for machine composition and stable non-zero exit codes for errors.

- [ ] **Step 3: Add system isolation scenario**

  Remove or hide the application registry, Portal and factory data from a temporary system root. Verify `agentd`, `gateway`, `agsh`, `/healthz`, metrics and basic Agent lifecycle remain available.

- [ ] **Step 4: Add full App lifecycle scenario**

  Execute the happy path and failure path with two Bundle versions. Verify disabled applications cannot load tools, failed upgrades restore the previous version, and application data remains after removal.

- [ ] **Step 5: Update project documents**

  Mark the system/app boundary, Bundle locations, `rongos-app` commands, system package boundary and application acceptance gates in `CONTEXT.md`, `REQUIREMENTS.md`, `README.zh-CN.md` and `CHANGELOG.md`.

- [ ] **Step 6: Run the complete verification set**

  Run: `cargo test --workspace --offline`

  Run: `bash tests/scenarios/system_layer_without_apps.sh`

  Run: `bash tests/scenarios/app_bundle_lifecycle.sh`

  Run: `make test-cargo`

  Expected: existing system-layer tests and new application lifecycle tests pass. Any unavailable privileged or hardware scenario must be reported with its exact skipped command and reason.

- [ ] **Step 7: Commit the regression gates and documentation**

  ```sh
  git add tests Makefile CONTEXT.md REQUIREMENTS.md README.zh-CN.md CHANGELOG.md
  git commit -m "test(docs): gate Unix system isolation and App Bundle lifecycle"
  ```

## Delivery Order

The work is intentionally split into independently reviewable streams.

1. **App contract**: Tasks 1–3 define Bundle, registry, capability and service contracts.
2. **Lifecycle manager**: Task 4 makes the contracts usable from CLI.
3. **Distribution**: Task 5 creates real `.app` and `.rapp` artifacts.
4. **Factory integration**: Task 6 connects enabled Apps to `factoryd` and Toolbus.
5. **Deployment migration**: Task 7 moves the current factory install path without changing the system base.
6. **Acceptance and documentation**: Task 8 proves system isolation and application lifecycle parity.

Do not start Tasks 5–7 until Tasks 1–4 have passing focused tests. Do not change `agentd` or `gateway` behavior as part of App Bundle work unless a separate system-layer specification is approved.

## Definition of Done

The architecture change is complete only when all of the following are demonstrated with current logs:

- A system-only installation runs without any application Bundle.
- `agentd`, `gateway`, `agsh`, `librongos` and `rongos-model` retain their current contracts.
- A valid `.app` can be registered, verified, installed and queried.
- An App Bundle is disabled by default after installation.
- Capabilities are checked before service activation and tool use.
- App content and mutable app data are physically separated.
- Tool, MCP, Agent, Skill, Rule and factory-line plugins load only from enabled verified Apps.
- A `.rapp` can be installed offline.
- Application upgrade is atomic and failed health checks restore the previous version.
- Uninstall preserves app data unless explicit data deletion is requested.
- The Portal has a complete CLI/API equivalent for its core operations.
- Existing system-layer tests remain green.
- Application-layer failures do not stop `agentd` or `gateway`.
