# RongOS Unix 系统层与 macOS 风格应用 Bundle 架构规格

> 日期：2026-12-20
> 状态：已批准的架构方向，待按实施计划逐阶段落地
> 关联规格：[系统架构蓝图](../../../CONTEXT.md)、[底座需求规格](../../../REQUIREMENTS.md)、[应用层架构设计](2026-12-17-rongos-application-layer-design.md)、[蓝图能力覆盖规格](2026-12-20-rongos-blueprint-coverage-design.md)
>
> 本文规定 RongOS 的系统层与应用层边界。内核层和系统层严格遵循 Unix 哲学。应用层参考 macOS 的 App Bundle、应用注册、能力授权、可选安装、应用数据隔离和事务升级模型，不把 Linux 发行版的 `.deb` 或 `.rpm` 作为应用层主要抽象。

---

## 1. 目标

本规格解决两个互相冲突的目标。

1. RongOS 的内核层与系统层必须保持小职责、可组合、文件化、可观察、最小权限和显式失败。
2. RongOS 的应用层需要支持软件工厂、MCP 工具、Agent Bundle、Skills、Rules、知识库、构件产线和部署适配器的可选安装、可拔插、可配置、可升级和可回滚。

最终边界如下。

```text
内核与系统层
  Unix 机制 + RongOS 稳定系统服务

应用层
  macOS 风格 App Bundle + App Registry + Capability Broker

工具和业务能力
  独立 App Bundle / MCP Server / Agent Bundle

用户入口
  CLI、Web、IDE 和外部编排器
```

应用层不能改变系统层的核心语义。系统层即使没有任何应用 Bundle，也必须能够启动、诊断、升级、恢复并运行基础 Agent 任务。

---

## 2. 非目标

本规格不要求：

- 把 RongOS 改造成 POSIX 全兼容发行版
- 在系统层引入需求管理、工作流、构件市场或行业业务
- 让 App Bundle 替换 `agentd`、`gateway`、`agsh` 或内核
- 让应用包通过 `postinstall.sh` 获得任意 root 执行能力
- 在应用层复刻 Debian 或 RPM 的完整依赖仓库语义
- 在第一阶段实现多机应用调度或跨节点迁移
- 把所有应用服务拆成独立进程后再开始应用包管理

应用层可以有中心化控制面，但其执行必须通过系统层公开接口、Tool Proxy、MCP、Agent Bundle 或受控外部适配器完成。

---

## 3. 分层边界

### 3.1 内核层

内核层只提供 Unix/Linux 机制和硬件承载能力：

- 进程和线程
- 文件描述符
- 文件和目录
- pipe、socket 和 Unix Domain Socket
- signal
- 用户、组和权限
- 调度和资源限制
- mount namespace、network namespace、seccomp 等隔离机制
- 块设备、网络设备和启动机制

内核层不得知道：

- Agent 角色
- 工作流阶段
- 模型供应商
- MCP
- 构件
- 需求
- 审批
- 门户
- 行业业务

### 3.2 系统层

系统层是 RongOS 的最小 Unix 风格运行时。

| 组件 | 单一职责 |
|---|---|
| `agentd` | Agent 生命周期、沙箱、配额、checkpoint、运行态恢复 |
| `gateway` | 模型调用、Token 账本、上游路由、流式输出和取消 |
| `agsh` | CLI、确定性命令、交互式输入和退出码 |
| `librongos` | 稳定 ABI/UDS 客户端接口 |
| `rongos-model` | 模型下载、校验、激活、换档和本地推理服务管理 |
| `health` | 可选系统服务 Agent，经公开 ABI 进行健康巡检 |

系统层不得承载：

- 需求和项目管理
- 应用工作流
- 构件市场
- Web 门户
- 领域工具实现
- 应用级发布策略
- 企业系统业务逻辑

### 3.3 应用层

应用层可以包含中心化控制面和产品级复杂度。

| 组件 | 职责 |
|---|---|
| `factoryd` | 空间、工作流、审批、资产、应用策略和控制面 API |
| `factoryctl` | 应用层完整 CLI |
| `toolsvc` | 可选知识库和工具服务 |
| Scheduler | 可选任务队列和应用级 Agent 编排 |
| Artifact service | 可选制品目录、版本和血缘 |
| Observatory | 可选应用指标、告警和反馈 |
| Portal | 可选 Web 客户端 |
| App Bundle plugins | 工具、助手、产线、知识库、发布器和领域能力 |

`factoryd` 可以在单节点阶段保持一个控制面进程，但内部接口必须按空间、工作流、工具、资产、制品、调度和观测边界拆分。具体工具实现不能直接内嵌为 `factoryd` 的业务代码。

---

## 4. 系统层 Unix 红线

### 4.1 单一职责

每个系统守护进程只能拥有一个系统职责。新增系统能力时必须先判断它是：

- Agent 运行机制
- 推理网关机制
- CLI 交互机制
- 模型供给机制
- 可选系统服务

无法归入以上类别的能力属于应用层或外部适配层。

### 4.2 可组合接口

系统层优先使用以下接口：

- stdin
- stdout
- stderr
- 退出码
- signal
- 文件和目录
- Unix Domain Socket
- JSONL 事件流
- 稳定的长度前缀 JSON RPC，仅用于需要结构化边界的 UDS 契约

核心系统工具必须支持人类可读输出和机器可解析输出。应用层不能强迫系统层依赖 Web、数据库或应用包注册表才能启动。

### 4.3 文件化状态

系统状态优先以文件、目录和 `/proc` 视图表达：

- checkpoint
- Agent entry
- runtime snapshot
- Token ledger
- 审计日志
- Agent 日志
- 模型 ready 文件
- 配置文件
- `/proc/fs/agents/<aid>`

所有持久化写入必须使用临时文件、`sync_all`、权限收紧和原子 `rename`。状态文件不能隐藏在应用门户私有数据库中。

### 4.4 机制与策略分离

系统层提供机制：

- 启动和终止 Agent
- 资源限制
- 沙箱隔离
- 推理调用
- 账本记账
- checkpoint 和恢复
- 日志和指标

应用层提供策略：

- 哪个角色能调用哪个工具
- 哪个阶段需要人工批准
- 哪个空间允许哪些资产
- 哪个应用可以启用哪些能力
- 哪个制品可以进入下一阶段

`agentd` 不解析应用策略。`gateway` 不解析业务审批。应用层不能通过私有后门绕过系统机制。

### 4.5 最小权限和显式失败

系统层必须保持：

- Agent 默认非 root
- Agent 默认无外网
- 工具调用经过 Tool Proxy 或 MCP
- 密钥只在授权服务侧可见
- 权限不足返回明确错误
- Token、墙钟和资源耗尽返回明确退出原因
- 挂载失败 fail-closed
- 上游不可用时按配置显式失败或显式回落
- 不把“没有结果”伪装成“成功”

### 4.6 可诊断性

系统层必须在没有 Portal 的情况下完成：

- 服务状态查询
- Agent 列表和详情查询
- Agent 日志查看
- 账本查看
- 健康检查
- 配置检查
- 版本检查
- 失败原因查看
- 服务停止、启动和恢复

CLI 和文件接口是基础入口，Portal 只能作为客户端。

---

## 5. RongOS App Bundle

### 5.1 应用内容模型

应用层采用 macOS 风格的不可变 App Bundle。

目录结构如下：

```text
Factory.app/
└── Contents/
    ├── Info.plist
    ├── MacOS/
    │   └── factory-main
    ├── Resources/
    ├── Frameworks/
    ├── PlugIns/
    ├── Tools/
    ├── Skills/
    ├── Rules/
    ├── MCP/
    ├── Agents/
    └── Services/
```

`Contents` 是只读应用内容。应用运行时不得把配置、缓存、日志、数据库或 checkpoint 写回 Bundle。

### 5.2 `Info.plist`

`Info.plist` 是应用 Bundle 的声明文件，采用 macOS 风格的 Property List 格式。

最低字段如下：

```xml
<key>CFBundleIdentifier</key>
<string>org.rongos.factory</string>
<key>CFBundleName</key>
<string>RongOS Software Factory</string>
<key>CFBundleVersion</key>
<string>1.0.0</string>
<key>CFBundlePackageType</key>
<string>RAPP</string>
<key>RongOSArchitectures</key>
<array>
  <string>x86_64</string>
  <string>aarch64</string>
</array>
<key>RongOSMainExecutable</key>
<string>Contents/MacOS/factory-main</string>
<key>RongOSCapabilities</key>
<array>
  <string>agent.spawn</string>
  <string>workspace.read</string>
  <string>tool.proxy</string>
</array>
```

必需字段：

- `CFBundleIdentifier`
- `CFBundleName`
- `CFBundleVersion`
- `CFBundlePackageType`
- `RongOSArchitectures`
- `RongOSMainExecutable`
- `RongOSCapabilities`

可选字段：

- `RongOSDependencies`
- `RongOSConflicts`
- `RongOSServices`
- `RongOSTools`
- `RongOSAgents`
- `RongOSSkills`
- `RongOSRules`
- `RongOSConfigSchema`
- `RongOSDataDirectory`
- `RongOSHealthCheck`
- `RongOSDefaultQuota`
- `RongOSUpgradePolicy`
- `RongOSRollbackPolicy`
- `RongOSContentDigest`
- `RongOSSignature`

### 5.3 应用能力

应用通过能力声明申请权限。能力名称使用稳定的点分层级命名。

基础能力示例：

```text
agent.spawn
agent.observe
model.chat
model.embedding
tool.proxy
workspace.read
workspace.write
shared.assets.read
artifact.read
artifact.publish
deployment.plan
deployment.apply
network.gateway
network.external
```

能力必须标记为以下一种授权级别：

- `automatic`：安装后可直接使用
- `admin_approval`：管理员批准后启用
- `user_confirmation`：每次高风险操作需要确认
- `sandbox_only`：只允许由受管 Agent 使用
- `gateway_only`：必须经过 `gateway`
- `read_only`：只允许读取

能力不等同于 root 权限。应用不能通过能力声明获得任意宿主命令执行权。

### 5.4 应用服务

Bundle 可以声明服务，但不能携带任意安装脚本。

示意字段：

```xml
<key>RongOSServices</key>
<array>
  <dict>
    <key>Name</key>
    <string>factoryd</string>
    <key>Executable</key>
    <string>Contents/MacOS/factoryd</string>
    <key>Mode</key>
    <string>on-demand</string>
    <key>User</key>
    <string>rongos-factory</string>
    <key>Capabilities</key>
    <array>
      <string>agent.spawn</string>
      <string>tool.proxy</string>
    </array>
  </dict>
</array>
```

应用管理器负责把声明转换为受控服务配置，设置：

- 用户和组
- `NoNewPrivileges`
- 文件系统访问范围
- 允许的地址族
- 日志目录
- 运行时目录
- 资源配额
- 启动方式
- 健康检查

Bundle 不允许携带任意 `preinstall`、`postinstall` 或 shell hook。

---

## 6. 应用目录与数据隔离

应用内容与应用数据必须分离。

```text
/Applications/<AppName>.app/              系统级 App Bundle
/Users/<user>/Applications/<AppName>.app/ 用户级 App Bundle

/var/lib/rongos/apps/<app-id>/            应用持久数据
/var/cache/rongos/apps/<app-id>/          应用缓存
/var/log/rongos/apps/<app-id>/            应用日志
/run/rongos/apps/<app-id>/                应用运行态
/etc/rongos/apps/<app-id>/                管理员配置
```

规则如下：

- `/Applications` 中的 Bundle 只读
- Bundle 不保存运行时状态
- 卸载应用默认保留 `/var/lib/rongos/apps/<app-id>`
- 删除应用数据必须是单独的显式操作
- 用户级应用不能修改系统级应用
- 应用服务只能访问自己的数据目录和获授权的共享只读目录
- 应用不得默认访问用户 Home、系统密钥和任意宿主路径

---

## 7. 应用注册与管理器

### 7.1 `rongos-app`

新增应用管理 CLI，主要面向 App Bundle，不面向系统基础包。

```text
rongos-app list
rongos-app info <app-id>
rongos-app register <path.app>
rongos-app verify <app-id|path.app>
rongos-app install <path.app|path.rapp>
rongos-app remove <app-id>
rongos-app enable <app-id>
rongos-app disable <app-id>
rongos-app launch <app-id>
rongos-app stop <app-id>
rongos-app upgrade <path.app|path.rapp>
rongos-app rollback <app-id>
rongos-app doctor <app-id>
```

安装、启用和启动分离：

```text
register → verify → install → configure → enable → launch
```

默认行为：

- 安装后不自动启动
- 不自动获得网络权限
- 不自动获得宿主目录权限
- 不自动注册常驻服务
- 不自动修改系统配置
- 禁用不删除 Bundle
- 卸载默认保留数据
- 启动失败保留诊断日志

### 7.2 应用注册表

注册表是应用发现和状态查询的索引，不是应用运行时业务数据库。

建议路径：

```text
/var/lib/rongos/apps/registry.json
```

每个注册项包含：

- App ID
- 当前 Bundle 路径
- 版本
- 架构
- enabled
- service 状态
- 内容摘要
- 签名状态
- 安装时间
- 更新时间
- 数据目录
- 配置目录

注册表更新必须采用 WAL 或临时文件 + `sync_all` + 原子 `rename`。损坏时应用管理器拒绝启用受影响应用，并保留原文件供诊断。

### 7.3 应用版本

应用支持 side-by-side 版本：

```text
/Applications/factory.app/Contents/Versions/1.0.0/
/Applications/factory.app/Contents/Versions/1.1.0/
```

当前版本通过原子引用或注册表字段切换。升级失败时恢复旧版本引用，不直接删除失败版本。

---

## 8. 应用分发形态

### 8.1 App Bundle

`<AppName>.app` 是应用的实际安装和运行对象。

适合：

- 软件工厂
- MCP 工具集
- AI 助手 Bundle
- Skills 和 Rules
- 知识库
- 构件产线
- 测试和安全工具
- 运维和观测工具

### 8.2 RongOS App Image

`<AppName>.rapp` 是离线分发容器，可以携带一个或多个 App Bundle。

它只负责传输和校验，不直接拥有系统服务权限。解包后仍然通过 `rongos-app install` 注册和安装 Bundle。

### 8.3 系统层交付包

系统层继续使用当前交付方式：

- deb
- rpm
- 签名 tarball
- raw image
- QEMU/PC/板卡镜像

这些格式仅用于：

- 内核
- initramfs
- `agentd`
- `gateway`
- `agsh`
- `librongos`
- `rongos-model`
- 系统服务
- 驱动和固件

系统层包和应用 Bundle 不能互相替代。

---

## 9. 应用插件契约

应用 Bundle 可以携带以下插件类型：

- Tool Plugin
- MCP Server
- Agent Bundle
- Skill
- Rule
- Knowledge Backend
- Embedding Backend
- Build Tool
- Test Tool
- Security Scanner
- Deployment Adapter
- Observatory Adapter
- Factory Line Pack

每个插件都必须声明：

- 插件 ID
- 版本
- 所属 App ID
- transport
- 入口
- capabilities
- 默认配额
- 输入制品类型
- 输出制品类型
- 数据根目录
- 健康检查
- 兼容版本
- 失败语义
- 审计字段

`factoryd` 只发现、校验、授权和调用插件。插件实现由独立进程、MCP 服务或 `agentd` 受管 Agent 承载。

---

## 10. 系统包与应用 Bundle 的边界

| 能力 | 系统层包 | 应用 Bundle |
|---|---:|---:|
| `agentd` | 允许 | 禁止替换 |
| `gateway` | 允许 | 禁止替换 |
| `agsh` | 允许 | 可提供应用命令，但不能覆盖系统命令 |
| 内核、initramfs、驱动 | 允许 | 禁止 |
| 软件工厂 | 不默认进入底座 | 允许 |
| MCP 工具 | 仅系统必需工具 | 允许 |
| Skills、Rules | 系统默认集可选 | 允许 |
| 构件产线 | 禁止进入 L1 | 允许 |
| 知识库和 Embedding | 禁止进入 L1 | 允许 |
| Web Portal | 禁止进入 L1 | 允许 |
| 行业业务应用 | 禁止进入 L1 | 允许 |

---

## 11. 升级、回滚和数据迁移

应用升级流程：

```text
获取新 Bundle
  ↓
验证签名、内容摘要、架构、系统版本和依赖
  ↓
安装到新版本目录
  ↓
检查配置 Schema 和能力授权
  ↓
执行只读健康检查
  ↓
创建注册表和服务配置备份
  ↓
原子切换当前版本引用
  ↓
启动或重启应用服务
  ↓
执行服务健康检查
  ↓
确认新版本
```

失败流程：

```text
停止新版本
  ↓
恢复旧版本引用
  ↓
恢复旧服务配置
  ↓
保留失败 Bundle 和诊断日志
  ↓
记录回滚事件
```

数据迁移规则：

- 数据迁移必须声明来源版本和目标版本
- 迁移前必须创建备份或可逆快照
- 不可逆迁移必须在启用前明确失败
- 应用服务启动失败不能删除旧数据
- 仅删除 Bundle 不删除应用数据

---

## 12. 对现有 RongOS 的影响

### 保持不变

- `abi` 和 `librongos` 的系统原语边界
- `agentd` 生命周期、沙箱、配额和 checkpoint
- `gateway` Token 账本、模型路由、SSE 和取消
- `agsh` 的确定性 CLI 和任务入口
- `rongos-model` 的系统级模型供给职责
- 系统级 deb、rpm、tarball 和镜像交付

### 需要新增

- `rongos-app` 应用管理器
- App Bundle manifest 校验
- 应用注册表
- 应用目录和数据目录管理
- 应用能力授权模型
- 应用服务声明和受控服务注册
- Bundle 签名和内容摘要验证
- App Image 离线分发格式
- 应用版本切换和回滚
- 应用插件发现和启用状态

### 需要调整

- `deploy/install-factory.sh` 从直接安装应用服务，逐步迁移为安装或注册 `factory.app`
- `factoryd` 将应用发现、工具注册和插件加载改为读取应用注册表
- `factoryd` 的业务模块保持应用层边界，不进入系统服务
- `factory/web` 作为可选 Portal Bundle
- `toolsvc` 作为可选 Knowledge App Bundle
- 五态工具清单从系统固定目录迁移为已启用 App Bundle 的插件清单
- 统一记录 App ID、插件 ID、版本、能力、制品和审计来源

---

## 13. 验收门禁

### 系统层

- [ ] 不安装任何应用 Bundle，系统可以启动并运行基础 Agent
- [ ] `agentd` 不依赖 `factoryd`、Portal 或应用注册表
- [ ] `gateway` 不依赖业务应用状态
- [ ] 系统服务可以只用 CLI、文件和 Socket 诊断
- [ ] 系统层没有需求、工作流、构件或门户类型
- [ ] 系统层核心服务崩溃不会被应用包管理器静默接管
- [ ] 系统层保留明确退出码、错误码和文件化状态

### 应用 Bundle

- [ ] 签名错误的 Bundle 不能注册或启用
- [ ] 架构不匹配的 Bundle 不能安装
- [ ] 能力未授权的 Bundle 不能调用对应工具
- [ ] 应用数据不会写入 Bundle 内容目录
- [ ] 应用默认不自动启动
- [ ] 禁用应用不会影响系统层和其他应用
- [ ] 卸载应用默认保留数据
- [ ] 应用服务不能携带任意安装脚本
- [ ] 应用工具不能绕过 `agentd`、`gateway` 和 Tool Proxy
- [ ] 应用升级失败会恢复旧版本
- [ ] 数据迁移失败不会破坏旧版本
- [ ] `factoryd` 能发现、启用和停用应用插件

### 产品层

- [ ] Portal 是可选 Bundle，不是系统启动依赖
- [ ] `factoryctl` 可以完成 Portal 的核心操作
- [ ] Tool、Skill、Rule、Agent 和产线都可以独立安装和移除
- [ ] 应用插件可以独立升级和回滚
- [ ] 应用包可以在没有网络时通过 `.rapp` 离线安装
- [ ] 应用包的状态、权限、版本和健康信息可通过 CLI 查询

---

## 14. 设计结论

RongOS 采用以下最终边界：

> 内核与系统层是严格 Unix 风格的稳定基础。应用层采用 macOS 风格的 App Bundle、应用注册、能力声明、可选安装、应用数据隔离和事务升级回滚。Linux 的 `.deb`、`.rpm` 和镜像服务于系统层交付，不能成为应用层的主要产品抽象。
