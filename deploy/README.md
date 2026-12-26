# rongos 用户态安装（deb / rpm / tarball）

1.0 的用户态形态把 rongos 装进已有的 Linux 发行版。两个包：

| 包 | 内容 | 依赖 |
|---|---|---|
| `rongos` | 底座：`rongos-agentd`、`rongos-gateway`、`agsh`、`rongos-app`、11 个内置 Agent、`rongos-model`、`/usr/lib/rongos/llama-server` 与三个 systemd 单元（`rongos-agentd`、`rongos-gateway`、`rongos-llama`） | `systemd`（deb 另需 `adduser`，rpm 另需 `shadow-utils`） |
| `rongos-factory` | 应用层：`factoryd`、`factoryctl`、`rongos-toolsvc`、Web 门户、工具清单与两个 systemd 单元 | `rongos (= 1.0.0)`、Bash、Python 3 |

> **应用层状态**：`rongos-factory` 随 1.0 交付是用户已批准的裁定，但它的 P1–P6 生产门禁尚未全部通过，状态仍是 alpha
> （见 [REQUIREMENTS.md](../REQUIREMENTS.md) §8）。装上并启用它不等于它已可生产使用；镜像形态里应用层同样随开机自启。

## 安装前检查

三种安装方式（deb、rpm、tarball 里的 `deploy/install-*.sh`）在动手之前都检查三件事，任何一项不满足就报错退出、不留半截安装：

1. PID 1 是 `systemd`；
2. cgroup v2 已挂载（`/sys/fs/cgroup/cgroup.controllers` 存在）；
3. CPU 架构与包一致。

## 安装

```sh
# Debian / Ubuntu
sudo dpkg -i rongos_1.0.0_amd64.deb rongos-factory_1.0.0_amd64.deb

# Rocky / Alma / RHEL
sudo dnf install ./rongos-1.0.0-1.x86_64.rpm ./rongos-factory-1.0.0-1.x86_64.rpm

# 任意发行版（Arch 等）：必须先 cd 进解压目录，安装脚本按当前目录找 agents/ 与 deploy/
tar -xzf rongos-1.0.0-linux-x86_64.tar.gz
cd rongos-1.0.0-linux-x86_64 && sudo ./deploy/install-host.sh ./bin && cd ..
tar -xzf rongos-factory-1.0.0-linux-x86_64.tar.gz
cd rongos-factory-1.0.0-linux-x86_64 && sudo ./deploy/install-factory.sh ./bin && cd ..
```

应用 Bundle 也可以独立注册和安装。安装只注册、校验和生成受控服务声明，默认保持禁用状态，不会运行 Bundle 入口：

```sh
sudo ./deploy/install-app.sh ./factory.app
# 离线安装也可使用下列入口
sudo ./deploy/install-app.sh ./portal.rapp
sudo ./deploy/uninstall-app.sh org.rongos.factory
```

`install-factory.sh` 使用 `packaging/build-rongos-app.sh` 构建 `factory.app` 和 `toolsvc.app`。tarball 安装需要 Bash 和 Python 3。deb 与 rpm 将组装输入放在 `/usr/share/rongos`，并在安装时调用相同的脚本。已有 App ID 走 `rongos-app upgrade`，失败时脚本返回非零。两个应用各自提交升级，后一个失败时前一个可能已经升级。`agentd`、`gateway` 和 `llama-server` 仍由系统包管理。

首次导入前脚本会停用旧服务，临时屏蔽两个旧单元并核实其已停止，无法确认时中止。原有本地单元保留为 `.legacy`；导入失败后保持屏蔽，重试成功后仅替换安装器创建的屏蔽链接。卸载核实服务已停止后可清理这些链接，管理员创建或替换的屏蔽保持不变。快照与 WAL 成对迁移或成对保留在备份中。首次安装会保留旧文件并复制工厂状态、审计日志、空间、工作区、共享资源、工具清单、身份和令牌到 `/var/lib/rongos/apps/org.rongos.factory`。`factoryd.env` 原文保留为 `legacy-factoryd.env`，门户监听设置写入 `/etc/rongos/apps/org.rongos.factory/service.env`。工厂按状态文件所在目录查找 `audit.jsonl` 和 `spaces/`。知识库和令牌也复制到 `org.rongos.toolsvc` 的数据目录，各应用读取本地副本。已有数据冲突时保留应用副本，首次导入的旧工具清单优先，另一份存入 `legacy-backups/`。升级保留管理员设置和已编辑清单。

首次迁移只把能确认是旧格式的 `/var/lib/rongos/gateway/ledger.json` 复制为工厂的 `gateway-ledger.json`，供离线查阅。旧快照须包含 `accounts` 或 `space_tokens` 表，允许带空的 `reconciliations` 列表。若同目录有 `ledger.usage` 或 `ledger.usage-lock`，或快照含 `usage`、对账记录、未知字段或损坏内容，脚本会跳过账本，原件留在网关，工厂目录和冲突备份都不会收到副本。已有的工厂历史文件保持原样。历史副本不参与实时准入、定价和指标。

只读计量需要另行授权，安装脚本不会开通服务或代配身份。管理器的应用配置目录维持 0700，不在其中放读者配置。服务单元会遮蔽 `/etc/rongos` 和 `/run/rongos`，故单独建立 `/etc/rongos-factory-usage`（root:rongos-factory 0750），`client.json` 使用 root:rongos-factory 0640；以服务 UID 验证可读。由管理员在根用户控制、无组写和其他人写权限、无符号链接的 `/etc/rongos-factory-usage/client.json` 放置网关授权文件 `RONGOS_USAGE_CONFIG` 中的 **client 对象本身**（不复制 owners 或账本），允许独立工厂服务账户读取。`service.env` 中的 `RONGOS_FACTORY_USAGE_CONFIG` 指向此文件。客户端必须使用服务进程的非零 `reader_uid`，且不同于 `gateway_uid`，socket 两端均填 `/run/rongos-factory-usage/usage.sock`。每次开机先由受信管理者建立 `/run/rongos-factory-usage`，属主为网关 UID、组为 rongos-factory、模式 2750；setgid 让网关创建的 0660 套接字继承读者组。只用此专用只读 UDS，不给应用挂通用网关、账本或管理套接字；账期、授权代次、epoch、scope、空间全集及超时等与服务端一致。部门池必须覆盖全部当前及归档空间。先核实历史累计、在途登记和未决请求，再开通；无可信来源时保留无池派发，有池返回 EAGAIN。单控制面部署，须与业务快照一起备份和恢复状态文件旁的 `factory.state.usage-v1/` 和 `factory.state.usage-initialized`；换代、账户复用、丢失或不确定启动结果须停用并由运维对账，禁止删检查点重置。

网关使用 0700 私有账本目录，仅在已预置专用运行目录时允许写入计量套接字。授权字段、新账初始化和停机对账见[网关计量说明](../gateway/USAGE.md)。正式工厂服务仍受激活门禁限制。取样还需要独立核对运行实例，当前托管单元无法访问通用 agentd 端点，未接通受限实例证明时返回 `EAGAIN`。不要为此放开通用管理套接字或改用 root 运行工厂。

用 `factoryctl budget <space_id>` 查询，`factoryctl efficiency` 查看 `usage.status` 和 `usage.seq`。有池直接派发用 `factoryctl dispatch-once <request_id> <space_id> ai_req <workspace> <prompt> [tokens]`；重试传相同身份、标识和内容，回执不是新授权。旧 `DispatchTask` 无客户端请求标识，每次都是独立任务，不适合自动重试。


安装后服务**不自动启动**（`rongos-llama.service` 是例外：它随包启用，没有模型时空转，见下节）。没有外网 key 也能启动，只是外网 LLM 调用不可用（网关会打一行警告）；放好密钥再启动：

```sh
printf '%s' "$YOUR_API_KEY" | sudo tee /etc/rongos/secrets/llm_key >/dev/null
sudo chmod 600 /etc/rongos/secrets/llm_key
sudo systemctl enable --now rongos-agentd rongos-gateway
# 管理员审核授权后，再分别启用应用和服务
sudo rongos-app enable org.rongos.toolsvc
sudo systemctl enable --now rongos-toolsvc
```

管理员授权文件为 `/etc/rongos/app-approvals/<app-id>.json`，由 root 持有，权限 0600。文件中列出管理员同意的能力。toolsvc 的 HTTP 监听需要 `["network.external"]`。工厂连接本机 HTTP 服务和使用门户也需要此能力，并要求审核 `agent.spawn`、`agent.observe`、`deployment.plan` 和 `deployment.apply`。安装脚本不签发授权。兼容单元使用 `rongos-app is-enabled`，实际服务使用 `rongos-app check-service` 同时复核授权、服务名、包含版本的 Bundle 摘要及渲染声明摘要。启动检查在锁内准备以摘要命名的只读副本，服务只挂载这份副本；升级、回滚后必须重新发布匹配的单元，旧单元不能用于启动新版本。旧副本随版本历史在卸载时清除。

安装器为工厂和工具服务分别使用 `rongos-factory` 和 `rongos-toolsvc` 系统账户，不向普通 worker 账号授予读取凭据或工厂状态的权限。离线安装需要先在目标环境中准备好这两个独立账户。`--migrate-legacy` 可先于安装执行；后续安装会核对并修复已导入文件的服务账户归属。Debian 升级在 `preinst` 阶段核实旧服务已停止，已迁移的兼容单元保留管理员的启用状态。

**工厂控制面当前禁止启动。** 独立 UID 用于保护文件，不代表有权控制 agentd 的其他进程。即便管理员批准全部能力，`rongos-app enable org.rongos.factory` 及服务启动检查也会拒绝，直至提供可验证且受限的 agentd 控制身份。未向应用挂载通用 agentd 套接字，toolsvc 可独立启用。

工厂加载应用数据时在 WAL 重放后按类型迁移工单和工具授权中的旧工作区路径，写入新快照后才恢复授权；不会替换描述或审计文本。`install-host.sh` 独立安装 `rongos-app`，无需安装工厂即可注册其他 Bundle。首次安装中断在注册之后可用相同内容重试；重装同版本时校验已装内容，拒绝同版本不同内容。升级保留旧服务清单直至停止并移除废弃单元。卸载时配置、缓存、日志在各自目录内暂存，`/run` 下的临时文件在提交后就地清理。

`factoryctl` 和客户端优先读取 `RONGOS_FACTORY_SOCK`，默认检测 `/run/rongos/apps/org.rongos.factory/factoryd.sock`，没有应用套接字时使用旧路径。示例命令为 `sudo /Applications/org.rongos.factory.app/Contents/MacOS/factoryctl space ls`。

### 受控知识检索与工单引用

以下配置供已有受限控制身份的独立部署和隔离联调使用。上面的工厂启动门禁仍然有效。默认安装不启用受控检索。先按[受控知识库说明](../toolsvc/controlled-kb.md)准备每个空间的独立许可和私有原件，校验清单。工具服务的受审服务声明需加 `--kb-catalog` 和清单绝对路径，使用独立的原件和索引目录，按版本重新打包、审核、安装。保持 `org.rongos.toolsvc` 的 `rongos-kb-docs` 插件和实际监听地址一致，例如 `http://127.0.0.1:9200/mcp`。该端口必须由可信服务独占。插件的 `auth_token_file` 只指向发现令牌，勿写查询密钥。禁止将受控原件放进默认公开库。

在 factoryd 的受信环境中同时设置 `RONGOS_MANAGED_KB=1` 和 `RONGOS_FACTORY_CONTROLLED_KB=1`。使用绝对 `RONGOS_FACTORY_STATE` 路径。在状态文件同级建 `kb-private/`，归 factoryd 账户，权限 0700，路径不含符号链接，上级仅由该账户或 root 管理。使用独立 UID 隔离 worker，禁止把目录放入工作区、共享区、插件或 Web 根。受控模式禁止同 UID 的 MCP stdio 调用和探活，其他工具可使用隔离账户下的 HTTP 服务。

单独设置 `RONGOS_MANAGED_KB=1` 只管理插件来源。独立受控部署需要可验证的受限 agentd 控制身份，禁止挂载通用 agentd 套接字。先在 `RONGOS_FACTORY_MEMBERSHIPS` 指定的成员目录文件中登记组织、所属部门和有效成员，核对空间树的项目归属与工单作者。确保 factoryd 能读取受信的 PID、AID 和派发标签导出。

受控派发须使用支持 `--private-output` 的同版 worker。确认 worker 沙箱内能以相同绝对路径访问 factoryd 实际监听的 UDS，可用 `RONGOS_FACTORY_SOCK` 显式指定。factoryd 以 `--tool-proxy` 传入该路径。父目录需可遍历，worker 须属于 `RONGOS_FACTORY_SOCK_GROUP`（默认 `rongos-agent`），套接字应为 0660。若回退到 0600，先修正属组。以 worker 身份核实 `ListTools` 列出 `kb_search` 且真实查询可达，再接入业务。勿将 worker 加入服务账户的私有文件属组。

在 `kb-private/` 目录写 `routes.json` 和各空间的 `.key` 文件，均为服务账户的 0600 单链接普通文件。示例中的摘要应替换为已审核注册记录的 `digest` 原值和 Toolsvc 对应 grant 的 `token_sha256`。配置最多 256 KiB。组织、实际项目、空间三元组必须唯一，不允许通配、共用文件名或共用令牌摘要。

```json
{
  "url": "http://127.0.0.1:9200/mcp",
  "bundle_digest": "已核验的注册摘要",
  "grants": [
    {"organization":"alpha", "project":"p", "space_id":"p", "file":"project-p.key", "token_sha256":"查询令牌的 SHA-256"}
  ]
}
```

`project-p.key` 固定两行，第一行为 `kb-v1`，第二行为对应主体的 64 位小写十六进制查询令牌，两行均以 LF 结束。通过受保护的文件交付，勿放入命令行或环境变量。启动后由管理员执行 `factoryctl app reload`，再派发新工单。仅当前工单作者仍是成员的已核验派发可调用 `kb.docs` 的 `kb_search`。没有匹配配置、插件变更或校验失败时拒绝。轮换时先在 Toolsvc 校验并原子发布撤销旧授权的新清单，再以新文件名写入密钥，原子替换路由后移除旧文件。过渡期查询可能被拒绝，完成后重新查询。发现令牌单独轮换并重启 Toolsvc。

Portal 顶栏使用原有 Bearer。先查版本，服务端在 `KnowledgeActions` 中返回登记权限 `edit` 和按 `KnowledgeVersions` 顺序排列的逐版本操作 `versions`。写入时重新核权，不能自审。知识与经验管理区对应三个认证 POST 接口，路径为 `/api/v1/knowledge/list`、`/api/v1/knowledge/change`、`/api/v1/knowledge/history`，请求体与下面的 `--json` 一致。编辑后依次测试、由其他人批准、由运维启用。技能用于后续派发，规则立即作用于工具调用。停用用 `disable`，恢复曾启用的低版本用 `rollback`。

```sh
factoryctl knowledge list --json '{"organization":"alpha","space_id":"p"}'
factoryctl knowledge change --json '{"organization":"alpha","space_id":"p","kind":"skill","id":"recovery-guide","version":2,"op":{"edit":{"app_id":"org.example.kit","resource":"next","ticket":"case"}}}'
factoryctl knowledge change --json '{"organization":"alpha","space_id":"p","kind":"skill","id":"recovery-guide","version":2,"op":"test"}'
factoryctl knowledge history --json '{"organization":"alpha","space_id":"p","workflow_id":"wf"}'
```

历史小响应为 `KnowledgeContexts`。超过 8 MiB 返回 `KnowledgePage.contexts`，在原请求加 `offset`，取上一页的 `next_offset` 继续，直至为空。每次派发累计 256 份回执后拒绝新检索，`searches` 的引用与计量元数据合计最多 1 MiB。已收到计量回执但终审未通过时，`discarded` 在原派发下单独保留回执号和用量，不保留命中。在途费用即使超限也保留，按回执号去重。检索和历史复查均使用插件声明的调用时限。查阅时用隐藏路径前缀复核可见集版本，不调用向量模型。授权失效、规则拒绝、服务不可用或可见集变化时隐藏对应检索记录，即使其中部分原件仍可读。原始检索内容不会从历史重放。旧版本记录保存在受保护的状态与 WAL 中，限制备份访问。

factoryd 在候选返回后核对派发和路由，放锁向同一主体请求 `rongos/kb_revision`，再加锁复核本地身份、授权和版本。文档授权以 Toolsvc 末次读取清单并校验通过为准。服务端先结束确认会话，客户端无需再次 DELETE。该确认与本地交付之间没有跨进程发布屏障。需要严格串行时应先暂停新请求、排空在途任务再发布。受控派发及无法确认来源的旧日志不进入重试或下一阶段提示，需重新检索。配套升级 Toolsvc、factoryd 和 worker，旧服务缺少确认方法时拒绝交付。旧 WAL 可读，未绑定当前主体摘要的旧检索记录仅保留在受保护的历史中。升级前保留同一时点的快照与 WAL，只在配套副本上回滚。

### 事务恢复与离线安装

`install-app.sh` 在注册或切换版本前记录部署意图。若在管理器提交后中断，重试安装或卸载会先根据注册表完成待发布版本。服务重载失败时保留事务日志，恢复控制器后重试原命令。请保留 `/var/lib/rongos/apps/` 下的 `.publication-transactions`、`.published-units` 和 `.compatibility-units`。`.compatibility-preserved.json` 只记录上次保留的管理员文件，不能授权删除。

- 若报告 `missing or incomplete compatibility inventory`，请保留 `.rongos-mask` 和对应服务链接，核对管理员变更，从同一次部署的可信备份恢复完整的 `.compatibility-units` 后再重试。仅凭同名文件或屏蔽链接无法确认所有权。
- 若报告 `unowned effective fragment`，用 `systemctl show -p FragmentPath -p LoadState -p ActiveState -p UnitFileState <单元名>` 检查实际生效的服务。安装器不会停用来自其他路径的同名服务。
- 若服务文件与清单同时缺失，卸载仍须向 systemd 确认每个声明的服务均已停止且未启用或不存在。控制器不可用时卸载中止，恢复连接后可重试。

`.rapp` 是 gzip 压缩的 tar 文件。安装器要求 `manifest.json` 位于首项，最多 1 MiB，后续至多 100000 个成员、合计 4 GiB。仅接受普通文件和目录，先核对全部 Bundle 的 ID、版本、架构与摘要，再逐个安装。摘要用于完整性检查，来源可信度需要另行确认。命令行直接使用 `rongos-app install` 或 `upgrade` 时只处理生命周期，部署脚本另行管理 systemd。

### 无 Portal 操作

```sh
factoryctl --jsonl space create department team Team - 5000
factoryctl --jsonl workflow ls
factoryctl --jsonl asset search
factoryctl --jsonl tool health
factoryctl --jsonl audit ls
factoryctl --jsonl app reload
factoryctl --jsonl app resources
factoryctl --jsonl model status
```

空间、工作流、工具、审计和应用命令经本地套接字访问 `factoryd`。`model` 以当前用户权限调用 `rongos-model`，复用门户参数校验。`compliance desensitize` 从标准输入读取文本。`--jsonl` 每次输出一条 JSON，退出码 0 表示成功，1 表示操作失败，2 表示用法错误。

`RongOSAgents` 指向 `Contents/Agents/` 下含 `manifest.toml` 的 Agent 目录。`RongOSSkills` 和 `RongOSRules` 分别指向 `Contents/Skills/` 和 `Contents/Rules/` 下的非空 UTF-8 文件。`RongOSFactoryLines` 指向 `Contents/PlugIns/` 下的 TOML 文件，其中 `id` 是产线标识，`slots` 是本应用提供的工具槽位列表。加载时验证这些声明并记录来源。启用、禁用、升级、回滚或卸载后，执行 `app reload` 以刷新工厂目录。

## 模型供给（线 2）

底座包带 `rongos-model` 与对应架构的静态 `llama-server`（`/usr/lib/rongos/llama-server`），**不带模型**：模型按需下载。`rongos-llama.service` 随包启用：`ExecStart=/usr/bin/rongos-model serve`，以 `rongos-agent` 运行，`RuntimeDirectory=rongos/models`、`LogsDirectory=rongos/models`、`Environment=RONGOS_LLAMA_BIN=/usr/lib/rongos/llama-server`、`Environment=RONGOS_MODEL_LOG_DIR=/var/log/rongos/models`；没有模型时它空转，装了模型不用重启它。它独占 `/var/log/rongos/models/`（`llama.log`、`llama-task.log`），因为 `rongos-gateway` 与 `rongos-agentd` 以 root 声明同一个 `LogsDirectory=rongos`，systemd 每次启动都会把目录 chown 给该单元的用户，三者共用会让 `rongos-llama` 随机失去写权限（计划裁定 P-9）。`model.log` 不在这个目录：只有命令行写操作会追加它，以 root 执行的命令行 `rongos-model` 按缺省写 `/var/log/rongos/model.log`，`serve` 从不碰它。

### 装模型

模型目录是 `/var/lib/rongos/models`（root:root 0755，模型文件 0644），**安装模型要 root**：

    sudo rongos-model list                # 各档是否已装、硬件够不够、是否激活
    sudo rongos-model install 8b          # 下载 → SHA-256 → 落盘 → 激活；门槛不达标退出码 3，--force 放行
    sudo rongos-model use 30b             # 换档；use --none 停用任务槽
    sudo rongos-model status              # 两个槽位、路由、回落目标、外网配置、硬件(要读 0640 的 gateway.env)

装好后任务槽在 `127.0.0.1:8902` 提供服务（系统槽 `127.0.0.1:8901` 只给命令翻译用），`rongos-model status` 报 `task slot=ready`。换档后新档加载期间 `rongos-model status` 报任务槽 `loading`，不是 `down`；网关不检查本地是否就绪，本地是否可用只看 `RONGOS_LLM_LOCAL_UPSTREAM` 有没有设，而 `rongos-model` 在激活时就写了它（早于新档就绪），所以换档期间落到本地的调用会失败，直到任务槽就绪。

### 网关的路由键

`gateway.env` 里由 `rongos-model` 管的键：

| 键 | 含义 |
|---|---|
| `RONGOS_LLM_ROUTE` | `remote-first`（缺省）/ `remote-only` / `local-first` / `local-only`；`rongos-model route <值>` 写它 |
| `RONGOS_LLM_LOCAL_UPSTREAM` | 有激活的任务档时是 `http://127.0.0.1:8902/v1/chat/completions`，没有就删掉 |
| `RONGOS_LLM_LOCAL_MODEL` | 任务档 id；本地调用一律用它，忽略调用方给的 `model=` |

路由三键**文件里有就用文件，没有才看环境变量**（这样 `rongos-model` 写文件后能真正改变路由）；其余键环境变量优先于文件。网关启动时读 `RONGOS_LLM_ENV_FILE` 指向的文件，缺省 `/var/lib/rongos/gateway.env`，不存在就取 `/etc/rongos/gateway.env`；`rongos-gateway.service` 把它钉成 `/etc/rongos/gateway.env`。`RONGOS_LLM_FALLBACK_LOCAL` **不再读**：没设 `RONGOS_LLM_ROUTE` 时，有 `RONGOS_LLM_LOCAL_UPSTREAM` 就是 `remote-first`，否则 `remote-only`。

`rongos-model` 写的文件与网关读的文件由两个不同的变量决定：`rongos-model` 认 `RONGOS_GATEWAY_ENV`，没设时 `/var/lib/rongos/gateway.env` 存在就用它，否则 `/etc/rongos/gateway.env`；它**不认** `RONGOS_LLM_ENV_FILE`。网关认 `RONGOS_LLM_ENV_FILE`（用户态的 unit 钉在 `/etc/rongos/gateway.env`）。两者不一致时，`rongos-model` 写完自己的文件、照常给网关发 SIGHUP、退出码 0，但改动不会生效；为此它会在写完之后打一行警告：

    rongos-model: 警告:网关读的是 {gw},本工具写的是 {mine};这次改动不会生效(网关认 RONGOS_LLM_ENV_FILE,本工具认 RONGOS_GATEWAY_ENV)

带 `--no-signal` 时不打这行警告（那时本工具本来就不通知网关；装机脚本写目标盘的 `gateway.env` 用的就是它）。

默认安装下两者一致：用户态没有东西会创建 `/var/lib/rongos/gateway.env`；镜像里 `rongos-model` 的 `--gateway-env` 由装机脚本传。

### 热重载与 pid

`rongos-model` 改完路由键后，按 `RONGOS_LLM_PID_FILE`（缺省 `/run/rongos/gateway.pid`）里的 pid 给网关发 `SIGHUP`；网关重读 env 文件、原子替换配置，在途请求继续用旧配置（`RONGOS_LLM_PROBE` 与 `RONGOS_GATEWAY_METRICS_ADDR` 不受重载影响）。手动重载：

    sudo kill -HUP "$(cat /run/rongos/gateway.pid)"

网关没在跑时 `rongos-model` 的退出码是 `5`：配置已写，下次启动生效。

### 可观测

- 指标新增 `rongos_gateway_local_first_total` 与 `rongos_gateway_local_only_total`（`local-first` / `local-only` 路由的调用计数）；原有的 `rongos_gateway_fallback_local_total` 保留。
- 审计日志每条记录多一个 `upstream` 字段（`remote` / `local` / `none`）：`none` 表示这次调用没有成功用到任何上游——配额拒绝、鉴权拒绝、无可用上游，或上游调用失败（试过的两边都没成功）。账本同样记上游（只记结算的调用：成功的，或已取消但已经产生了 token 的；`remote` / `local`），token 记账不变，本地也记 token。
- 网关在 stderr 打固定行：`gateway: route=<r> local=<url|none> local_model=<id|none>`（启动与每次重载后各一次）、`gateway: fallback remote->local aid=<n> reason=<…>`、`gateway: llm done aid=<n> upstream=<remote|local> route=<r>`。
- 升级后要让新的 `llama-server` 生效：`sudo systemctl restart rongos-llama`。

## 升级

直接装新版本的包。升级**不重启**正在运行的服务；需要新版本生效时由你自己决定何时重启：

```sh
sudo systemctl restart rongos-agentd rongos-gateway
# 仅当已授权并启用 toolsvc 时执行
sudo systemctl try-restart rongos-toolsvc
```
- 升级前把 key 内联写在 `/etc/rongos/gateway.env` 里（`RONGOS_LLM_API_KEY=…` 或 `RONGOS_ANTHROPIC_KEY=…`）的：线 2 起单元不再把这个文件导进网关的进程环境，网关改为自己读它，这三个键仍然有效（环境变量优先，其次文件）。`gateway.env` 里的 `RONGOS_ANTHROPIC_KEY_FILE` 例外——单元钉死了同名环境变量 `/etc/rongos/secrets/anthropic_key`，请把 key 放到那个路径。

## 卸载

```sh
sudo dpkg -r rongos-factory rongos          # 或 sudo dnf remove rongos-factory rongos
```

tarball 形态（在解压目录里）：

```sh
sudo ./deploy/install-factory.sh --uninstall
sudo ./deploy/install-host.sh --uninstall
```

安装脚本将应用单元清单写入 `/var/lib/rongos/apps/.published-units/<app-id>`，将兼容单元和迁移期间的临时屏蔽记录写入同目录下的 `.compatibility-units`。每行以单元名开头，后面依次记录设备号、inode、UID、GID、权限和 SHA-256 摘要或屏蔽标记。脚本保留管理员设置的屏蔽和替换文件。遇到同名文件且无法确认所有权时，安装会停止，请先检查该文件和清单。旧版 tarball 的两个原始单元会在迁移时另存为 `.legacy`，修改过的版本需要管理员处理。

发布中断时，重新运行安装或卸载命令。脚本会先恢复 `.publication-transactions` 中该应用的事务，完成 systemd 重载并更新清单后才清理事务。不要手动删除清单、事务或暂存文件。`SKIP_SYSTEMD=1` 仅适合离线安装，不会启用服务，也不能跳过已记录的在线重载。卸载前脚本会确认已发布的服务停止且禁用，无法查询或停止时会中止卸载。

卸载保留 `/var/lib/rongos/apps/<app-id>` 和旧版文件，移除 Bundle 及应用专用配置、缓存和日志。请提前备份 `service.env`。彻底删除数据需要另行确认目录并单独操作。

`deploy/install-host.sh --uninstall` 删模型供给两件（`/usr/bin/rongos-model`、`/usr/lib/rongos/llama-server`）时按安装记录 `/var/lib/rongos/install-host.files` 来：只在是本脚本装的时才删，属于 deb / rpm 包的不碰；安装时跳过了模型供给的，没有旧记录就写一个空记录，卸载时一个都不删（有旧记录则保留，仍按旧记录删）；修复前的旧安装没有记录，按老办法删（不属于 deb / rpm 包的才删）。
