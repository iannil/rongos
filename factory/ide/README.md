# 在 IDE 中交接工单变更

这两份模板通过本机 `factoryctl` 和工厂套接字访问同一份服务端记录。它们不会在本地应用补丁，也不会安装插件、创建账号或启动部署。

| 环境 | 模板 | 使用方法 |
| --- | --- | --- |
| VS Code | [vscode.tasks.json](vscode.tasks.json) | 将任务和输入项合入项目的 `.vscode/tasks.json`，保留现有任务。从“运行任务”选择 RongOS 操作。 |
| IntelliJ IDEA | [idea.external-tools.xml](idea.external-tools.xml) | 在 External Tools 中按模板配置程序、参数和工作目录。用 `$Prompt$` 输入字段。 |

先核对模板中的 `/usr/local/bin/factoryctl` 与本机安装路径。IDE 进程需要能连接已授权的工厂端点。使用实际登录身份，审批人需独立登录。不要把令牌写进任务定义、命令行或补丁文本。

## 操作顺序

1. 用 `ide status` 查看组织和变更 ID，记录服务端上下文版本、变更版本和当前差异 ID。历史差异可指定差异 ID 单独读取。
2. 按需使用 `ide dispatch` 请求派发已批准的上下文。暂停或授权失效时停止操作。
3. 在 `ide revise` 中提交修订，`ide submit` 送审时沿用同一上下文和最新变更版本。没有当前差异时使用 `@`。发生版本冲突时先刷新，逐项核对别人已提交的内容。
4. 由另一位获授权的人员读取差异，使用 `ide accept` 或 `ide reject` 留下确认编号和理由。重新读取 `status` 核对服务端结论。

模板将字段作为一个参数传递。例如查看某次变更可输入 `alpha|chg-1`，对应命令为 `factoryctl ide status alpha chg-1`。字段内用 `\|` 表示竖线，`\\` 表示反斜线，`\n` 表示换行，`\q` 表示双引号。先用不含机密的工单验证本机 IDE 的参数转义。字段顺序以 `factoryctl` 帮助为准。
