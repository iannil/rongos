# 受管网关计量

未设置 `RONGOS_USAGE_CONFIG` 时，网关不发布只读投影。工厂的部门预算池要求实时投影。旧 `gateway-ledger.json`、文件修改时间和客户端上传的用量都不能授权派发。

## 身份与配置

`RONGOS_USAGE_CONFIG` 指向网关的私有 JSON，属主为 root 或网关账户，权限 0600。`RONGOS_LEDGER_PATH` 指向独立的 `.json` 账本，父目录由网关账户持有，权限 0700。使用绝对路径，避免符号链接和可被其他账户改写的目录。登记者必须是可信的系统进程。禁止把受管 Worker 或读者分配到登记者 UID。

下例仅说明字段。实际安装需按本机账户、授权时段和空间清单填写。时间为 Unix 毫秒，`expires_ms` 已设为过去的时间，防止直接复制后开通。

```json
{
  "client": {
    "socket": "/run/rongos-factory-usage/usage.sock",
    "gateway_uid": 0,
    "reader_uid": 62001,
    "scope": "factory",
    "generation": 1,
    "period": "2026-12",
    "epoch": 1,
    "spaces": ["dept", "project"],
    "timeout_ms": 500,
    "ttl_ms": 5000,
    "max_frame": 1048576
  },
  "registrar_uid": 0,
  "expires_ms": 1,
  "owners": {}
}
```

- 只给工厂提供 `client` 对象，按[安装说明](../deploy/README.md)设置独立目录、套接字组和读者配置。读者必须为非零 UID，且与登记者、网关分离。
- `spaces` 包括应计入部门池的所有活跃和归档空间。`owners` 是运维侧核实的完整 AID 到空间映射，含已结算账户。空映射只适用于尚未开户的账本。开户后按登记事实原子更新映射，例如 `{"1":"project"}`。提前声明、缺项、复用或错配都会使投影不可用。禁止从任务自报标签生成授权。
- 新账期首次启用时，先确认没有需继承的用量或未决占用。停止网关，以网关账户在已配置环境执行一次 `gateway --init-usage`。已有账本或残留记录应先由运维核查，不能用初始化覆盖。正常重启直接启动 `gateway`。

## 验证与故障处理

`factoryctl budget project` 检查部门水位，`factoryctl efficiency` 检查采样状态。`stale` 或 `unavailable` 时有池任务返回 `EAGAIN`。保留账本、日志、提交回执、授权文件和工厂计量检查点。更换账期或授权范围前，先核实旧账及在途请求。

上游用量缺失时保留预扣。对有待对账编号的请求，查验上游账单及本地登记实例，停止网关后用同一私有配置执行下列命令。仅由有权读取原始凭证的运维人员填写变量。

```sh
gateway --resolve-usage "$PERIOD" "$EPOCH" "$AID" "$INSTANCE" "$TICKET" "$ACTUAL_TOKENS"
```

运行中写者持有排他锁。同一票据和金额可以重试，实例、账期或金额冲突时拒绝。恢复网关后复核累计消费、未决预扣和终态。无法证明金额或实例时继续保留占用。该入口不向投影读者开放。
