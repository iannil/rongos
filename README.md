# rongos

AI Native 操作系统研究原型:agent 是第一公民。

OS 之于 agent,应当如进程之于程序。rongos 把这个命题做成可启动、可测试的最小系统:
agent 可 spawn / suspend / resume / kill,有身份(aid)与配额(M2 起扩展父子关系、
级联终止与协作式检查点)。

- 设计文档:[docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md](docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md)
- 路线:ABI 先行(用户态模拟)→ 内核补丁。`abi/` 即未来系统调用的契约。

## 快速开始

依赖:Docker、QEMU(`brew install qemu`)、GNU make。

```sh
make run    # 构建并进入 rongos 交互环境(首次需数分钟:内核编译)
```

进入 `rongos>` 提示符后:

```
agent spawn /agents/counter          # 启动一个 agent
agent info 1                         # 查看状态
agent suspend 1                      # 冻结
agent resume 1                       # 恢复
agent kill 1                         # 终止
agent wait 1                         # 回收
agent spawn /agents/counter parent=1 inherit=true   # 父子 spawn + 配额继承
agent kill 1 tree                                   # 级联终止全部活体后代
agent spawn /agents/ckpt                            # 检查点演示 agent
agent spawn /agents/longrun quota_wall_ms=3000   # 带配额启动
```

agent 的 proc 视图由系统导出在 `/proc/fs/agents/<aid>`(agsh 本身无文件命令;`make test` 场景以 `test -f`/`ls` 验证存在性,内容读取见 `rongos_test=proc_export` 冒烟脚本的 busybox `cat`)。

## 测试

```sh
make test        # QEMU 端到端:生命周期 / suspend-resume / deep_suspend / 三类配额 / 父子与级联 / 检查点 / agentd 崩溃守护
# docker 直跑 cargo 的前置:需先有 rongos/build 镜像——先 `make build-image`(或先跑任一 make 目标触发构建)
docker run --rm --platform linux/amd64 -v "$PWD":/w -w /w rongos/build cargo test   # 宿主级单元与集成
```

| 场景 | 链路 |
|---|---|
| `deep_suspend` | `agent suspend <aid> deep` → 杀 QEMU → 重启 → `agent resume` 仍见 SUSPENDED deep=1 → resume 后 counter 从 checkpoint 续值 |

## 布局

| 目录 | 职责 |
|---|---|
| `abi/` | ABI v0 契约(未来 syscall 的原型与类型) |
| `librongos/` | ABI shim:签名不变,UDS 实现 |
| `agentd/` | agent 的内核参考实现:表、状态机、配额、收尸 |
| `agsh/` | agent shell |
| `agents/` | 内置脚本 agent(echo/counter/longrun/memhog/spin/parent/ckpt) |
| `image/` | init 脚本与构建容器 |
| `tests/` | QEMU 场景测试 |
| `kernel/` | 内核构建输入:`rongos.cfg` 配置片段 + 内核源码树(构建时下载,不入库) |
| `docs/` | 设计文档与开发计划 |

## 里程碑

- [x] M1 单 agent 生命周期 + cpu/mem/wall 配额 + /proc/fs/agents
- [x] M2 父子 agent 与配额继承(min)、tree 级联终止、孤儿挂靠 init、ZOMBIE 兜底回收(10s)、agent_checkpoint 协作式检查点
- [ ] M3 深度挂起跨重启存活、推理网关、LLM agent + token 配额(M3a 已交付:`agent suspend deep` 协作式深挂起——agent checkpoint 后进程终止,重启经 checkpoint 目录 entry.toml 扫描重建 SUSPENDED(DEEP),`agent resume` 跨重启从 checkpoint 续值)
