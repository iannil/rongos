# rongos M4:aarch64 移植 + OrbStack 真机载体演示 — 设计文档

日期:2026-11-21
状态:已与需求方逐项确认(载体/演示内容/交互通道/路径四项)
父文档:`2026-11-18-rongos-agent-os-design.md`(§12 里程碑、§13 构建运行)
前置:M3b 已合并 master(4490b08),M3 全部兑现

## 1. 背景与范围裁定

需求:真机演示。本机(M5 Max,arm64)装有 Parallels 与 OrbStack;经四项裁定收敛:

1. **演示载体 = OrbStack VM**:OrbStack machine 是 arm64 Linux 真 VM(自带内核,不可替换),故"安装 rongos"的形态 = 在 machine 内跑 rongos 的**同架构 QEMU 实例**(rongos 以 initramfs 直启,QEMU 即壳);Parallels(仅 ARM64 客户机、无内核直启、无串口自动化通道)不是可行载体;
2. **演示内容 = 交互式**:QEMU 串口即 VM 终端,现场敲 agsh(spawn/kill/suspend/resume)、spawn llm-demo 问真问题(真实 Anthropic API,key 进 VM 侧 initramfs),观众看回复与 token 记账;
3. **交互通道 = VM 终端直跑**:SSH 进 machine 后前台跑 QEMU `-nographic`,单窗零桥接;
4. **路径 = aarch64 移植先行**(方案 2):先把系统本身移植到 arm64,OrbStack 里跑同架构版——同时是未来真板卡(树莓派等)/Parallels 的公共前站;零移植捷径(VM 里跑 x86_64 TCG)被否。

不做(YAGNI):OrbStack 桥接 Mac 终端(被否,单窗直跑)、x86-on-arm TCG 演示通路(被否)、真板卡板级驱动/引导链(M5 范围)、多 machine 并发。

## 2. 交付物

- **aarch64 全量产物**:arm64 内核 Image(tinyconfig 裁剪,含 M1-M3 全部符号集)、全部 musl 静态 bins(agentd/agsh/gateway/mock-upstream/七 agent)、initramfs——与 x86_64 产物并存,x86_64 全链零回归
- **双架构构建与测试**:Makefile 架构参数化(容器原生 arm64 构建、`make test` 八场景双架构跑、test-cargo 双 target);run-qemu.sh 双架构参数化
- **`make demo` 一键演示通路**:确保 OrbStack machine → 幂等装 qemu-system-arm → 同步 aarch64 产物 → VM 终端交互启动(真实 API)
- **README 演示段**:OrbStack 演示两种用法(交互问答/DEEP 跨重启现场重演)+ key 流转说明

## 3. 核心机制

### 3.1 构建与镜像布局

- 本机 linux/arm64 容器**原生执行**(不经 Rosetta):`rongos/build` 镜像加 arm64 变体(Dockerfile 不变,digest 钉版惯例保持),内核与全部 bins 原生构建——比 x86_64 经 Rosetta 快(构建环境裁定反向受益);
- Rust:容器内 `rustup target add aarch64-unknown-linux-musl`;`RUSTFLAGS="-C target-feature=+crt-static"` 同 x86_64;ring/rustls 对该 target 有成熟支持(低险,实证为准);
- busybox:aarch64 静态构建源(digest 钉版,计划阶段定源与版本);
- 产物布局:x86_64 与 aarch64 并存——倾向 `build/`(x86_64)与 `build-aarch64/` 双目录,`make image-aarch64`/`make test-aarch64` 等目标后缀区分;计划阶段定稿,原则:双架构互不踩、CI/脚本判据不歧义。

### 3.2 内核配置(arm64 重配)

linux-6.12.8 同版本,`ARCH=arm64` 从 tinyconfig 起步:

- **全量迁移既有符号**:M1 基础(8250 串口/TTY/CGROUP 全套/SMP/…)、M3a 持久盘四符号+两道菜单闸、M3b 网络四符号+菜单闸——符号清单以 M3a 终态 rongos.cfg 为底本整体搬运;
- **arm64 专有项**(QEMU `-M virt` 机):PL011 AMBA 串口(`CONFIG_SERIAL_AMBA_PL011=y` + CONSOLE,替代 8250 的角色)、GIC 中断控制器、virtio-pci、generic timer;
- **菜单闸教训照旧**:tinyconfig 的 allnoconfig 静默丢弃链在 arm64 同样成立,Task 0 探针先行(M1 先例:缺什么补什么,探针结论回填计划)。

### 3.3 引导与测试双架构化

- 引导:`qemu-system-aarch64 -M virt -cpu cortex-a72 -kernel <Image> -initrd <initramfs> -append "console=ttyAMA0 rongos_test=$SC rongos_llm=mock panic=-1"`——arm64 用 `Image` 非 bzImage、串口 ttyAMA0 非 ttyS0、`-M virt` 机型的 virtio-pci 布线;virtio-blk(持久盘)/virtio-net(slirp)/RESTART_MARK 双阶段重启全部同构;
- `run-qemu.sh` 参数化:QEMU 二进制、kernel 镜像名、console 设备名经变量注入,场景脚本零改动(场景只依赖 agsh/串口 TEST-RESULT 协议);
- 验收:`make test` = x86_64 八场景 + `make test-aarch64` = 同八场景;`make test-cargo` 双 target(或按计划阶段定稿的口径)全绿零 warning;
- **语义零变化**:ABI v0.3 帧协议、记账、SO_PEERCRED、DEEP 链、exit(3) 约定全是架构无关的——M4 不动行为,纯移植,测试判据逐字复用。

### 3.4 OrbStack 演示通路

- `make demo`(Mac 上执行):确保 machine(`rongos-demo`,Ubuntu 24.04)→ 幂等 `apt install qemu-system-arm` → rsync `build-aarch64/` 产物 → 提示用户 `orb -m rongos-demo ssh` 进入后运行交互命令(QEMU 前台 `-nographic`,串口即终端);
- 交互命令进 README(make demo 输出同一份提示):`/path/to/qemu-system-aarch64 -M virt -cpu cortex-a72 -kernel Image -initrd initramfs.cpio.gz -append "console=ttyAMA0" -nographic`;
- **key 流转(沿用 M3b 安全裁定)**:Mac 上 `ANTHROPIC_API_KEY=... make image-aarch64` 时经 `$$VAR` 延迟解析 + umask 077 打进 initramfs(build-aarch64/ git-ignored);VM 端零 key 明文;测试镜像(aarch64 make test)永不携带 key——mock 模式下该文件 inert(init.sh mock 分支不导出);
- **性能立场**:OrbStack machine 无嵌套 KVM,QEMU 走同架构 TCG;tiny 内核 boot 秒级、agent 操作毫秒级,真实 LLM 瓶颈在上游网络——演示体验不受 TCG 影响;如实写进 README,不回避。

### 3.5 探针先行(Task 0,M1/M3 先例)

移植不是一个"预计可行"的清单,是实测收敛:Task 0 用最小内核(基础串口+tmpfs)+ 最小 initramfs(busybox aarch64 + 打印探针)在 `qemu-system-aarch64` 打通 boot→串口→TEST-RESULT 通路;随后逐层加符号(cgroup→持久盘→网络)复用 M3a/M3b 探针场景,每一步实证结论回填。OrbStack 侧探针(machine 内 qemu-system-aarch64 同架构 TCG boot)同法。

## 4. 测试策略

- **双架构全量**:make test(x86_64 八场景)+ make test-aarch64(同八场景)两遍;test-cargo 双 target;fresh-clone 复跑(aarch64 侧含 kernel 源树规避注记——M3b 教训:冷下载 141MB 卡 1h,从主 checkout 植入);
- **演示通路验收**:make demo 后人工三连——交互 spawn llm-demo 真问题、DEEP suspend→VM 内杀 QEMU→重启→resume 余额接续、token 账本 ledger.json 数值对答;
- **零回归闸**:x86_64 全链(M1-M3 全部判据)在每个任务的验证步骤里保持绿色。

## 5. 风险与未知(计划阶段逐项实证)

| 风险 | 预判 | 阶段 |
|---|---|---|
| ring/rustls aarch64 musl 编译 | 有成熟先例,低险 | Task 0 |
| busybox aarch64 静态源与 applet 集 | 中(源选择) | Task 0 |
| arm64 内核符号迁移静默丢弃 | 高确定性会发生(菜单闸),探针兜底 | Task 0 |
| qemu-system-aarch64 -cpu/-M virt 稳定性 | 低( mainstream) | Task 0 |
| OrbStack machine TCG boot 时长 | 秒级预判,实测 | Task 0 |
| 双架构产物目录/Makefile 参数化踩 CI | 低 | 计划阶段定稿 |

## 6. 与里程碑衔接

- M4 = aarch64 移植 + 真机载体前站;完成即 OrbStack 演示可用,真板卡(树莓派等)只剩板级驱动/引导链一步(M5 范围,不进 M4);
- 父文档 §12 增补 M4 行;README 增演示段;spec 附录"明确不做"与 §1 裁定对齐(Parallels 路径/桥接/TCG 捷径/板卡)。
