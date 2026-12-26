# rongos 真板卡独立 AI OS（M9）

本目录承载 **形态 2（真板卡独立 AI OS）** 的分区布局、参考板卡 BSP 配置与 A/B 原子升级工具链，与形态 1（服务器/边缘运行时）共享完全一致的 `agentd` / `gateway` / `agsh` / `agents` 核心二进制。

## 1. GPT 四分区布局

| 分区 | 标签 | 文件系统 | 容量 | 职责 |
|---|---|---|---|---|
| `p1` | `BOOT` | FAT32 | 128 MiB | Linux `Image`、`extlinux/extlinux.conf`、空目录 `dtbs/`、`rongos/{gateway.env,README-SETUP.txt}`（1.0；`rongos/ab_state.env` 留给线 4） |
| `p2` | `ROOT_A` | SquashFS（gzip，裸写在分区内） | 256 MiB | 只读根文件系统槽 A（系统二进制 + BusyBox + init）；内核按 `root=PARTLABEL=ROOT_A` 直接挂 |
| `p3` | `ROOT_B` | ext4（空） | 256 MiB | 只读根文件系统槽 B（原子升级目标槽）；1.0 留空 |
| `p4` | `DATA` | ext4 (rw) | 剩余空间 | `/var/lib/rongos`（checkpoint / `entry.toml` / `ledger.json`+`ledger.jsonl`）与 `models/`（`llama-server` + `model.gguf`；线 2 起还有任务档 `<id>/model.gguf`、`<id>/model.sha256` 与 `active-task`），跨升级保留 |

## 2. 参考板卡 BSP

- **通用 aarch64**：基于 `kernel/rongos-arm64.cfg` + `board/configs/extlinux.conf.template`
- **Raspberry Pi 5（BCM2712）**：叠加 [board/configs/rpi5.cfg](configs/rpi5.cfg)
- **RK3588（Orange Pi 5 / Radxa Rock 5B）**：叠加 [board/configs/rk3588.cfg](configs/rk3588.cfg)

## 3. 镜像构建与刷机

```sh
# 1. 构建 aarch64 内核、静态二进制与只读 rootfs（零 sudo）
make image-aarch64
make build-aarch64/rootfs.squashfs

# 2. 生成填满四个分区的 GPT 板卡镜像（1.0：1680 MiB）
make board-image        # 标准：build-aarch64/rongos-board-aarch64.img（DATA 含小模型）
make board-image-min    # 最小：build-aarch64/rongos-board-aarch64-min.img（不含模型）

# 3. 验收：QEMU 直接内核引导冷启（不验证板卡引导器）
make test-board         # 应输出 PASS board_boot

# 4. 刷入 SD 卡 / NVMe
sudo dd if=build-aarch64/rongos-board-aarch64.img of=/dev/<target> bs=4M status=progress conv=fsync
```

## 4. A/B 原子升级与自动回滚

1. **刷入非活跃槽**：
   ```sh
   ./board/scripts/rongos-ab-update.sh rootfs-v2.squashfs --sha256 <expected_sha256> \
     --board-serial <板号> --test-boards <名单> --expect-arch <aarch64|x86_64> \
     --version <版本> --env <qemu|hil|board>
   ```
   - 校验 SHA-256 后写入非活跃槽（A↔B），`ab_state.env` 原子标记 `PENDING_SLOT`，并记录 `ACTIVE_VERSION` / `PENDING_VERSION` / `PENDING_DIGEST` / `BOARD_SERIAL` / `ENV`，以及批次字段 `PLAN_DIGEST` / `BATCH_ID` / `RETRY_CURSOR` / `BATCH_FROZEN` / `DEVICE_CONFIRMED`。
   - 仅在测试板名单内的板号可刷写（`--board-serial` 必填，名单每行一个板号，默认 `/etc/rongos/test-boards.list`）；`--expect-arch` 与镜像 ELF 头不符时拒绝且不写入。
   - 回执按环境写入 `<state-dir>/receipts-<env>.jsonl`（`staged` / `boot-confirmed` / `boot-reverted` / `batch-frozen` / `offline` / `rollback` / `reconciled`）；`--env` 分 QEMU、HIL 与真实板端三档归档。
   - 从未绑定批次的设备可沿用旧调用和原格式回执。首次批次请求须同时提供 `--batch-id <ID>` 和 `--plan-digest <hex|sha256:hex>`。首次离线也会留下绑定记录。后续调用须匹配批次、规范化的计划摘要、板号和环境，授权解冻后仍保留绑定。每台设备和环境使用独立且固定的状态目录。
   - 相同版本和镜像在待验时返回 `already-staged`，确认后返回 `already-confirmed`，均不重复写槽或追加 `staged`。待验请求冲突、已确认版本换镜像、旧版本迟到重放均拒绝。批次策略拒绝写入 `update-rejected` 或 `boot-rejected` 回执，保留原槽和状态。
2. **试启与自动回滚**：
   - 每次启动早期调用 `rongos-boot-confirm.sh --boot-tick`；若连续 3 次未通过健康确认，自动清空 `PENDING_SLOT` 回滚至原 `ACTIVE_SLOT`，并追加 `boot-reverted` 回执（记录恢复与失败的槽及版本）；批次上下文下同时写入 `BATCH_FROZEN=boot-reverted` 并追加 `batch-frozen` 回执。
3. **健康确认**：
   - `agentd` 与 `gateway` 就绪并通过 `/healthz` 后，调用 `rongos-boot-confirm.sh --confirm` 永久切换 `ACTIVE_SLOT` 与 `ACTIVE_VERSION`，并追加 `boot-confirmed` 回执（含切换前的槽与版本）。批次暂存后须先执行本轮 `--boot-tick`。确认时校验试启计数和待验槽、版本、镜像摘要与本轮暂存记录一致。未试启返回 `boot-attempt-required`，保留待验状态。
   - `--device-offline` 只追加 `offline` 回执，退出码 0 表示已记录失联。即使请求重复也不写槽、不改 `ab_state.env`。回连后先调用 `rongos-boot-confirm.sh --reconcile`，核对 `RECONCILED:<slot> <version>` 与设备实际版本。该命令按本地状态追加 `reconciled`，不改状态或解除冻结。首次离线尚无状态时默认 A 槽、版本为空，不能据此判定部署成功。对账前拒绝更新、确认和授权回退，本地试启计数与自动回退仍可用。
   - `rongos-boot-confirm.sh --rollback --authorized-by <ACTOR> --approval-id <ID>` 可撤回待验槽，也可在自动回退已清空 `PENDING_SLOT` 后解冻。后者从同批次、本轮 `boot-reverted` 和 `staged` 回执恢复失败槽、版本和镜像摘要。授权操作保留最近已验证槽，追加 `rollback` 并推进一次 `RETRY_CURSOR`。无待验、无冻结时重复回退返回 `UNCHANGED`，旧授权无法撤销下一轮待验槽。
   - 更新命令的 `--retry-cursor <N>` 缺省为 0。首次绑定从 0 开始，即使此前撤回过无批次的旧槽。回退后同批复测、重发、离线报告及换批均须传当前游标。旧轮次请求会被拒绝。同一批次内，版本首次确认的镜像摘要在解冻后仍有效。用新游标复测上一轮成功的版本时，只允许原摘要对应的镜像重新暂存，须再次试启并确认。只有状态已确认，且本轮确认回执与同批、同槽、同版本的镜像证据相符时，才能返回 `already-confirmed`。
   - 两个脚本须同目录部署。请保护并一并备份 `ab_state.env` 和各环境 JSONL 回执。旧状态完全缺少批次字段时沿用默认值。冻结后缺少对应回退证据时先从可信备份恢复，勿清空状态重试。同一状态目录并发操作返回 `ab-state-busy`。异常断电若留下 `.ab-lock` 空目录，确认没有操作在运行并核查状态和回执后才可移除该空目录。
4. **裸机本地推理**：
   - 真板卡无 QEMU 开销，`llama-server` 直接在用户态原生运行，挂载 `DATA` 分区的 `/models/model.gguf`，`rongos_nl=on` 与 `rongos_health=1` 开机自治运行。

---

### A/B 批次授权、换批与旧状态迁移

由可信运维流程在固定状态目录预置 `ab-approval`，每行一项授权，字段依次如下。空字段保留分隔符，摘要采用小写 `sha256:` 前缀格式。

```text
授权ID|执行UID|操作者|动作|环境|板号|原批次|原计划摘要|原游标|目标批次|目标计划摘要|版本|镜像摘要
```

脚本核对执行进程的有效 UID 和整行授权。状态目录和授权文件须归执行 UID 所有，不得是符号链接或允许组、其他用户写入。生产中应由受控服务账户运行，限制状态目录、槽路径和脚本调用权限，禁止非可信调用方指定任意目录或写入授权文件。操作者名是授权记录中的标签，脚本本身不能认证共享服务账户背后的个人。`approval-used` 在操作前记录授权 ID、UID 和变更内容。每项授权只能使用一次，后续写入失败需核对现场后签发新 ID。

- `rollback` 的目标批次和目标计划摘要留空，版本及镜像摘要填本轮失败或待验镜像。
- `switch` 用于已确认且无待验、冻结或未对账离线记录的完整批次。在原更新命令上加 `--switch-batch --approval-id <ID> --authorized-by <ACTOR> --retry-cursor <原游标>`，传入新的 `--batch-id`、`--plan-digest` 及目标镜像和版本。新批次游标从 0 开始，历史回执保留。暂存或迁移时用过的批次号都不能再次启用。
- `migrate` 用于旧版只有批次或只有计划摘要的状态。授权行缺失的原字段留空。更新命令加 `--migrate-batch --approval-id <ID> --authorized-by <ACTOR>`，补齐缺项并保持原字段不变。待验时传原镜像及版本，匹配旧 `staged` 后追加 `batch-migrated`，不重写槽、不清试启次数。无待验时按授权暂存目标镜像。残缺绑定在迁移前不能签发批次成功回执。
- 旧版首次失联即使只留下单字段 `offline` 回执，也可先 `--reconcile` 再迁移。用该回执的环境、板号、原批次、原计划摘要和原游标核验授权。离线目标不改变旧槽归属。旧槽仍待验时须先对原槽完成确认或授权回退，再执行迁移。

## 5. ThinkPad / 通用 x86_64 PC UEFI 裸机启动盘（M13）

支持在 ThinkPad（如 T480 / T480s / X280 / T14 / X1 Carbon）及通用 x86_64 UEFI PC 上**免装 Ubuntu/Debian，直接由 U 盘或内置 NVMe/SATA 盘启动**独立 AI OS：

- **内核配置**：在 `kernel/rongos.cfg` 之上叠加 [board/configs/x86_64-thinkpad.cfg](configs/x86_64-thinkpad.cfg)（UEFI Stub 单文件 `BOOTX64.EFI` 内嵌 `initramfs` + UEFI GOP `SimpleDRM` 160×50 亮屏 + PS/2 与 USB 键盘 + NVMe/AHCI SATA/USB 存储 + Intel `e1000e`/`igc`、Realtek `r8169` 与 USB-C 网卡 + CMOS RTC 时钟 + ACPI 电源）。
- **GPT 双分区布局**（1.0：标准镜像 2 GiB 含小模型与 `llama-server`，最小镜像 384 MiB 不含模型）：
  - `p1` `RONGOS_BOOT`（128 MiB FAT32 ESP）：`\EFI\BOOT\BOOTX64.EFI`、`\rongos\gateway.env`、`\rongos\README-SETUP.txt`、`\rongos\cmdline.extra`（可选）、`\rongos\llm_key`（可选的一次性种子）；`\rongos\boot\` 预留给线 4。macOS / Windows / Linux 均可直接插盘读写。
  - `p2` `RONGOS_DATA`（剩余空间 ext4）：挂载至 `/var/lib/rongos`，持久化 `workspaces/`、`gateway/ledger.json`、`agents/` 检查点、`secrets/llm_key`（`0600`）与 `models/`。

### 构建、写盘与首启步骤

```sh
# 1. 构建 x86_64 UEFI 内核与 1.0 镜像（零 sudo）
make pc-image        # 标准：build-pc/rongos-pc-x86_64-uefi.img（2 GiB，含小模型）
make pc-image-min    # 最小：build-pc/rongos-pc-x86_64-uefi-min.img（384 MiB）

# 2. 在真机前先用本机 QEMU OVMF（真实 UEFI + NVMe + Intel e1000e）验收
make test-pc-uefi     # 自动化全链验收（应输出 PASS pc_uefi）
make run-pc-uefi      # 交互启动进 rongos> 终端

# 3. 写入 U 盘（务必确认目标磁盘号，避免误写系统盘）
# macOS:
sudo dd if=build-pc/rongos-pc-x86_64-uefi.img of=/dev/rdiskN bs=4m status=progress
# Linux:
sudo dd if=build-pc/rongos-pc-x86_64-uefi.img of=/dev/sdX bs=4M status=progress conv=fsync
```

### 在 ThinkPad 上配置密钥并开机

1. 写盘后在 macOS / Windows 上打开 U 盘的 **`RONGOS_BOOT`**（FAT32 分区）：
   - 按需编辑 `rongos/gateway.env`（默认已预配 DeepSeek OpenAI 兼容协议）；
   - 将你的 API Key 写入 `rongos/llm_key`（纯文本，无多余空格）。首次开机时 `init` 会将其导入 ext4 分区 `/var/lib/rongos/secrets/llm_key`（`0600`）并自动擦除 FAT32 上的明文种子文件。
2. ThinkPad 开机按 `F1` 进 BIOS → **关闭 Secure Boot**（保留 UEFI 启动）。
3. 插上有线网线（或 USB-C 有线网卡），开机按 `F12` 选择该 U 盘，数秒内直进 `rongos>` 终端即可运行：
   ```sh
   do tokens=15000 allow_exec=true -- 检查工作区并生成 hello.md
   ```

### 装到内置盘（`rongos-install`）

1. 用上面的镜像从 U 盘开机，进 `rongos>`。
2. `rongos-install status`：列出所有块设备、容量、哪块是当前启动盘、是否可装。
3. `rongos-install install /dev/nvme0n1`：整盘覆盖目标盘；按提示键入设备名确认（`--yes` 跳过确认）。九步走完会回读 `BOOTX64.EFI` 的 SHA-256 并检查两个文件系统；第 6 步是「可选的大模型」（见下节）。目标盘至少 400 MiB（从带模型的标准镜像安装时还要加模型体积，脚本会算出并提示）；启动盘与有已挂载分区的盘一律拒绝，`--force` 也不放行。
4. 失败即停、不回滚；重跑会重新抹目标盘。除目标盘外不写任何盘。例外：机器上已有另一块带 rongos 分区名的盘（上次装成，或上次装到一半）时，`status` 把启动盘显示为 `unknown`、`install` 一律拒绝，重跑前先按下面的「重装与失败后重跑」清掉旧盘上的分区名。
5. 完成后关机、拔 U 盘，再从内置盘开机。密钥只落在内置盘的 `secrets/llm_key`（`0600`），U 盘 ESP 上不写明文。

### 装机时选模型与 `rongos-model`（线 2）

`rongos-install install` 从八步变九步：第 5 步（初始化 DATA）之后、第 6 步（导入密钥）之前插入 **`[6/9] 可选的大模型`**，其后各步顺延。

1. 这一步读总内存和目标 DATA 的可用空间，列出 `8b`、`30b`，各标「可装 / 内存不足（差 N）/ 磁盘不足（差 N）」，默认项是第一个可装的；一个都没有就只列「跳过」。
2. 交互时由你选；`--yes` 时由 `--model 8b|30b|skip` 决定，缺省 `skip`。选「跳过」什么都不做。
3. 选某档：把 live 的 `gateway.env` 落到目标 DATA，再 `rongos-model --root "$TGT_DATA_MNT/models" --gateway-env "$TGT_DATA_MNT/gateway.env" --no-signal install <id>`（只写目标盘，不给 live 网关发信号）。
4. 下载失败或校验不过**不中止安装**：打印原因继续装完，装完后可 `rongos-model install <id>` 重试。

装完开机后用 `rongos-model` 管理模型（写操作要 root）：

    rongos-model list                          # 各档是否已装、硬件够不够、是否激活
    rongos-model status                        # 两个槽位、路由、回落目标、外网配置、硬件
    rongos-model install 8b                    # 下载 → 校验 → 落盘 → 激活
    rongos-model use 30b                       # 换档；use --none 停用任务槽
    rongos-model route local-only              # remote-first | remote-only | local-first | local-only

镜像里的落盘与运行态：

- 模型根目录 `RONGOS_MODEL_ROOT=/models`（模型盘或 DATA 的绑定挂载）：`<root>/model.gguf` 是系统槽小模型，`<root>/<id>/model.gguf` 与 `<root>/<id>/model.sha256` 是任务档各档，`<root>/active-task` 一行写着当前激活的任务档 id（空或不存在表示没有）。
- 运行态在 `/run/rongos/models/`：`system.ready`、`task.ready`（内容是任务档 id）、`system.pid`、`task.pid`；日志在 `/var/log/rongos/`：`llama.log`（系统槽）、`llama-task.log`（任务槽）、`model.log`（命令行操作）。
- 系统槽监听 `127.0.0.1:8901`（命令翻译），任务槽监听 `127.0.0.1:8902`（大模型）；换档后新档加载期间 `rongos-model status` 报任务槽 `loading`，不是 `down`；网关不检查本地是否就绪，本地是否可用只看 `RONGOS_LLM_LOCAL_UPSTREAM` 有没有设，而 `rongos-model` 在激活时就写了它（早于新档就绪），所以换档期间落到本地的调用会失败，直到任务槽就绪。`8b` 与 `30b` 不能同时激活。
- 独立 OS 交互模式下系统槽就绪时 `RONGOS_NL` 缺省 `on`（带 `rongos_test` 的测试场景仍缺省 `mock`）。

### 重装与失败后重跑（两块 rongos 盘）

机器上有两块盘都带 rongos 分区名（`RONGOS_BOOT` / `RONGOS_DATA` / `BOOT` / `DATA`）时，`init.sh` 按设备名顺序挂第一块的 DATA 分区，`rongos-install` 认不出哪块是当前启动介质，于是 `status` 把启动盘显示为 `unknown`、`install` 一律拒绝（`--force` 也不放行）。这正是「上次装成后要重装」和「上次装到一半失败后要重跑」会撞上的情形。

**出路一（可靠）：先从别的系统清掉旧盘。** 用任意带 `sgdisk` 或 `gdisk` 的 Linux 启动盘开机，对旧盘（不是你的启动介质）执行 `sgdisk --zap-all /dev/<旧盘>`，关机后再用 rongos U 盘开机。此时只有启动介质带 rongos 分区名，`status` 会把启动盘判成 U 盘，直接 `install` 即可。

**出路二（在本系统里直接清，省一次重启；能不能成看有没有进程占着旧盘）。** 盘名以 `rongos-install status` 的输出为准。动手前先确认哪块是你自己插上去的启动介质：`sgdisk --zap-all` 会把那块盘整块抹掉。

1. 旧盘被 `init.sh` 挂在 `/var/lib/rongos` 时（`status` 的 `boot-disk` 那行会打印挂的是哪个分区），先 `umount /var/lib/rongos`，再 `mount /dev/<启动介质的 DATA 分区> /var/lib/rongos`（把启动介质自己的 DATA 挂回来，模型与密钥才抄得到）。旧盘没挂在这里就跳过这一步。
2. `LD_LIBRARY_PATH=/opt/rongos/tools/lib /opt/rongos/tools/bin/sgdisk --zap-all /dev/<旧盘>`
3. `blockdev --rereadpt /dev/<旧盘>`
4. `rongos-install status` 应显示 `boot-disk: /dev/<启动介质>`；是的话 `rongos-install install /dev/<旧盘> --yes`。

第 2、3 步报 busy（还有进程占着旧盘）就回到出路一。不要为了放行去杀 `agentd`：它一退出，`init` 会重启整台机器。第 1 步做过 `umount` 的话，旧盘上已导入的密钥随旧盘一起没了：装完把一次性密钥文件 `llm_key` 放到新装 ESP 的 `rongos/` 目录下，下次开机自动导入。

---

## 6. 虚拟机镜像（qcow2 / OVA，1.0）

| 产物 | 来源 | 磁盘 / 网卡 | 固件 |
|---|---|---|---|
| `rongos-1.0.0-vm-x86_64.qcow2` | `make vm-image-x86_64` 单独构建的 32 GiB 稀疏原始盘（`board/scripts/mk-uefi-image.sh --disk-mb 32768`，同一份 `build-pc/bzImage` + 小模型 + `llama-server`）再 `qemu-img convert` 转 qcow2 | virtio-blk（32 GiB 虚拟盘）/ virtio-net | UEFI（OVMF），Secure Boot 关 |
| `rongos-1.0.0-vm-aarch64.qcow2` | `make vm-image-aarch64` 单独构建的 32 GiB 稀疏原始盘（`board/scripts/mk-uefi-image.sh --disk-mb 32768`，同一份 `build-arm64-uefi/Image` + 小模型 + `build/llama-server-aarch64`）再 `qemu-img convert` 转 qcow2 | virtio-blk（32 GiB 虚拟盘）/ virtio-net | UEFI（AAVMF），Secure Boot 关 |
| `rongos-1.0.0-vm-x86_64.ova` | x86_64 qcow2 → VMDK | **SATA（AHCI，32 GiB 虚拟盘）/ Intel e1000e** | UEFI，Secure Boot 关 |

线 2 起这两个 qcow2 与 OVA 的虚拟盘标称 32 GiB：用 `--disk-mb 32768` 单独构建稀疏的原始盘再转换，不再由 2 GiB 的 PC 镜像转换（2 GiB 装不下 `8b` 档的 5 GB）。PC 原始镜像与板卡镜像的容量不变，产物个数与文件名不变；导入 VirtualBox / VMware 后看到的磁盘容量按设计应为 32 GiB，实际以人工门禁（线 1 清单的 OVA 两格）核对为准。

OVA 必须钉 SATA 与 e1000e：内核没有 LSI Logic / PVSCSI 控制器与 vmxnet3 驱动，而它们是 VMware 与 VirtualBox 导入时的默认。

aarch64 qcow2 的启动前提：目前只在 QEMU `-M virt,acpi=off` + AAVMF 下验证过。ACPI 开启时固件不把设备树交给 EFI stub，
内核没有编 ACPI，于是没有控制台也没有 PCI。宿主不暴露这个开关时（Proxmox / KVM 默认开 ACPI），1.0 的 `dist/` 里没有可用的
aarch64 交付物：只能自己从源码构建出 `build-arm64-uefi/Image`（initramfs 已嵌在内核里）配 `-kernel` 直接引导——这条路径没有
门禁覆盖、也没有验收过；或者等 ACPI 支持。

1.0 的镜像开机自启应用层（`factoryd`、`rongos-toolsvc`）；应用层是 alpha（P1–P6 未全过，见 `REQUIREMENTS.md` §8）。

### 构建与 QEMU 验收

```sh
make vm-image-x86_64 && make vm-image-aarch64 && make ova
make test-vm-x86_64 && make test-vm-aarch64 && make test-ova-qemu
```

### VirtualBox / VMware Workstation 导入（人工验收）

1. VirtualBox：`文件 → 导入虚拟电脑`，选 `rongos-1.0.0-vm-x86_64.ova`。若版本不认 OVF 里的 `firmware=efi` 声明，导入后到 `设置 → 系统 → 主板` 勾选 **启用 EFI**。
2. VMware Workstation / Fusion：`文件 → 打开`，选 `.ova`。若导入后固件是 BIOS，关闭虚拟机并编辑 `.vmx`，加一行 `firmware = "efi"`。
3. 开机应到 `rongos ready`；按 `Enter` 进 `rongos>`。在 `rongos>` 里配置密钥见第 5 节。
4. 验收记录（版本号、固件类型、磁盘控制器、网卡型号、启动日志）填进 `docs/superpowers/plans/2026-12-19-rongos-1.0-line1-manual-gates.md`。
