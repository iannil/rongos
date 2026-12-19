# rongos 真板卡独立 AI OS（M9）

本目录承载 **形态 2（真板卡独立 AI OS）** 的分区布局、参考板卡 BSP 配置与 A/B 原子升级工具链，与形态 1（服务器/边缘运行时）共享完全一致的 `agentd` / `gateway` / `agsh` / `agents` 核心二进制。

## 1. GPT 四分区布局

| 分区 | 标签 | 文件系统 | 容量 | 职责 |
|---|---|---|---|---|
| `p1` | `BOOT` | FAT32 | 128 MiB | Linux `Image`、`extlinux/extlinux.conf`、空目录 `dtbs/`、`rongos/{gateway.env,README-SETUP.txt}`（1.0；`rongos/ab_state.env` 留给线 4） |
| `p2` | `ROOT_A` | SquashFS（gzip，裸写在分区内） | 256 MiB | 只读根文件系统槽 A（系统二进制 + BusyBox + init）；内核按 `root=PARTLABEL=ROOT_A` 直接挂 |
| `p3` | `ROOT_B` | ext4（空） | 256 MiB | 只读根文件系统槽 B（原子升级目标槽）；1.0 留空 |
| `p4` | `DATA` | ext4 (rw) | 剩余空间 | `/var/lib/rongos`（checkpoint / `entry.toml` / `ledger.json`+`ledger.jsonl`）与 `models/`（`llama-server` + `model.gguf`），跨升级保留 |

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
   ./board/scripts/rongos-ab-update.sh rootfs-v2.squashfs --sha256 <expected_sha256>
   ```
   - 校验 SHA-256 后写入非活跃槽（A↔B），`ab_state.env` 原子标记 `PENDING_SLOT`。
2. **试启与自动回滚**：
   - 每次启动早期调用 `rongos-boot-confirm.sh --boot-tick`；若连续 3 次未通过健康确认，自动清空 `PENDING_SLOT` 回滚至原 `ACTIVE_SLOT`。
3. **健康确认**：
   - `agentd` 与 `gateway` 就绪并通过 `/healthz` 后，调用 `rongos-boot-confirm.sh --confirm` 永久切换 `ACTIVE_SLOT`。
4. **裸机本地推理**：
   - 真板卡无 QEMU 开销，`llama-server` 直接在用户态原生运行，挂载 `DATA` 分区的 `/models/model.gguf`，`rongos_nl=on` 与 `rongos_health=1` 开机自治运行。

---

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
3. `rongos-install install /dev/nvme0n1`：整盘覆盖目标盘；按提示键入设备名确认（`--yes` 跳过确认）。八步走完会回读 `BOOTX64.EFI` 的 SHA-256 并检查两个文件系统。目标盘至少 400 MiB（从带模型的标准镜像安装时还要加模型体积，脚本会算出并提示）；启动盘与有已挂载分区的盘一律拒绝，`--force` 也不放行。
4. 失败即停、不回滚；重跑会重新抹目标盘。除目标盘外不写任何盘。
5. 完成后关机、拔 U 盘，再从内置盘开机。密钥只落在内置盘的 `secrets/llm_key`（`0600`），U 盘 ESP 上不写明文。

---

## 6. 虚拟机镜像（qcow2 / OVA，1.0）

| 产物 | 来源 | 磁盘 / 网卡 | 固件 |
|---|---|---|---|
| `rongos-1.0.0-vm-x86_64.qcow2` | PC 标准镜像 | virtio-blk / virtio-net | UEFI（OVMF），Secure Boot 关 |
| `rongos-1.0.0-vm-aarch64.qcow2` | aarch64 UEFI 标准镜像 | virtio-blk / virtio-net | UEFI（AAVMF），Secure Boot 关 |
| `rongos-1.0.0-vm-x86_64.ova` | x86_64 qcow2 → VMDK | **SATA（AHCI）/ Intel e1000e** | UEFI，Secure Boot 关 |

OVA 必须钉 SATA 与 e1000e：内核没有 LSI Logic / PVSCSI 控制器与 vmxnet3 驱动，而它们是 VMware 与 VirtualBox 导入时的默认。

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
