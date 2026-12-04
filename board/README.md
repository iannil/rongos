# rongos 真板卡独立 AI OS（M9）

本目录承载 **形态 2（真板卡独立 AI OS）** 的分区布局、参考板卡 BSP 配置与 A/B 原子升级工具链，与形态 1（服务器/边缘运行时）共享完全一致的 `agentd` / `gateway` / `agsh` / `agents` 核心二进制。

## 1. GPT 四分区布局

| 分区 | 标签 | 文件系统 | 容量 | 职责 |
|---|---|---|---|---|
| `p1` | `BOOT` | FAT32 | 128 MiB | Linux `Image`、DTB、`extlinux/extlinux.conf`、`rongos/ab_state.env` |
| `p2` | `ROOT_A` | SquashFS / ext4-ro | 256 MiB | 只读根文件系统槽 A（系统二进制 + BusyBox + init） |
| `p3` | `ROOT_B` | SquashFS / ext4-ro | 256 MiB | 只读根文件系统槽 B（原子升级目标槽） |
| `p4` | `DATA` | ext4 (rw) | 剩余空间 | `/var/lib/rongos`（checkpoint / `entry.toml` / `ledger.json`+`ledger.jsonl`）与 `/models`（`llama-server` + `model.gguf`），跨升级保留 |

## 2. 参考板卡 BSP

- **通用 aarch64**：基于 `kernel/rongos-arm64.cfg` + `board/configs/extlinux.conf.template`
- **Raspberry Pi 5（BCM2712）**：叠加 [board/configs/rpi5.cfg](configs/rpi5.cfg)
- **RK3588（Orange Pi 5 / Radxa Rock 5B）**：叠加 [board/configs/rk3588.cfg](configs/rk3588.cfg)

## 3. 镜像构建与刷机

```sh
# 1. 构建 aarch64 内核与静态二进制
make image-aarch64

# 2. 生成 GPT 四分区板卡镜像
./board/scripts/mk-board-image.sh rpi5 build-aarch64/rongos-board-rpi5.img

# 3. 刷入 SD 卡 / NVMe
sudo dd if=build-aarch64/rongos-board-rpi5.img of=/dev/<target> bs=4M status=progress conv=fsync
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
- **GPT 双分区布局**（256 MiB 原始镜像，可直接写盘）：
  - `p1` `RONGOS_BOOT`（64 MiB FAT32 ESP）：`\EFI\BOOT\BOOTX64.EFI`、`\rongos\gateway.env`、`\rongos\README-SETUP.txt`（macOS / Windows / Linux 均可直接插盘读写）。
  - `p2` `RONGOS_DATA`（190 MiB ext4）：挂载至 `/var/lib/rongos`，持久化 `workspaces/`、`gateway/ledger.json`、`agents/` 检查点与 `secrets/llm_key`（`0600`）。

### 构建、写盘与首启步骤

```sh
# 1. 构建 x86_64 UEFI 内核与 256 MiB GPT 启动盘镜像（零 sudo）
make pc-image
# 产物: build-pc/rongos-pc-x86_64-uefi.img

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
