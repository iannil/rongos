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
