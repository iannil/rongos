# rongos 用户态安装（deb / rpm / tarball）

1.0 的用户态形态把 rongos 装进已有的 Linux 发行版。两个包：

| 包 | 内容 | 依赖 |
|---|---|---|
| `rongos` | 底座：`rongos-agentd`、`rongos-gateway`、`agsh`、11 个内置 Agent 与两个 systemd 单元 | `systemd`（deb 另需 `adduser`，rpm 另需 `shadow-utils`） |
| `rongos-factory` | 应用层：`factoryd`、`factoryctl`、`rongos-toolsvc`、Web 门户、工具清单与两个 systemd 单元 | `rongos (= 1.0.0)` |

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

安装后服务**不自动启动**。放好密钥再启动：

```sh
printf '%s' "$YOUR_API_KEY" | sudo tee /etc/rongos/secrets/llm_key >/dev/null
sudo chmod 600 /etc/rongos/secrets/llm_key
sudo systemctl enable --now rongos-agentd rongos-gateway rongos-toolsvc rongos-factoryd
```

按需改 `/etc/rongos/gateway.env`（上游地址与模型名）与 `/etc/rongos/factoryd.env`。

## 升级

直接装新版本的包。升级**不重启**正在运行的服务；需要新版本生效时由你自己决定何时重启：

```sh
sudo systemctl restart rongos-agentd rongos-gateway rongos-toolsvc rongos-factoryd
```

## 卸载

```sh
sudo dpkg -r rongos-factory rongos          # 或 sudo dnf remove rongos-factory rongos
```

tarball 形态（在解压目录里）：

```sh
sudo ./deploy/install-factory.sh --uninstall
sudo ./deploy/install-host.sh --uninstall
```

卸载会停服务、删二进制、单元与程序目录，**保留** `/etc/rongos`（配置、密钥、工具服务令牌）与 `/var/lib/rongos`（工作区、账本、工厂状态）。要彻底清干净再手工删这两个目录。
