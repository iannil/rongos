# rongos M4:aarch64 移植 + OrbStack 演示通路 — 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** rongos 全量产物(内核 + musl bins + initramfs)移植到 aarch64,与 x86_64 并存双架构构建/测试,`make demo` 一键打通 OrbStack VM 真机演示通路,README 增演示段。

**Architecture:** 同一内核源树顺序构建双架构(mrproper 秒级清树,`.config` 单槽按架构指纹判据重建);镜像与产物双目录 `build/`(x86_64)/`build-aarch64/`(aarch64);`image/Dockerfile` 不变,arm64 变体经 `--platform linux/arm64` 原生执行(不经 Rosetta);run-qemu.sh 架构参数化,QEMU 二进制/kernel 名/console 名变量注入,场景脚本零改动;`make demo` 经 OrbStack machine 的 `/mnt/mac` virtiofs 直读宿主产物,VM 终端前台 QEMU `-nographic` 串口即终端。

**Tech Stack:** linux 6.12.8(ARCH=arm64)、Rust aarch64-unknown-linux-musl、busybox:musl 多架构 manifest(digest 同一份)、OrbStack 2.2.5 machine(Ubuntu 24.04)+ qemu-system-arm(VM 内 8.2.2)。

**Spec:** `docs/superpowers/specs/2026-11-21-rongos-m4-aarch64-design.md`

## Global Constraints

- **探针已实证(Task 0,2026-11-21)**:①linux/arm64 容器原生执行(不经 Rosetta);②kernel linux-6.12.8 同源树 ARCH=arm64 tinyconfig→merge_config(rongos.cfg)→olddefconfig→Image 构建成功,rongos.cfg 38 符号零丢失;③arm64 补闸符号 PL011/PCI_HOST_GENERIC/TTY_PRINTK(tinyconfig 显式关,须入 arm64 cfg);④qemu-system-aarch64 `-M virt` boot→串口→PROBE-BOOT-OK 全通(宿主与 OrbStack machine 内 TCG 均通,boot ≈300ms);⑤virtio-blk(vda 16MB)+ virtio-net-pci(eth0)双通路 probe 成功;⑥Rust aarch64 musl 全 crate(ureq/rustls-webpki/gateway)编译通过;⑦busybox:musl 是多架构 manifest,arm64 变体原生跑,**digest 与 x86 共用同一份**(sha256:80e38f9a…,不用改)
- **POSIX sh**:tests/run-qemu.sh、tests/scenarios/*.sh、image/init.sh 不用 bash 数组/`[[ ]]`;**POSIX make**:recipe 退出码直通,不接吞码管道
- **语义零变化**:ABI v0.3、记账、SO_PEERCRED、DEEP 链、exit(3) 约定全不动;M4 是纯移植,行为判据逐字复用 x86
- **双架构互不踩**:`build/` 只属 x86_64,`build-aarch64/` 只属 aarch64;内核源树 `.config` 是**架构单槽**——x86 构建配方不能在 arm64 残留的 .config 上假 up-to-date(用架构指纹文件判据,见 Task 1)
- **容器平台钉死**:x86 全链 `--platform linux/amd64` + `rongos/build`(digest 不变);arm64 全链 `--platform linux/arm64` + `rongos/build-arm64`(digest 钉版同惯例,Task 1 定版);测试命令里 registry 挂载 `-v $$HOME/.cargo/registry:/usr/local/cargo/registry` 两架构同
- **aarch64 Rust 构建**:容器内 `rustup target add aarch64-unknown-linux-musl`(运行时加,实测 ~7s;不改 Dockerfile,防镜像分叉);`RUSTFLAGS="-C target-feature=+crt-static"` 同 x86_64
  - T2 现实裁定回写(2026-11-21,终验 T7):"不改 Dockerfile" 不成立——bins_recipe 无运行时 target add,arm64 首编必红 E0463;实改为 Dockerfile 补 arm64 musl std(单一 Dockerfile 双平台,x86 镜像零触碰,与 test-cargo 模板幂等 add 共存)。详见台账 Task 2。
- **key 安全裁定照旧(M3b)**:`ANTHROPIC_API_KEY` 经 `$$VAR` 延迟解析 + `@umask 077` 写 `build-aarch64/fs/.anthropic_key`(0600,git-ignored);测试镜像(aarch64 `make test-aarch64`)永不携带 key
- **run-qemu.sh 参数化不动判据**:八场景判据逐字保留,只把 QEMU 二进制/kernel 名/console 名/内存参数化为环境变量注入,x86 缺省值不变(x86 零回归闸)
- **固定值(aarch64)**:QEMU `qemu-system-aarch64`;机型 `-M virt -cpu cortex-a72`;kernel `arch/arm64/boot/Image`;console `ttyAMA0`;arm64 cfg `kernel/rongos-arm64.cfg`(rongos.cfg 38 符号全文 + arm64 补闸段);产物 `build-aarch64/`;镜像 tag `rongos/build-arm64`
- **仓库注释风格**:中文、解释"为什么"
- **测试卫生**:全量 cargo 测试 ≥50 且零 warning(双 target 各一遍);make test(x86)与 make test-aarch64(arm64)各八场景全 PASS

---

### Task 1: 双架构构建基建(Makefile 参数化 + arm64 cfg + build-aarch64 镜像)

**Files:**
- Modify: `Makefile`(架构参数化改造)
- Create: `kernel/rongos-arm64.cfg`
- Create: `build-aarch64/`(git-ignore 检查;产物目录)
- Test: 手工构建命令(本任务验证步)

**Interfaces:**
- Consumes: 探针实证结论(Global Constraints ①-⑦)
- Produces: `make build-image-aarch64`/`make kernel-image-aarch64`/`make image-aarch64`/`make bins-aarch64` 四目标 + `ARCH_FINGERPRINT` 架构指纹判据;`kernel/rongos-arm64.cfg` 供 Task 2 内核构建引用;Task 3/4/5 消费产物目录 `build-aarch64/`

- [ ] **Step 1: 写 kernel/rongos-arm64.cfg(逐字)**

文件内容(rongos.cfg 38 符号全文搬运 + arm64 补闸段;**注释同步搬运**,闸符号教训注释保留):

```
# rongos arm64 内核配置片段。与 x86 rongos.cfg 同源(38 符号全文搬运),另加 arm64
# 专有段。菜单闸教训(x86 三连探针实证,arm64 同型):tinyconfig 的 allnoconfig 会
# 静默关闭无强依赖的符号,闸符号必须显式列出,olddefconfig 不会翻转已有取值。
CONFIG_64BIT=y
CONFIG_PRINTK=y
CONFIG_TTY=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_GZIP=y
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_TMPFS=y
CONFIG_CGROUPS=y
CONFIG_MEMCG=y
# 注:FAIR_GROUP_SCHED/CFS_BANDWIDTH 的直接父依赖;tinyconfig 的 allnoconfig 将其显式
# 关闭,olddefconfig 不会翻转已有取值,缺此行则上述两项被丢弃,cgroup v2 无 cpu.max。
CONFIG_CGROUP_SCHED=y
CONFIG_SMP=y
CONFIG_FAIR_GROUP_SCHED=y
CONFIG_CFS_BANDWIDTH=y
CONFIG_CGROUP_CPUACCT=y
CONFIG_NET=y
CONFIG_UNIX=y
CONFIG_DEVTMPFS=y
CONFIG_MULTIUSER=y
CONFIG_POSIX_TIMERS=y
CONFIG_FUTEX=y
CONFIG_SHMEM=y
# M3a:持久盘(virtio-blk + minix fs)——/var/lib/rongos 跨 QEMU 重启存活。
# 两道 tinyconfig 菜单闸:VIRTIO_MENU 与 MISC_FILESYSTEMS 缺任一,其下符号整链
# 静默丢弃(与 CGROUP_SCHED 同型坑,探针实测定位),闸符号必须显式列出。
CONFIG_BLOCK=y
CONFIG_BLK_DEV=y
CONFIG_PCI=y
CONFIG_VIRTIO_MENU=y
CONFIG_VIRTIO_BLK=y
CONFIG_VIRTIO_PCI=y
CONFIG_MISC_FILESYSTEMS=y
CONFIG_MINIX_FS=y
# M3b 网络栈(slirp+DHCP+外网直连)。tinyconfig 菜单闸教训三连(M3a 探针同型):
# INET=IPv4 协议族本体,缺它 AF_INET socket 直接 "Address family not supported";
# PACKET=AF_PACKET 原始套接字(udhcpc DHCP 依赖);NETDEVICES 是 virtio-net 的
# 菜单闸(VIRTIO_MENU 同型),缺任一其下符号整链静默丢弃。
CONFIG_INET=y
CONFIG_PACKET=y
CONFIG_NETDEVICES=y
CONFIG_VIRTIO_NET=y
# ---- arm64 专有段(qemu -M virt 机)----
# x86 的 8250 在 arm64 virt 机上无 PL011 设备不接线,serial 用 AMBA PL011(ttyAMA0)。
# 探针实证(2026-11-21):tinyconfig 将 SERIAL_AMBA_PL011/_CONSOLE 与 PCI_HOST_GENERIC
# 显式关闭,olddefconfig 不翻转;PCI_HOST_GENERIC 是 -M virt 的 generic PCIe host
# 桥,缺它 virtio-pci 设备不枚举;TTY_PRINTK 供早期串口输出兜底。
CONFIG_SERIAL_AMBA_PL011=y
CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
CONFIG_PCI_HOST_GENERIC=y
CONFIG_TTY_PRINTK=y
```

(x86 cfg 里 `CONFIG_SERIAL_8250=y`/`CONFIG_SERIAL_8250_CONSOLE=y` 两行**不进** arm64 cfg——8250 在 arm64 无害但无意义,去掉防混淆;其余 36 行原样。)

- [ ] **Step 2: Makefile 架构参数化(全量改造)**

设计:变量 `A`(架构名:`x86_64` 缺省 / `aarch64`)驱动全部分叉;为不破坏现有目标名(`make test`/`make run`/`make image` 等),x86 目标名保持,arm64 目标加 `-aarch64` 后缀。头部新增:

```make
KERNEL_VER := 6.12.8
KERNEL_DIR := kernel/linux-$(KERNEL_VER)

# ---- 双架构参数表(M4)----
# $(1)=架构:产出该架构的全套变量。调用见下面 eval。
define archvars
A_$(1)_PLATFORM := $(if $(filter aarch64,$(1)),linux/arm64,linux/amd64)
A_$(1)_IMAGE := $(if $(filter aarch64,$(1)),rongos/build-arm64,rongos/build)
A_$(1)_BUILDDIR := $(if $(filter aarch64,$(1)),build-aarch64,build)
A_$(1)_KIMG := $(if $(filter aarch64,$(1)),Image,bzImage)
A_$(1)_KOUT := $(if $(filter aarch64,$(1)),arch/arm64/boot/Image,arch/x86/boot/bzImage)
A_$(1)_QEMU := $(if $(filter aarch64,$(1)),qemu-system-aarch64,qemu-system-x86_64)
A_$(1)_CONSOLE := $(if $(filter aarch64,$(1)),ttyAMA0,ttyS0)
A_$(1)_MACHINE := $(if $(filter aarch64,$(1)),-M virt -cpu cortex-a72,)
A_$(1)_CFG := $(if $(filter aarch64,$(1)),kernel/rongos-arm64.cfg,kernel/rongos.cfg)
A_$(1)_TARGET := $(if $(filter aarch64,$(1)),aarch64-unknown-linux-musl,x86_64-unknown-linux-musl)
endef
$(eval $(call archvars,x86_64))
$(eval $(call archvars,aarch64))
```

内核构建目标改造(替换现有 `build/bzImage:` 整段;**架构指纹判据**是本任务核心新增):

```make
# 架构指纹:.config 是内核源树单槽,x86 与 arm64 不能共享一份。指纹文件记录上次
# 构建架构;目标架构与指纹不符时强制重走配置(mrproper 清树,秒级),防跨架构
# 假 up-to-date。指纹在配置重走成功后更新。
# KBUILD_BUILD_TIMESTAMP/VERSION 固定沿用原 recipe(x86 段注释:macOS bind mount 的
# mtime 抖动会触发多余重链,固定后内嵌构建串确定,bzImage/Image 可复现,sha 可比)。
define kconfig_recipe
	test "$$(cat $(KERNEL_DIR)/.rongos-arch 2>/dev/null)" = "$(1)" \
	  || rm -f $(KERNEL_DIR)/.config
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR):/w -w /w/$(KERNEL_DIR) \
	  -e KBUILD_BUILD_TIMESTAMP='Jan 01 2026 00:00:00 UTC' -e KBUILD_BUILD_VERSION=1 \
	  -e KBUILD_BUILD_USER=rongos -e KBUILD_BUILD_HOST=rongos-build $(A_$(1)_IMAGE) sh -c \
	  'if ! test -f .config || test /w/$(A_$(1)_CFG) -nt .config; then \
	     make ARCH=$(KARCH_$(1)) mrproper \
	     && make ARCH=$(KARCH_$(1)) tinyconfig \
	     && scripts/kconfig/merge_config.sh -m .config /w/$(A_$(1)_CFG) \
	     && make ARCH=$(KARCH_$(1)) olddefconfig; fi \
	   && make -j$$(nproc) $(A_$(1)_KIMG) \
	   && echo $(1) > /w/$(KERNEL_DIR)/.rongos-arch'
	mkdir -p $(A_$(1)_BUILDDIR)
	cp $(KERNEL_DIR)/$(A_$(1)_KOUT) $(A_$(1)_BUILDDIR)/$(A_$(1)_KIMG)
endef
```

`KARCH_$(1)` 定义(内核 make 的 ARCH 值与架构名不同:x86 是 `x86_64`,arm64 是 `arm64`——不在 A_ 表里因为只有 kconfig_recipe 用它,独立定义更省眼):

```make
KARCH_x86_64 := x86_64
KARCH_aarch64 := arm64
```

具体目标(替换原 `build/bzImage:` 与新增):

```make
build/bzImage: $(KERNEL_DIR)/Makefile kernel/rongos.cfg
	$(call kconfig_recipe,x86_64)

build-aarch64/Image: $(KERNEL_DIR)/Makefile kernel/rongos-arm64.cfg
	$(call kconfig_recipe,aarch64)
```

`bins-in-container` 改造:

```make
define bins_recipe
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR):/w -w /w $(A_$(1)_IMAGE) sh -c \
	  'RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target $(A_$(1)_TARGET)'
endef

bins-in-container:
	$(call bins_recipe,x86_64)

bins-aarch64:
	$(call bins_recipe,aarch64)
```

`image` 目标改造(抽模板 `image_recipe`;busybox digest 不变——多架构 manifest 同一份 digest;持久盘/挂载点/脚本全部落在 `$(A_$(1)_BUILDDIR)`;key 段条件不变,路径换成 `$(A_$(1)_BUILDDIR)/fs/.anthropic_key`):

```make
define image_recipe
	rm -rf $(A_$(1)_BUILDDIR)/fs
	mkdir -p $(A_$(1)_BUILDDIR)/fs/bin $(A_$(1)_BUILDDIR)/fs/dev \
	  $(A_$(1)_BUILDDIR)/fs/proc $(A_$(1)_BUILDDIR)/fs/sys
	mkdir -p $(A_$(1)_BUILDDIR)/fs/run $(A_$(1)_BUILDDIR)/fs/var/lib/rongos/agents
	mkdir -p $(A_$(1)_BUILDDIR)/fs/opt/rongos/test
	truncate -s 16m $(A_$(1)_BUILDDIR)/persist-disk.img
	cp image/test/*.sh $(A_$(1)_BUILDDIR)/fs/opt/rongos/test/
	cp tests/scenarios/*.sh $(A_$(1)_BUILDDIR)/fs/opt/rongos/test/
	ln -sf busybox $(A_$(1)_BUILDDIR)/fs/bin/sh
	cp $(RELEASE_$(1))/agentd $(RELEASE_$(1))/agsh $(RELEASE_$(1))/gateway \
	  $(RELEASE_$(1))/mock-upstream $(A_$(1)_BUILDDIR)/fs/
	ln -sf /agsh $(A_$(1)_BUILDDIR)/fs/bin/agsh
	for a in echo counter longrun memhog spin parent ckpt llm-demo llm-loop; do \
	  mkdir -p $(A_$(1)_BUILDDIR)/fs/agents/$$a; \
	  cp $(RELEASE_$(1))/$$a $(A_$(1)_BUILDDIR)/fs/agents/$$a/agent; \
	  cp agents/$$a/manifest.toml $(A_$(1)_BUILDDIR)/fs/agents/$$a/manifest.toml; \
	done
	cp image/init.sh $(A_$(1)_BUILDDIR)/fs/init
	chmod +x $(A_$(1)_BUILDDIR)/fs/init
ifneq ($(ANTHROPIC_API_KEY),)
	@umask 077 && printf '%s' "$$ANTHROPIC_API_KEY" > $(A_$(1)_BUILDDIR)/fs/.anthropic_key
endif
	id=$$(docker create --platform $(A_$(1)_PLATFORM) \
	  busybox:musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6) \
	  && docker cp $$id:/bin/busybox $(A_$(1)_BUILDDIR)/fs/bin/busybox && docker rm $$id >/dev/null
	chmod +x $(A_$(1)_BUILDDIR)/fs/bin/busybox
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR)/$(A_$(1)_BUILDDIR):/out $(A_$(1)_IMAGE) sh -c \
	  'cp -a /out/fs /tmp/fs && cd /tmp/fs && mknod dev/console c 5 1 \
	   && find . | cpio -o -H newc --quiet | gzip -9 > /out/initramfs.cpio.gz'
endef
```

`RELEASE_$(1)` 定义(替换现有 `RELEASE :=` 行):

```make
RELEASE_x86_64 := target/x86_64-unknown-linux-musl/release
RELEASE_aarch64 := target/aarch64-unknown-linux-musl/release
```

具体目标:

```make
image: build-image bins-in-container build/bzImage
	$(call image_recipe,x86_64)

image-aarch64: build-image-aarch64 bins-aarch64 build-aarch64/Image
	$(call image_recipe,aarch64)
```

`build-image` 新增 arm64 目标(镜像是本地构建产物,digest 钉版意义在防 tag 漂移拉到远端不同版——本地 tag 已是确定物,直接用名字即可;`rongos/build-arm64` 与 `rongos/build` 构建配方同 Dockerfile 同 base digest):

```make
build-image:
	docker build --platform linux/amd64 -t $(IMAGE) -f image/Dockerfile image/

build-image-aarch64:
	docker build --platform linux/arm64 -t rongos/build-arm64 -f image/Dockerfile image/
```

头部变量统一:`A_$(1)_IMAGE` 即完整镜像名(x86_64 → `rongos/build`,aarch64 → `rongos/build-arm64`),`IMAGE := rongos/build` 保留为 x86 兼容别名。

`run`/`test` 目标参数化改造:

```make
define run_recipe
	$(A_$(1)_QEMU) -m 512M $(A_$(1)_MACHINE) \
	  -kernel $(A_$(1)_BUILDDIR)/$(A_$(1)_KIMG) -initrd $(A_$(1)_BUILDDIR)/initramfs.cpio.gz \
	  -append "console=$(A_$(1)_CONSOLE) panic=-1" -nographic -no-reboot
endef

run: image
	$(call run_recipe,x86_64)

run-aarch64: image-aarch64
	$(call run_recipe,aarch64)
```

- [ ] **Step 3: 架构指纹冒烟**

Run:
```sh
cd <worktree> && make build-image-aarch64 && make build-aarch64/Image
```
Expected:arm64 内核构建完成,`build-aarch64/Image` 出现,`file` 显示 `Linux kernel ARM64 boot executable`;`kernel/linux-6.12.8/.rongos-arch` 内容为 `aarch64`。

Run:
```sh
make build/bzImage
```
Expected:检测指纹不符,mrproper 清树后重走 x86 配置,`build/bzImage` 重生(x86 零回归)。

- [ ] **Step 4: .gitignore 检查**

`build-aarch64/` 加入 .gitignore(与 build/ 同段)。Run: `git status --short` 确认无 build-aarch64 泄漏。

- [ ] **Step 5: Commit**

```bash
git add Makefile kernel/rongos-arm64.cfg .gitignore
git commit -m "feat(m4): 双架构构建基建——Makefile 架构参数化/arm64 cfg/架构指纹判据/build-aarch64"
```

---

### Task 2: aarch64 产物全链(image-aarch64 全量产物)

**Files:**
- Modify: `Makefile`(若 Task 1 模板有修,此任务只跑)
- Test: `build-aarch64/initramfs.cpio.gz` 内容验证 + boot 冒烟

**Interfaces:**
- Consumes: Task 1 的 `image-aarch64` 目标与 `build-aarch64/`
- Produces: `build-aarch64/{Image,initramfs.cpio.gz,persist-disk.img}` 全量产物;Task 3 的 run-aarch64/test-aarch64 与 Task 5 的 demo 通路

- [ ] **Step 1: 跑全量构建**

Run: `cd <worktree> && make image-aarch64`
Expected:零错误退出。`build-aarch64/` 含 Image/initramfs.cpio.gz/persist-disk.img/fs/(fs 含 agentd/agsh/gateway/mock-upstream + 七 agent + busybox)。

- [ ] **Step 2: 产物 aarch64 验证**

Run:
```sh
file build-aarch64/fs/agentd build-aarch64/fs/bin/busybox
```
Expected:两个都是 `ELF 64-bit LSB ... ARM aarch64 ... static`。

Run:
```sh
docker run --rm --platform linux/arm64 -v <worktree-abs>/build-aarch64:/o rongos/build-arm64 sh -c 'gzip -dc /o/initramfs.cpio.gz | cpio -t' | head -8
```
Expected:initramfs 清单可见(fs/init、bin/busybox、agents/counter/agent 等)。

- [ ] **Step 3: boot 冒烟**

Run:
```sh
qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M \
  -kernel build-aarch64/Image -initrd build-aarch64/initramfs.cpio.gz \
  -append "console=ttyAMA0 rongos_test=lifecycle panic=-1" \
  -display none -chardev "file,id=s0,path=/tmp/m4-boot-smoke.log,append=on" -serial chardev:s0 \
  -no-reboot &
```
等待 ≤180s,grep `TEST-RESULT pass lifecycle` /tmp/m4-boot-smoke.log。
Expected:pass。

- [ ] **Step 4: Commit**(仅当 Task 1 模板在 Task 2 中有修)

```bash
git add Makefile
git commit -m "fix(m4): image-aarch64 全量产物构建"
```

---

### Task 3: run-qemu.sh 双架构参数化 + make test-aarch64(八场景)

**Files:**
- Modify: `tests/run-qemu.sh`(变量化 QEMU 二进制/kernel/console/machine)
- Modify: `Makefile`(test-aarch64 目标)

**Interfaces:**
- Consumes: Task 2 的 `build-aarch64/` 产物;Task 1 的 A_ 变量表
- Produces: `sh tests/run-qemu.sh <sc>` 在两架构下语义一致;`make test-aarch64` 八场景全 PASS;Task 4/5 复用

- [ ] **Step 1: run-qemu.sh 变量化(全文件改后内容)**

设计原则:**x86 缺省值不变**,架构相关值经环境变量注入,判据逻辑逐字不动。

```sh
#!/bin/sh
# 用法: run-qemu.sh <scenario> <log> [extra-grep-pattern] [restart-mark]
# restart-mark 非空:双阶段重启续跑——阶段一 guest 打 "<mark>"(或 QEMU 自退)后,
# 重启同场景取第二段;串口日志同文件追加,判据跨两段累积。
# M4 双架构:env 注入 QEMU/KIMG/CONSOLE/MACHINE/BUILDDIR;x86 缺省值不变,
# make test-aarch64 经 A_ 变量表传入 arm64 组合,判据与场景脚本零改动。
set -eu
cd "$(dirname "$0")/.."
SC="$1"; LOG="$2"; PATTERN="${3:-}"
RESTART_MARK="${4:-}"
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
KIMG="${KIMG:-build/bzImage}"
INITRD="${INITRD:-build/initramfs.cpio.gz}"
CONSOLE_DEV="${CONSOLE_DEV:-ttyS0}"
MACHINE_ARGS="${MACHINE_ARGS:-}"
BUILDDIR="${BUILDDIR:-build}"
DRIVE_ARG=""
if [ -f "$BUILDDIR/persist-disk.img" ]; then
  DRIVE_ARG="-drive file=$BUILDDIR/persist-disk.img,format=raw,if=virtio"
fi
rm -f "$LOG"
boot() {
  # M3b:测试镜像统一 mock 上游(确定性);make run 不带此键走 anthropic
  $QEMU_BIN -m 512M $MACHINE_ARGS $DRIVE_ARG \
    -nic user,model=virtio-net-pci \
    -kernel "$KIMG" -initrd "$INITRD" \
    -append "console=$CONSOLE_DEV rongos_test=$SC rongos_llm=mock panic=-1" \
    -display none -chardev "file,id=s0,path=$LOG,append=on" -serial chardev:s0 \
    -no-reboot &
  QPID=$!
}
# 以下 await/settle/双阶段重启逻辑与判据逐字保留(从现有文件复制,不改一行)
…(略——实现者从现有 tests/run-qemu.sh 原文逐字保留 await() 起至文件尾的全部内容)
```

**实现者注意**:上面"略"处的 await()/settle()/boot 调用/重启分支/最终判据**必须从现有文件逐字复制**,不允许任何语义改动——本任务唯一变化是头部 5 个环境变量与 boot() 里的 4 处引用。

- [ ] **Step 2: Makefile test-aarch64 目标**

```make
# arm64 八场景:与 x86 make test 同判据逐字复用,仅架构变量注入(spec §3.3)
test-aarch64: image-aarch64
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh lifecycle /tmp/rongos-lifecycle-a64.log "hello-rongos"
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh suspend_resume /tmp/rongos-suspend-a64.log "[aid=1 counter] tick 6"
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh quotas /tmp/rongos-quotas-a64.log
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh family /tmp/rongos-family-a64.log "reason=ParentKilled"
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh checkpoint /tmp/rongos-checkpoint-a64.log "tick=2"
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh agentd_crash /tmp/rongos-crash-a64.log "agentd died"
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh deep_suspend /tmp/rongos-deep-a64.log "resumed from tick" SUSPEND-PHASE-OK
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	  INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	  MACHINE_ARGS='-M virt -cpu cortex-a72' BUILDDIR=build-aarch64 \
	  sh tests/run-qemu.sh llm_tokens /tmp/rongos-llm-a64.log "reason=QuotaExceeded" SUSPEND-PHASE-OK
```

(重复的 env 前缀可用 make 的 `TEST_A64_ENV := QEMU_BIN=… …` 变量折叠为 `$(TEST_A64_ENV) sh tests/run-qemu.sh …`,POSIX make 递归变量可用;实现者择一,8 行命令必须全写出。)

**验证判据**(逐字复用 x86):lifecycle "hello-rongos"/suspend_resume "[aid=1 counter] tick 6"/quotas/family "reason=ParentKilled"/checkpoint "tick=2"/agentd_crash "agentd died"/deep_suspend "resumed from tick"+SUSPEND-PHASE-OK/llm_tokens "reason=QuotaExceeded"+SUSPEND-PHASE-OK。

- [ ] **Step 3: x86 零回归验证**

Run: `make test`
Expected:八场景全 PASS(变量化后 x86 缺省路径不变)。

- [ ] **Step 4: arm64 八场景**

Run: `make test-aarch64`
Expected:八场景全 PASS(boot 侧 TCG 较 x86 慢,180s 预算不动,实测探针 boot 毫秒级,预算充足)。

- [ ] **Step 5: Commit**

```bash
git add tests/run-qemu.sh Makefile
git commit -m "feat(m4): run-qemu.sh 架构参数化 + make test-aarch64 八场景"
```

---

### Task 4: test-cargo 双 target + 双架构全绿闸

**Files:**
- Modify: `Makefile`(test-cargo 参数化)

**Interfaces:**
- Consumes: Task 1 的 bins-aarch64(编译环境同)
- Produces: `make test-cargo-aarch64`(aarch64 musl 全测试 ≥50 零 warning);Task 5 验收链依赖

- [ ] **Step 1: Makefile test-cargo 参数化**

```make
define test_cargo_recipe
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR):/w \
	  -v $$HOME/.cargo/registry:/usr/local/cargo/registry -w /w $(A_$(1)_IMAGE) sh -c \
	  'rustup target add $(A_$(1)_TARGET) \
	   && cargo build -p agent-counter -p agent-llm-demo -p agent-llm-loop --target $(A_$(1)_TARGET) --offline \
	   && cargo test --target $(A_$(1)_TARGET) --offline'
endef

test-cargo:
	$(call test_cargo_recipe,x86_64)

test-cargo-aarch64:
	$(call test_cargo_recipe,aarch64)
```

注:`rustup target add aarch64-unknown-linux-musl` 在每次容器内跑(实测 ~7s,探针已证;registry 挂载后离线可用)。x86_64 target 镜像里已 `rustup target add`,重复 add 幂等无害,保持两臂代码一致。`-p` 清单以现有 test-cargo 原文为准(上面即原文逐字)。

- [ ] **Step 2: 双 target 全绿**

Run: `make test-cargo`
Expected:50 passed / 0 warning / EXIT 0(x86 零回归)。

Run: `make test-cargo-aarch64`
Expected:同上(aarch64 target)。

- [ ] **Step 3: Commit**

```bash
git add Makefile
git commit -m "feat(m4): test-cargo 双 target(x86_64/aarch64 musl)全绿闸"
```

---

### Task 5: make demo(OrbStack 演示通路)

**Files:**
- Modify: `Makefile`(demo 目标)

**Interfaces:**
- Consumes: Task 2/3 的 build-aarch64 产物;OrbStack machine rongos-demo(执行时 `orb create ubuntu:24.04 rongos-demo`,幂等,已存在则跳过)
- Produces: `make demo` 一键确保 machine → qemu 装好 → 打印 VM 内交互命令;Task 6 README 段引用同一份命令

- [ ] **Step 1: demo 目标(定稿)**

`/mnt/mac` virtiofs **全量读写**(探针实证),VM 端直接读宿主产物路径,**无需 rsync**——demo 目标只做三件事:确保 machine 存在(幂等 create)、确保 qemu-system-arm 已装(幂等 apt install)、打印 VM 内交互命令(用户 `orb -m rongos-demo ssh` 进入后粘贴)。

Makefile demo 目标(POSIX make;所有 shell 单行;ANTHROPIC_API_KEY 沿 M3b 裁定不进 argv):

```make
MACHINE_NAME := rongos-demo

# M4 演示通路:OrbStack machine 内同架构 QEMU(TCG)直启 rongos initramfs。
# /mnt/mac 是 machine 内对宿主 /Users 的读写 virtiofs(OrbStack 内建),产物免拷贝。
# key 流转:make image-aarch64 时经 $$VAR 延迟解析+umask 077 进 build-aarch64/fs/
# .anthropic_key(0600);VM 端零 key 明文——initramfs 里已打包,无 VM 侧操作。
demo:
	@orb create $(MACHINE_NAME) ubuntu:24.04 2>/dev/null || true
	@orb -m $(MACHINE_NAME) sudo apt-get install -y -qq qemu-system-arm >/dev/null 2>&1 \
	  || orb -m $(MACHINE_NAME) sudo apt-get install -y qemu-system-arm
	@echo "rongos-demo 就绪。VM 内启动演示(交互终端):"
	@echo "  orb -m $(MACHINE_NAME) ssh"
	@echo "进入后运行:"
	@echo "  qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M \\"
	@echo "    -kernel /mnt/mac/Users/rong.zhu/Code/zhurong/rongos/build-aarch64/Image \\"
	@echo "    -initrd /mnt/mac/Users/rong.zhu/Code/zhurong/rongos/build-aarch64/initramfs.cpio.gz \\"
	@echo "    -append \"console=ttyAMA0 panic=-1\" -nographic -no-reboot"
```

(demo 目标里宿主路径用 `$(CURDIR)` 填充更通用——实现者用 `$(CURDIR)` 替代上面硬编码路径,即 `echo` 的字符串里嵌 `$(CURDIR)/build-aarch64/...`。)

**交互直通形态裁定(计划定稿,spec 留白)**:demo 目标打印命令而非自动进 VM——OrbStack 的 `orb -m X` 单命令直通非交互 shell,交互 TTY 转发不可靠;让用户 `orb -m rongos-demo ssh` 进入后粘贴命令,单窗零桥接体验保留,可预期性优先。README 段与 demo 输出同一份命令。

- [ ] **Step 2: 手工三连验收(演示通路人工验收,spec §4)**

前置:`ANTHROPIC_API_KEY=... make image-aarch64`(key 进 build-aarch64/fs/.anthropic_key 0600)。

Run: `make demo`
Expected:machine 存在/就绪提示 + qemu 安装幂等 + 打印 VM 内命令。

按提示进 VM 跑 QEMU,guest 里逐条:
1. `agent spawn /agents/llm-demo quota_tokens=1000 -- 用一句话解释什么是 agent OS` → 真实回复 + `[tokens]` 计账行
2. `agent spawn /agents/counter` → `agent suspend 2 deep` → VM 内 Ctrl-a x 杀 QEMU → 重新起 QEMU → `agent resume 2` → SUSPENDED(DEEP)→ 续值
3. `cat /var/lib/rongos/gateway/ledger.json` → 数值对答

Expected:三连全通。**此验收是 spec §4 演示通路人工三连,记录到台账**。

- [ ] **Step 3: Commit**

```bash
git add Makefile
git commit -m "feat(m4): make demo——OrbStack rongos-demo 演示通路(/mnt/mac 免拷贝)"
```

---

### Task 6: README 演示段 + 里程碑勾选

**Files:**
- Modify: `README.md`

**Interfaces:**
- Consumes: Task 5 的 demo 目标与实测交互命令
- Produces: README 双架构用法 + 演示段;发布面完整

- [ ] **Step 1: README 追加(位置:测试节后、布局节前)**

内容要点(逐字由实现者按此结构写,数值以 Task 2-5 实测为准):

```markdown
## aarch64(M4)

同一份代码构建双架构产物:`build/`(x86_64)与 `build-aarch64/`(aarch64)。

    make image-aarch64   # linux/arm64 容器原生构建(不经 Rosetta)
    make test-aarch64    # 八场景同判据(qemu-system-aarch64 -M virt)
    make test-cargo-aarch64

## OrbStack 演示

真机演示通路(macOS + OrbStack):VM 内跑同架构 QEMU(tiny 内核 boot 秒级;TCG 性能立场:agent 操作毫秒级,真实 LLM 瓶颈在上游网络)。

    ANTHROPIC_API_KEY=sk-ant-... make image-aarch64
    make demo           # 确保机器/工具链就绪,打印 VM 内启动命令
    orb -m rongos-demo ssh
    # 进入 VM 后:
    qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M \
      -kernel <CURDIR>/build-aarch64/Image -initrd <CURDIR>/build-aarch64/initramfs.cpio.gz \
      -append "console=ttyAMA0 panic=-1" -nographic -no-reboot

交互(串口即终端):

    agent spawn /agents/llm-demo quota_tokens=1000 -- 用一句话解释什么是 agent OS
    → 真实回复 + [tokens] input=N output=M
    agent suspend 1 deep   # VM 内杀 QEMU,重新进入后:
    agent resume 1         # SUSPENDED(DEEP)→ 从 checkpoint 续值,账本跨重启接续

key 经 build-aarch64/fs/.anthropic_key(0600)进 initramfs,VM 端零 key 明文。
```

- [ ] **Step 2: 里程碑勾选**

M3 行勾选(设计称 M3b 即兑现,backlog 遗留记账已录):`- [x] M3 …`。M4 行追加:

```markdown
- [x] M4 aarch64 移植 + OrbStack 真机演示通路
```

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs(m4): README 演示段/双架构用法/里程碑 M4 勾选"
```

---

### Task 7: 终验(fresh-clone 双架构 + x86 零回归)

**Files:** 无新文件(纯验收)

**Interfaces:**
- Consumes: Task 1-6 全部产出
- Produces: 合并前全绿证据链

- [ ] **Step 1: fresh-clone 双架构全链**

主 checkout 之外 fresh clone(fresh-clone kernel 源树规避:M3b 教训——从主 checkout 拷 `kernel/linux-6.12.8` 完整源树进 clone 的 kernel/ 后 `touch kernel/linux-6.12.8/Makefile`,make 只在缺此文件时下载 141MB tarball;**注意 /tmp/linux.tar.xz 半截污染教训:若走下载,tar -tf 先验完整性**):

```sh
cd <clone-root>
make build-image && make build-image-aarch64
make test-cargo            # x86_64:50 passed/0 warning/EXIT 0
make test-cargo-aarch64    # aarch64:同
make test                  # x86 八场景全 PASS
make test-aarch64          # arm64 八场景全 PASS
```

- [ ] **Step 2: x86 零回归闸确认**

Run: `make run`(x86)交互可见 `rongos ready` 后 Ctrl-a x。
Expected:主 checkout 与 fresh-clone 的 x86 链在 M4 改造后无行为差异。

- [ ] **Step 3: 台账记验收 → 汇报终审**

全部结果记录 SDD 台账,终审按 SDD 流程(fresh-clone 证据 + spec §4 测试策略逐条对照)。

---

## 附录 A:派发顺序与依赖

```
T1(构建基建)→ T2(产物)→ T3(run-qemu/test-aarch64)→ T4(test-cargo 双 target)→ T5(demo)→ T6(README)→ T7(终验)
```

- T2 依赖 T1;T3 依赖 T2;T4 独立于 T3(可与 T3 并行派发,但 SDD 串行纪律下按顺序);T5 依赖 T2/T3;T6 依赖 T5(README 数值要实测);T7 收口
- 风险表余项(spec §5):arm64 下 DHCP 段完整八场景是 T3 的实质验证;OrbStack machine TCG boot 时长已探针(~300ms mini / 全量预判秒级),T5 实测定量

## 附录 B:验证速查(实现者逐任务复用)

```sh
# aarch64 内核构建(Task 1 冒烟)
make build-image-aarch64 && make build-aarch64/Image
file build-aarch64/Image   # → "Linux kernel ARM64 boot executable"

# 产物架构(Task 2)
file build-aarch64/fs/agentd build-aarch64/fs/bin/busybox   # → ARM aarch64 static

# boot 冒烟(Task 2 Step 3 命令)

# 双架构测试(Task 3/4)
make test && make test-aarch64
make test-cargo && make test-cargo-aarch64

# 演示通路(Task 5)
make demo
```

## 附录 C:探针实证记录(Task 0,2026-11-21)

| # | 探针 | 结论 |
|---|---|---|
| 1 | linux/arm64 容器原生执行 | aarch64,不经 Rosetta(构建比 x86 快的反向受益) |
| 2 | 同源树 arm64 内核构建 | tinyconfig→merge(rongos.cfg)→olddefconfig→Image ~5 分钟,38 符号零丢失 |
| 3 | arm64 补闸符号 | SERIAL_AMBA_PL011(+CONSOLE)/PCI_HOST_GENERIC/TTY_PRINTK 显式进 cfg 后全存活;ARM_GIC/V3 tinyconfig 默认已开 |
| 4 | boot 通路 | qemu-system-aarch64 -M virt boot→console=ttyAMA0→PROBE-BOOT-OK(宿主 + OrbStack machine 内 TCG 双通,≈300ms) |
| 5 | virtio 双通路 | virtio-blk(vda)+ virtio-net-pci(1af4:1000→eth0)probe 成功;dmesg 无 virtio_net 行属正常,判定用 /sys/class/net/eth0 |
| 6 | Rust aarch64 musl | rustup target add(~7s)+ crt-static,ureq/rustls-webpki/gateway 全编过 |
| 7 | busybox 多架构 | busybox:musl 是 manifest list,arm64 变体原生跑,digest 与 x86 共用同一份 |

附带修复:主 checkout 源树 `Documentation/Kbuild` 污染(上游是 2 行文件,被误变目录,mrproper 炸 "Is a directory")——恢复为文件后 mrproper 全绿,此教训入记忆。

## 附录 D:已知不做与衔接

- 不做:OrbStack 桥接 Mac 终端(spec §1 否)、x86-on-arm TCG 演示通路(否)、真板卡板级引导链(M5)
- 衔接:真板卡(树莓派等)只剩板级驱动/引导链一步(M5);Parallels 路径以 OrbStack 通路为前站
- backlog 承接(M3b 遗留):Register 鉴权/孤儿户头/hook 脚本收敛/出清顺序统一/README M3 勾选(T6 做)/probe watch 重复探发——均不进 M4 范围
