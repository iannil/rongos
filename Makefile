SHELL := /bin/bash
IMAGE := rongos/build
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
A_$(1)_CFG_EXTRA := $(if $(filter aarch64,$(1)),/w/board/configs/aarch64-virt.cfg,)
A_$(1)_CFG_EXTRA_TEST := $(if $(filter aarch64,$(1)),|| test /w/board/configs/aarch64-virt.cfg -nt .config,)
A_$(1)_TARGET := $(if $(filter aarch64,$(1)),aarch64-unknown-linux-musl,x86_64-unknown-linux-musl)
endef
$(eval $(call archvars,x86_64))
$(eval $(call archvars,aarch64))

# 内核 make 的 ARCH 值与架构名不同:x86 是 x86_64,arm64 是 arm64——不在 A_ 表里
# 因为只有 kconfig_recipe 用它,独立定义更省眼。
KARCH_x86_64 := x86_64
KARCH_aarch64 := arm64

.PHONY: all build-image build-image-aarch64 kernel-bzImage image image-aarch64 \
  bins-in-container bins-aarch64 run run-aarch64 test test-aarch64 demo \
  run-hvf run-hvf-x86 test-hvf test-cargo test-cargo-aarch64 \
  pc-image run-pc-uefi test-pc-uefi test-vda-gpt test-vda-gpt-nolabel clean pc-image-min \
  test-pc-install \
  arm64-uefi-image arm64-uefi-image-full test-arm64-uefi \
  vm-image-x86_64 vm-image-aarch64 ova test-vm-x86_64 test-vm-aarch64 test-ova-qemu board-image board-image-min test-board test-board-full \
  test-nl-hvf test-x86-ready test-model-supply test-routes check-manifest \
  app-bundle app-image test-app-bundles packages-1.0 release-1.0 release-check

all: kernel-bzImage

build-image:
	docker build --platform linux/amd64 -t $(IMAGE) -f image/Dockerfile image/

build-image-aarch64:
	docker build --platform linux/arm64 -t rongos/build-arm64 -f image/Dockerfile image/

$(KERNEL_DIR)/Makefile:
	curl -L https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$(KERNEL_VER).tar.xz -o /tmp/linux.tar.xz
	mkdir -p kernel
	tar -xJf /tmp/linux.tar.xz -C kernel
	touch $@

# olddefconfig 会静默丢弃依赖不满足的符号。复用 .config 时也检查预览所需的命名空间。
check_preview_ns = for required in CONFIG_IPC_NS=y CONFIG_PID_NS=y CONFIG_UTS_NS=y CONFIG_NET_NS=y; do \
  grep -Fqx "$$required" .config || { echo "rongos: .config missing $$required" >&2; exit 1; }; \
done

# 架构指纹:.config 是内核源树单槽,x86 与 arm64 不能共享一份。指纹文件记录上次
# 构建架构;目标架构与指纹不符时强制重走配置(mrproper 清树,秒级),防跨架构
# 假 up-to-date。指纹在配置重走成功后更新。
# KBUILD_BUILD_TIMESTAMP/VERSION 固定沿用原 recipe(x86 段注释:macOS bind mount 的
# mtime 抖动会触发多余重链,固定后内嵌构建串确定,bzImage/Image 可复现,sha 可比)。
define kconfig_recipe
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR):/w -w /w/$(KERNEL_DIR) \
	  -e KBUILD_BUILD_TIMESTAMP='Jan 01 2026 00:00:00 UTC' -e KBUILD_BUILD_VERSION=1 \
	  -e KBUILD_BUILD_USER=rongos -e KBUILD_BUILD_HOST=rongos-build $(A_$(1)_IMAGE) sh -c \
	  'if [ "$$(cat .rongos-arch 2>/dev/null)" != "$(1)" ]; then rm -f .config; fi; \
	   if ! test -f .config || test /w/$(A_$(1)_CFG) -nt .config $(A_$(1)_CFG_EXTRA_TEST); then \
	     make ARCH=$(KARCH_$(1)) mrproper \
	     && make ARCH=$(KARCH_$(1)) tinyconfig \
	     && scripts/kconfig/merge_config.sh -m .config /w/$(A_$(1)_CFG) $(A_$(1)_CFG_EXTRA) \
	     && make ARCH=$(KARCH_$(1)) olddefconfig; fi \
	   && $(check_preview_ns) \
	   && make -j$$(nproc) $(A_$(1)_KIMG) \
	   && echo $(1) > /w/$(KERNEL_DIR)/.rongos-arch'
	mkdir -p $(A_$(1)_BUILDDIR)
	cp $(KERNEL_DIR)/$(A_$(1)_KOUT) $(A_$(1)_BUILDDIR)/$(A_$(1)_KIMG)
endef

build/bzImage: $(KERNEL_DIR)/Makefile kernel/rongos.cfg
	$(call kconfig_recipe,x86_64)

build-aarch64/Image: $(KERNEL_DIR)/Makefile kernel/rongos-arm64.cfg board/configs/aarch64-virt.cfg
	$(call kconfig_recipe,aarch64)

kernel-bzImage: build/bzImage

RELEASE_x86_64 := target/x86_64-unknown-linux-musl/release
RELEASE_aarch64 := target/aarch64-unknown-linux-musl/release

define bins_recipe
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR):/w -w /w $(A_$(1)_IMAGE) sh -c \
	  'RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target $(A_$(1)_TARGET)'
endef

bins-in-container:
	$(call bins_recipe,x86_64)

bins-aarch64:
	$(call bins_recipe,aarch64)

# 线 1:所有形态共用的文件树(底座 + 应用层 + 安装工具 + 分区工具)。
# $(1)=架构 $(2)=输出目录(build / build-aarch64 / build-pc / build-arm64-uefi)
define fs_recipe
	rm -rf $(2)/fs
	mkdir -p $(2)/fs/bin $(2)/fs/dev $(2)/fs/proc $(2)/fs/sys $(2)/fs/run \
	  $(2)/fs/var/lib/rongos/agents $(2)/fs/var/lib/rongos/workspaces \
	  $(2)/fs/opt/rongos/test $(2)/fs/etc/rongos/tools.d $(2)/fs/usr/bin $(2)/fs/mnt/rongos/preview
# agentd 登记 AID 时检查每级祖先。DATA 挂载后仍保留镜像的 /var 和 /var/lib。
	chmod 0755 $(2)/fs/var $(2)/fs/var/lib $(2)/fs/var/lib/rongos
	chmod 0700 $(2)/fs/var/lib/rongos/agents
	cp image/test/*.sh $(2)/fs/opt/rongos/test/
	cp tests/scenarios/*.sh $(2)/fs/opt/rongos/test/
	ln -sf busybox $(2)/fs/bin/sh
	cp $(RELEASE_$(1))/agentd $(RELEASE_$(1))/agsh $(RELEASE_$(1))/gateway \
	  $(RELEASE_$(1))/mock-upstream $(2)/fs/
	cp $(RELEASE_$(1))/factoryd $(RELEASE_$(1))/factoryctl $(RELEASE_$(1))/rongos-toolsvc $(2)/fs/
	# 线 2:模型供给的静态二进制进所有镜像(含 aarch64);rongos-install 仍只进 x86_64。
	cp $(RELEASE_$(1))/rongos-model $(2)/fs/usr/bin/rongos-model
	ln -sf /agsh $(2)/fs/bin/agsh
	ln -sf /factoryctl $(2)/fs/bin/factoryctl
	for a in echo counter longrun memhog spin parent ckpt llm-demo llm-loop health worker preview; do \
	  mkdir -p $(2)/fs/agents/$$a; \
	  cp $(RELEASE_$(1))/$$a $(2)/fs/agents/$$a/agent; \
	  cp agents/$$a/manifest.toml $(2)/fs/agents/$$a/manifest.toml; \
	done
	python3 -I packaging/preview-digest.py $(2)/fs/agents/preview
	cp deploy/tools.d/*.toml $(2)/fs/etc/rongos/tools.d/
	cp image/init.sh $(2)/fs/init
	chmod +x $(2)/fs/init
	$(if $(filter x86_64,$(1)),cp image/rongos-install $(2)/fs/usr/bin/rongos-install && chmod +x $(2)/fs/usr/bin/rongos-install,: rongos-install 不进 aarch64 镜像)
# M3b:宿主 env 的 ANTHROPIC_API_KEY 条件进镜像(缺省不落文件);@ 静默 + umask 077 保证一出生即 0600。
	@if test -n "$$ANTHROPIC_API_KEY"; then \
	   umask 077 && printf '%s' "$$ANTHROPIC_API_KEY" > $(2)/fs/.anthropic_key; fi
# busybox 必须用 musl 静态变体;digest 钉版防 tag 漂移
	id=$$(docker create --platform $(A_$(1)_PLATFORM) \
	  busybox:musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6) \
	  && docker cp $$id:/bin/busybox $(2)/fs/bin/busybox && docker rm $$id >/dev/null
# 预览校验挂载点的每级祖先和解释器。固定这些路径的权限,避免继承宿主 umask。
	chmod 0755 $(2)/fs $(2)/fs/mnt $(2)/fs/mnt/rongos $(2)/fs/mnt/rongos/preview \
	  $(2)/fs/bin $(2)/fs/bin/busybox $(2)/fs/agents $(2)/fs/agents/preview $(2)/fs/agents/preview/agent
	chmod 0644 $(2)/fs/agents/preview/manifest.toml
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR)/image/fetch-tools.sh:/fetch-tools.sh:ro \
	  -v $(CURDIR)/$(2)/fs:/out $(ALPINE) sh /fetch-tools.sh /out
# cp -a 保留宿主 uid/gid,仅在 newc 头中统一为 root,与 squashfs 的 -all-root 一致。
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR)/$(2):/out $(A_$(1)_IMAGE) bash -o pipefail -c \
	  'cp -a /out/fs /tmp/fs && cd /tmp/fs && mknod dev/console c 5 1 \
	   && find . | cpio -o -H newc --owner=0:0 --quiet | gzip -9 > /out/initramfs.cpio.gz'
endef

build/initramfs.cpio.gz: build-image bins-in-container
	$(call fs_recipe,x86_64,build)

build-aarch64/initramfs.cpio.gz: build-image-aarch64 bins-aarch64
	$(call fs_recipe,aarch64,build-aarch64)

image: build/bzImage build/initramfs.cpio.gz
	truncate -s 16m build/persist-disk.img

image-aarch64: build-aarch64/Image build-aarch64/initramfs.cpio.gz
	truncate -s 16m build-aarch64/persist-disk.img

define run_recipe
	$(A_$(1)_QEMU) -m 512M $(A_$(1)_MACHINE) \
	  -kernel $(A_$(1)_BUILDDIR)/$(A_$(1)_KIMG) -initrd $(A_$(1)_BUILDDIR)/initramfs.cpio.gz \
	  -append "console=$(A_$(1)_CONSOLE) panic=-1" -nographic -no-reboot
endef

run: image
	$(call run_recipe,x86_64)

run-aarch64: image-aarch64
	$(call run_recipe,aarch64)

# M5 演示形态:hvf 直通 + 4 vCPU + 模型盘 + rongos_nl=on(自然语言入口真本地解析)
# + rongos_health=1(演示 health 现场处置)。
# persist 必须 drive 0(第一块盘;单盘形态严禁裸 vda 落模型盘,init.sh I-2 探针兜底)。
# 测试形态零回归:make test 沿 M4 缺省(512M/单 smp/hvf 不入测试路径)。
# x86 臂 TCG 慢但仍可跑(推理 5-10 tok/s 量级,演示价值有限;run-hvf 主推 arm64)
run-hvf: image-aarch64 model-disk-aarch64
	qemu-system-aarch64 -accel hvf -cpu host -smp 4 -m 2048M -M virt \
	  -kernel build-aarch64/Image -initrd build-aarch64/initramfs.cpio.gz \
	  -drive file=build-aarch64/persist-disk.img,format=raw,if=virtio \
	  -drive file=build-aarch64/model-disk.img,format=raw,if=virtio \
	  -append "console=ttyAMA0 rongos_nl=on rongos_health=1 panic=-1" -nographic -no-reboot

# [Task2 实测] 带模型盘的 x86 QEMU 必须 -cpu max:缺省 qemu64 无 AVX,
# llama-server 静态二进制 SIGILL 秒死(反汇编坐实);测试形态不带模型盘
# 不受影响,故 -cpu max 只进本演示形态,不动 make test 缺省通路。
run-hvf-x86: image model-disk
	qemu-system-x86_64 -accel tcg -cpu max -smp 4 -m 2048M \
	  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
	  -drive file=build/persist-disk.img,format=raw,if=virtio \
	  -drive file=build/model-disk.img,format=raw,if=virtio \
	  -append "console=ttyS0 rongos_nl=on rongos_health=1 panic=-1" -nographic -no-reboot

# 演示形态冒烟(自动判据,双臂各跑一轮;demo 预演用,非测试闸)
test-hvf: image-aarch64 model-disk-aarch64
	MODEL_DISK=$(CURDIR)/build-aarch64/model-disk.img \
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	MACHINE_ARGS='-accel hvf -cpu host -smp 4 -m 2048M -M virt' \
	BUILDDIR=build-aarch64 \
	sh tests/run-qemu.sh lifecycle /tmp/rongos-lifecycle-hvf.log "hello-rongos"
	MODEL_DISK=$(CURDIR)/build-aarch64/model-disk.img \
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	MACHINE_ARGS='-accel hvf -cpu host -smp 4 -m 2048M -M virt' \
	BUILDDIR=build-aarch64 \
	sh tests/run-qemu.sh nl_demo /tmp/rongos-nl-hvf.log "nl:"

# M1 三场景 QEMU 自动化;每场景 fresh boot(rongos_test= 单值),串口日志留 /tmp
test: image
	sh tests/run-qemu.sh lifecycle /tmp/rongos-lifecycle.log "hello-rongos"
	sh tests/run-qemu.sh suspend_resume /tmp/rongos-suspend.log "[aid=1 counter] tick 6"
	sh tests/run-qemu.sh quotas /tmp/rongos-quotas.log
# M2 三场景:family=父子/级联/孤儿/兜底回收,checkpoint=落盘,agentd_crash=watchdog 重启
	sh tests/run-qemu.sh family /tmp/rongos-family.log "reason=ParentKilled"
	sh tests/run-qemu.sh checkpoint /tmp/rongos-checkpoint.log "tick=2"
	sh tests/run-qemu.sh agentd_crash /tmp/rongos-crash.log "agentd died"
# M3a:deep suspend 跨 QEMU 重启(双阶段;SUSPEND-PHASE-OK 触发重启续跑)
	sh tests/run-qemu.sh deep_suspend /tmp/rongos-deep.log "resumed from tick" SUSPEND-PHASE-OK
# M3b:LLM 网关 mock 全链(三步:扣账/透支+QuotaExceeded/DEEP 跨重启账本接续)
	sh tests/run-qemu.sh llm_tokens /tmp/rongos-llm.log "reason=QuotaExceeded" SUSPEND-PHASE-OK
# M5:NL 入口确定性双轨(mock 档全链;on 档在 test-hvf/demo 人工验收)
	sh tests/run-qemu.sh nl_demo /tmp/rongos-nl.log "nl:"
# M5:health service agent 全链(mock 规则;RSS kill + idle deep 处置)。
# 1024M 内存:memhog 无 cgroup 上限,512M 下 3 采样窗(~15s)吃 ~300MiB 偏近 OOM
# 兜底线——OOM 先杀会让"memhog 消失"判据失真(不是 health 判的);升 1024M 消除歧义。
# rongos_health=1:health 由 init cmdline 门控拉起(缺省不拉起,八场景 aid 锚点不动)。
	MEMORY_MB=1024M EXTRA_APPEND="rongos_health=1" \
	  sh tests/run-qemu.sh health_demo /tmp/rongos-health.log

# arm64 八场景:与 x86 make test 同判据逐字复用,仅架构变量注入(spec §3.3)
# env 前缀经 A_ 变量表折叠(MACHINE_ARGS 单引号保整词,run-qemu.sh 内再分词)
TEST_A64_ENV := QEMU_BIN=$(A_aarch64_QEMU) KIMG=$(A_aarch64_BUILDDIR)/$(A_aarch64_KIMG) \
  INITRD=$(A_aarch64_BUILDDIR)/initramfs.cpio.gz CONSOLE_DEV=$(A_aarch64_CONSOLE) \
  MACHINE_ARGS='$(A_aarch64_MACHINE)' BUILDDIR=$(A_aarch64_BUILDDIR)

test-aarch64: image-aarch64
	$(TEST_A64_ENV) sh tests/run-qemu.sh lifecycle /tmp/rongos-lifecycle-a64.log "hello-rongos"
	$(TEST_A64_ENV) sh tests/run-qemu.sh suspend_resume /tmp/rongos-suspend-a64.log "[aid=1 counter] tick 6"
	$(TEST_A64_ENV) sh tests/run-qemu.sh quotas /tmp/rongos-quotas-a64.log
	$(TEST_A64_ENV) sh tests/run-qemu.sh family /tmp/rongos-family-a64.log "reason=ParentKilled"
	$(TEST_A64_ENV) sh tests/run-qemu.sh checkpoint /tmp/rongos-checkpoint-a64.log "tick=2"
	$(TEST_A64_ENV) sh tests/run-qemu.sh agentd_crash /tmp/rongos-crash-a64.log "agentd died"
	$(TEST_A64_ENV) sh tests/run-qemu.sh deep_suspend /tmp/rongos-deep-a64.log "resumed from tick" SUSPEND-PHASE-OK
	$(TEST_A64_ENV) sh tests/run-qemu.sh llm_tokens /tmp/rongos-llm-a64.log "reason=QuotaExceeded" SUSPEND-PHASE-OK

# ---- M5 本地智能:模型盘构建(hf 下载 + llama-server 静态构建 + ext4 打盘)----
# Task 0 探针实证(2026-11-21):
# ① llama.cpp master e412c6f 静态 musl 构建:BUILD_SHARED_LIBS=OFF 是硬前提——缺它
#    会编出 libllama-server-impl.so,静态链接报 "attempted static link of dynamic
#    object"(与 GGML_OPENMP=OFF 防 libgomp 同型,都是"默认开=静态必炸");ARMV8_2=ON
#    在 hvf 下零 trap(x86 臂 GGML_CPU_ALL_VARIANTS=OFF+GGML_NATIVE=OFF 走通用核)
#    [Task1 实测修正] ARMV8_2=ON 静态编出的 arm64 llama-server 段错误(SIGSEGV)——
#    brief"零 trap"结论在 amd64 镜像复测不成立;按探针注 A7 改 x86-style 通用核
#    (GGML_CPU_ALL_VARIANTS=OFF+GGML_NATIVE=OFF,无 -mcpu+nomidpointtbi),实测
#    Qwen3-0.6B Q8_0 /tmp 端到端 439 tok/s 无崩溃。
# ①-fix(master 快进):--depth 1 浅克隆只会拿到克隆时刻 HEAD(e412c6f 后 master 已
#    前进),test HEAD=REF 必 SHA-MISMATCH;改全量 clone + git checkout $(LLAMA_REF)
#    钉到探针验证过的 commit(master 快进属预期,checkout 而非校验失败拦人)。
# ② mke2fs -d 打盘:e2fsprogs 1.47 支持免 loop 挂载 populate;**staging 必须是容器
#    内路径**——bind mount 目录在 -d 下报 set_inode_xattr 失败(macOS xattr 语义差);
#    staging 内不能放目标盘自身(自包含占满 inode 报 "Could not allocate block")
# ②-fix(OrbStack arm64 容器 arm64 目录打盘可见性怪象):盘落在 build-aarch64/ 宿主
#    侧不可见(made-in-container.tmp 触碰类探针复现,纯 model.gguf 目录可正常写)。
#    绕法:打盘落 build/(可见),宿主侧 mv 到 build-aarch64/——不依赖容器写该目录;
#    mv 是同卷 rename 零拷贝,build/ 不留中间盘(glob build/model-disk* 只见真盘)。
# ③ -O ^64bit,^metadata_csum:alpine mke2fs 默认带这两特性,6.12.8 tinyconfig 的
#    ext4 内核不带——盘侧主动对齐,否则 guest mount 不识别
MODEL_IMG_SIZE := 900m
LLAMA_REF := e412c6f468b7b9e0f16f2540244236f8ad68e9ae
ALPINE := alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
MODEL_SHA256 := 9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031
MODEL_URL := https://hf-mirror.com/Qwen/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q8_0.gguf

.PHONY: clean-model-disk
clean-model-disk:
	rm -f build/model-disk.img build-aarch64/model-disk.img build/llama-server-amd64 build/llama-server-aarch64

# 幂等语义:产物在即跳过(重打先 clean-model-disk);下载 sha256 失配即 FAIL 不落盘
# (Model download 用 curl -L,302 跟进;Range 断传 YAGNI——网络抖动直接重来,
#  610MB 在本机实测分钟级)。
# llama-server 两臂分别构建进 build/(amd64)与 build-aarch64/(aarch64),独立产物,
# 打盘时各自挑对应的塞——不用 define 模板:两臂 CPU 变体差异明写防抄错。
# [Task1 实测修正] arm64 臂产物也落 build/(:/out 指向 build/,原因见
# build/llama-server-aarch64 目标注释);两臂产物名不同(amd64/aarch64 后缀)不互撞。
# (修订:双臂都挂 build/,见 ②-fix——两臂产物命名不同,不互撞。)
build/llama-server-amd64:
	mkdir -p build
	docker run --rm --platform linux/amd64 -v $(CURDIR)/build:/out $(ALPINE) sh -c \
	  'apk add --no-cache build-base cmake git linux-headers samurai >/dev/null 2>&1 \
	   && git clone -q https://github.com/ggml-org/llama.cpp \
	   && cd llama.cpp && git checkout -q $(LLAMA_REF) \
	   && cmake -B build -DGGML_OPENMP=OFF -DGGML_CPU_ALL_VARIANTS=OFF -DGGML_NATIVE=OFF \
	        -DBUILD_SHARED_LIBS=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
	        -DLLAMA_BUILD_SERVER=ON -DCMAKE_EXE_LINKER_FLAGS="-static" \
	   && cmake --build build --target llama-server -j4 \
	   && strip build/bin/llama-server \
	   && cp build/bin/llama-server /out/llama-server-amd64 \
	   && echo LLAMA-AMD64-OK'

build/llama-server-aarch64:
	mkdir -p build
# [Task1 实测修正] :/out 挂 build/ 而非 build-aarch64/——build-aarch64/model-disk.img
# 也依赖本 target,且 make 多目标并发时 build-aarch64/model.gguf 的 cp 与本容器
# 并发可见性竞态导致 :/out 挂载点看不见产物。产物名含 aarch64 后缀不与 amd64 撞。
	docker run --rm --platform linux/arm64 -v $(CURDIR)/build:/out $(ALPINE) sh -c \
	  'apk add --no-cache build-base cmake git linux-headers samurai >/dev/null 2>&1 \
	   && git clone -q https://github.com/ggml-org/llama.cpp \
	   && cd llama.cpp && git checkout -q $(LLAMA_REF) \
	   && cmake -B build -DGGML_OPENMP=OFF -DGGML_CPU_ALL_VARIANTS=OFF -DGGML_NATIVE=OFF \
	        -DBUILD_SHARED_LIBS=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
	        -DLLAMA_BUILD_SERVER=ON -DCMAKE_EXE_LINKER_FLAGS="-static" \
	   && cmake --build build --target llama-server -j4 \
	   && strip build/bin/llama-server \
	   && cp build/bin/llama-server /out/llama-server-aarch64 \
	   && echo LLAMA-AARCH64-OK'

# 下载走 hf-mirror(主站不通);curl -L 跟 302;先下临时文件,sha256 对上才改名
# mkdir 本目标自带(fresh clone 首建时 model.gguf 先于 llama-server 目标执行,
#  build/ 尚不存在,curl 会报 "Failure writing output" Error 23)
build/model.gguf:
	mkdir -p build
	curl -L --fail -o build/model.gguf.tmp $(MODEL_URL)
	echo "$(MODEL_SHA256)  build/model.gguf.tmp" | shasum -a 256 -c -
	mv build/model.gguf.tmp build/model.gguf

# x86 模型盘:amd64 llama-server + 模型(打盘走容器内 staging,规避 macOS xattr)
build/model-disk.img: build/model.gguf build/llama-server-amd64
	docker run --rm --platform linux/amd64 -v $(CURDIR)/build:/out $(ALPINE) sh -c \
	  'apk add --no-cache e2fsprogs >/dev/null 2>&1 \
	   && rm -rf /staging && mkdir -p /staging/bin \
	   && cp /out/model.gguf /staging/model.gguf \
	   && cp /out/llama-server-amd64 /staging/bin/llama-server \
	   && mke2fs -t ext4 -O ^64bit,^metadata_csum -d /staging -L RONGOS-MODEL \
	        /out/model-disk.img $(MODEL_IMG_SIZE) \
	   && echo MODEL-DISK-OK'
	@echo "model-disk: build/model-disk.img 就绪"

build-aarch64/model.gguf: build/model.gguf
	mkdir -p build-aarch64
	cp build/model.gguf build-aarch64/model.gguf

build-aarch64/model-disk.img: build-aarch64/model.gguf build/llama-server-aarch64
# [Task1 实测修正] 打盘落 build/model-disk-aarch64.img(容器可见),宿主侧 mv 到
# build-aarch64/——见上面"②-fix"注释;mv 同卷零拷贝,不留中间盘。
	docker run --rm --platform linux/arm64 -v $(CURDIR)/build:/out $(ALPINE) sh -c \
	  'apk add --no-cache e2fsprogs >/dev/null 2>&1 \
	   && rm -rf /staging && mkdir -p /staging/bin \
	   && cp /out/model.gguf /staging/model.gguf \
	   && cp /out/llama-server-aarch64 /staging/bin/llama-server \
	   && mke2fs -t ext4 -O ^64bit,^metadata_csum -d /staging -L RONGOS-MODEL \
	        /out/model-disk-aarch64.img $(MODEL_IMG_SIZE) \
	   && echo MODEL-DISK-OK'
	mv build/model-disk-aarch64.img build-aarch64/model-disk.img
	@echo "model-disk-aarch64: build-aarch64/model-disk.img 就绪"

model-disk: build/model-disk.img
	@echo "model-disk: up to date"

model-disk-aarch64: build-aarch64/model-disk.img
	@echo "model-disk-aarch64: up to date"

# ---- M4 演示通路(OrbStack)----
MACHINE_NAME := rongos-demo

# M4 演示通路:OrbStack machine 内同架构 QEMU(TCG)直启 rongos initramfs。
# /mnt/mac 是 machine 内对宿主 /Users 的读写 virtiofs(OrbStack 内建),产物免拷贝。
# key 流转:make image-aarch64 时经 $$VAR 延迟解析+umask 077 进 build-aarch64/fs/
# .anthropic_key(0600);VM 端零 key 明文——initramfs 里已打包,无 VM 侧操作。
# create 参数序实证(orb create --help):DISTRO[:VERSION] 在前、机器名在后——
# brief 代码块反序在首建机器时会 "invalid distro" 被静默吞掉,按 Interfaces 行正序。
demo:
	@orb create ubuntu:24.04 $(MACHINE_NAME) 2>/dev/null || true
	@orb -m $(MACHINE_NAME) sudo apt-get install -y -qq qemu-system-arm >/dev/null 2>&1 \
	  || orb -m $(MACHINE_NAME) sudo apt-get install -y qemu-system-arm
	@echo "rongos-demo 就绪。VM 内启动演示(交互终端):"
	@echo "  orb -m $(MACHINE_NAME) ssh"
	@echo "进入后运行:"
	@echo "  qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M \\"
	@echo "    -kernel /mnt/mac$(CURDIR)/build-aarch64/Image \\"
	@echo "    -initrd /mnt/mac$(CURDIR)/build-aarch64/initramfs.cpio.gz \\"
	@echo "    -drive file=/mnt/mac$(CURDIR)/build-aarch64/demo-persist-disk.img,format=raw,if=virtio \\"
	@echo "    -append \"console=ttyAMA0 panic=-1\" -nographic -no-reboot"

# 宿主侧 cargo 全量测试(容器;I-1 审查:cargo test 不链接无测试的纯 bin 成员,
# counter 须先单独构建,否则 m3_suspend 的二进制存在性断言在 fresh clone 必红。
# registry 挂载按镜像实际 CARGO_HOME=/usr/local/cargo)
# 闸门裁定(fix-now I-1):cargo test 直跑、退出码直通(POSIX make:recipe 行非零
# 即失败)——不接 grep 显示管道:管道退出码取末位命令,红测试 FAILED 行不含排除串
# 被 grep -v 放行 → make 洗白成 exit 0;且全绿行自身含 "0 passed; 0 failed" 子串
# 会被该排除串误滤。
# M4:recipe 参数化双 target。rustup target add 幂等——aarch64 musl std 已烤进
# build-arm64 镜像,容器内 add 为秒级 no-op;x86_64 臂重复 add 同样无害,两臂一致。
define test_cargo_recipe
	docker run --rm --platform $(A_$(1)_PLATFORM) -v $(CURDIR):/w \
	  -v $$HOME/.cargo/registry:/usr/local/cargo/registry -w /w $(A_$(1)_IMAGE) sh -c \
	  'rustup target add $(A_$(1)_TARGET) \
	   && cargo build -p agent-echo -p agent-longrun -p agent-counter -p agent-llm-demo -p agent-llm-loop -p agent-health -p agent-worker -p factory-toolbus --target $(A_$(1)_TARGET) --offline \
	   && cargo test --target $(A_$(1)_TARGET) --offline'
endef

test-cargo:
	$(call test_cargo_recipe,x86_64)

test-cargo-aarch64:
	$(call test_cargo_recipe,aarch64)

# 10.3: only in an isolated Linux guest with this image's /agents/preview,
# static /bin/busybox, PID and mount namespaces, and writable cgroup v2.
.PHONY: test-preview-isolated
test-preview-isolated:
	@test "$$(uname -s)" = Linux && test -x /agents/preview/agent && test -x /bin/busybox
	CARGO_BUILD_JOBS=2 cargo build --locked --offline -p agent-worker -p factory-toolbus --target $$(uname -m)-unknown-linux-musl
	CARGO_BUILD_JOBS=2 cargo test --locked --offline -p agentd --test p5_branch_factories_real --target $$(uname -m)-unknown-linux-musl -- --ignored --exact p5_isolated_preview --nocapture

# ---- M13: ThinkPad / 通用 x86_64 PC UEFI 裸机可启动 U 盘镜像 ----
# 将 initramfs 内嵌至 EFI Stub 内核(单一 BOOTX64.EFI), 叠加 board/configs/x86_64-thinkpad.cfg
# (UEFI GOP SimpleDRM 亮屏 + PS/2 & USB 键盘 + NVMe/SATA/USB 存储 + Intel e1000e/igc + Realtek r8169 + RTC/ACPI)
OVMF_CODE ?= /opt/homebrew/share/qemu/edk2-x86_64-code.fd
PC_NVME_SERIAL := RONGOSPC01

build-pc/initramfs.cpio.gz: build-image bins-in-container
	$(call fs_recipe,x86_64,build-pc)

build-pc/bzImage: $(KERNEL_DIR)/Makefile kernel/rongos.cfg board/configs/x86_64-thinkpad.cfg build-pc/initramfs.cpio.gz
	docker run --rm --platform linux/amd64 -v $(CURDIR):/w -w /w/$(KERNEL_DIR) \
	  -e KBUILD_BUILD_TIMESTAMP='Jan 01 2026 00:00:00 UTC' -e KBUILD_BUILD_VERSION=1 \
	  -e KBUILD_BUILD_USER=rongos -e KBUILD_BUILD_HOST=rongos-pc $(IMAGE) sh -c \
	  'if [ "$$(cat .rongos-arch 2>/dev/null)" != "x86_64-pc" ]; then rm -f .config; fi; \
	   if ! test -f .config || test /w/kernel/rongos.cfg -nt .config || test /w/board/configs/x86_64-thinkpad.cfg -nt .config; then \
	     make ARCH=x86_64 mrproper \
	     && make ARCH=x86_64 tinyconfig \
	     && scripts/kconfig/merge_config.sh -m .config /w/kernel/rongos.cfg /w/board/configs/x86_64-thinkpad.cfg \
	     && printf "CONFIG_INITRAMFS_SOURCE=\"/w/build-pc/initramfs.cpio.gz\"\nCONFIG_INITRAMFS_COMPRESSION_GZIP=y\n" >> .config \
	     && make ARCH=x86_64 olddefconfig; fi \
	   && $(check_preview_ns) \
	   && make -j$$(nproc) bzImage \
	   && echo x86_64-pc > /w/$(KERNEL_DIR)/.rongos-arch'
	mkdir -p build-pc
	cp $(KERNEL_DIR)/arch/x86/boot/bzImage build-pc/bzImage

# 标准镜像:2 GiB,含小模型与 llama-server
pc-image: build-pc/bzImage build/model.gguf build/llama-server-amd64
	chmod +x board/scripts/mk-uefi-image.sh board/scripts/mk-pc-uefi-image.sh
	./board/scripts/mk-uefi-image.sh --efi build-pc/bzImage --efi-name BOOTX64.EFI --arch x86_64 \
	  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-amd64 \
	  --out build-pc/rongos-pc-x86_64-uefi.img

# 最小镜像:384 MiB,不含模型
pc-image-min: build-pc/bzImage
	chmod +x board/scripts/mk-uefi-image.sh board/scripts/mk-pc-uefi-image.sh
	./board/scripts/mk-uefi-image.sh --efi build-pc/bzImage --efi-name BOOTX64.EFI --arch x86_64 \
	  --disk-mb 384 --out build-pc/rongos-pc-x86_64-uefi-min.img

run-pc-uefi: pc-image-min
	qemu-system-x86_64 -M q35 -m 1024M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive id=nvm0,file=build-pc/rongos-pc-x86_64-uefi-min.img,format=raw,if=none \
	  -device nvme,serial=$(PC_NVME_SERIAL),drive=nvm0 \
	  -netdev user,id=net0 -device e1000e,netdev=net0 \
	  -nographic -no-reboot

test-pc-uefi: build-pc/bzImage
	chmod +x board/scripts/mk-pc-uefi-image.sh board/scripts/mk-uefi-image.sh
	PC_UEFI_EXTRA_CMDLINE="rongos_test=pc_uefi rongos_llm=mock" \
	  ./board/scripts/mk-pc-uefi-image.sh build-pc/bzImage build-pc/rongos-pc-x86_64-uefi-test.img
	rm -f /tmp/rongos-pc-uefi.log
	qemu-system-x86_64 -M q35 -m 1024M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive id=nvm0,file=build-pc/rongos-pc-x86_64-uefi-test.img,format=raw,if=none \
	  -device nvme,serial=$(PC_NVME_SERIAL),drive=nvm0 \
	  -netdev user,id=net0 -device e1000e,netdev=net0 \
	  -nographic -no-reboot > /tmp/rongos-pc-uefi.log 2>&1 || true
	grep -q "TEST-RESULT pass pc_uefi" /tmp/rongos-pc-uefi.log || (cat /tmp/rongos-pc-uefi.log; exit 1)
	echo "PASS pc_uefi (UEFI + NVMe + e1000e + agsh do)"

# 线 1 回归:带 GPT 的 virtio 整盘走分区挂载,不被 mkfs.minix 抹掉
test-vda-gpt: image
	sh tests/host/mk-vda-gpt-disk.sh build/vda-gpt.img
	rm -f /tmp/rongos-vda-gpt.log
	qemu-system-x86_64 -m 512M -drive file=build/vda-gpt.img,format=raw,if=virtio \
	  -nic user,model=virtio-net-pci -kernel build/bzImage -initrd build/initramfs.cpio.gz \
	  -append "console=ttyS0 rongos_test=vda_gpt rongos_llm=mock panic=-1" \
	  -display none -chardev file,id=s0,path=/tmp/rongos-vda-gpt.log,append=on -serial chardev:s0 \
	  -no-reboot >/dev/null 2>&1 || true
	grep -q "TEST-RESULT pass vda_gpt" /tmp/rongos-vda-gpt.log || (cat /tmp/rongos-vda-gpt.log; exit 1)
	echo "PASS vda_gpt (GPT vda → /dev/vda1 ext4 挂载)"

# 线 1 回归:带 GPT 但没有 RONGOS_DATA/DATA 分区的 vda 不得被格式化,应用层不启动
test-vda-gpt-nolabel: image
	sh tests/host/mk-vda-gpt-disk.sh build/vda-gpt-nolabel.img RONGOS_OTHER OTHER
	rm -f /tmp/rongos-vda-gpt-nolabel.log
	qemu-system-x86_64 -m 512M -drive file=build/vda-gpt-nolabel.img,format=raw,if=virtio \
	  -nic user,model=virtio-net-pci -kernel build/bzImage -initrd build/initramfs.cpio.gz \
	  -append "console=ttyS0 rongos_test=vda_gpt_nolabel rongos_llm=mock panic=-1" \
	  -display none -chardev file,id=s0,path=/tmp/rongos-vda-gpt-nolabel.log,append=on -serial chardev:s0 \
	  -no-reboot >/dev/null 2>&1 || true
	grep -q "TEST-RESULT pass vda_gpt_nolabel" /tmp/rongos-vda-gpt-nolabel.log || (cat /tmp/rongos-vda-gpt-nolabel.log; exit 1)
	docker run --rm --platform linux/amd64 -v "$(CURDIR)/build":/img:ro alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc sh -c 'apk add --no-cache sfdisk e2fsprogs e2fsprogs-extra >/dev/null 2>&1 && sfdisk -l -o NAME /img/vda-gpt-nolabel.img | grep -qx RONGOS_OTHER && dd if=/img/vda-gpt-nolabel.img of=/tmp/p.img bs=512 skip=2048 count=126976 status=none && e2fsck -fn /tmp/p.img >/dev/null && debugfs -R "cat /marker" /tmp/p.img 2>/dev/null | grep -qx keep-me'
	echo "PASS vda_gpt_nolabel (无 DATA 分区的 GPT vda 未被格式化,应用层未启动)"

# 线 1:live 镜像装到第二块盘,再从目标盘冷启(两段)
test-pc-install: build-pc/bzImage
	chmod +x board/scripts/mk-uefi-image.sh board/scripts/mk-pc-uefi-image.sh
	printf '%s' "rongos-test-key-not-a-secret" > build-pc/test-seed-key
	PC_UEFI_EXTRA_CMDLINE="rongos_test=pc_install rongos_llm=mock" \
	  PC_UEFI_SEED_KEY_FILE=$(CURDIR)/build-pc/test-seed-key \
	  ./board/scripts/mk-pc-uefi-image.sh build-pc/bzImage build-pc/pc-install-live.img
	rm -f build-pc/pc-install-target.img
	truncate -s 512M build-pc/pc-install-target.img
	rm -f /tmp/rongos-pc-install-1.log /tmp/rongos-pc-install-2.log
	qemu-system-x86_64 -M q35 -m 1024M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive id=nvm0,file=build-pc/pc-install-live.img,format=raw,if=none \
	  -device nvme,serial=$(PC_NVME_SERIAL),drive=nvm0 \
	  -drive id=nvm1,file=build-pc/pc-install-target.img,format=raw,if=none \
	  -device nvme,serial=$(PC_NVME_SERIAL)-2,drive=nvm1 \
	  -netdev user,id=net0 -device e1000e,netdev=net0 \
	  -nographic -no-reboot > /tmp/rongos-pc-install-1.log 2>&1 || true
	grep -q "INSTALL-PHASE-OK" /tmp/rongos-pc-install-1.log || (cat /tmp/rongos-pc-install-1.log; exit 1)
	qemu-system-x86_64 -M q35 -m 1024M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive id=nvm0,file=build-pc/pc-install-target.img,format=raw,if=none \
	  -device nvme,serial=$(PC_NVME_SERIAL),drive=nvm0 \
	  -netdev user,id=net0 -device e1000e,netdev=net0 \
	  -nographic -no-reboot > /tmp/rongos-pc-install-2.log 2>&1 || true
	grep -q "TEST-RESULT pass pc_install" /tmp/rongos-pc-install-2.log || (cat /tmp/rongos-pc-install-2.log; exit 1)
	echo "PASS pc_install (live → install → 目标盘冷启)"

# ---- 线 1:aarch64 UEFI(AAVMF)虚拟机镜像 ----
# arm64 Image 作 BOOTAA64.EFI,内嵌 initramfs(与 build-pc 同法)。
# 内置 cmdline 保证加载器不给参数时也有控制台;CMDLINE_OVERRIDE 保持 n,固件给的参数优先。
AAVMF_CODE ?= /opt/homebrew/share/qemu/edk2-aarch64-code.fd

build-arm64-uefi/initramfs.cpio.gz: build-image-aarch64 bins-aarch64
	$(call fs_recipe,aarch64,build-arm64-uefi)

build-arm64-uefi/Image: $(KERNEL_DIR)/Makefile kernel/rongos-arm64.cfg board/configs/aarch64-virt.cfg build-arm64-uefi/initramfs.cpio.gz
	docker run --rm --platform linux/arm64 -v $(CURDIR):/w -w /w/$(KERNEL_DIR) \
	  -e KBUILD_BUILD_TIMESTAMP='Jan 01 2026 00:00:00 UTC' -e KBUILD_BUILD_VERSION=1 \
	  -e KBUILD_BUILD_USER=rongos -e KBUILD_BUILD_HOST=rongos-arm64-uefi $(A_aarch64_IMAGE) sh -c \
	  'if [ "$$(cat .rongos-arch 2>/dev/null)" != "aarch64-uefi" ]; then rm -f .config; fi; \
	   if ! test -f .config || test /w/kernel/rongos-arm64.cfg -nt .config || test /w/board/configs/aarch64-virt.cfg -nt .config; then \
	     make ARCH=arm64 mrproper \
	     && make ARCH=arm64 tinyconfig \
	     && scripts/kconfig/merge_config.sh -m .config /w/kernel/rongos-arm64.cfg /w/board/configs/aarch64-virt.cfg \
	     && printf "CONFIG_CMDLINE=\"console=ttyAMA0,115200 panic=-1\"\nCONFIG_INITRAMFS_SOURCE=\"/w/build-arm64-uefi/initramfs.cpio.gz\"\nCONFIG_INITRAMFS_COMPRESSION_GZIP=y\n" >> .config \
	     && make ARCH=arm64 olddefconfig; fi \
	   && $(check_preview_ns) \
	   && make -j$$(nproc) Image \
	   && echo aarch64-uefi > /w/$(KERNEL_DIR)/.rongos-arch'
	mkdir -p build-arm64-uefi
	cp $(KERNEL_DIR)/arch/arm64/boot/Image build-arm64-uefi/Image

# 最小镜像:384 MiB,不含模型
arm64-uefi-image: build-arm64-uefi/Image
	chmod +x board/scripts/mk-uefi-image.sh
	./board/scripts/mk-uefi-image.sh --efi build-arm64-uefi/Image --efi-name BOOTAA64.EFI --arch aarch64 \
	  --disk-mb 384 --out build-arm64-uefi/rongos-arm64-uefi-min.img

# 标准镜像:2 GiB,含小模型与 llama-server(aarch64)
arm64-uefi-image-full: build-arm64-uefi/Image build/model.gguf build/llama-server-aarch64
	chmod +x board/scripts/mk-uefi-image.sh
	./board/scripts/mk-uefi-image.sh --efi build-arm64-uefi/Image --efi-name BOOTAA64.EFI --arch aarch64 \
	  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-aarch64 \
	  --out build-arm64-uefi/rongos-arm64-uefi.img

test-arm64-uefi: arm64-uefi-image
	PC_UEFI_EXTRA_CMDLINE="rongos_test=arm64_uefi rongos_llm=mock" \
	  ./board/scripts/mk-uefi-image.sh --efi build-arm64-uefi/Image --efi-name BOOTAA64.EFI --arch aarch64 \
	  --disk-mb 384 --out build-arm64-uefi/rongos-arm64-uefi-test.img
	# 第一段冷启同样有等待上限(600 秒):QEMU 挂死(内核无输出、落到 PXE)时 make 不再无限期挂住。
	rm -f /tmp/rongos-arm64-uefi.log
	# UEFI(pflash)下 QEMU 默认 acpi=on,固件不把 FDT 交给 EFI stub(空 DTB → 无控制台无 PCI);内核没编 ACPI,所以关掉。
	qemu-system-aarch64 -M virt,acpi=off -cpu cortex-a72 -m 1024M \
	  -drive if=pflash,format=raw,readonly=on,file=$(AAVMF_CODE) \
	  -drive file=build-arm64-uefi/rongos-arm64-uefi-test.img,format=raw,if=virtio \
	  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
	  -nographic -no-reboot > /tmp/rongos-arm64-uefi.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 600 ]; do \
	  grep -q "TEST-RESULT" /tmp/rongos-arm64-uefi.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "TEST-RESULT pass arm64_uefi" /tmp/rongos-arm64-uefi.log || (cat /tmp/rongos-arm64-uefi.log; exit 1)
	echo "PASS arm64_uefi (AAVMF + virtio-blk + BOOTAA64.EFI)"

# 线 2(L2-2):虚拟机标准镜像的虚拟盘扩到 32 GiB,自己建原始盘(稀疏)再转 qcow2,
# 不再由 2 GiB 的 PC / 板卡镜像转换;ova 仍依赖 vm-image-x86_64,产物个数不变(19 个)。
vm-image-x86_64: build-pc/bzImage build/model.gguf build/llama-server-amd64
	chmod +x board/scripts/mk-uefi-image.sh board/scripts/mk-pc-uefi-image.sh
	./board/scripts/mk-uefi-image.sh --efi build-pc/bzImage --efi-name BOOTX64.EFI --arch x86_64 \
	  --disk-mb 32768 --model-gguf build/model.gguf --llama-server build/llama-server-amd64 \
	  --out build-pc/rongos-vm-x86_64-raw.img
	qemu-img convert -f raw -O qcow2 build-pc/rongos-vm-x86_64-raw.img build-pc/rongos-vm-x86_64.qcow2

vm-image-aarch64: build-arm64-uefi/Image build/model.gguf build/llama-server-aarch64
	chmod +x board/scripts/mk-uefi-image.sh
	./board/scripts/mk-uefi-image.sh --efi build-arm64-uefi/Image --efi-name BOOTAA64.EFI --arch aarch64 \
	  --disk-mb 32768 --model-gguf build/model.gguf --llama-server build/llama-server-aarch64 \
	  --out build-arm64-uefi/rongos-vm-aarch64-raw.img
	qemu-img convert -f raw -O qcow2 build-arm64-uefi/rongos-vm-aarch64-raw.img build-arm64-uefi/rongos-vm-aarch64.qcow2

ova: vm-image-x86_64
	chmod +x board/scripts/mk-ova.sh
	./board/scripts/mk-ova.sh build-pc/rongos-vm-x86_64.qcow2 build-pc/rongos-vm-x86_64.ova 1.0.0

# 规格 5.3:qcow2 走 virtio-blk + virtio-net,内存 2 GiB。x86 带模型必须 -cpu max(缺省 qemu64 无 AVX,
# llama-server 静态二进制 SIGILL)。第二段是不带 rongos_test 的冷启,判据是 init 自己的 "rongos ready"。
test-vm-x86_64: vm-image-x86_64
	PC_UEFI_EXTRA_CMDLINE="rongos_test=vm_boot rongos_llm=mock" \
	  ./board/scripts/mk-uefi-image.sh --efi build-pc/bzImage --efi-name BOOTX64.EFI --arch x86_64 \
	  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-amd64 \
	  --out build-pc/rongos-vm-x86_64-test.img
	qemu-img convert -f raw -O qcow2 build-pc/rongos-vm-x86_64-test.img build-pc/rongos-vm-x86_64-test.qcow2
	# 第一段冷启同样有等待上限(600 秒):QEMU 挂死(内核无输出、落到 PXE)时 make 不再无限期挂住。
	rm -f /tmp/rongos-vm-x86_64.log
	qemu-system-x86_64 -M q35 -cpu max -m 2048M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive file=build-pc/rongos-vm-x86_64-test.qcow2,format=qcow2,if=virtio \
	  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
	  -nographic -no-reboot > /tmp/rongos-vm-x86_64.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 600 ]; do \
	  grep -q "TEST-RESULT" /tmp/rongos-vm-x86_64.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "TEST-RESULT pass vm_boot" /tmp/rongos-vm-x86_64.log || (cat /tmp/rongos-vm-x86_64.log; exit 1)
	rm -f /tmp/rongos-vm-x86_64-cold.log
	qemu-system-x86_64 -M q35 -cpu max -m 2048M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive file=build-pc/rongos-vm-x86_64.qcow2,format=qcow2,if=virtio \
	  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
	  -nographic -no-reboot < /dev/null > /tmp/rongos-vm-x86_64-cold.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 420 ]; do \
	  grep -q "rongos ready" /tmp/rongos-vm-x86_64-cold.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true; \
	grep -q "rongos ready" /tmp/rongos-vm-x86_64-cold.log || (cat /tmp/rongos-vm-x86_64-cold.log; exit 1)
	echo "PASS vm_boot x86_64 (qcow2 + OVMF + virtio;冷启到 rongos ready)"

test-vm-aarch64: vm-image-aarch64
	PC_UEFI_EXTRA_CMDLINE="rongos_test=vm_boot rongos_llm=mock" \
	  ./board/scripts/mk-uefi-image.sh --efi build-arm64-uefi/Image --efi-name BOOTAA64.EFI --arch aarch64 \
	  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-aarch64 \
	  --out build-arm64-uefi/rongos-vm-aarch64-test.img
	qemu-img convert -f raw -O qcow2 build-arm64-uefi/rongos-vm-aarch64-test.img build-arm64-uefi/rongos-vm-aarch64-test.qcow2
	# 第一段冷启同样有等待上限(600 秒):QEMU 挂死(内核无输出、落到 PXE)时 make 不再无限期挂住。
	rm -f /tmp/rongos-vm-aarch64.log
	# UEFI(pflash)下 QEMU 默认 acpi=on,固件不把 FDT 交给 EFI stub(空 DTB → 无控制台无 PCI);内核没编 ACPI,所以关掉。
	qemu-system-aarch64 -M virt,acpi=off -cpu cortex-a72 -m 2048M \
	  -drive if=pflash,format=raw,readonly=on,file=$(AAVMF_CODE) \
	  -drive file=build-arm64-uefi/rongos-vm-aarch64-test.qcow2,format=qcow2,if=virtio \
	  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
	  -nographic -no-reboot > /tmp/rongos-vm-aarch64.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 600 ]; do \
	  grep -q "TEST-RESULT" /tmp/rongos-vm-aarch64.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "TEST-RESULT pass vm_boot" /tmp/rongos-vm-aarch64.log || (cat /tmp/rongos-vm-aarch64.log; exit 1)
	rm -f /tmp/rongos-vm-aarch64-cold.log
	# UEFI(pflash)下 QEMU 默认 acpi=on,固件不把 FDT 交给 EFI stub(空 DTB → 无控制台无 PCI);内核没编 ACPI,所以关掉。
	qemu-system-aarch64 -M virt,acpi=off -cpu cortex-a72 -m 2048M \
	  -drive if=pflash,format=raw,readonly=on,file=$(AAVMF_CODE) \
	  -drive file=build-arm64-uefi/rongos-vm-aarch64.qcow2,format=qcow2,if=virtio \
	  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
	  -nographic -no-reboot < /dev/null > /tmp/rongos-vm-aarch64-cold.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 420 ]; do \
	  grep -q "rongos ready" /tmp/rongos-vm-aarch64-cold.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true; \
	grep -q "rongos ready" /tmp/rongos-vm-aarch64-cold.log || (cat /tmp/rongos-vm-aarch64-cold.log; exit 1)
	echo "PASS vm_boot aarch64 (qcow2 + AAVMF + virtio;冷启到 rongos ready)"

# OVA 的自动代理:用 OVA 里的 VMDK 按 OVF 声明的外设(SATA AHCI + e1000e)冷启。
# VirtualBox 与 VMware Workstation 上的两格是人工门禁,见 Task 7 的人工清单。
test-ova-qemu: pc-image
	PC_UEFI_EXTRA_CMDLINE="rongos_test=vm_boot rongos_llm=mock" \
	  ./board/scripts/mk-uefi-image.sh --efi build-pc/bzImage --efi-name BOOTX64.EFI --arch x86_64 \
	  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-amd64 \
	  --out build-pc/rongos-ova-test.img
	qemu-img convert -f raw -O qcow2 build-pc/rongos-ova-test.img build-pc/rongos-ova-test.qcow2
	chmod +x board/scripts/mk-ova.sh
	./board/scripts/mk-ova.sh build-pc/rongos-ova-test.qcow2 build-pc/rongos-ova-test.ova 1.0.0
	rm -rf build-pc/ova-test && mkdir -p build-pc/ova-test
	tar -xf build-pc/rongos-ova-test.ova -C build-pc/ova-test
	# 第一段冷启同样有等待上限(600 秒):QEMU 挂死(内核无输出、落到 PXE)时 make 不再无限期挂住。
	rm -f /tmp/rongos-ova.log
	# streamOptimized VMDK 只能只读:QEMU 写它会报 "Could not write to allocated cluster for streamOptimized",
	# 随后 BDS 找不到磁盘落到 PXE。snapshot=on 让写入落到临时层,与 VMware / VirtualBox 导入时的只读语义一致。
	qemu-system-x86_64 -M q35 -cpu max -m 2048M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive file=build-pc/ova-test/rongos-1.0.0-vm-x86_64.vmdk,format=vmdk,if=none,id=d0,snapshot=on \
	  -device ahci,id=ahci0 -device ide-hd,drive=d0,bus=ahci0.0 \
	  -netdev user,id=net0 -device e1000e,netdev=net0 \
	  -nographic -no-reboot > /tmp/rongos-ova.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 600 ]; do \
	  grep -q "TEST-RESULT" /tmp/rongos-ova.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "TEST-RESULT pass vm_boot" /tmp/rongos-ova.log || (cat /tmp/rongos-ova.log; exit 1)
	echo "PASS vm_boot ova (OVA 内 VMDK + AHCI + e1000e)"

# ---- 线 1:板卡镜像 ----
# rootfs 与 initramfs 同一棵文件树,gzip 压缩(通用 arm64 配置没有 squashfs XZ)。
# 只读根运行所需的几样在容器里补齐:/sbin/init 入口、BusyBox applet 链接、console/null 设备节点、运行期目录。
build-aarch64/rootfs.squashfs: build-aarch64/initramfs.cpio.gz
	docker run --rm --platform linux/arm64 -v $(CURDIR)/build-aarch64:/out $(ALPINE) sh -c \
	  'apk add --no-cache squashfs-tools >/dev/null 2>&1 \
	   && rm -rf /tmp/fs && cp -a /out/fs /tmp/fs \
	   && mkdir -p /tmp/fs/boot /tmp/fs/models /tmp/fs/tmp /tmp/fs/var/log/rongos/agents /tmp/fs/sbin \
	   && ln -sf /init /tmp/fs/sbin/init \
	   && chroot /tmp/fs /bin/busybox --install -s /bin \
	   && mknod /tmp/fs/dev/console c 5 1 && mknod /tmp/fs/dev/null c 1 3 \
	   && mksquashfs /tmp/fs /out/rootfs.squashfs -noappend -comp gzip -all-root -no-progress >/dev/null \
	   && echo ROOTFS-SQUASHFS-OK'

board-image: build-aarch64/Image build-aarch64/rootfs.squashfs build/model.gguf build/llama-server-aarch64
	chmod +x board/scripts/mk-board-image.sh
	./board/scripts/mk-board-image.sh --kernel build-aarch64/Image --rootfs build-aarch64/rootfs.squashfs \
	  --model-gguf build/model.gguf --llama-server build/llama-server-aarch64 \
	  --out build-aarch64/rongos-board-aarch64.img

board-image-min: build-aarch64/Image build-aarch64/rootfs.squashfs
	chmod +x board/scripts/mk-board-image.sh
	./board/scripts/mk-board-image.sh --kernel build-aarch64/Image --rootfs build-aarch64/rootfs.squashfs \
	  --out build-aarch64/rongos-board-aarch64-min.img

# 规格 6.4:直接内核引导绕开板卡引导器;root=PARTLABEL=ROOT_A 让内核挂 squashfs 根。
test-board: board-image-min
	# 冷启有等待上限(600 秒):QEMU 挂死时 make 不再无限期挂住。
	rm -f /tmp/rongos-board.log
	qemu-system-aarch64 $(A_aarch64_MACHINE) -m 1024M \
	  -kernel build-aarch64/Image \
	  -drive file=build-aarch64/rongos-board-aarch64-min.img,format=raw,if=virtio \
	  -append "root=PARTLABEL=ROOT_A ro rootwait console=ttyAMA0,115200 rongos_test=board_boot rongos_llm=mock panic=-1" \
	  -nographic -no-reboot > /tmp/rongos-board.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 600 ]; do \
	  grep -q "TEST-RESULT" /tmp/rongos-board.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "TEST-RESULT pass board_boot" /tmp/rongos-board.log || (cat /tmp/rongos-board.log; exit 1)
	echo "PASS board_boot (squashfs 根 + DATA 挂载 + 应用层)"

# 标准镜像(带模型)冷启:只读根上 /models 必须走绑定挂载,llama 日志必须落在 /var/log/rongos。
# 最小镜像没有模型,跑不到这两条路径,所以单列一个目标。
test-board-full: board-image
	# 冷启有等待上限(900 秒):QEMU 挂死时 make 不再无限期挂住。
	rm -f /tmp/rongos-board-full.log
	qemu-system-aarch64 $(A_aarch64_MACHINE) -m 2048M \
	  -kernel build-aarch64/Image \
	  -drive file=build-aarch64/rongos-board-aarch64.img,format=raw,if=virtio \
	  -append "root=PARTLABEL=ROOT_A ro rootwait console=ttyAMA0,115200 rongos_test=board_boot rongos_llm=mock panic=-1" \
	  -nographic -no-reboot > /tmp/rongos-board-full.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 900 ]; do \
	  grep -q "TEST-RESULT" /tmp/rongos-board-full.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "TEST-RESULT pass board_boot" /tmp/rongos-board-full.log || (tail -80 /tmp/rongos-board-full.log; exit 1)
	grep -q "rongos: model-disk ready (dev=data-partition)" /tmp/rongos-board-full.log || (tail -80 /tmp/rongos-board-full.log; exit 1)
	grep -q "rongos: llama-server ready" /tmp/rongos-board-full.log || (tail -80 /tmp/rongos-board-full.log; exit 1)
	echo "PASS board_boot 标准镜像 (/models 绑定挂载 + llama 日志路径)"

# ---- 线 2:模型供给的镜像门禁(D2-1a / D2-1a′ / D2-1b / D2-2a)与 D2-3 的自动部分 ----
# D2-3 的自动部分:不下载文件体,只发 HEAD 核对清单每档在两个镜像站的可达性、大小与 etag。
check-manifest:
	python3 -I tests/host/check-manifest.py rongos-model/manifest.toml

# D2-1a′ 离线就绪:x86_64 标准镜像,TCG,不挂网卡;只判 llama-server ready(TCG 下不做推理)。
# snapshot=on:门禁不改发布产物本身。等待上限 900 秒,QEMU 挂死时 make 不会无限期挂住。
test-x86-ready: pc-image
	rm -f /tmp/rongos-x86-ready.log
	qemu-system-x86_64 -M q35 -cpu max -m 2048M -smp 2 \
	  -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	  -drive file=build-pc/rongos-pc-x86_64-uefi.img,format=raw,if=virtio,snapshot=on \
	  -nographic -no-reboot < /dev/null > /tmp/rongos-x86-ready.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 900 ]; do \
	  grep -q "rongos: llama-server ready" /tmp/rongos-x86-ready.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "rongos: llama-server ready" /tmp/rongos-x86-ready.log || (tail -80 /tmp/rongos-x86-ready.log; exit 1)
	echo "PASS x86 就绪 (TCG 标准镜像冷启到 llama-server ready,不挂网卡)"

# D2-1a 离线冷启:aarch64 标准镜像,hvf,4 vCPU,2 GiB,不挂网卡;场景 nl_hvf 走 RONGOS_NL=on 真翻译。
# 判据(裁定 P-7):场景里断言 agentd 与 gateway 的 socket;这里再核 llama-server ready 与 TEST-RESULT。
# UEFI(pflash)下 QEMU 默认 acpi=on,固件不把 FDT 交给 EFI stub,内核没编 ACPI,所以 acpi=off。
test-nl-hvf: build-arm64-uefi/Image build/model.gguf build/llama-server-aarch64
	chmod +x board/scripts/mk-uefi-image.sh
	PC_UEFI_EXTRA_CMDLINE="rongos_test=nl_hvf" \
	  ./board/scripts/mk-uefi-image.sh --efi build-arm64-uefi/Image --efi-name BOOTAA64.EFI --arch aarch64 \
	  --disk-mb 2048 --model-gguf build/model.gguf --llama-server build/llama-server-aarch64 \
	  --out build-arm64-uefi/rongos-nl-hvf-test.img
	rm -f /tmp/rongos-nl-hvf.log
	qemu-system-aarch64 -M virt,acpi=off -accel hvf -cpu host -smp 4 -m 2048M \
	  -drive if=pflash,format=raw,readonly=on,file=$(AAVMF_CODE) \
	  -drive file=build-arm64-uefi/rongos-nl-hvf-test.img,format=raw,if=virtio \
	  -nographic -no-reboot < /dev/null > /tmp/rongos-nl-hvf.log 2>&1 & \
	QPID=$$!; i=0; \
	while [ $$i -lt 900 ]; do \
	  grep -q "TEST-RESULT" /tmp/rongos-nl-hvf.log && break; \
	  kill -0 $$QPID 2>/dev/null || break; \
	  sleep 1; i=$$((i+1)); \
	done; \
	kill $$QPID 2>/dev/null || true; wait $$QPID 2>/dev/null || true
	grep -q "rongos: llama-server ready" /tmp/rongos-nl-hvf.log || (tail -80 /tmp/rongos-nl-hvf.log; exit 1)
	grep -q "TEST-RESULT pass nl_hvf" /tmp/rongos-nl-hvf.log || (tail -80 /tmp/rongos-nl-hvf.log; exit 1)
	echo "PASS nl_hvf (aarch64 hvf 离线冷启:RONGOS_NL=on 真翻译 + agent ls)"

# D2-1b 下载链路:x86_64 镜像,TCG,挂用户网(装 test 档要下 19 MB);宿主驱动自己建镜像、起 QEMU、核对串口。
test-model-supply: build-pc/bzImage build/model.gguf build/llama-server-amd64
	sh tests/host/d2-model-supply.sh

# D2-2a 路由:x86_64 镜像,TCG,挂用户网;宿主驱动起 mock-openai-upstream,核对网关日志序列与 mock 计数。
test-routes: build-pc/bzImage build/model.gguf build/llama-server-amd64
	sh tests/host/d2-routes.sh

# ---- Task 5:可选应用 Bundle 与离线分发容器 ----
APP ?= factory
ARCH ?= x86_64
VERSION ?= 1.0.0
APP_BUILD_DIR ?= build-app
APP_BUNDLE ?= $(APP_BUILD_DIR)/$(APP).app
APP_IMAGE ?= $(APP_BUILD_DIR)/$(APP).rapp

app-bundle:
	@test "$(APP)" = factory || test "$(APP)" = toolsvc || test "$(APP)" = portal
	@test "$(ARCH)" = x86_64 || test "$(ARCH)" = aarch64
	mkdir -p $(APP_BUILD_DIR)
	case "$(APP)" in \
	  factory|toolsvc) $(MAKE) $(if $(filter aarch64,$(ARCH)),bins-aarch64,bins-in-container) ;; \
	 esac
	case "$(APP)" in \
	  factory) ./packaging/build-rongos-app.sh --app factory --output "$(APP_BUNDLE)" --manifest apps/factory/Contents/Info.plist --version "$(VERSION)" --architecture "$(ARCH)" \
	    --binary "$(RELEASE_$(ARCH))/factoryd" --binary "$(RELEASE_$(ARCH))/factoryctl" --resource apps/factory/README.md ;; \
	  toolsvc) ./packaging/build-rongos-app.sh --app toolsvc --output "$(APP_BUNDLE)" --manifest apps/toolsvc/Contents/Info.plist --version "$(VERSION)" --architecture "$(ARCH)" \
	    --binary "$(RELEASE_$(ARCH))/rongos-toolsvc" --resource apps/toolsvc/README.md ;; \
	  portal) ./packaging/build-rongos-app.sh --app portal --output "$(APP_BUNDLE)" --manifest apps/portal/Contents/Info.plist --version "$(VERSION)" --architecture "$(ARCH)" \
	    --binary factory/web/index.html --binary-name portal --resource factory/web/index.html --resource apps/portal/README.md ;; \
	esac

app-image: app-bundle
	mkdir -p $(APP_BUILD_DIR)
	./packaging/build-rongos-rapp.sh --output "$(APP_IMAGE)" --bundle "$(APP_BUNDLE)"

test-app-bundles:
	bash packaging/tests/app_bundle_smoke.sh

# Task 8: standalone acceptance scenarios.
.PHONY: test-system-layer-without-apps test-app-bundle-lifecycle test-factory-cli
test-system-layer-without-apps:
	bash tests/scenarios/system_layer_without_apps.sh

test-app-bundle-lifecycle:
	bash tests/scenarios/app_bundle_lifecycle.sh

test-factory-cli:
	bash tests/scenarios/app_bundle_lifecycle.sh --cli-only

.PHONY: test-blueprint-evidence
test-blueprint-evidence:
	python3 -IB -m unittest discover -s tests/scenarios -p 'test_blueprint_*.py' -v

# ---- 线 1:1.0 发布汇总与校验 ----
# Same pinned static interpreter as fs_recipe. Never copy a shell from the host.
build/preview-busybox-x86_64 build/preview-busybox-aarch64: build/preview-busybox-%:
	mkdir -p build
	set -e; id=$$(docker create --platform $(A_$*_PLATFORM) busybox:musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6); \
	  trap 'docker rm "$$id" >/dev/null' EXIT; docker cp "$$id:/bin/busybox" "$@.tmp"; mv "$@.tmp" "$@"

packages-1.0: bins-in-container bins-aarch64 build/llama-server-amd64 build/llama-server-aarch64 build/preview-busybox-x86_64 build/preview-busybox-aarch64
	./packaging/build-packages.sh 1.0.0 x86_64 build-pkgs
	./packaging/build-packages.sh 1.0.0 aarch64 build-pkgs
	./packaging/make-tarballs.sh 1.0.0 x86_64 build-pkgs
	./packaging/make-tarballs.sh 1.0.0 aarch64 build-pkgs

# 串行执行:三个内核配方(x86_64-pc / aarch64 / aarch64-uefi)共用 $(KERNEL_DIR),并行(-j)会互相踩内核配置。
# 所以不用前提列表(外层 -j 会并行跑前提),而是在配方里按变体分四次调子 make,每次只碰一个变体:
# x86_64-pc(PC 两档 + x86_64 qcow2 + OVA)→ aarch64(板卡两档)→ aarch64-uefi(aarch64 qcow2)→ 包。
# 线 2:vm-image-x86_64 不再依赖 pc-image(自建 32 GiB 原始盘),标准 PC 镜像仍是 19 个产物之一,这里显式建。
release-1.0:
	$(MAKE) pc-image pc-image-min ova
	$(MAKE) board-image board-image-min
	$(MAKE) vm-image-aarch64
	$(MAKE) packages-1.0
	./deploy/package-release.sh 1.0.0 dist

release-check:
	./deploy/package-release.sh 1.0.0 dist --check

# M4:双架构产物目录一并清(x86 build/ 与 arm64 build-aarch64/ 同生命周期)
# M5:model-disk 产物也在 build*/ 下,clean 天然覆盖;clean-model-disk 是"只清模型盘"的精准入口
clean:
	rm -rf build build-aarch64 build-pc build-app
