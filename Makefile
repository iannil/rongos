SHELL := /bin/bash
IMAGE := rongos/build
KERNEL_VER := 6.12.8
KERNEL_DIR := kernel/linux-$(KERNEL_VER)

.PHONY: all build-image kernel-bzImage image run test test-cargo clean

all: kernel-bzImage

build-image:
	docker build --platform linux/amd64 -t $(IMAGE) -f image/Dockerfile image/

$(KERNEL_DIR)/Makefile:
	curl -L https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$(KERNEL_VER).tar.xz -o /tmp/linux.tar.xz
	mkdir -p kernel
	tar -xJf /tmp/linux.tar.xz -C kernel
	touch $@

build/bzImage: $(KERNEL_DIR)/Makefile kernel/rongos.cfg
# .config 不存在或 rongos.cfg 比 .config 新时才重新生成配置,否则跳过(依赖驱动)。
# 固定 KBUILD_BUILD_TIMESTAMP/VERSION:macOS bind mount 的 mtime 抖动会触发多余重链,
# 固定后内嵌构建串确定,bzImage 仅由源码+配置决定(可复现,sha 可比)。
	docker run --rm --platform linux/amd64 -v $(CURDIR):/w -w /w/$(KERNEL_DIR) \
	  -e KBUILD_BUILD_TIMESTAMP='Jan 01 2026 00:00:00 UTC' -e KBUILD_BUILD_VERSION=1 \
	  -e KBUILD_BUILD_USER=rongos -e KBUILD_BUILD_HOST=rongos-build $(IMAGE) sh -c \
	  'if ! test -f .config || test /w/kernel/rongos.cfg -nt .config; then make tinyconfig && scripts/kconfig/merge_config.sh -m .config /w/kernel/rongos.cfg && make olddefconfig; fi && make -j$$(nproc) bzImage'
	mkdir -p build
	cp $(KERNEL_DIR)/arch/x86/boot/bzImage build/bzImage

kernel-bzImage: build/bzImage

RELEASE := target/x86_64-unknown-linux-musl/release

image: build-image bins-in-container build/bzImage
	rm -rf build/fs
	mkdir -p build/fs/bin build/fs/dev build/fs/proc build/fs/sys
	mkdir -p build/fs/run build/fs/var/lib/rongos/agents
	mkdir -p build/fs/opt/rongos/test
# M3a:16MB 持久盘镜像(agentd checkpoint/entry 跨重启介质);make test 各场景共用,
# 内容随场景累积(场景隔离靠 run-qemu.sh 判据自包含,不依赖盘初始态)
	truncate -s 16m build/persist-disk.img
	cp image/test/*.sh build/fs/opt/rongos/test/
# 场景测试脚本与宿主 harness 同名同源(Task 12):init 经 rongos_test=<name> 调用
	cp tests/scenarios/*.sh build/fs/opt/rongos/test/
	ln -sf busybox build/fs/bin/sh
	cp $(RELEASE)/agentd $(RELEASE)/agsh $(RELEASE)/gateway $(RELEASE)/mock-upstream build/fs/
# agsh 打包在根目录,bin 里放链接使场景脚本可裸调 agsh(ash PATH 含 /bin 不含 /)
	ln -sf /agsh build/fs/bin/agsh
	for a in echo counter longrun memhog spin parent ckpt llm-demo llm-loop; do \
	  mkdir -p build/fs/agents/$$a; \
	  cp $(RELEASE)/$$a build/fs/agents/$$a/agent; \
	  cp agents/$$a/manifest.toml build/fs/agents/$$a/manifest.toml; \
	done
	cp image/init.sh build/fs/init
	chmod +x build/fs/init
# M3b:宿主 env 的 ANTHROPIC_API_KEY 条件进镜像(make 自动导入;缺省不落文件)。
# 安全裁定(自动安全审查 2026-11-21):key 经 $$VAR 延迟到 recipe shell 解析,
# make 回显与子进程 argv 都不含 key 明文;@ 静默 + umask 077 保证文件一出生即 0600
ifneq ($(ANTHROPIC_API_KEY),)
	@umask 077 && printf '%s' "$$ANTHROPIC_API_KEY" > build/fs/.anthropic_key
endif
# busybox 必须用 musl 静态变体(Task 2 裁定);mknod/cpio 必须在容器 overlayfs 内做
# (macOS Docker bind mount 禁 mknod);所有 docker 命令带 --platform linux/amd64。
# digest 钉版:本地 RepoDigests[0],防 tag 漂移改变 initramfs 内容。
	id=$$(docker create --platform linux/amd64 busybox:musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6) \
	  && docker cp $$id:/bin/busybox build/fs/bin/busybox && docker rm $$id >/dev/null
	chmod +x build/fs/bin/busybox
	docker run --rm --platform linux/amd64 -v $(CURDIR)/build:/out $(IMAGE) sh -c \
	  'cp -a /out/fs /tmp/fs && cd /tmp/fs && mknod dev/console c 5 1 \
	   && find . | cpio -o -H newc --quiet | gzip -9 > /out/initramfs.cpio.gz'

bins-in-container:
	docker run --rm --platform linux/amd64 -v $(CURDIR):/w -w /w $(IMAGE) sh -c \
	  'RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-musl'

run: image
	qemu-system-x86_64 -m 512M \
	  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
	  -append "console=ttyS0 panic=-1" -nographic -no-reboot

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

# 宿主侧 cargo 全量测试(容器;I-1 审查:cargo test 不链接无测试的纯 bin 成员,
# counter 须先单独构建,否则 m3_suspend 的二进制存在性断言在 fresh clone 必红。
# registry 挂载按镜像实际 CARGO_HOME=/usr/local/cargo)
# 闸门裁定(fix-now I-1):cargo test 直跑、退出码直通(POSIX make:recipe 行非零
# 即失败)——不接 grep 显示管道:管道退出码取末位命令,红测试 FAILED 行不含排除串
# 被 grep -v 放行 → make 洗白成 exit 0;且全绿行自身含 "0 passed; 0 failed" 子串
# 会被该排除串误滤。
test-cargo:
	docker run --rm --platform linux/amd64 -v $(CURDIR):/w \
	  -v $$HOME/.cargo/registry:/usr/local/cargo/registry -w /w $(IMAGE) sh -c \
	  'cargo build -p agent-counter -p agent-llm-demo -p agent-llm-loop --target x86_64-unknown-linux-musl --offline && cargo test --target x86_64-unknown-linux-musl --offline'

clean:
	rm -rf build
