SHELL := /bin/bash
IMAGE := rongos/build
KERNEL_VER := 6.12.8
KERNEL_DIR := kernel/linux-$(KERNEL_VER)

.PHONY: all build-image kernel-bzImage smokefs run clean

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

# 最小冒烟系统:仅 busybox + /init(一个 shell)
smokefs:
	rm -rf build/fs
	mkdir -p build/fs/{bin,dev,proc,sys}
	ln -sf busybox build/fs/bin/sh
# 注:busybox:latest(amd64)为 glibc 动态链接,裸 initramfs 无 loader/libc,
# 必须用静态构建的 musl 变体,否则 /init 无法执行。
	id=$$(docker create --platform linux/amd64 busybox:musl) \
	  && docker cp $$id:/bin/busybox build/fs/bin/busybox && docker rm $$id >/dev/null
	chmod +x build/fs/bin/busybox
# 注:/init 在 exec sh 前安装 busybox applet 并挂载 proc/sysfs——brief Step 4 的
# 预期(cat /proc/meminfo 正常)要求 /proc 已挂载,而 brief 原文 init 缺此步。
	printf '#!/bin/sh\n/bin/busybox --install -s /bin\nmount -t proc proc /proc\nmount -t sysfs sysfs /sys\nexec /bin/sh\n' > build/fs/init
	chmod +x build/fs/init
# 注:Docker Desktop for Mac 的 bind mount 不支持 mknod,故在容器内 /tmp(overlayfs)
# 组装 /dev/console 并打包,仅把 gzip 产物(普通文件)写回宿主。
	docker run --rm --platform linux/amd64 -v $(CURDIR)/build:/out $(IMAGE) sh -c \
	  'cp -a /out/fs /tmp/fs && cd /tmp/fs && mknod dev/console c 5 1 \
	   && find . | cpio -o -H newc --quiet | gzip -9 > /out/initramfs.cpio.gz'

run: kernel-bzImage smokefs
	qemu-system-x86_64 -m 512M \
	  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
	  -append "console=ttyS0 panic=-1" -nographic -no-reboot

clean:
	rm -rf build
