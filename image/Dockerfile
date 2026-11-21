# digest 钉版:防 rust:slim-bookworm tag 漂移改变构建工具链(见 Makefile busybox 同法)
FROM rust:slim-bookworm@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37
RUN apt-get update && apt-get install -y --no-install-recommends \
      musl-tools cpio gzip xz-utils findutils flex bison bc \
      libelf-dev libssl-dev python3 file \
    && rustup target add x86_64-unknown-linux-musl
# 内核构建依赖(Task 2):tinyconfig/bzImage 编译需要 make
RUN apt-get update && apt-get install -y --no-install-recommends make
# M4 Task 2:双架构镜像。本镜像以 --platform linux/arm64 构建(rongos/build-arm64),
# rustup 预装 std 只含镜像原生 gnu 目标、无 musl 变体;bins_recipe 以
# aarch64-unknown-linux-musl 编译 std 依赖库时报 E0463,故补装 arm64 musl std。
# 通用镜像做法(两 target 都 add)被否:旧镜像属 x86 专用产物,x86 链路零依赖不回改。
RUN rustup target add aarch64-unknown-linux-musl
