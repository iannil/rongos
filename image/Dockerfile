# digest 钉版:防 rust:slim-bookworm tag 漂移改变构建工具链(见 Makefile busybox 同法)
FROM rust:slim-bookworm@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37
RUN apt-get update && apt-get install -y --no-install-recommends \
      musl-tools cpio gzip xz-utils findutils flex bison bc \
      libelf-dev libssl-dev python3 file \
    && rustup target add x86_64-unknown-linux-musl
# 内核构建依赖(Task 2):tinyconfig/bzImage 编译需要 make
RUN apt-get update && apt-get install -y --no-install-recommends make
