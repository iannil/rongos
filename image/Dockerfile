FROM rust:slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      musl-tools cpio gzip xz-utils findutils flex bison bc \
      libelf-dev libssl-dev python3 file \
    && rustup target add x86_64-unknown-linux-musl
