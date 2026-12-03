# Third-Party Notices

`rongos` first-party source code is dual-licensed under **MIT OR Apache-2.0** (see `LICENSE-MIT` and `LICENSE-APACHE`).

When building or redistributing standalone OS images (`rongos-*-os-*-preview.tar.gz`) or optional local-inference model disks, the following third-party components are included or downloaded separately under their respective licenses:

| Component | Version / Reference | License | Source / Build Config |
|---|---|---|---|
| **Linux Kernel** | `6.12.8` (unmodified upstream tarball + `kernel/rongos*.cfg`) | GPL-2.0-only (with Linux-syscall-note) | `https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.8.tar.xz` |
| **BusyBox (musl static)** | `busybox:musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6` | GPL-2.0-only | `https://busybox.net/` |
| **musl libc** (static runtime) | Bundled via Rust `*-unknown-linux-musl` target | MIT | `https://musl.libc.org/` |
| **llama.cpp** (optional local model disk) | `e412c6f468b7b9e0f16f2540244236f8ad68e9ae` | MIT | `https://github.com/ggml-org/llama.cpp` |
| **Qwen3-0.6B GGUF** (optional local model disk) | `Qwen3-0.6B-Q8_0.gguf` | Apache-2.0 | `https://huggingface.co/Qwen/Qwen3-0.6B-GGUF` |

## Rust Crate Dependencies
Direct workspace dependencies (`Cargo.toml` / `Cargo.lock`) include `serde`, `serde_json`, `libc`, `toml`, and `ureq` (with `rustls` / `webpki-roots`), each governed by its own open-source license declared in `Cargo.lock` and upstream crate metadata.

## GPL-2.0 Source Availability Note (Standalone OS Images)
The Linux kernel and BusyBox binaries included in `rongos-*-os-*-preview.tar.gz` are built from unmodified upstream source using the configuration files in `kernel/` and `Makefile`. Userspace `rongos` daemons communicate with the Linux kernel solely through standard Linux system call interfaces (covered by the Linux-syscall-note).
