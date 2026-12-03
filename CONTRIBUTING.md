# Contributing to rongos

Thank you for your interest in contributing to `rongos`!

## Architectural Guardrails

Before submitting changes, keep these core invariants intact (see [CONTEXT.md](CONTEXT.md) for full details):

1. **ABI-first separation**: Agents communicate with `agentd` and `gateway` strictly through `librongos` / `abi/` framed UDS primitives—never couple agents to daemon internals.
2. **Single authority**: `agentd` is the sole arbiter of agent lifecycle, cgroups, and sandboxes; system service agents (like `health` or `worker`) run with zero hidden backdoors.
3. **Fail-closed security**: Never weaken `SO_PEERCRED` checks, `CLONE_NEWNS` mount error handling, `0600` secret/log permissions, or workspace path-confinement rules.
4. **Atomic persistence**: Write durable state (`checkpoint`, `entry.toml`, `ledger.json`, `agentd-runtime.json`) via temp file + atomic `rename`.
5. **Zero secrets in repo or artifacts**: Never commit API keys or bundle `.anthropic_key` / `llm_key` into release tarballs or initramfs images.

## Local Development & Testing

`rongos` targets static musl binaries on both `x86_64` and `aarch64`.

```sh
# Build the container toolchains (first time only)
make build-image             # x86_64
make build-image-aarch64     # aarch64

# Run full workspace unit & integration tests (zero warnings enforced)
docker run --rm --platform linux/amd64 -v "$PWD":/w -w /w rongos/build \
  sh -c 'RUSTFLAGS="-D warnings" cargo test --target x86_64-unknown-linux-musl'

docker run --rm --platform linux/arm64 -v "$PWD":/w -w /w rongos/build-arm64 \
  sh -c 'RUSTFLAGS="-D warnings" cargo test --target aarch64-unknown-linux-musl'

# Run A/B firmware rollback scenario
sh tests/scenarios/ab_update.sh

# Optional: full QEMU end-to-end boot scenarios
make test
make test-aarch64
```

## Pull Request Checklist

- [ ] `RUSTFLAGS="-D warnings" cargo test` passes on `x86_64-unknown-linux-musl` (and `aarch64` if touching arch-specific code like `seccomp` or `board/`).
- [ ] New behavior includes unit or integration tests.
- [ ] User-facing CLI, config, or protocol changes update `README.md`, `README.zh-CN.md`, and `CHANGELOG.md`.
- [ ] Commit messages follow conventional prefixes (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
