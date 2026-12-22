<div align="center">

# rongos

**Linux runtime for AI agents with OS-enforced sandboxes and token budgets.**

[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![CI](https://github.com/iannil/rongos/actions/workflows/ci.yml/badge.svg)](https://github.com/iannil/rongos/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/iannil/rongos?label=version&sort=semver)](CHANGELOG.md)
[![Last Commit](https://img.shields.io/github/last-commit/iannil/rongos)](https://github.com/iannil/rongos/commits/master)
[![Stars](https://img.shields.io/github/stars/iannil/rongos?style=social)](https://github.com/iannil/rongos)

English | [简体中文](README.zh-CN.md)

</div>

Run autonomous AI agents like OS processes on any Linux server or standalone ARM64 image—without runaway token bills, leaked API keys, or prompt-injected shell escapes. `rongos` enforces CPU, memory, wall-clock, and token budgets in the kernel/daemon layer, keeps model keys invisible behind a `0600` gateway proxy (DeepSeek, Qwen, OpenRouter, Anthropic, or local Ollama), and streams multi-step tasks right from `agsh do`.

```mermaid
graph LR
    User["Caller / agsh do"] -->|UDS + SO_PEERCRED| Agentd["agentd<br/>cgroup v2 · namespaces · seccomp"]
    Agentd -->|spawn non-root| Worker["worker agent<br/>no outbound net · /tmp 64M tmpfs"]
    Worker -->|UDS llm_chat_stream| Gateway["gateway<br/>WAL token ledger · SSE cancel"]
    Gateway -->|0600 key · HTTPS/HTTP| LLM["DeepSeek · Qwen · Anthropic · Ollama"]
```

```sh
$ sudo agsh -c "do tokens=15000 allow_exec=true -- Read orders.csv; write summarize.py and run it; save report.md"
task aid=2
[worker step=1 tool=read_file] order_id,region,amount,status ...
[worker step=2 tool=write_file] ok: wrote 1621 bytes to summarize.py
[worker step=3 tool=run_cmd] exit=0 valid paid orders: 5 total revenue: 760.00
[worker step=4 tool=write_file] ok: wrote 1057 bytes to report.md
[worker] done steps=5 tokens_in=7170 tokens_out=1404
exit aid=2 code=0 signal=none reason=Normal
```

---

## Quick Start

**Prerequisites:** Linux (`x86_64` or `aarch64`) with `systemd` and `cgroup v2` (or an Ubuntu VM via OrbStack on macOS), plus an API key from DeepSeek, Qwen, OpenRouter, or Anthropic (or a local Ollama server).

```sh
# 1. Build static musl release binaries (or unpack rongos-1.0.0-linux-<arch>.tar.gz)
git clone https://github.com/iannil/rongos.git && cd rongos
make bins-aarch64                                     # or: make bins-in-container (x86_64)

# 2. Install systemd services, unprivileged user (rongos-agent), and default workspace
sudo ./deploy/install-host.sh target/aarch64-unknown-linux-musl/release

# 3. Configure DeepSeek (or Qwen/OpenRouter/Anthropic/Ollama in /etc/rongos/gateway.env)
sudo sed -i 's/^RONGOS_LLM_PROVIDER=.*/RONGOS_LLM_PROVIDER=openai/; s/^RONGOS_LLM_MODEL=.*/RONGOS_LLM_MODEL=deepseek-chat/' /etc/rongos/gateway.env
echo 'RONGOS_LLM_UPSTREAM=https://api.deepseek.com/v1/chat/completions' | sudo tee -a /etc/rongos/gateway.env >/dev/null
printf '%s' "$DEEPSEEK_API_KEY" | sudo tee /etc/rongos/secrets/llm_key >/dev/null && sudo chmod 600 /etc/rongos/secrets/llm_key

# 4. Start the daemons and run your first sandboxed, budgeted agent task
sudo systemctl enable --now rongos-agentd rongos-gateway
sudo agsh -c "do tokens=10000 -- Inspect the workspace and write a brief hello.md"
```

**Expected output:**
```text
task aid=1
[worker step=1 tool=list_dir] ...
[worker step=2 tool=write_file] ok: wrote ... bytes to hello.md
[worker] done steps=3 tokens_in=... tokens_out=...
exit aid=1 code=0 signal=none reason=Normal
```

Got your first sandboxed task running? ⭐ [Star this repo](https://github.com/iannil/rongos) to help other builders find OS-native agent runtimes.

---

## Key Features

- **Hard token & wall-clock caps that stop runaway spend** — `gateway` tracks per-agent token budgets in an append-only WAL ledger (`ledger.jsonl`), denies calls with `EAGAIN` (`QuotaExceeded`) the instant balance hits zero, and cancels in-flight SSE streams on `wall_ms` expiry so unused reservations are released.
- **API keys stay invisible even when agents run shell commands** — Secrets live in a root-only `0600` file read solely by `gateway`. Agents drop to unprivileged `rongos-agent` inside `CLONE_NEWNET` (zero outbound network), private 64 MiB `tmpfs` `/tmp` (`CLONE_NEWNS`, fail-closed), `PR_SET_NO_NEW_PRIVS`, and `seccomp-bpf`.
- **Switch between DeepSeek, Qwen, OpenRouter, Anthropic, or Ollama in 3 lines** — Native OpenAI-compatible and Anthropic SSE streaming with automatic tool-calling translation. Keep per-task inference costs around `$0.003` (`~¥0.02`) on DeepSeek with zero code changes in your agents.
- **Live streaming task execution out of the box** — `agsh do` spawns the built-in ReAct `worker` agent, streams tool calls and model output incrementally to your terminal, and confines file ops to `/var/lib/rongos/workspaces` with strict path-traversal rejection.
- **Crash-resilient lifecycle & cross-reboot Deep Suspend** — `agentd` re-adopts live agents after daemon restarts, sweeps orphan cgroups on startup, supports `kill tree` across parent/child hierarchies, and restores `DEEP`-suspended agents from atomic checkpoints across reboots.
- **Production observability built in** — Prometheus `/metrics` and `/healthz` on `:9108`/`:9109`, rotating JSONL audit logs, `0600` per-agent stdout/stderr logs (`agsh agent logs <aid> -f`), and `/proc/fs/agents/<aid>` live views.
- **One core, two deployment forms** — Ship today as a single-node Linux `systemd` runtime (`~7 MB` static musl tarball for `x86_64`/`aarch64`), or boot the standalone AI OS preview image (minimal Linux LTS kernel + initramfs + GPT A/B firmware rollback).

---

## Architecture / How It Works

`rongos` follows an **ABI-first, dual-daemon** design so user agents never need special privileges or direct internet access:

| Component | Role | Details |
|---|---|---|
| `abi/` & `librongos/` | Syscall-like contract & UDS client shim | Framed JSON over Unix sockets; lifecycle (`spawn`/`wait`/`kill`/`suspend`/`resume`/`checkpoint`/`logs`) and LLM streaming (`llm_chat_stream`/`llm_cancel`). |
| `agentd/` | Single lifecycle & sandbox authority | Owns agent state machine, `cgroup v2` (`cpu.max`, `memory.max`, `pids.max`), namespaces + `seccomp-bpf`, `SO_PEERCRED` auth, crash re-adopt, and `:9108` metrics. |
| `gateway/` | Token ledger & inference proxy | Maps caller PID→AID via `SO_PEERCRED`, enforces WAL pre-reserve/settle/release, translates Anthropic/OpenAI SSE + tool calls, cancels in-flight streams, and exposes `:9109` metrics. |
| `agsh/` | Deterministic CLI + natural-language shell | `do <task>` live-streaming runner, `agent ls/info/logs -f/suspend/resume/kill`, plus optional local-LLM NL parsing in standalone OS mode. |
| `agents/worker` | Built-in ReAct task agent | Workspace-confined `list_dir`/`read_file`/`write_file`, read-only `os_agents`, opt-in `run_cmd` (15s timeout, 16 KiB cap), and `SIGUSR1` deep-checkpoint resume. |
| `rongos-app/` | Optional application Bundle manager | Validates immutable `.app` Bundles, isolates mutable app paths, applies capability approvals, renders restricted `systemd` units, and provides transactional install, enable, upgrade, rollback, and removal. |

Deep-dive docs: [Architecture Blueprint (`CONTEXT.md`)](CONTEXT.md) · [App Bundle architecture](docs/superpowers/specs/2026-12-20-rongos-unix-system-app-bundle-architecture.md) · [Original Design Spec](docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md) · [Changelog](CHANGELOG.md).

---

## Application Bundles (Alpha)

`rongos-app` adds an optional application layer without changing the Unix runtime. An application is an immutable `<Name>.app` directory with `Contents/Info.plist` and a declared entry point. The manager validates the manifest, supported architecture, executable paths, declared content digest, capabilities, and service definitions before it is registered.

The lifecycle is explicit. `install` creates separate data, configuration, cache, log, and runtime paths. `enable` and `launch` are separate operations, so installing a Bundle never starts it implicitly. Application services run through a generated `systemd` unit with a non-root user, `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, explicit writable paths, and no shell hooks. `upgrade` and `rollback` use durable transaction journals, and `--jsonl` emits machine-readable lifecycle events for automation.

Build the manager and inspect its commands from the repository:

```sh
cargo test -p rongos-app --offline
cargo run -p rongos-app --offline -- --help
```

`rongos-app install` and `upgrade` accept `.app` directories and offline `.rapp` files (Python 3 required for archives). Bundles live in `/Applications/<id>.app`. Data in `/var/lib/rongos/apps/<id>` survives removal. Use the [deployment scripts](deploy/README.md) to publish and retire systemd units for service-bearing applications.

```sh
make app-image APP=portal ARCH=aarch64
sudo ./deploy/install-app.sh build-app/portal.rapp
rongos-app --jsonl list
make test-system-layer-without-apps test-app-bundle-lifecycle
```

`factoryctl --jsonl app reload` refreshes enabled applications. `factoryctl --jsonl app resources` lists Agent, Skill, Rule and factory line declarations. Run `make test-factory-cli` to check commands without the Portal. The packaged factory service remains disabled pending a scoped `agentd` control identity.

---

## Deployment Options

| Deployment Mode | Status | How to Run | When to Use |
|---|---|---|---|
| **Linux Server / Edge (`systemd`)** | Production-ready (`v0.3.0`) | [Quick Start](#quick-start) or the `1.0.0` deb / rpm / tarball from `make release-1.0` ([deploy/README.md](deploy/README.md)) | Run isolated, cost-capped agents on any Ubuntu/Debian/Linux host |
| **macOS via OrbStack Ubuntu VM** | Verified (`v0.3.0`) | Install the `aarch64` tarball inside an OrbStack Ubuntu Noble VM | Full `systemd` + `cgroup v2` + namespace testing on Apple Silicon |
| **Standalone AI OS (QEMU / `hvf`)** | Preview (`v0.3.0`) | `make run` (x86_64) or `make run-hvf` (Apple Silicon + local Qwen3-0.6B) | Boot minimal Linux kernel directly into `rongos>` shell with zero host OS |
| **ThinkPad / x86_64 PC (UEFI USB)** | Verified in QEMU OVMF (`v0.3.0`) | `make pc-image` / `make pc-image-min`, then `rongos-install install <disk>`; Secure Boot must be off ([Guide](board/README.md)) | Boot bare-metal ThinkPad/PC directly into `rongos>` with zero host OS |
| **Virtual Machine (qcow2 / OVA)** | Verified in QEMU (`1.0.0`); OVA on VirtualBox / VMware pending manual run | `make vm-image-x86_64` / `make vm-image-aarch64` / `make ova` ([Guide](board/README.md)) | Run rongos as a guest OS on KVM / Proxmox / VirtualBox / VMware |
| **ARM64 Boards (RPi5 / RK3588)** | Image builds; cold boot verified in QEMU only (`1.0.0`) | `make board-image` / `make board-image-min`; see [board/README.md](board/README.md) | Flash GPT 4-partition RO rootfs with 3-strike A/B automatic rollback |
| **Build & Test from Source** | Verified CI (`x86_64` & `aarch64`) | `make test` / `make test-aarch64` / `cargo test` | Contributing or customizing the ABI, sandbox, or built-in agents |

> **Application layer status.** The base runtime (`agentd`, `gateway`, `agsh`, built-in agents) is the stable execution path. The optional application layer is **alpha**. The P1–P6 production gates remain open (see [REQUIREMENTS.md](REQUIREMENTS.md) §8).
>
> **aarch64 VM image prerequisite.** `rongos-1.0.0-vm-aarch64.qcow2` has only been verified under QEMU with
> `-M virt,acpi=off` and AAVMF. With ACPI on, the firmware does not hand a device tree to the EFI stub and the
> kernel (built without ACPI) has no console. A hypervisor that cannot turn ACPI off for the guest has **no
> usable aarch64 artifact in the 1.0 `dist/`**: the only route is booting `build-arm64-uefi/Image` from a source
> build directly (`-kernel`), which no gate covers and which has not been verified; otherwise wait for ACPI support.

---

## Model Supply

`rongos-model` installs, verifies, activates and switches local large models and keeps the gateway's routing keys in sync. Both deployment forms run the same static binary: the standalone OS images ship it at `/usr/bin/rongos-model`, the user-space packages ship it together with `llama-server` and the `rongos-llama.service` unit (see [deploy/README.md](deploy/README.md)).

### Install a model

    rongos-model list                # per tier: installed? hardware fits? active?
    sudo rongos-model install 8b     # download → SHA-256 → land → activate (root)
    rongos-model status              # both inference slots, route, fallback target, upstream, hardware (user-space packages: needs sudo)

Tiers are the manifest ids `small` (system slot, command translation), `8b` and `30b` (task slot, agent inference) and `test` (gates only). `8b` needs 16 GiB RAM and 8 GiB free disk, `30b` needs 32 GiB and 20 GiB; below the threshold the command exits `3` and prints how much is missing — `--force` overrides it and prints one line on stdout, `rongos-model: --force 跳过门槛检查(<reason>)` (`model.log` gets no dedicated record of the override). A failed download exits `1`, a SHA-256 mismatch exits `4` and deletes the partial file, and an already installed tier is not downloaded again. The manifest is embedded in the binary; `/etc/rongos/models.toml` can override or add tiers, which is where a different model of the same class goes. Models land in `/var/lib/rongos/models` (images: `/models`), runtime state in `/run/rongos/models`, logs in `/var/log/rongos`. Only one task tier can be active at a time.

### Switch tiers

    sudo rongos-model use 30b        # switch between installed tiers
    sudo rongos-model use --none     # stop the task slot

Switching stops the old `llama-server` and starts the new one; while the new tier is still loading, `rongos-model status` reports the task slot as `loading`, not `down`. The gateway does not check whether the local slot is ready: the local side counts as available as soon as `RONGOS_LLM_LOCAL_UPSTREAM` is set, and `rongos-model` writes it at activation, before the new tier is ready — so during a switch calls routed to the local side fail until the slot is ready (30B takes tens of seconds to load). After `install`, `use` and `use --none`, `rongos-model` rewrites `RONGOS_LLM_LOCAL_UPSTREAM` and `RONGOS_LLM_LOCAL_MODEL` in `gateway.env` and sends the gateway `SIGHUP`; if the gateway is not running the command exits `5` and the new configuration takes effect at its next start.

### Four routes

    sudo rongos-model route remote-first    # the default

| Route | Tries first | Switches to the other side when | Without a target |
|---|---|---|---|
| `remote-first` | remote | the remote fails before anything was sent to the caller and a local upstream is configured (`RONGOS_LLM_LOCAL_UPSTREAM` is set) | fails |
| `remote-only` | remote | never | fails |
| `local-first` | local | the local model fails before anything was sent and a remote upstream is configured | fails |
| `local-only` | local | never — the gateway opens no remote connection at all | fails |

Remote failures that allow a fallback are connect errors, timeouts, 5xx and an open circuit breaker. `401` / `403` and other 4xx request errors go straight back to the caller and are never masked by a local model. An unconfigured remote upstream counts as an unavailable remote. `RONGOS_LLM_FALLBACK_LOCAL` is no longer read: without `RONGOS_LLM_ROUTE`, a configured `RONGOS_LLM_LOCAL_UPSTREAM` means `remote-first` and no local upstream means `remote-only`.

### Offline behaviour

- With a local upstream configured (`RONGOS_LLM_LOCAL_UPSTREAM` is set; activating a task tier writes it, `install --no-activate` does not) and the default `remote-first`, an unreachable remote falls back to the local model and the ledger records `upstream=local`; with no local upstream configured a remote failure is an honest failure and the rest of the system keeps running.
- `local-only` never contacts the remote even when a key is configured — that is the explicitly-local mode.
- Command translation only needs the system slot. In the standalone OS, `RONGOS_NL` defaults to `on` when the system slot is ready in interactive mode (test scenarios still default to `mock`); when the slot is not ready you get `智能功能不可用,确定性命令仍可用` and deterministic commands keep working.

---

## Claude Code / AI Agent Integration

Use `rongos` as a **sandboxed, budget-capped execution target** from Claude Code, Codex, CI pipelines, or custom orchestrators so delegated tasks cannot exfiltrate host keys or loop indefinitely.

Add a delegation rule to your project's `CLAUDE.md`:

```markdown
## Sandboxed Task Delegation (rongos)
When running untrusted scripts, processing external documents, or executing multi-step tasks with a strict token cap, delegate via `rongos`:

- One-shot budgeted task: `agsh -c "do workspace=<dir> tokens=15000 wall_ms=60000 allow_exec=true -- <task>"`
- Follow a background agent: `agsh -c "agent logs <aid> -f"`
- Inspect live agents & quotas: `agsh -c "agent ls"`
```

Or invoke directly from any agent tool / shell script with deterministic exit codes (`0` = success, `3` = `QuotaExceeded`, signal `15` = `WallClockExceeded`):

```sh
agsh -c "do workspace=/var/lib/rongos/workspaces/job1 tokens=12000 wall_ms=30000 allow_exec=true -- Run unit tests, fix failing code in src/, and write summary.md"
```

---

## Verified Benchmarks & Acceptance (2026-12-03, Self-Reported)

Verified on `v0.2.1` (OrbStack Ubuntu Noble `aarch64`, real `systemd` + `cgroup v2` + `RONGOS_SANDBOX=1` + DeepSeek production API):

| Check | Scope | Result |
|---|---|---|
| **Dual-arch test suite** | `x86_64-unknown-linux-musl` + `aarch64-unknown-linux-musl` (`RUSTFLAGS="-D warnings"`) | **96/96 passed** on both architectures, 0 warnings |
| **Real DeepSeek E2E suite (T1–T8)** | Data pipeline + bugfix regression + prompt-injection/escape defense + token cutoff + SSE cancel + 3-way concurrency + `systemctl restart` WAL recovery | **8/8 passed**, 47 gateway calls, **0 upstream errors**, 0 secret/canary leaks |
| **Total API cost (13 real tasks)** | `52,090` input + `7,623` output tokens (`59,713` total) on `deepseek-chat` | **~¥0.05–¥0.13** (~`$0.007–$0.018`) for the entire 13-task suite |
| **Clean-container & QEMU packaging** | `SHA256SUMS` + fresh install + `--version` + `agsh do` + QEMU `lifecycle` | **PASS** on `aarch64`, `x86_64`, and OS preview tarballs |

---

## Contributing

PRs and issue reports are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for local build setup, dual-arch `musl` test commands, and architecture rules.

---

## Community & Support

- **GitHub Issues** — bug reports and reproducible sandbox/gateway issues: [Open an issue](https://github.com/iannil/rongos/issues)
- **GitHub Discussions** — architecture questions, model provider configs, and showcase: [Join Discussions](https://github.com/iannil/rongos/discussions)
- **Release Notes** — full milestone history and checksums: [CHANGELOG.md](CHANGELOG.md)

---

## License

Dual-licensed under **MIT OR Apache-2.0** at your option — see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE). Third-party notices for the standalone OS preview image (Linux LTS kernel GPL-2.0, BusyBox GPL-2.0) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=iannil/rongos&type=Date)](https://star-history.com/#iannil/rongos&Date)
