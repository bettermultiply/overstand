---
name: overstand
description: "Cloud Hypervisor Linux microVM sandbox with an independent kernel, root access, optional networking, and one-way read-only host workspace isolation at /workspace. Read this skill when creating, connecting to, or managing an overstand sandbox."
---

# Overstand Sandbox Skill

`overstand` provides an isolated Linux microVM (Cloud Hypervisor) with its own kernel, `root` access, outbound internet (`--net user` by default; `--net none` for offline isolation), and one-way host workspace isolation.

This skill defines **how** to use `overstand` when you or the user choose to run work in a sandbox. It does not restrict running commands directly on the host when host execution is intended.

## Semantics & Usage Contract

1. **Zero-name session routing**:
   - Use bare `overstand up`, `ssh overstand "..."`, `overstand stop`, `overstand archive`, `overstand list`, `overstand logs`, and `overstand down`.
   - `overstand` automatically binds and routes your sandbox by agent session (`PI_SESSION_ID`, `CODEX_THREAD_ID`, `CLAUDE_CODE_SESSION_ID`, `OVERSTAND_SESSION`, or Linux process ancestry) and working directory — even when multiple agents run concurrently in the same repository.
   - Do not pass `--name` or invent `<name>.overstand` hostnames unless explicitly requested.
2. **Standard SSH (`ssh overstand`)**:
   - Every SSH command starts in `/workspace` as `root`.
   - Use standard `ssh`, `scp`, or `rsync`. Do not invent `overstand exec` or `overstand cp` subcommands.
3. **One-way filesystem isolation (`/workspace`)**:
   - The host working directory is mounted read-only via `virtio-fs` and layered with a writable guest `OverlayFS` at `/workspace`.
   - Writes or deletions inside `/workspace` stay inside the VM and never modify host files. Any edits intended to persist in the host repository must be written on the host.
4. **Automatic idle lifecycle, auto-wake, and process reset notice**:
   - Sandboxes transition automatically when idle (with zero active SSH sessions): `running` -> `stopped` (after `--idle-stop`, default `30m`, freeing RAM while preserving disk) -> `archived` (after `--idle-archive`, default `2h`, compressing disk with sparse `zstd`). Pass `overstand up --idle-stop off` if you need detached background daemons inside the sandbox to stay running while unattended.
   - You can also inspect states with `overstand list` (`--json`), or trigger manual transitions with `overstand stop`, `overstand archive`, and `overstand down` (destroys disk).
   - Connecting via `ssh overstand "..."` or running `overstand up` on a `stopped` or `archived` sandbox automatically decompresses/restarts it and prints `[overstand] notice: sandbox ... restarted from stopped|archived state ...` indicating that disk and `/workspace` changes were preserved, while previous in-memory processes and `/tmp` state are gone. Whenever you see this restart notice, re-start any required background processes or regenerate `/tmp` scratch files.
5. **Setup error handling**:
   - If `overstand up` fails due to missing host prerequisites (`/dev/kvm`, `cloud-hypervisor`, `virtiofsd`, or base guest image), run `overstand doctor --json` **once** and report the failed checks and remediation commands to the user.
   - Do not loop-retry, and do not silently run a sandbox-intended command on the host without informing the user.

## Commands

```bash
# 1. Start, wake, or reuse your session's sandbox (from the project directory)
overstand up
# Optional: specify image, port forwards, offline mode, or disable auto-stop for background jobs
overstand up --image go -p 8080:8080
overstand up --net none
overstand up --idle-stop off

# 2. Run commands inside the sandbox (auto-wakes if stopped or archived)
ssh overstand "make test"

# 3. Inspect states, stop (free RAM), archive (sparse zstd), view logs, or destroy
overstand list
overstand stop
overstand archive
overstand logs
overstand down
```
