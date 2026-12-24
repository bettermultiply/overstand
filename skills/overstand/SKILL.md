---
name: overstand
description: "Cloud Hypervisor Linux microVM sandbox with an independent kernel, root access, optional networking, one-way read-only host workspace isolation at /workspace, remote KVM host routing over SSH, and parallel in-sandbox pi sub-agents. Read this skill when creating, connecting to, delegating to, or managing an overstand sandbox."
---

# Overstand Sandbox Skill

`overstand` provides an isolated Linux microVM (Cloud Hypervisor) with its own kernel, `root` access, outbound internet (`--net user` by default; `--net none` for offline isolation), and one-way host workspace isolation. It runs identically against a local Linux KVM host or a configured remote Linux KVM server over OpenSSH (`overstand remote set <user@host>`).

This skill defines **how** to use `overstand` when you or the user choose to run work or delegate sub-agents in a sandbox. It does not restrict running commands directly on the host when host execution is intended.

## Semantics & Usage Contract

1. **Zero-name session routing**:
   - Use bare `overstand up`, `ssh overstand "..."`, `overstand stop`, `overstand archive`, `overstand list`, `overstand logs`, and `overstand down`.
   - `overstand` automatically binds and routes your sandbox by agent session (`PI_SESSION_ID`, `CODEX_THREAD_ID`, `CLAUDE_CODE_SESSION_ID`, `OVERSTAND_SESSION`, or Linux process ancestry) and working directory — even when multiple agents run concurrently in the same repository, locally or against a remote KVM host.
   - Do not pass `--name` or invent `<name>.overstand` hostnames unless explicitly requested.
2. **Standard SSH (`ssh overstand`)**:
   - Every SSH command starts in `/workspace` as `root`.
   - Use standard `ssh`, `scp`, or `rsync`. Do not invent `overstand exec` or `overstand cp` subcommands.
3. **One-way filesystem isolation (`/workspace`) — no diff write-back**:
   - Locally, the host directory is mounted read-only via `virtio-fs` and layered with a writable guest `OverlayFS` at `/workspace`.
   - In remote mode (`overstand remote set <user@host>`), `overstand up` syncs a one-way incremental snapshot (`rsync --link-dest`) into a confined revision under the remote `$OVERSTAND_HOME/workspaces/<slot>/revs/<rev>` and mounts that immutable snapshot read-only. Pass `--no-sync` to reuse the latest snapshot, `--sync-all` to include ignored files, or `--work-dir none` for a standalone sandbox with no mounted host workspace.
   - Writes or deletions inside `/workspace` stay inside the VM and never modify host files. Never attempt to project sandbox writes back onto the host; apply verified edits on the host directly.
4. **Parallel in-sandbox `pi` sub-agents (`overstand agent run`)**:
   - To run one or more isolated `pi` sub-agents concurrently (e.g. parallel test runs, benchmarks, or investigations), call `overstand agent run --task <name> "<prompt>"` in parallel. Each `--task` gets its own isolated sandbox (`<parent-session>:task:<name>`) and returns its verified conclusion on `stdout` without writing diffs back.
   - Use `--continue` with the same `--task <name>` to wake and resume that sub-agent's session (`/var/lib/overstand/pi-sessions`). Use `--work-dir none` for standalone experiments that do not need the local repo.
   - Sub-agent credentials come from `~/.config/overstand/credentials/pi` (`overstand auth set <provider>` / `overstand auth login`), completely isolated from `~/.pi/agent`, and are injected ephemerally into guest `/run` (`tmpfs`) over end-to-end encrypted SSH and wiped on exit.
5. **Automatic idle lifecycle, auto-wake, and process reset notice**:
   - Sandboxes transition automatically when idle (with zero active SSH sessions): `running` -> `stopped` (after `--idle-stop`, default `30m`, freeing RAM while preserving disk) -> `archived` (after `--idle-archive`, default `2h`, compressing disk with sparse `zstd`). Pass `overstand up --idle-stop off` if you need detached background daemons inside the sandbox to stay running while unattended.
   - You can also inspect states with `overstand list` (`--json`), or trigger manual transitions with `overstand stop`, `overstand archive`, and `overstand down` (destroys disk).
   - Connecting via `ssh overstand "..."` or running `overstand up` / `overstand agent run --continue` on a `stopped` or `archived` sandbox automatically decompresses/restarts it and prints `[overstand] notice: sandbox ... restarted from stopped|archived state ...` indicating that disk and `/workspace` changes were preserved, while previous in-memory processes and `/tmp` state are gone. Whenever you see this restart notice, re-start any required background processes or regenerate `/tmp` scratch files.
6. **Setup error handling**:
   - If `overstand up` or `overstand agent run` fails due to missing host prerequisites (`/dev/kvm`, `cloud-hypervisor`, `virtiofsd`, base guest image, SSH connectivity, or missing sub-agent auth), run `overstand doctor --json` (or `overstand auth status --json`) **once** and report the failed checks and remediation commands to the user.
   - Do not loop-retry, and do not silently run a sandbox-intended command on the host without informing the user.

## Commands

```bash
# 1. Start, wake, or reuse your session's sandbox (local or remote KVM host)
overstand up
# Optional: specify image, standalone mountless disk, reuse remote snapshot, or disable auto-stop
overstand up --image go -p 8080:8080
overstand up --work-dir none
overstand up --no-sync
overstand up --net none
overstand up --idle-stop off

# 2. Run commands inside the sandbox (auto-wakes if stopped or archived)
ssh overstand "make test"

# 3. Delegate parallel in-sandbox pi sub-agents (results returned on stdout; no diff write-back)
overstand agent run --task tests "Run go test -race ./... and report any failures."
overstand agent run --task bench --work-dir none "Benchmark Redis vs Valkey in /tmp and summarize."
overstand agent run --task tests --continue "Re-run only the failing package with -v."

# 4. Manage remote KVM host & isolated sub-agent credentials (one-time setup)
overstand remote set dev@kvm-server
overstand remote show
overstand workspace prune --dry-run
overstand remote clean --dry-run
overstand auth status

# 5. Inspect states, stop (free RAM), archive (sparse zstd), view logs, or destroy
overstand list
overstand stop
overstand archive
overstand logs
overstand down
```
