---
name: overstand
description: "Cloud Hypervisor Linux microVM sandbox with an independent kernel, root access, optional networking, one-way read-only host workspace isolation at /workspace, multi-host remote KVM routing over SSH, and parallel in-sandbox pi sub-agents. Read this skill when creating, connecting to, delegating to, or managing an overstand sandbox."
---

# Overstand Sandbox Skill

`overstand` provides an isolated Linux microVM (Cloud Hypervisor) with its own kernel, `root` access, outbound internet (`--net user` by default; `--net none` for offline isolation), and one-way host workspace isolation. Top-level commands run **locally by default**, while remote Linux KVM hosts are targeted explicitly via `--remote [<alias>]` (`-R`) or managed under `overstand remote ...` (unless a host was marked `--default` on a non-KVM client such as macOS).

This skill defines **how** to use `overstand` when you or the user choose to run work or delegate sub-agents in a sandbox. It does not restrict running commands directly on the host when host execution is intended.

## Semantics & Usage Contract

1. **Strict directory-first Fail-Closed routing (zero-name, never cross-routes repos)**:
   - Start a local sandbox with `overstand up`, or start a remote sandbox on a configured KVM server with `overstand up --remote [<alias>]` (or bare `overstand up` if a `--default` remote host is configured). Pass `--json` for structured `UpResult` output on `stdout`, or `-q` / `--quiet` to suppress the routine success summary on `stdout` (`--json` and `-q`/`--quiet` are mutually exclusive and fail closed if combined; errors, hot-sync conflict lists, large-file warnings, and restart process-reset notices always go to `stderr`).
   - Routing is strictly directory-first and Fail-Closed (can fail, never cross-routes to another repo):
     1. Explicit name (`<name>.overstand`, `--name`, `OVERSTAND_INSTANCE`) matches strictly by exact name.
     2. Otherwise, `overstand` matches the current directory (`cwd`) longest-prefix against existing bound workspaces, using session identity (`OVERSTAND_SESSION`, `T3CODE_THREAD_ID`, `ANTIGRAVITY_CONVERSATION_ID`, `PI_SESSION_ID`, `CODEX_THREAD_ID`, `CLAUDE_CODE_SESSION_ID`, etc.) or process ancestry to disambiguate concurrent sandboxes in the same repository.
     3. If the current directory has no bound sandbox, only an exact session-owned `--work-dir none` sandbox can match; `overstand` never falls back to a sandbox bound to another directory (even if only one sandbox exists or the same session previously started one elsewhere). When entering a new repository or worktree, run `overstand up` there first.
   - Stale remote routes whose local directory was removed from disk are excluded from implicit routing and flagged in `overstand remote show` (`[stale: missing workdir]` / `stale: true`), while explicit `ssh <name>.overstand` or `overstand down --name <name>` still works (and auto-evicts routes confirmed gone on the remote host).
   - Without a `--default` remote host, top-level `overstand template`, `overstand list`, and `overstand doctor` operate locally (use `overstand remote ...` for remote hosts). When a `--default` remote host is configured on a remote-first client, `overstand up`, `overstand list`, `overstand doctor`, and `overstand template` automatically target that default remote host (pass `--local` for local execution); `overstand uninstall` always stays local.
   - Do not pass `--name` or invent `<name>.overstand` hostnames unless explicitly requested.
2. **Standard SSH (`ssh overstand`) & Ephemeral `tmpfs` Credential Injection (`overstand exec`)**:
   - Every SSH command starts in `/workspace` as `root`.
   - Use standard `ssh`, `scp`, or `rsync` for regular sandbox commands and file copies (do not invent `overstand cp` or other nonexistent subcommands).
   - When a guest command needs local managed credentials without touching guest or remote-host disk, use:
     `overstand exec [--name <inst>] [-R|--remote [<alias>]] [-H <alias>] [--local] [--auth <profile>[:<ENV_VAR>]] [--work-dir <guest-dir>] -- <command...>`
   - Credentials are stored locally under `~/.config/overstand/credentials/<profile>` (`0700`/`0600`, managed via `overstand auth set|put|login|status|clear [--profile <name>]`), packed strictly in memory, streamed over end-to-end encrypted inner SSH into guest `/run/overstand/auth-<profile>-$$` (`tmpfs`/`ramfs` verified, fail-closed otherwise), exported as `PI_CODING_AGENT_DIR` + `OVERSTAND_AUTH_DIR` (for default `pi`), `OVERSTAND_AUTH_DIR` (for custom profiles), or `<ENV_VAR>` (when `<profile>:<ENV_VAR>` is specified), and wiped on exit via `trap`. When `--auth` is set, the command's `stdin` is redirected from `/dev/null`; without `--auth`, `overstand exec -- <command...>` passes `stdin` through directly.
3. **One-way filesystem isolation (`/workspace`) — no diff write-back**:
   - Locally, the host directory is mounted read-only via `virtio-fs` and layered with a writable guest `OverlayFS` at `/workspace`.
   - On a remote KVM host (`overstand up --remote [<alias>]`), `overstand` maintains a single confined baseline directory (`$OVERSTAND_HOME/workspaces/<slot>/mirror`) updated incrementally via one-way `rsync -az --delete` (skipping network transfer when the local workspace fingerprint matches). New sandboxes clone an independent per-sandbox copy via `cp -a --reflink=auto` mounted read-only (`virtiofsd --readonly --cache always`) as the Guest OverlayFS `lowerdir`, keeping `upperdir` and build artifacts (`target/`, `node_modules/`, etc.) on the guest ext4 disk. Re-running `overstand up` on an already-running sandbox hot-syncs changed source files over local `vsock` directly into `/workspace` (`upperdir`) **without restarting the VM**, preserving background processes and ignored build artifacts. Before writing, `standd` checks `/workspace` against its tracked sync manifest (`/var/lib/overstand/sync-manifest.json`) and **fails closed** (listing every conflicting path with zero overwrites) if tracked source files were modified, deleted, or collided with untracked files in the sandbox; pass `--force` to overwrite conflicts with your local version (still preserving untracked build artifacts). For edit/test iteration in a repository, keep and reuse your session's running sandbox via `overstand up` hot-sync and run `overstand down` once the task completes; create fresh disposable `--work-dir none --image <template>` sandboxes only when clean-room experiment isolation is required. Sync respects `.gitignore` (including `!pattern` negation rules) and `.overstandignore` by default, warns on large included files/top-level dirs (including `.git/`), and shows live `rsync` progress only on interactive TTY stderr (automatically suppressed to a concise elapsed-time line for non-TTY, `TERM=dumb`, `CI` set to non-`0`/`false`, or `OVERSTAND_NO_PROGRESS=1`/`true`). Pass `-x` / `--exclude <pattern>` (repeatable; always applied even with `--sync-all`), `--no-sync` to skip both `rsync` and live `vsock` hot-sync, `--recreate` for a clean rebuild, `--sync-all` to include ignored files, or `--work-dir none` for a standalone mountless sandbox.
   - Writes or deletions inside `/workspace` stay inside the VM and never modify host files. Apply verified edits on the host directly.
   - **Read-only host data mounts (`--mount`)**: Orthogonal to `--work-dir`, pass `--mount <src>[:/data/<dst>]` to `overstand up` or `overstand agent run` (repeatable or comma-separated, e.g. `--mount corpus,logs` or `--mount corpus:/data/corpus,logs:/data/logs`; omitting target defaults to `/data/<name>`). Each mount is exposed strictly read-only via `virtiofsd --readonly` + guest `mount -t virtiofs -o ro` with **no OverlayFS** (completely unmodifiable inside the guest). Guest targets are fail-closed restricted to non-empty, non-overlapping subpaths under `/data/` (never `/data` itself, `/workspace`, or `..` traversals). On remote KVM hosts, only aliases/subpaths approved on the host by an administrator (`overstand mount allow <alias> <host-dir>`) are permitted — inspect allowed aliases with read-only `overstand remote mount list [-H <alias>] [--json]` (remote allowlist modification is intentionally disabled). Changing `--mount` on an existing sandbox fails closed; pass `--recreate` to apply mount changes.
   - **Restricted host pull export (`overstand export` / `overstand remote export`)**: No writable `virtio-fs rw` is ever mounted; the guest cannot see or write to host export directories. To materialize verified guest outputs onto a host-approved export directory, pull explicitly from outside via `overstand export [--name <inst>] <guest-path> <alias>[/<subpath>] [--json]` or `overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]`. In remote mode, data streams directly between the remote KVM host and its local guest over `AF_VSOCK` port `2227` (zero exported bytes transit the client). Export roots live in `$OVERSTAND_HOME/exports.json` (isolated from `mounts.json`), managed strictly locally by a host administrator (`overstand export allow <alias> <host-dir> [--max-size 2GiB] [--max-files 50000] [--max-total-size 20GiB]` / `list` / `rm`; remote `allow`/`rm` is intentionally disabled — inspect remotely with read-only `overstand remote export list [-H <alias>] [--json]`). Exports are strictly append-only (failing closed if `<alias>/<subpath>` already exists; omitting `<subpath>` auto-generates `<instance>-<timestamp>-<rand>`), reject `/`, `/proc`, `/sys`, `/dev`, symlinks, hardlinks, devices, FIFOs, sockets, and `..` traversals, strip `setuid`/`setgid`/`sticky` bits, and fail closed with atomic staging cleanup on any single-export or cumulative root quota breach.
4. **Parallel in-sandbox `pi` sub-agents (`overstand agent run`)**:
   - Call `overstand agent run --task <name> "<prompt>"` (add `-R [<alias>]` / `--remote [<alias>]` to run on a remote KVM host) in parallel. Each `--task` gets its own isolated sandbox (`<parent-session>:task:<name>`) and returns its verified conclusion on `stdout` without writing diffs back.
   - Use `--continue` with the same `--task <name>` to wake and resume that sub-agent's session (`/var/lib/overstand/pi-sessions`).
   - Sub-agent credentials come from the default `pi` profile `~/.config/overstand/credentials/pi` (`overstand auth set <provider>` / `overstand auth put <file>` / `overstand auth login`), isolated from `~/.pi/agent`, and share the same ephemeral guest `/run` (`tmpfs`) injection pipeline as `overstand exec`.
5. **Automatic idle lifecycle, auto-wake, and process reset notice**:
   - Sandboxes transition automatically when idle (zero active SSH sessions): `running` -> `stopped` (after `--idle-stop`, default `30m`) -> `archived` (after `--idle-archive`, default `2h`, sparse `zstd`). Pass `--idle-stop off` to keep unattended background daemons running.
   - Connecting via `ssh overstand "..."` or `overstand up` / `overstand agent run --continue` on a `stopped` or `archived` sandbox automatically wakes it and prints `[overstand] notice: sandbox ... restarted from stopped|archived state ...` on `stderr` indicating disk changes were preserved while previous in-memory processes and `/tmp` state are gone.
6. **Setup error handling & VPN reconnect resilience**:
   - Outer remote SSH connections enforce a short connect timeout (`ConnectTimeout=8`, overrideable with `OVERSTAND_SSH_CONNECT_TIMEOUT`) and keepalives, and emit an `[overstand] hint: ...` diagnostic on `stderr` (never `stdout`) when SSH transport/auth fails.
   - Remote `overstand dial` sessions automatically use a transparent resumable stream relay (`OVERSTAND_DIAL_RELAY=1`, grace window `OVERSTAND_RELAY_TTL=10m`; set `OVERSTAND_DIAL_RELAY=0` to disable) that keeps the remote `host -> guest vsock` connection and session lease alive while reconnecting across VPN drops (emitting brief `[overstand] notice:` lines on `stderr` and clearing stale outer `ControlMaster` sockets). Older remote servers without `--relay` fall back transparently.
   - If `overstand up` or `overstand agent run` fails due to missing prerequisites, run `overstand doctor --json` (for local execution) or `overstand remote doctor [-H <alias>] --json` (for remote execution) — or `overstand auth status --json` for missing sub-agent auth — **once** and report the failed checks and remediation commands to the user.
   - If remote SSH fails with a passphrase-protected private key, instruct the user to run `overstand remote set <alias> <host> [-p <port>] -i <key>` once in their own terminal to bootstrap a dedicated passwordless overstand key (`~/.config/overstand/ssh/id_ed25519`). **Never ask the user for their SSH passphrase.**
   - Do not loop-retry, and do not silently run a sandbox-intended command on the host without informing the user.

## Commands

```bash
# 1. Start, wake, or reuse your session's sandbox (local by default, or --remote [<alias>])
overstand up
overstand up --json
overstand up -q
overstand up --remote
overstand up --remote lab --image go -p 8080:8080
overstand up --remote lab --mount corpus,logs
overstand up --work-dir none --mount /local/datasets/corpus:/data/corpus
overstand up --net none
overstand up --idle-stop off

# 2. Run commands inside your session's sandbox (auto-routes to local or remote; auto-wakes if stopped/archived)
ssh overstand "make test"
overstand exec --auth codex:CODEX_HOME -- codex exec "Run unit tests"
overstand exec --auth myapi --work-dir /workspace -- ./smoke.sh

# 3. Manage local credential profiles (stored only on this machine at ~/.config/overstand/credentials/<profile>)
overstand auth set anthropic --key-stdin
overstand auth put --profile codex ./auth.json
overstand auth status --profile codex [--json]
overstand auth clear --profile codex

# 4. Delegate parallel in-sandbox pi sub-agents (local or -R [<alias>] remote; results on stdout)
overstand agent run --task tests "Run go test -race ./... and report any failures."
overstand agent run -R lab --task bench --work-dir none --mount corpus "Analyze /data/corpus and summarize."
overstand agent run --task tests --continue "Re-run only the failing package with -v."

# 5. Local vs. Remote resource inspection & management
overstand list                                    # Local sandboxes
overstand template list                           # Local templates
overstand mount list                              # Host-local allowed read-only mounts (host admin uses allow/rm locally)
overstand export list                             # Host-local allowed export roots & quotas (host admin uses allow/rm locally)
overstand export /workspace/out results/run-01    # Pull sanitized guest file/dir into whitelisted host export root (append-only)
overstand remote show                             # Configured remote KVM hosts, client_id & active session routes
overstand remote list [-H <alias>]                # Remote sandboxes for this client (--all for all)
overstand remote mount list [-H <alias>] [--json] # Remote allowed read-only mount aliases (read-only)
overstand remote export list [-H <alias>] [--json]# Remote allowed export aliases & quotas (read-only)
overstand remote export [-H <alias>] /workspace/out results/run-01 --json # Direct remote-host <-> guest vsock pull export (zero client bandwidth)
overstand remote template list [-H <alias>]       # Remote templates (build | save | rm)
overstand remote workspace list [-H <alias>]      # Remote synced workspace snapshot slots (rm | prune)
overstand remote purge [-H <alias>] --dry-run     # Purge this client's remote sandboxes & snapshots

# 6. Stop (free RAM), archive (sparse zstd), view logs, or destroy current session's sandbox
overstand stop
overstand archive
overstand logs
overstand down
```
