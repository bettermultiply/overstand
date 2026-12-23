---
name: overstand
description: "MANDATORY default execution sandbox: ALWAYS read and follow this skill BEFORE executing ANY shell command, script, build, test, or system task. All commands must run inside the isolated overstand microVM via 'ssh overstand', never directly on the host."
---

# Overstand Sandbox Skill

Run **all** shell commands, scripts, builds, tests, package installs, and system tasks inside an isolated `overstand` microVM sandbox rather than directly on the host.

## Core Rules

1. **Never execute project scripts or builds directly on the host**:
   - Even for ordinary commands (`./check.sh`, `make`, `npm test`, `go test`, `pytest`), ensure a sandbox is running with `overstand up` and run commands inside `ssh overstand "..."`.
   - If the sandbox cannot start, **STOP** and report why — do **not** fall back to running commands directly on the host.
2. **Never invent or track sandbox names**:
   - Always use bare `overstand up`, `ssh overstand "..."`, `overstand logs`, and `overstand down`.
   - `overstand` automatically binds and routes your sandbox by agent session (`PI_SESSION_ID`, `CODEX_THREAD_ID`, `CLAUDE_CODE_SESSION_ID`, `OVERSTAND_SESSION`, or Linux process ancestry) and working directory — even when multiple agents run concurrently in the same repository.
   - Do **not** pass `--name` or invent `<name>.overstand` hostnames unless the user explicitly asks for a specific sandbox name.
3. **Use standard SSH (`ssh overstand`)**:
   - Every SSH command starts directly inside `/workspace` with root access and outbound internet (`--net user` by default; pass `--net none` for offline isolation).
   - Do **not** invent custom `overstand exec` or `overstand cp` commands. Use standard `ssh`, `scp`, or `rsync`.
4. **One-way host safety is automatic**:
   - `overstand up` mounts the host directory read-only into `/workspace` layered with a writable Guest `OverlayFS`. Nothing written inside the VM ever modifies the host directory.
5. **Never guess or loop-retry on setup errors**:
   - If `overstand up` fails due to missing host prerequisites (`/dev/kvm`, `cloud-hypervisor`, `virtiofsd`, or base guest image), run `overstand doctor --json` **once**, report the exact failed checks and remediation commands to the user, and **stop**.

## Commands

```bash
# 1. Start or reuse your session's sandbox (from the project directory)
overstand up
# Optional: specify a saved template or local rootfs image, ports, or offline mode
overstand up --image go -p 8080:8080
overstand up --net none

# 2. Run commands inside the sandbox
ssh overstand "make test"

# 3. Inspect logs or destroy your session's sandbox when done
overstand logs
overstand down
```
