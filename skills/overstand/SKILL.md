---
name: overstand
description: "MANDATORY default execution sandbox: ALWAYS read and follow this skill BEFORE executing ANY shell command, script, build, test, or system task. All commands must run inside the isolated overstand microVM via 'ssh overstand' (or 'ssh <name>.overstand'), never directly on the host."
---

# Overstand Sandbox Skill

Run **all** shell commands, scripts, builds, tests, package installs, and system tasks inside an isolated `overstand` microVM sandbox rather than directly on the host.

## Core Rules

1. **Never execute project scripts or builds directly on the host**:
   - Even for ordinary commands (`./check.sh`, `make`, `npm test`, `go test`, `pytest`), ensure a sandbox is running with `overstand up` and run the command inside `ssh overstand "..."`.
   - If the sandbox cannot start, **STOP** and report why — do **not** fall back to running the command directly on the host.
2. **Use standard SSH (`ssh overstand` or `ssh <name>.overstand`)**:
   - Every SSH command starts directly inside `/workspace` automatically, with full root access and full outbound internet (`--net user` by default; pass `--net none` for offline isolation).
   - For parallel tasks / multiple issues in the same repository, start a dedicated sandbox with `overstand up --name <task>` (or `--new`), and connect via `ssh <task>.overstand` or bind `OVERSTAND_INSTANCE=<task>`.
   - Do **not** invent custom `overstand exec` or `overstand cp` commands. Use standard `ssh`, `scp`, or `rsync`.
3. **One-way host safety is automatic**:
   - `overstand up` mounts the host directory read-only into `/workspace` inside the VM, layered with a writable Guest `OverlayFS`. Nothing written inside the VM ever modifies the host directory.
4. **Never guess or loop-retry on setup errors**:
   - If `overstand up` fails due to missing host prerequisites (`/dev/kvm`, `cloud-hypervisor`, `virtiofsd`, or base guest image), run `overstand doctor --json` **once**.
   - Report the exact failed checks and remediation commands directly to the user, then **stop** without falling back to host execution.

## Lifecycle Commands

### 1. Start or reuse a sandbox (from the project directory)
```bash
# Default single sandbox for current directory (idempotent)
overstand up

# Parallel sandbox in the same repo for a specific issue / PR (with optional port forward)
overstand up --name issue-101 -p 8080:8080
```

### 2. Run commands inside the sandbox via standard SSH
```bash
ssh overstand "make test"
ssh issue-101.overstand "go test ./..."
```

### 3. Build or reuse toolchain templates (optional)
```bash
overstand template build -f templates/ebpf.Overstandfile --as ebpf
overstand up --template ebpf --name kernel-exp
```

### 4. Inspect logs or destroy the sandbox when done
```bash
overstand list
overstand logs
overstand down               # or: overstand down --name issue-101
```
