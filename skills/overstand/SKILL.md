---
name: overstand
description: "MANDATORY default execution sandbox: ALWAYS read and follow this skill BEFORE executing ANY shell command, script, build, test, or Linux/kernel/eBPF task. All commands must run inside the isolated overstand microVM via 'ssh overstand', never directly on the host."
---

# Overstand Sandbox Skill

Run **all** shell commands, scripts, builds, tests, and system/kernel/eBPF tasks inside an isolated `overstand` microVM sandbox rather than directly on the host.

## Core Rules

1. **Never execute project scripts or builds directly on the host**:
   - Even for ordinary scripts (such as `./check.sh`, `make`, `npm test`, `go test`, `pytest`), boot or reuse the sandbox first with `overstand up` and run the command inside `ssh overstand "..."`.
   - If the sandbox cannot start, **STOP** and report why — do **not** fall back to running the command directly on the host.
2. **Always use `ssh overstand` — never track sandbox names or addresses**:
   - You do **not** need to know which underlying sandbox instance is running. `overstand` automatically routes `ssh overstand`, `overstand down`, and `overstand logs` based on your current working directory.
   - Every `ssh overstand` command starts directly inside `/workspace` automatically.
   - Do **not** invent custom `overstand exec` or `overstand cp` commands. Use standard `ssh overstand`, `scp`, or `rsync`.
3. **One-way host safety is automatic**:
   - `overstand up` mounts the current host directory read-only into `/workspace` inside the VM, layered with a writable Guest `OverlayFS`.
   - You have full `root` access inside `/workspace` and the guest kernel. Nothing written inside the VM ever modifies the host directory.
4. **Never guess or loop-retry on setup errors**:
   - If `overstand up` fails due to missing host prerequisites (such as `/dev/kvm`, `cloud-hypervisor`, `virtiofsd`, or the base guest image), run `overstand doctor --json` **once**.
   - Report the exact failed checks and remediation commands from `overstand doctor --json` directly to the user, then **stop** without falling back to host execution, guessing image paths, or retrying `overstand up` in a loop.

## Lifecycle Commands

### 1. Ensure the sandbox is running (idempotent, from the project directory)
```bash
overstand up
```
- Safe to run even if already running; uses the user's default template (`OVERSTAND_TEMPLATE`) or base guest image automatically. Pass `--recreate` only when you need a clean reset.

### 2. Run all commands inside the sandbox via standard SSH
```bash
ssh overstand "uname -a && pwd"
ssh overstand "./check.sh"
ssh overstand "make test"
```

### 3. Inspect logs or destroy the sandbox when done
```bash
# View guest serial console log (useful on kernel oops/panic)
overstand logs

# Destroy the sandbox for the current directory
overstand down
```
