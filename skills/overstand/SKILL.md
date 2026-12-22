---
name: overstand
description: Launch, inspect, and destroy isolated Cloud Hypervisor Linux/eBPF microVM sandboxes via overstand, and execute privileged system/kernel/eBPF commands inside them over standard SSH.
---

# Overstand Sandbox Skill

Use `overstand` whenever you need an isolated Linux virtual machine with its own kernel and root privileges (for example: compiling and loading eBPF programs, testing `bpftool`/`bpftrace`, modifying capabilities/LSM/sysctl/namespaces, or running risky system experiments without affecting the host).

## Core Rules

1. **Host safety is automatic (one-way isolation)**:
   - `overstand up <host-dir>` mounts `<host-dir>` into `/workspace` inside the VM using **read-only `virtio-fs` + writable Guest `OverlayFS`**.
   - You have full `root` access and can freely edit, build, or even `rm -rf /workspace` inside the VM — **nothing in the VM ever writes back to the host directory**.
2. **Use standard `ssh` for all work inside the sandbox**:
   - Once a sandbox is up, do **not** invent custom `overstand exec` or `overstand cp` commands.
   - Use standard `ssh overstand`, `scp`, or `rsync` directly. `overstand up` automatically configures `Host overstand` in `~/.ssh/config` over `virtio-vsock` (works even without guest networking).

## Lifecycle Commands (Only 3 Commands)

### 1. Start a sandbox
```bash
overstand up <host-project-dir>
# Optional flags: --cpus 4 --memory 4096 --name <alias>
```
- Default instance (`--name default`) registers SSH host `overstand`.
- Named instance (`--name foo`) registers SSH host `overstand-foo`.

### 2. Work inside the sandbox via standard SSH
```bash
# Run commands as root inside /workspace
ssh overstand "cd /workspace && uname -a && bpftool feature probe | head -n 20"

# Compile and run eBPF / privileged tests
ssh overstand "cd /workspace && make && ./test_ebpf"

# Copy extra artifacts in or out explicitly with standard scp if ever needed
scp ./local-input.txt overstand:/tmp/input.txt
```

### 3. Check or destroy the sandbox
```bash
# Check active sandboxes
overstand list

# Inspect guest serial console logs (useful if a test triggers a kernel panic/oops)
overstand logs

# Destroy the sandbox and clean up temporary disks, sockets, and SSH config
overstand down
```
