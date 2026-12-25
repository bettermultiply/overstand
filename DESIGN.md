# Overstand 架构设计说明 (DESIGN.md)

`overstand` 是一个面向 AI Agent 的轻量级 Linux 系统级与 eBPF 开发沙箱管理器，基于 **Go + Cloud Hypervisor + virtiofsd + virtio-vsock** 构建。

名字取自“替身（Stand）”与统筹全局之意：主 Agent 在宿主机（或个人电脑）安全区坐镇，高危的内核态、系统权限、实验环境与并行子 Agent 全部交由沙箱内的“替身”环境承担。

## 一、核心设计原则

1. **对 Agent 零认知负担（Skill + 标准 SSH）**
   - 大模型在预训练阶段已熟练掌握 `ssh`、`scp`、`rsync` 与标准 Shell，自定义复杂的 `exec`/`cp` 子命令反而增加幻觉率。
   - `overstand` 通过一份极简的 `skills/overstand/SKILL.md` 暴露生命周期命令（`overstand up`、`overstand list`、`overstand stop`、`overstand archive`、`overstand down`）与并发子 Agent 委派命令（`overstand agent run`）。
   - 沙箱启动后自动在 `~/.ssh/config` 注入 `Host overstand *.overstand`（底层通过 `ProxyCommand overstand dial %h` 走 `virtio-vsock`），Agent 直接通过 `ssh overstand` 进入沙箱工作，无需配置虚拟网卡、DHCP 或端口映射。

2. **单向物理防手滑隔离（Read-Only `virtio-fs` + Guest `OverlayFS`）**
   - 宿主机侧：当 `virtiofsd --help` 支持 `--readonly`（`>= 1.13`）时，`virtiofsd` 强制以 `--readonly` 模式暴露指定的工作目录；针对 Ubuntu 24.04 等老版本 `virtiofsd 1.10–1.12`，自动省略不支持的 `--readonly`（`overstand doctor` 如实标为 `WARN` 并提示升级至 `>= 1.13`，绝不修改源目录权限位），由 Guest `OverlayFS` 只读挂载兜底。亦可通过 `--work-dir none` 启动完全无挂载的独立磁盘沙箱。
   - 沙箱侧：Guest 守护进程 `standd` 在启动时将 `virtio-fs` 只读挂载到 `/mnt/host-ro`，并在其上叠加一层 Linux 原生 `OverlayFS` 挂载为 `/workspace`：
     ```text
     /mnt/host-ro (virtio-fs, ro)  +  /var/lib/overstand/overlay/upper (tmp/ext4, rw)
                                   │
                                   ▼
                             /workspace (rw)
     ```
   - Agent 在沙箱内看到的 `/workspace` 是完全正常的可读写代码目录；即使在沙箱内执行 `rm -rf /workspace` 或触发内核 Panic，宿主机目录也毫发无损。

3. **不提供“写回宿主机”能力**
   - `overstand` 定位为纯粹的单向防爆实验箱，不提供 `overstand diff` 或自动同步/投射回宿主机的机制，彻底避免双向文件同步与冲突复杂度。沙箱内子 Agent 仅通过 `stdout` 返回验证结论，最终代码改动由主 Agent 在宿主机落盘；实验结束执行 `overstand down` 即销毁全部临时改动。

4. **无常驻守护进程（Daemon-Optional）与 CoW 磁盘克隆**
   - 借鉴 [cocoonstack/cocoon](https://github.com/cocoonstack/cocoon) 的极简架构：宿主机侧不运行笨重的后台管理守护进程。
   - 每个沙箱实例仅对应独立的 `virtiofsd`（按需）与 `cloud-hypervisor` 进程，元数据保存在 `~/.local/share/overstand/instances/<name>/state.json`，Unix Socket 置于短路径 `/tmp/overstand-<uid>/<name>/`（规避 Linux `UNIX_PATH_MAX` 108 字节限制）。
   - 基础 Rootfs 保持不可变，每次 `overstand up` 通过 `cp --reflink=auto --sparse=always` 秒级克隆可写副本，`overstand down` 时直接删除。

## 二、数据面与控制面链路

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Host (宿主机)                                                            │
│                                                                         │
│  [AI Agent]                                                             │
│      ├── 1. overstand up ./my-ebpf-repo                                 │
│      ├── 2. ssh overstand "cd /workspace && make && ./test"             │
│      │        └── OpenSSH ProxyCommand: `overstand dial overstand`      │
│      │                 │  (CONNECT 2222\n -> OK <port>\n)               │
│      │                 ▼                                                │
│      │          /tmp/overstand-<uid>/default/ch.vsock                   │
│      └── 3. overstand down                                              │
│                                                                         │
│  [virtiofsd --readonly] ◄──── ./my-ebpf-repo (Host 只读暴露)             │
│  [cloud-hypervisor --api-socket ch-api.sock]                            │
└────────────────────────┬───────────────────────────┬────────────────────┘
                         │ virtio-fs (ro)            │ virtio-vsock (CID>=3)
┌────────────────────────▼───────────────────────────▼────────────────────┐
│ Guest MicroVM (独立 Linux 内核，支持 root / eBPF / BTF / LSM)             │
│                                                                         │
│  [standd] (/usr/local/bin/standd，零依赖静态 Go 二进制)                    │
│      ├── 挂载 bpffs / debugfs / tracefs                                  │
│      ├── mount -t virtiofs -o ro hostworkspace /mnt/host-ro (可选)       │
│      ├── mount -t overlay overlay (...) /workspace (或独立可写目录)       │
│      ├── 从 /proc/cmdline 读取多把公钥写入 /root/.ssh/authorized_keys     │
│      └── 监听 AF_VSOCK Port 2222 ───► 转发至 127.0.0.1:22 [sshd]         │
└─────────────────────────────────────────────────────────────────────────┘
```

## 三、远端执行与并行 `pi` 子 Agent 架构（四层解耦）

面向“主 `pi` Agent 运行在个人电脑（macOS / 无 KVM Linux），实验环境与多个并行 `pi` 子 Agent 运行在远端 Linux KVM 服务器”的场景，`overstand` 通过四层边界解耦实现零常驻守护进程与最小暴露面：

1. **本地/远端严格分层、多主机管理与会话级路由（`internal/remote`）**
   - **默认本地、显式 `--default` 全链路无感**：未设 `--default` 时，顶层管理命令（`overstand template`、`overstand workspace`、`overstand list`、`overstand doctor`、`overstand uninstall`）严格操作本机；在无 KVM 客户端显式设置 `--default`（或 `OVERSTAND_HOST`）后，`overstand up`、`list`、`doctor`、`template` 自动默认路由至该远端（传 `--local` 强制操作本机，`uninstall` 与 `workspace` 始终锁死本机）。外层客户端到远端服务器的 SSH 通道默认启用短路径 `ControlMaster=auto`（`OVERSTAND_SSH_MUX=0` 可关闭）以消除高频 `dial` 握手延迟，内层 `Host overstand` 仍保持 `ControlMaster no` 防串会话。
   - **会话级本地/远端并发路由**：通过 `overstand up --remote [<alias>]`（或在无本地 KVM 的机器上显式设置 `--default` / `OVERSTAND_HOST`）启动远端沙箱时，本机在 `$OVERSTAND_HOME/remote-routes/routes.json` 记录当前会话（`SessionKey` + 进程祖先链 + 本地目录）到目标远端实例的路由绑定。后续该会话执行 `ssh overstand`（`overstand dial`）、`overstand stop`、`overstand archive`、`overstand logs`、`overstand down`（及未传 `-H` 的单实例 `overstand remote stop/archive/logs/down`）自动按会话路由至对应远端实例（多主机无 `--default` 且无法唯一确定时 Fail-Closed 保守报错，不隐式切换主机），而本机其他终端会话可同时并行运行本地沙箱互不干扰。远端在 `$OVERSTAND_HOME/events.jsonl` 维护轻量销毁/异常退出审计记录，配合客户端 `remote list` 借道校准、`not found` 即时摘除与冲突时按需远端探测剪枝，自动清理过期 `routes.json` 条目。
   - **端到端加密内层 SSH 与按 `client_id` 清理边界**：启动时通过 `--authorized-key` 将本机 Ed25519 公钥直接注入 Guest `/root/.ssh/authorized_keys`，内层 SSH 在“本机 ↔ Guest `sshd`”之间端到端加密。所有由客户端创建的远端沙箱与快照槽位均标记 `OVERSTAND_CLIENT_ID`，客户端侧 `remote stop --all`、`remote archive --all`、`remote down --all`、`remote workspace rm`、`remote purge` 及隐式实例解析严格限制在本客户端资源范围内，绝不跨界操作远端服务端二进制、基础镜像、模板或其他客户端/宿主机本地沙箱。

2. **受管远端工作区与单向 `rsync --link-dest` 不可变代际快照（`internal/sandbox/workspace_slot.go`、`internal/remote/sync.go`）**
   - 远端 `virtiofsd` 严禁挂载服务器任意主机路径，只允许挂载受管目录 `$OVERSTAND_HOME/workspaces/<slot>/revs/<rev>`（服务端严格校验 slot/rev 标识符与 `filepath.Rel` 逃逸防护），或以 `--work-dir none` 启动纯独立磁盘沙箱。
   - 每次远端同步在临时 staging 目录执行 `rsync -az --partial --delete --link-dest=<latest>`（默认携带 `--partial`；`PrepareWorkspaceStaging` 会优先原地复用无活跃进程占用且 `ModTime >= 2s` 的空闲 `.staging-rev-*` 目录实现单大文件真断点续传，并仍支持 `current` 与其他旧 `.staging-rev-*` 多 `--link-dest`），默认过滤 `.gitignore` 与 `.overstandignore` 并支持可重复的 `-x`/`--exclude <pattern>`（`--sync-all` 下仍生效）。传入 `--git-depth <N>`（或 `OVERSTAND_GIT_DEPTH`）时，在本地临时目录对原仓库完全只读合成浅层 `.git`（自动计算未推送提交数 `K` 并取 `max(N, K+1)`，保留真实 `remote.*`/`branch.*`/`user.*` 与跟踪引用并重建对齐 `HEAD` 的 `index`），分两步 `rsync`（主工作区排除 `/.git`，浅层 `.git/` 独立增量同步并支持 `--link-dest=<p>/.git`）。同步前通过纯 Go 有界扫描识别将同步的大文件（`>= 50 MiB`，跳过 `.git/` 内部子文件）和顶层大目录（`>= 100 MiB`，含 `.git/`，开启 `--git-depth` 时跳过 `.git/`）并向 `stderr` 输出提醒（`.git/` 推荐 `--git-depth 1`，非 `.git` 条目才作为 `-x` 示例）；交互式 TTY 下将 `rsync` 实时进度（`--info=progress2` 或回退 `--progress`）输出至 `stderr`，非 TTY 仅输出简洁耗时。未变更文件硬链接复用零额外磁盘占用，完成后原子 `rename` 为只读不可变 `revs/<rev>`，同时基于 `/proc/[0-9]*/cwd` 与 5 秒保护窗口安全清理已废弃的旧 `.staging-rev-*`，避免就地修改正在被活跃沙箱 `OverlayFS` 引用的 lowerdir。再次 `overstand up` 时，服务端按 `(dev, ino)` 与目录树结构零 IO 比对新旧快照：内容未变则零中断复用运行中沙箱，内容有变则平滑优雅重启换绑新快照并清空陈旧 OverlayFS upper 层（完整保留 Guest 磁盘与编译缓存）。
   - 仅支持“本机 → 远端受管快照 → Guest 只读 lowerdir”单向流向；`overstand gc` 与 `overstand workspace prune` 按活跃/已停机/已归档沙箱的引用计数自动回收无人引用的旧快照。

3. **并发子会话路由（`internal/agentauth`、`cmd/overstand/agent.go`）**
   - 单个主 `pi` 会话可通过 `overstand agent run --task <name> "<prompt>"` 并行派发 N 个隔离沙箱子 Agent。
   - 每个任务派生确定性子会话键 `OVERSTAND_SESSION=<parent-session>:task:<task-id>`，映射到独立 MicroVM 沙箱互不串扰；`pi` 会话历史持久化在 Guest 磁盘 `/var/lib/overstand/pi-sessions`，支持随时通过 `--task <name> --continue` 自动唤醒 `stopped`/`archived` 沙箱并续跑上下文。

4. **专用凭证隔离与 `tmpfs` 临时注入（`cmd/overstand/auth.go`、`internal/agentauth`）**
   - 沙箱模板（`templates/pi.Overstandfile`）保持完全干净、零凭证打包。
   - 子 Agent 专用模型凭证独立存放在本机 `~/.config/overstand/credentials/pi`（`0700`/`0600`），与用户主 Agent 的 `~/.pi/agent` 物理隔离，由 `overstand auth set|login|status|clear` 管理。
   - 每次 `overstand agent run` 在本机内存中将凭证打包为 `tar` 字节流（零临时文件），通过端到端加密的内层 SSH `stdin` 注入 Guest `/run/overstand/pi-agent-$$`：脚本先用 `stat -f -c %T /run` 校验必须为 `tmpfs`/`ramfs`（否则 Fail-Closed 拒绝注入），设置 `PI_CODING_AGENT_DIR` 指向该内存目录并注册 `trap 'rm -rf "$AUTH_DIR"' EXIT INT TERM HUP`，进程退出即清零且沙箱停机/归档时不会随磁盘持久化。

## 四、版本演进路线

- **v0.1**：最小可用闭环（CoW 克隆、`virtiofsd --readonly` + `OverlayFS`、免密 `ssh overstand`、`standd` `AF_VSOCK` 转发）。
- **v0.2 – v0.3**：免 root gVisor 用户态网络栈、零记名会话反查路由、`Overstandfile` 分层模板、`running -> stopped -> archived` 空闲分级回收与双端保稀疏 `zstd` 归档、`overstand doctor` 与内嵌 `SKILL.md`。
- **v0.4（当前主干）**：`--work-dir none` 无挂载模式与多公钥注入、无守护进程 OpenSSH 远端 KVM 宿主机路由、受管单向 `rsync --link-dest` 工作区快照、`overstand auth` 隔离凭证与 `overstand agent run` 并行 `pi` 子 Agent `tmpfs` 注入。
- **后续规划**：Cloud Hypervisor Snapshot/Restore 亚秒级状态重置、VFIO/GPU 直通可选参数。
