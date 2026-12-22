# Overstand 架构设计说明 (DESIGN.md)

`overstand` 是一个面向 AI Agent 的轻量级 Linux 系统级与 eBPF 开发沙箱管理器，基于 **Go + Cloud Hypervisor + virtiofsd + virtio-vsock** 构建。

名字取自“替身（Stand）”与统筹全局之意：主 Agent 在宿主机安全区坐镇，高危的内核态、系统权限与 eBPF 实验全部交由沙箱内的“替身”环境承担。

## 一、核心设计原则

1. **对 Agent 零认知负担（Skill + 标准 SSH）**
   - 大模型在预训练阶段已熟练掌握 `ssh`、`scp`、`rsync` 与标准 Shell，自定义复杂的 `exec`/`cp` 子命令反而增加幻觉率。
   - `overstand` 仅通过一份极简的 `skills/overstand/SKILL.md` 暴露 3 条生命周期命令（`overstand up`、`overstand list`、`overstand down`）。
   - 沙箱启动后自动在 `~/.ssh/config` 注入 `Host overstand`（底层通过 `ProxyCommand overstand dial %h` 走 `virtio-vsock`），Agent 直接通过 `ssh overstand` 进入沙箱工作，无需配置虚拟网卡、DHCP 或端口映射。

2. **单向物理防手滑隔离（Read-Only `virtio-fs` + Guest `OverlayFS`）**
   - 宿主机侧：`virtiofsd` 强制以 `--readonly` 模式暴露指定的工作目录。
   - 沙箱侧：Guest 守护进程 `standd` 在启动时将 `virtio-fs` 只读挂载到 `/mnt/host-ro`，并在其上叠加一层 Linux 原生 `OverlayFS` 挂载为 `/workspace`：
     ```text
     /mnt/host-ro (virtio-fs, ro)  +  /var/lib/overstand/overlay/upper (tmp/ext4, rw)
                                   │
                                   ▼
                             /workspace (rw)
     ```
   - Agent 在沙箱内看到的 `/workspace` 是完全正常的可读写代码目录；即使在沙箱内执行 `rm -rf /workspace` 或触发内核 Panic，宿主机目录也毫发无损。

3. **不提供“写回宿主机”能力**
   - `overstand` 定位为纯粹的单向防爆实验箱，不提供 `overstand diff` 或自动同步回宿主机的机制，彻底避免双向文件同步与冲突复杂度。实验结束执行 `overstand down` 即销毁全部临时改动。

4. **无常驻守护进程（Daemon-Optional）与 CoW 磁盘克隆**
   - 借鉴 [cocoonstack/cocoon](https://github.com/cocoonstack/cocoon) 的极简架构：宿主机侧不运行笨重的后台管理守护进程。
   - 每个沙箱实例仅对应独立的 `virtiofsd` 与 `cloud-hypervisor` 进程，元数据保存在 `~/.local/share/overstand/instances/<name>/state.json`，Unix Socket 置于短路径 `/tmp/overstand-<uid>/<name>/`（规避 Linux `UNIX_PATH_MAX` 108 字节限制）。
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
│      ├── mount -t virtiofs -o ro hostworkspace /mnt/host-ro             │
│      ├── mount -t overlay overlay (...) /workspace                      │
│      ├── 从 /proc/cmdline 读取公钥写入 /root/.ssh/authorized_keys         │
│      └── 监听 AF_VSOCK Port 2222 ───► 转发至 127.0.0.1:22 [sshd]         │
└─────────────────────────────────────────────────────────────────────────┘
```

## 三、版本演进路线

### v0.1（当前版本：最小可用闭环）
- `overstand up [work-dir]`：CoW 克隆系统盘、拉起只读 `virtiofsd` 与 `cloud-hypervisor`、自动生成隔离 SSH 密钥对并写入 `~/.ssh/config`、探测 `SSH over vsock` 就绪。
- `overstand list`：查询当前沙箱实例与实时运行状态。
- `overstand down`：优雅关机、清理进程、卸载 `~/.ssh/config` 托管块并销毁临时磁盘。
- `overstand logs`：读取沙箱串口控制台日志（排查内核 Panic / Oops）。
- `standd`：沙箱内初始化 `bpffs`/`debugfs`/`tracefs`、只读 `virtio-fs` + `OverlayFS` `/workspace`，以及纯 Go 原生 `AF_VSOCK` 到本地 `sshd` 的零网络流转发。
- `skills/overstand/SKILL.md`：供主 Agent 直接加载使用的技能描述。

### v0.2（规划中：双模子 Agent 协同）
- 沙箱内子 Agent 委派通道（`vsock` 独立控制端口）：支持主 Agent 将长周期“编写代码 → 编译 → 修复 eBPF Verifier 报错”闭环委派给沙箱内子 Agent。
- 宿主机侧 LLM 反向代理（Guest -> Host `vsock` 端口转发）：沙箱在完全无网卡/断网状态下安全调用宿主机代理的 LLM API，避免将真实 API Key 暴露在沙箱环境中。

### v0.3+（规划中：快照与硬件直通）
- 基于 Cloud Hypervisor Snapshot/Restore 的亚秒级沙箱状态重置。
- VFIO / GPU 直通可选参数支持（得益于 Cloud Hypervisor 原生现代 PCIe 拓扑，无需重构底座）。
