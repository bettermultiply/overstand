# overstand

> A lightweight Cloud Hypervisor sandbox manager for AI agents, built for Linux system & eBPF development.

`overstand` 为 AI Agent 提供一个拥有**独立 Linux 内核与完整 `root` 权限**的极速隔离沙箱（MicroVM）。Agent 可以像登录普通服务器一样直接用 **`ssh overstand`** 在里面随意编译和加载内核态 eBPF 程序、调整系统权限与命名空间，而不会污染或破坏宿主机文件与内核。

## 核心特性

- **Agent 零学习成本（`SSH over vsock`）**：无需虚拟网卡、无需 DHCP 或端口映射。沙箱启动后自动写入 `~/.ssh/config`，Agent（甚至你的 VS Code Remote-SSH）直接 `ssh overstand` 即可进入 `/workspace` 工作。
- **单向物理“防手滑”隔离**：宿主机目录通过 `virtiofsd --readonly` 只读暴露，沙箱内由 `standd` 自动叠加 Linux `OverlayFS` 挂载到 `/workspace`。沙箱内可自由读写编译，即使执行 `rm -rf /workspace` 或把内核搞 Panic，宿主机源码也纹丝不动。
- **无常驻后台守护进程（Daemon-optional）**：宿主机侧只有干净的 CLI 与按实例运行的 `cloud-hypervisor` + `virtiofsd` 进程，配合 `cp --reflink=auto` 秒级克隆可写系统盘，用完 `overstand down` 即焚。
- **开箱即用的 eBPF / 系统开发底座**：支持 Direct Kernel Boot，沙箱启动自动挂载 `bpffs`、`debugfs` 与 `tracefs`，纯 Go 零 CGO 静态编译（`overstand` + Guest 侧 `standd`）。

## 快速开始

### 1. 编译安装 `overstand` 与宿主机依赖

环境要求：Linux 宿主机（支持 `/dev/kvm`），已安装 Go 1.22+ 与 OpenSSH 客户端。

```bash
git clone https://github.com/bettermultiply/overstand.git
cd overstand

# 安装 cloud-hypervisor 与 virtiofsd（若尚未安装）
make deps

# 编译宿主机 CLI (bin/overstand) 与沙箱守护进程 (bin/standd)
make build
sudo make install
```

### 2. 构建内置 eBPF 工具链的 Guest 镜像（首次执行一次）

该脚本会在 `~/.local/share/overstand/images/` 下生成带 `clang`、`llvm`、`libbpf-dev`、`bpftool`、`bpftrace`、`openssh-server` 与 `standd.service` 的 `vmlinux` 和 `rootfs.raw`：

```bash
make rootfs
```

### 3. 启动沙箱并使用

```bash
# 1. 对着任意项目目录启动沙箱（宿主机目录只读 + 沙箱内 /workspace 可读写）
overstand up ./my-ebpf-project

# 2. 直接通过标准 SSH 进入沙箱测试内核或 eBPF
ssh overstand "cd /workspace && uname -a && bpftool version"

# 3. 查看运行中的沙箱或内核串口日志
overstand list
overstand logs

# 4. 实验完毕，一键销毁沙箱并清理临时磁盘与 SSH 配置
overstand down
```

## 让 AI Agent 自动使用沙箱

将仓库中的 [`skills/overstand/SKILL.md`](skills/overstand/SKILL.md) 放入你的 Agent 技能目录（如 Claude Code / Codex / Gemini / 自定义 Agent 的 Skills 目录）。

Agent 只需要掌握 3 条生命周期命令（`overstand up <dir>`、`overstand list`、`overstand down`），其余所有代码编译、内核调试与命令执行均直接使用它最熟悉的 `ssh overstand` 完成。

## 目录结构

```text
overstand/
├── cmd/
│   ├── overstand/          # 宿主机 CLI (up / list / down / logs / dial)
│   └── standd/             # 沙箱内静态守护进程 (OverlayFS 挂载 + AF_VSOCK -> sshd 桥接)
├── internal/
│   ├── chclient/           # Cloud Hypervisor Unix Socket REST API 客户端
│   ├── guest/              # Guest 内核参数解析、eBPF 文件系统与 OverlayFS 初始化
│   ├── sandbox/            # 实例状态管理、Reflink 克隆、进程编排与就绪探测
│   ├── sshconfig/          # ~/.ssh/config 幂等配置块管理与 Ed25519 免密密钥生成
│   └── vsock/              # Cloud Hypervisor vsock 多路复用握手与原生 Linux AF_VSOCK 监听
├── scripts/
│   ├── install-deps.sh     # 安装 cloud-hypervisor 与 virtiofsd
│   └── build-guest-image.sh# 构建 eBPF 开发专用 Guest 内核与 Rootfs 镜像
├── skills/
│   └── overstand/SKILL.md  # 面向 AI Agent 的极简使用技能定义
├── DESIGN.md               # 架构设计与演进路线
└── Makefile
```

## 致谢与借鉴 (Acknowledgements)

`overstand` 在设计与实现中直接站在一系列优秀开源项目的肩膀上：

- **[Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor)**：现代、极速、基于 Rust 的 VMM 引擎，提供了极其干净的 Unix Socket REST API 与 `virtio-vsock` 多路复用机制。
- **[cocoonstack/cocoon](https://github.com/cocoonstack/cocoon)**：借鉴了其克制的无常驻守护进程（Daemon-optional）管理模型、基于 CoW Reflink 的秒级磁盘克隆思路以及轻量级 Guest Vsock Agent 模式。
- **[virtiofsd](https://gitlab.com/virtio-fs/virtiofsd)**：高性能 `--readonly` 宿主机目录共享实现，构成了单向安全挂载的物理基石。
- **[E2B](https://github.com/e2b-dev/E2B) & [virtme-ng](https://github.com/arighi/virtme-ng)**：分别启发了面向 AI Agent 的沙箱生命周期抽象，以及面向 Linux 内核/eBPF 开发的极速临时实验环境工作流。

## License

[MIT](LICENSE)
