# overstand

> A lightweight Cloud Hypervisor sandbox manager for AI agents, built for Linux system & eBPF development.

`overstand` 为 AI Agent 提供一个拥有**独立 Linux 内核与完整 `root` 权限**的极速隔离沙箱（MicroVM）。Agent 不需要知道沙箱名称、IP 或端口，只需在项目目录中执行 **`overstand up`** 与 **`ssh overstand`**，即可将所有构建、测试和内核态 eBPF 实验放进隔离环境，而宿主机文件与内核纹丝不动。

## 核心特性

- **Agent 彻底无感（透明 `ssh overstand` 路由）**：`~/.ssh/config` 始终只维护唯一一条 `Host overstand`（经 `virtio-vsock` 转发，无需网卡/IP）。多个项目目录同时启动沙箱时，`overstand` 自动按调用方工作目录（或 `OVERSTAND_INSTANCE`）完成路由，Agent 永远只需要敲 `ssh overstand`。
- **单向物理“防手滑”隔离**：宿主机目录通过 `virtiofsd --readonly` 只读暴露，沙箱内由 `standd` 自动叠加 Linux `OverlayFS` 挂载到 `/workspace`。沙箱内可自由读写编译，即使执行 `rm -rf /workspace` 或触发内核 Panic，宿主机源码也绝不被修改。
- **本地可复用模板（`overstand template`）**：不绑架基础镜像分发。用户可从基础镜像启动沙箱、按自己习惯装好工具链，再用一条 `overstand template save --as dev --stop` 固化为本地只读模板，后续通过 `cp --reflink=auto` 秒级克隆启动。
- **UX 与 AX 友好的前置体检（`overstand doctor`）**：一次排查 `/dev/kvm`、VMM 二进制与基础镜像状态并给出精确修复命令（支持 `--json` 供 Agent 单轮定位，避免反复盲试）。

## 快速开始（3 步上手）

### 1. 安装依赖并编译 `overstand`

环境要求：Linux 宿主机（支持 `/dev/kvm`），已安装 Go 1.22+ 与 OpenSSH 客户端。

```bash
git clone https://github.com/bettermultiply/overstand.git
cd overstand

make deps     # 安装 cloud-hypervisor 与 virtiofsd
make build    # 编译 bin/overstand 与 bin/standd
sudo make install
```

### 2. 一键体检并准备基础镜像（首次执行一次）

先跑体检，一次性看清还缺什么：

```bash
overstand doctor
```

如果提示缺少基础 Guest 镜像，二选一即可：
- **方式 A（推荐）**：运行内置构建脚本，一次性在 `~/.local/share/overstand/images/` 下生成带 `clang`、`llvm`、`libbpf-dev`、`bpftool`、`bpftrace`、`openssh-server` 与 `standd` 的基础镜像：
  ```bash
  make rootfs
  ```
- **方式 B（自带镜像）**：将你自己的 `vmlinux` 与原始 ext4 `rootfs.raw` 放到 `~/.local/share/overstand/images/`，或通过 `OVERSTAND_KERNEL` / `OVERSTAND_ROOTFS` 指定路径。

### 3. 启动沙箱 & 保存你的第一个 Template

```bash
# 在任意项目目录下启动沙箱
cd /path/to/your-project
overstand up

# 直接通过标准 SSH 进入沙箱工作（无需关心实例名或地址）
ssh overstand "cd /workspace && uname -a && bpftool version"

# （可选）在沙箱内按自己习惯装好工具链后，保存为本地只读模板
overstand template save --as dev --stop

# 设为默认模板后，以后无参 `overstand up` 都会直接从该模板秒起
export OVERSTAND_TEMPLATE=dev
overstand up

# 查看状态、日志或销毁当前目录对应的沙箱
overstand list
overstand logs
overstand down
```

## 让 AI Agent 自动使用沙箱

将 [`skills/overstand/SKILL.md`](skills/overstand/SKILL.md) 放入你的 Agent 技能目录（如 Pi 的 `~/.pi/agent/skills/overstand/`、Claude Code / Codex / Gemini 等）。

Agent 侧只需要掌握极简闭环：
- 正常执行：`overstand up` → `ssh overstand "..."` → `overstand down`
- 环境异常：`overstand doctor --json` 一次性获取缺失项与修复命令并转告用户，不盲试、不猜路径。

## 目录结构

```text
overstand/
├── cmd/
│   ├── overstand/          # 宿主机 CLI (doctor / up / list / down / logs / template / dial)
│   └── standd/             # 沙箱内静态守护进程 (OverlayFS 挂载 + AF_VSOCK -> sshd 桥接)
├── internal/
│   ├── chclient/           # Cloud Hypervisor Unix Socket REST API 客户端
│   ├── guest/              # Guest 内核参数解析、eBPF 文件系统与 OverlayFS 初始化
│   ├── sandbox/            # 实例管理、透明路由 (routing.go)、模板 (template.go)、体检 (doctor.go)
│   ├── sshconfig/          # ~/.ssh/config 幂等配置块管理与 Ed25519 免密密钥生成
│   └── vsock/              # Cloud Hypervisor vsock 多路复用握手与原生 Linux AF_VSOCK 监听
├── scripts/
│   ├── install-deps.sh     # 安装 cloud-hypervisor 与 virtiofsd
│   └── build-guest-image.sh# 构建 eBPF 开发专用 Guest 内核与 Rootfs 基础镜像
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
