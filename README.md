# overstand

> A lightweight, full-featured Cloud Hypervisor microVM sandbox manager for AI agents and developers.

`overstand` 为 AI Agent 与开发者提供拥有**独立 Linux 内核、完整 `root` 权限、开箱即用联网能力与单向防误删隔离**的极速沙箱（MicroVM）。你可以把它当作一台随时可起、用完即焚的全功能隔离 Linux 机器：支持单项目多沙箱并行（同时解决多个 Issue / 提多个 PR）、支持类似 Dockerfile 的 `Overstandfile` 声明式模板（默认极简通用底座，按需叠加 Go / Python / Node / eBPF 等工具链）。

## 核心特性

- **通用极简底座 + `Overstandfile` 声明式模板**：基础镜像只包含最小 Linux、`openssh-server` 和 `standd`，不绑架任何特定领域。通过 `overstand template build -f templates/ebpf.Overstandfile --as ebpf`（或 `go` / `python` / `node`）像 Dockerfile 一样按需分层构建只读模板，也支持交互式 `overstand template save` 快照，后续经 `cp --reflink=auto` 秒级克隆。
- **开箱即用的免 root 全功能网络**：内置纯 Go 用户态网络栈（基于 gVisor netstack，经 `virtio-vsock` + Guest `eth0` TUN 透传），无需宿主机 `sudo`、`TAP` 或 `iptables`，沙箱内直接 `apt`、`go get`、`npm`、`pip`、`git clone`、`curl`；支持 `-p 8080:80` 宿主机端口转发，也支持 `--net none` 一键物理断网。
- **同项目多沙箱并行 + 通配符 SSH 路由**：`~/.ssh/config` 仅维护唯一一条受管规则 `Host overstand *.overstand`（无需修改 OpenSSH 本体）。单沙箱时直接 `ssh overstand`；同一仓库并行跑多个 Issue/PR 时，用 `overstand up --name issue-101`（或 `--new`），即可通过 `ssh issue-101.overstand` 或 `export OVERSTAND_INSTANCE=issue-101` 精准路由、互不干扰。
- **单向物理“防手滑”隔离**：宿主机目录通过 `virtiofsd --readonly` 只读暴露，沙箱内由 `standd` 自动叠加 Linux `OverlayFS` 挂载到 `/workspace`。沙箱内即使执行 `rm -rf /workspace` 或触发内核 Panic，宿主机源码也绝不被修改。
- **UX 与 AX 友好的前置体检（`overstand doctor`）**：一次排查 `/dev/kvm`、VMM 二进制、SSH 路由与基础镜像状态并给出精确修复命令（支持 `--json` 供 Agent 单轮定位）。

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

### 2. 一键体检并准备极简基础镜像（首次执行一次）

```bash
overstand doctor
```

如果提示缺少基础 Guest 镜像，二选一即可：
- **方式 A（推荐）**：构建极简通用 Debian 基础镜像到 `~/.local/share/overstand/images/`：
  ```bash
  make rootfs
  ```
- **方式 B（自带镜像）**：将自备的 `vmlinux` 与原始 ext4 `rootfs.raw` 放到 `~/.local/share/overstand/images/`，或通过 `OVERSTAND_KERNEL` / `OVERSTAND_ROOTFS` 指定路径。

### 3. 启动沙箱、并行开发 & 构建模板

```bash
# 1. 在项目目录下启动全功能联网沙箱（支持端口转发与离线模式）
cd /path/to/your-project
overstand up -p 8080:8080

# 2. 直接通过标准 SSH 进入 /workspace 工作
ssh overstand "uname -a && curl -I https://example.com"

# 3. 同一个项目并行开多个沙箱处理不同 Issue / PR
overstand up --name issue-101
overstand up --name issue-102
ssh issue-101.overstand "git status"
ssh issue-102.overstand "git status"

# 或者将当前终端 / Agent 会话绑定到指定实例，之后继续无感使用 `ssh overstand`
eval "$(overstand env issue-101)"
ssh overstand "pwd"

# 4. 像 Dockerfile 一样按需构建工具链模板（如 eBPF / Go / Python / Node）
overstand template build -f templates/ebpf.Overstandfile --as ebpf
overstand up --template ebpf --name kernel-exp

# 5. 查看状态、日志或销毁沙箱
overstand list
overstand logs
overstand down --name issue-101
```

## `Overstandfile` 声明式模板语法

支持 `FROM`（`base` 或已有模板名，可多层继承）、`DESC`、`CPUS`、`MEMORY`、`ENV`、`COPY`、`RUN`（支持 `\` 多行续行）：

```dockerfile
FROM base
DESC "Linux kernel & eBPF toolchain"
CPUS 4
MEMORY 4096

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential clang llvm libelf-dev libbpf-dev bpftool bpftrace && \
    rm -rf /var/lib/apt/lists/*
```

仓库内置了开箱即用的示例模板：`templates/ebpf.Overstandfile`、`templates/go.Overstandfile`、`templates/python.Overstandfile`、`templates/node.Overstandfile`。

## 让 AI Agent 自动使用沙箱

将 [`skills/overstand/SKILL.md`](skills/overstand/SKILL.md) 放入你的 Agent 技能目录（如 Pi、Claude Code、Codex、Gemini 等）。

- 单任务闭环：`overstand up` → `ssh overstand "..."` → `overstand down`
- 多 Agent 并行解不同 Issue：为每个 Agent 分配 `--name <task>` 并设置 `OVERSTAND_INSTANCE=<task>`（或直连 `ssh <task>.overstand`）
- 环境异常：`overstand doctor --json` 一次性获取缺失项与修复命令并转告用户，不盲试、不降级回宿主机执行

## 目录结构

```text
overstand/
├── cmd/
│   ├── overstand/          # 宿主机 CLI (doctor / up / list / env / down / logs / template / dial / net-daemon)
│   └── standd/             # 沙箱内静态守护进程 (OverlayFS + TUN 用户态网络 + 端口转发 + AF_VSOCK SSH 桥接)
├── internal/
│   ├── chclient/           # Cloud Hypervisor Unix Socket REST API 客户端
│   ├── guest/              # Guest 内核参数解析、TUN 网卡配置、eBPF 文件系统与 OverlayFS 初始化
│   ├── netstack/           # 纯 Go 免 root 用户态 IPv4 网络栈 (gVisor netstack) 与宿主机端口转发
│   ├── sandbox/            # 实例管理、多实例路由 (routing.go)、模板与 Overstandfile 构建、体检 (doctor.go)
│   ├── sshconfig/          # ~/.ssh/config `Host overstand *.overstand` 幂等管理与 Ed25519 免密密钥
│   └── vsock/              # Cloud Hypervisor vsock 多路复用握手与原生 Linux AF_VSOCK 监听
├── templates/              # 可选 Overstandfile 模板配方 (ebpf / go / python / node)
├── scripts/
│   ├── install-deps.sh     # 安装 cloud-hypervisor 与 virtiofsd
│   └── build-guest-image.sh# 构建极简通用 Debian 基础镜像
├── skills/
│   └── overstand/SKILL.md  # 面向 AI Agent 的极简使用技能定义
└── Makefile
```

## License

MIT
