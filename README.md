# overstand

> A lightweight, full-featured Cloud Hypervisor microVM sandbox manager for AI agents and developers.

`overstand` 为 AI Agent 与开发者提供拥有**独立 Linux 内核、完整 `root` 权限、开箱即用联网能力与单向防误删隔离**的极速沙箱（MicroVM）。你可以把它当作一台随时可起、可停机保盘、可稀疏压缩归档、也可随时销毁的全功能隔离 Linux 机器：支持单项目多沙箱并行、免记沙箱名的自动会话反查路由、统一的 `--image` 镜像参数，以及类似 Dockerfile 的 `Overstandfile` 声明式模板。

## 核心特性

- **通用极简底座 + `--image` 镜像参数 + `Overstandfile` 模板**：基础镜像只包含最小 Linux、`openssh-server` 和 `standd`。支持通过 `overstand up --image <模板名或本地 .raw 路径>`（或 `--template` / `--rootfs` / `--kernel` / `--initramfs`）按需指定镜像；也可通过 `overstand template build -f templates/ebpf.Overstandfile --as ebpf` 分层构建只读模板，后续经 `cp --reflink=auto` 秒级克隆。
- **零记名自动会话路由（Agent 无需记沙箱名）**：`~/.ssh/config` 仅维护唯一一条受管规则 `Host overstand *.overstand`（内置 `ControlMaster no` 防止连接复用串会话）。多个 Agent 在同一仓库并行时，全员只需用 `overstand up`、`ssh overstand "..."`、`overstand stop`、`overstand archive` 和 `overstand down`——`overstand` 会按以下顺序自动反查归属沙箱：
  1. **原生会话环境变量**：`OVERSTAND_SESSION`、`PI_SESSION_ID`（pi）、`CODEX_THREAD_ID` / `CODEX_SESSION_ID`（Codex）、`CLAUDE_CODE_SESSION_ID`（Claude Code）、`OPENCODE_SESSION_ID`、`GEMINI_SESSION_ID`、`TMUX_PANE` / `TERM_SESSION_ID` / `WT_SESSION`。
  2. **Linux 进程祖先链最近公共祖先（`(PID, starttime)`）**：无感覆盖 Gemini CLI、OpenCode 等未默认导出会话变量的 CLI Agent。
  3. **当前工作目录（`cwd`）最长前缀匹配**：存在无法区分的同构冲突时 Fail-Closed，绝不盲猜串环境。
- **优雅停机保盘、双端保稀疏 `zstd` 归档与无感自动唤醒（`overstand stop` / `overstand archive`）**：
  - `overstand stop` 优雅触发沙箱内 `fstrim`、`sync` 与正常关机，释放内存并完整保留沙箱磁盘及 `/workspace` OverlayFS 改动（状态 `stopped`）。
  - `overstand archive` 使用内置纯 Go `zstd` 对沙箱磁盘做双端保稀疏归档（压缩时经 `SEEK_DATA`/`SEEK_HOLE` + 4 KiB 零块扫描跳过所有空洞与零块，解压时按非零区间写回稀疏文件，状态 `archived`）。
  - 后续执行 `ssh overstand` 或 `overstand up` 时自动解压并唤醒原盘，同时向 Agent 明确提示沙箱已从 `stopped`/`archived` 重启、先前内存中的进程与 `/tmp` 状态已消失（`ssh` 下走 `stderr`，不污染 `stdout`）。
- **开箱即用的免 root 全功能网络**：内置纯 Go 用户态网络栈（基于 gVisor netstack，经 `virtio-vsock` + Guest `eth0` TUN 透传），无需宿主机 `sudo`、`TAP` 或 `iptables`，沙箱内直接 `apt`、`go get`、`npm`、`pip`、`git clone`、`curl`；支持 `-p 8080:80` 宿主机端口转发，也支持 `--net none` 一键物理断网。
- **单向物理“防手滑”隔离**：宿主机目录通过 `virtiofsd --readonly` 只读暴露，沙箱内由 `standd` 自动叠加 Linux `OverlayFS` 挂载到 `/workspace`。沙箱内即使执行 `rm -rf /workspace` 或触发内核 Panic，宿主机源码也绝不被修改。
- **UX 与 AX 友好的前置体检（`overstand doctor`）**：一次排查 `/dev/kvm`、VMM 二进制、SSH 路由与基础镜像状态并给出精确修复命令（支持 `--json` 供 Agent 单轮定位）。

## 快速开始（3 步上手）

### 1. 编译安装 `overstand` 并先跑体检

环境要求：Linux 宿主机（支持 `/dev/kvm`），已安装 Go 1.22+ 与 OpenSSH 客户端。

```bash
git clone https://github.com/bettermultiply/overstand.git
cd overstand

make build         # 编译 bin/overstand 与 bin/standd
sudo make install  # 安装 /usr/local/bin/overstand
overstand doctor   # 一次性列出本机缺失的依赖与修复命令
```

### 2. 按体检提示补齐宿主机依赖与基础镜像（首次执行一次）

如果 `overstand doctor` 提示缺少 `cloud-hypervisor` 或 `virtiofsd`：

```bash
make deps
```

如果提示缺少基础 Guest 镜像，二选一即可：
- **方式 A（推荐）**：构建极简通用 Debian 基础镜像到 `~/.local/share/overstand/images/`：
  ```bash
  make rootfs
  ```
- **方式 B（自带镜像）**：将自备的 `vmlinux` 与原始 ext4 `rootfs.raw` 放到 `~/.local/share/overstand/images/`，或在启动时用 `--image ./rootfs.raw --kernel ./vmlinux`（或环境变量 `OVERSTAND_IMAGE` / `OVERSTAND_KERNEL` / `OVERSTAND_ROOTFS`）指定路径。

### 3. 启动沙箱、指定镜像 & 构建模板

```bash
# 1. 在项目目录下启动全功能联网沙箱（自动绑定当前目录与会话）
cd /path/to/your-project
overstand up -p 8080:8080

# 2. 通过 --image 指定已保存模板或本地 .raw 镜像文件
overstand up --image go
overstand up --image ./custom-rootfs.raw --kernel ./vmlinux

# 3. 直接通过标准 SSH 进入 /workspace 工作（若沙箱已 stop / archive 会自动解压唤醒并提示进程重置）
ssh overstand "uname -a && curl -I https://example.com"

# 4. 像 Dockerfile 一样按需构建工具链模板（如 eBPF / Go / Python / Node）
overstand template build -f templates/ebpf.Overstandfile --as ebpf
overstand up --image ebpf

# 5. 查看状态、优雅停机、稀疏 zstd 压缩归档、查看日志或彻底销毁沙箱
overstand list
overstand stop
overstand archive
overstand logs
overstand down
```

查看完整参数与环境变量说明：
```bash
overstand --help
overstand up --help
overstand stop --help
overstand archive --help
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

## 让 AI Agent 自动使用沙箱（零记名）

用 `overstand skill install` 一键将内嵌的 [`SKILL.md`](skills/overstand/SKILL.md) 安装到你的 Agent 技能目录（无需留在源码目录或手动拷贝）：

```bash
overstand skill install pi        # 安装到 ~/.pi/agent/skills/overstand/SKILL.md
overstand skill install --all     # 自动探测本机已装的 Agent（pi/claude/codex/opencode/gemini）
overstand skill list              # 查看安装状态
```

安装后，Agent 全程只需要 `overstand up` → `ssh overstand "..."` → `overstand stop` / `overstand archive` / `overstand down`，无需发明或记忆任何沙箱名：

- **pi / Codex CLI / Claude Code**：零配置，自动读取原生 `PI_SESSION_ID` / `CODEX_THREAD_ID` / `CODEX_SESSION_ID` / `CLAUDE_CODE_SESSION_ID`。
- **OpenCode**：不同进程自动按 Linux 进程祖先链区分；若需支持单 server 进程多会话并发，安装仓库内置的 10 行插件即可自动注入 `OVERSTAND_SESSION`：
  ```bash
  mkdir -p ~/.config/opencode/plugins
  cp plugins/opencode/overstand-session.ts ~/.config/opencode/plugins/
  ```
- **Gemini CLI**：不同进程自动按 Linux 进程祖先链区分；也可在 `~/.bashrc` / `~/.zshrc` 中加一行 alias 显式注入会话 ID：
  ```bash
  alias gemini='OVERSTAND_SESSION="gemini-$(cat /proc/sys/kernel/random/uuid)" command gemini'
  ```
- **环境异常**：`overstand doctor --json` 一次性获取缺失项与修复命令并转告用户，不盲试、不降级回宿主机执行。

## 目录结构

```text
overstand/
├── cmd/
│   ├── overstand/          # 宿主机 CLI (doctor / up / stop / archive / list / env / down / logs / template / dial / net-daemon)
│   └── standd/             # 沙箱内静态守护进程 (OverlayFS + TUN 用户态网络 + 端口转发 + 生命周期控制 + AF_VSOCK SSH 桥接)
├── internal/
│   ├── chclient/           # Cloud Hypervisor Unix Socket REST API 客户端
│   ├── guest/              # Guest 内核参数解析、时钟同步、TUN 网卡配置、eBPF 文件系统与 OverlayFS 初始化
│   ├── netstack/           # 纯 Go 免 root 用户态 IPv4 网络栈 (gVisor netstack) 与宿主机端口转发
│   ├── sandbox/            # 实例管理、停机唤醒与双端稀疏 zstd 归档 (lifecycle.go / sparse_zstd.go)、会话路由、模板构建、体检
│   ├── sshconfig/          # ~/.ssh/config `Host overstand *.overstand` 幂等管理与 Ed25519 免密密钥
│   └── vsock/              # Cloud Hypervisor vsock 多路复用握手与原生 Linux AF_VSOCK 监听
├── plugins/
│   └── opencode/           # OpenCode `shell.env` 会话自动注入插件
├── templates/              # 可选 Overstandfile 模板配方 (ebpf / go / python / node)
├── scripts/
│   ├── install-deps.sh     # 安装 cloud-hypervisor 与 virtiofsd
│   ├── build-guest-image.sh# 构建极简通用 Debian 基础镜像
│   └── uninstall.sh        # 一键清理沙箱、二进制、SSH 配置与本地数据
├── skills/
│   └── overstand/SKILL.md  # 面向 AI Agent 的零记名极简技能定义
└── Makefile
```

## 卸载

任意目录下直接通过 `overstand uninstall` 停止所有运行中的沙箱并清理二进制、运行态 socket、SSH 配置块与本地数据：

```bash
# 仅预览将执行的操作，不做实际修改
overstand uninstall --dry-run

# 保留 ~/.local/share/overstand（镜像、模板、SSH 密钥）
overstand uninstall --keep-data

# 彻底卸载（含本地镜像与模板）
overstand uninstall

# 同时删除安装目录中的 cloud-hypervisor 二进制与 OpenCode 插件
overstand uninstall --purge-deps
```

也保留了仓库脚本入口：`make uninstall`（通过 `DRY_RUN=1` / `KEEP_DATA=1` / `PURGE_DEPS=1` 传参）或 `./scripts/uninstall.sh --dry-run --keep-data`。

> 注：通过系统包管理器安装的 `virtiofsd`、`debootstrap`、`e2fsprogs` 不会自动卸载，如不再需要请使用 `apt`/`dnf` 手动移除。

## License

MIT
