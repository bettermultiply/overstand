# overstand

> A lightweight, full-featured Cloud Hypervisor microVM sandbox manager for AI agents and developers.

`overstand` 为 AI Agent 与开发者提供拥有**独立 Linux 内核、完整 `root` 权限、开箱即用联网能力与单向防误删隔离**的极速沙箱（MicroVM）。你可以把它当作一台随时可起、闲置自动分级休眠/稀疏归档、也可随时销毁的全功能隔离 Linux 机器：支持本地 Linux KVM 与**无守护进程远端 Linux KVM 宿主机（支持 macOS / 无 KVM 本机直连）**、单项目多沙箱并行、并行沙箱内 `pi` 子 Agent 委派、免记沙箱名的自动会话反查路由、统一的 `--image` 镜像参数，以及类似 Dockerfile 的 `Overstandfile` 声明式模板。

## 核心特性

- **通用极简底座 + `--image` 镜像参数 + `Overstandfile` 模板**：基础镜像只包含最小 Linux、`openssh-server` 和 `standd`。支持通过 `overstand up --image <模板名或本地 .raw 路径>`（或 `--template` / `--rootfs` / `--kernel` / `--initramfs`）按需指定镜像；也可通过 `overstand template build -f templates/ebpf.Overstandfile --as ebpf` 分层构建只读模板，后续经 `cp --reflink=auto` 秒级克隆。
- **本地与远端清晰分层、多主机支持与无感默认远端（`overstand remote`）**：未配置 `--default` 时，顶层命令（`overstand template`、`overstand list`、`overstand doctor`、`overstand uninstall`）严格只管理本机，绝不隐式劫持本地操作；远端管理统一归入 `overstand remote <subcommand>`。在无 KVM 笔记本上显式设置 `--default` 后，`overstand up`、`list`、`doctor`、`template` 自动默认路由至该远端（传 `--local` 仍可查本机，`overstand uninstall` 始终只卸载本机）。外层客户端到远端服务器默认启用隔离短路径 OpenSSH `ControlMaster` 复用（可通过 `OVERSTAND_SSH_MUX=0` 关闭）、短连接超时（`ConnectTimeout=8`，可通过 `OVERSTAND_SSH_CONNECT_TIMEOUT` 覆盖正整数秒数）及连接保活（外层启用 `ServerAliveInterval=15`、`ServerAliveCountMax=3`、`TCPKeepAlive=yes`；内层 `Host overstand *.overstand` 设为 `ServerAliveInterval 0`），并默认在 `local dial ↔ remote dial` 之间启用**透明可续连字节流中继**（`OVERSTAND_DIAL_RELAY=1`，断连宽限窗口默认 `OVERSTAND_RELAY_TTL=10m`，可设为 `0` 关闭）：VPN 闪断时远端脱离进程 `dial-relay` 保持 `remote → ch.vsock` 与 `flock` 租约不断，本地自动清理僵死复用 socket 并在 VPN 恢复后重放断线期间未确认字节，令运行中的 `ssh overstand`、`overstand exec`、`overstand agent run` 无感续连（旧版远端自动无感回退直连）；常规远端命令与 `dial` 遇到 SSH 传输/认证失败时会在 `stderr` 附加 `[overstand] hint:` 诊断提示（不污染 `stdout`）。远端工作区为每个槽位维护唯一基线目录（`$OVERSTAND_HOME/workspaces/<slot>/mirror`），本机未改动时直接跳过网络 `rsync`，有改动时单向增量更新 `mirror`；新建沙箱经 `cp -a --reflink=auto` 克隆独立只读工作区并以 `virtiofsd --readonly --cache always` + Guest `OverlayFS` 挂载。再次对运行中沙箱执行 `overstand up` 时，不再重启 VM，直接经远端本地 `vsock` 将变化文件热更新写入 Guest `/workspace`（`upperdir`），保留后台进程与被忽略的构建产物（`target/`、`node_modules/` 等）；若沙箱内有已跟踪源码被修改/删除或新增冲突，默认 **Fail-Closed 中止并列出冲突路径**，显式传入 `--force` 方可覆盖冲突文件（仍保留构建产物）。默认尊重 `.gitignore`（完整支持 `!pattern` 反选规则与嵌套忽略文件）与 `.overstandignore`，并支持 `--work-dir none`、`--no-sync`、`--force`、`--recreate`、`--sync-all` 与可重复的 `-x`/`--exclude <pattern>`（即便 `--sync-all` 也生效）；同步前自动进行纯 Go 大文件/大目录检测提醒，人类交互终端实时显示 `rsync` 进度（非 TTY，或 `TERM=dumb`、`CI` 非空且非 `0`/`false`、`OVERSTAND_NO_PROGRESS=1`/`true` 时仅输出简洁耗时）。
- **多 Profile 受管凭证、通用 `overstand exec` `tmpfs` 注入与并行 `pi` 子 Agent（`overstand auth` / `overstand exec` / `overstand agent`）**：本地受管凭证按 Profile 存放在本机 `~/.config/overstand/credentials/<profile>`（`0700`/`0600`，默认 `pi` 且兼容 `OVERSTAND_AGENT_AUTH_DIR`，与 `~/.pi/agent` 隔离），支持 `overstand auth set|put|login|status|clear [--profile <name>]` 管理任意凭据文件（`auth.json`、`token.json`、`.env` 等，打包自定义 profile 时拒绝符号链接与路径逃逸）。通过 `overstand exec [--name <inst>] [-R|--remote [<alias>]] [-H <alias>] [--local] [--auth <profile>[:<ENV_VAR>]] [--work-dir <guest-dir>] -- <command...>` 可将指定 profile 在本机内存中打包为 `tar`（零本机临时文件、零远端宿主机落盘），经端到端加密内层 SSH 直传 Guest `/run`（校验 `tmpfs`/`ramfs` 否则 Fail-Closed），导出环境变量（`pi` 默认导出 `PI_CODING_AGENT_DIR` 与 `OVERSTAND_AUTH_DIR`，其他 profile 默认导出 `OVERSTAND_AUTH_DIR`，支持 `<profile>:<ENV_VAR>` 自定义），退出即由 `trap` 立即清除且绝不落盘；不传 `--auth` 时可直接执行普通命令并透传 `stdin`。主 `pi` Agent 亦可通过 `overstand agent run --task <name> "<prompt>"`（底层复用同一套 `tmpfs` 注入脚本）并发拉起多个隔离沙箱子 Agent（按 `<parent>:task:<task-id>` 自动路由，支持 `--continue` 唤醒续跑），仅经 `stdout` 返回验证结论、不回写宿主机 diff。
- **零记名自动会话路由（严格目录优先、可以失败绝不串台）**：`~/.ssh/config` 仅维护唯一一条受管规则 `Host overstand *.overstand`（内置 `ControlMaster no` 防止连接复用串会话）。多个 Agent 在同一仓库或不同仓库并行时，全员只需用 `overstand up`、`ssh overstand "..."`、`overstand stop`、`overstand archive` 和 `overstand down`——`overstand` 严格按以下三级 Fail-Closed 优先级路由，彻底杜绝跨仓库串台：
  1. **显式实例名（`<name>.overstand`、`--name`、`OVERSTAND_INSTANCE`）**：精确匹配，找不到立即报错不回退。
  2. **当前工作目录（`cwd`）最长前缀匹配**（仅匹配磁盘上真实存在的绑定目录）：命中唯一沙箱直接路由；同目录并发多沙箱时，再在这批候选内按**原生会话环境变量**（`OVERSTAND_SESSION`、`T3CODE_THREAD_ID`、`ANTIGRAVITY_CONVERSATION_ID`、`PI_SESSION_ID`、`CODEX_THREAD_ID` / `CODEX_SESSION_ID`、`CLAUDE_CODE_SESSION_ID`、`OPENCODE_SESSION_ID`、`GEMINI_SESSION_ID`、`TMUX_PANE` / `TERM_SESSION_ID` / `WT_SESSION`）或 **Linux 进程祖先链**（`(PID, starttime)`）消歧；无法唯一确定时 Fail-Closed。
  3. **目录外严格隔离**：若当前目录没有关联沙箱，仅允许精确匹配当前会话拥有的 `--work-dir none`（无目录绑定）沙箱；绝不做“全机单实例跨目录兜底”，也不允许同一会话切到未启动沙箱的新仓库时静默串回旧仓库，而是明确报错提示先运行 `overstand up` 并列出已知沙箱与显式连接方式。本地目录已删除的陈旧远端路由不会参与隐式匹配，会在 `overstand remote show`（含 `--json`）中标注 `stale`，仍可通过显式名操作并在远端确认销毁后自动摘除。
- **空闲自动分级回收、双端保稀疏 `zstd` 归档与无感自动唤醒**：
  - **活跃会话内核锁保护**：`ssh overstand` 期间持有内核 `flock` 会话租约（即使进程被 `SIGKILL` 也不会残留假活跃计数），有活跃连接时绝不误停。
  - **两级自动回收（零配置自退出守护进程）**：沙箱空闲达到 `--idle-stop`（默认 `30m`，可通过 `OVERSTAND_IDLE_STOP` 或 `--idle-stop off` 配置）自动优雅关机释放内存（`running -> stopped`）；停机持续 `--idle-archive`（默认 `2h`，可通过 `OVERSTAND_IDLE_ARCHIVE` 配置）自动使用纯 Go `zstd` 做双端保稀疏压缩归档（`stopped -> archived`，压缩时经 `SEEK_DATA`/`SEEK_HOLE` + 4 KiB 零块扫描跳过空洞与零块，解压时按非零区间写回稀疏文件）。所有沙箱归档或销毁后后台回收进程自动退出，零常驻负担。
  - **状态可观测、结构化输出与透明唤醒**：`overstand up` 支持 `--json`（输出统一结构化 `UpResult`）与 `-q`/`--quiet`（两者互斥；`-q` 仅抑制终端 `stdout` 常规成功摘要，错误、冲突清单、大文件提醒及停机/归档唤醒后的进程与 `/tmp` 重置 Notice 仍输出至 `stderr`）；远端模式下客户端始终通过 `--json` 与远端控制面通信、精确写入 `routes.json` 并在客户端渲染最终输出。`overstand list`（及 `--json`）实时展示 `running` / `stopped` / `archived`、活跃连接数与空闲时长；再次执行 `ssh overstand` 或 `overstand up` 自动解压唤醒原盘，并向 Agent 明确提示沙箱已重启、先前内存中的进程与 `/tmp` 状态已消失（`ssh` 与 `up -q` 下走 `stderr`，不污染 `stdout`）。
- **开箱即用的免 root 全功能网络**：内置纯 Go 用户态网络栈（基于 gVisor netstack，经 `virtio-vsock` + Guest `eth0` TUN 透传），无需宿主机 `sudo`、`TAP` 或 `iptables`，沙箱内直接 `apt`、`go get`、`npm`、`pip`、`git clone`、`curl`；支持 `-p 8080:80` 宿主机端口转发，也支持 `--net none` 一键物理断网。
- **单向物理“防手滑”隔离、多只读数据目录挂载（`--mount`）与受限单向 Pull 导出（`overstand export`）**：代码工作区通过 `virtiofsd --readonly` 只读暴露并在沙箱内叠加 Linux `OverlayFS` 挂载到 `/workspace`（沙箱内 `rm -rf /workspace` 绝不伤宿主机源码）；额外只读数据集/语料/日志可通过 `--mount`（可重复或逗号分隔，省略目标默认挂到 `/data/<name>`）经独立 `virtiofsd --readonly` + Guest `mount -t virtiofs -o ro` 零拷贝直挂到 `/data/...`（不套 OverlayFS、Guest 完全不可写）。Guest 目标严格限定在 `/data/` 非空子路径且禁止重复或父子嵌套；远端 KVM 宿主机由管理员本机维护 `$OVERSTAND_HOME/mounts.json` 白名单（`overstand mount allow|list|rm`），客户端仅提供只读 `overstand remote mount list` 严防 Agent 越权读远端敏感目录或符号链接逃逸。沙箱运行期间绝不开可写 `virtio-fs rw`；如需将产物安全落盘到宿主机，通过外部显式单向 Pull 命令 `overstand export` / `overstand remote export` 经本地 `AF_VSOCK`（端口 `2227`，远端模式下零绕道本机带宽）流式拉取净化后的归档至独立白名单 `$OVERSTAND_HOME/exports.json`（管理员本机 `overstand export allow|list|rm` 管理，禁止远程修改，只增不改绝不覆盖，拒绝 symlink/hardlink/设备/FIFO/路径穿越，剥离 `setuid`/`setgid`/`sticky`，并严格执行单次大小 `--max-size 2GiB`、单次条目数 `--max-files 50000` 与目录累计上限 `--max-total-size 20GiB`）。
- **UX 与 AX 友好的前置体检（`overstand doctor`）**：一次排查 `/dev/kvm`、VMM 二进制、SSH 路由与基础镜像状态并给出精确修复命令（支持 `--json` 供 Agent 单轮定位，远端模式下合并本机与远端体检结果）。

## 快速开始（3 步上手）

### 1. 编译安装 `overstand` 并先跑体检

环境要求：Linux 宿主机（支持 `/dev/kvm`），已安装 Go 1.22+ 与 OpenSSH 客户端（本机仅作远端客户端时支持 macOS / 任意 Linux）。

```bash
git clone https://github.com/bettermultiply/overstand.git
cd overstand

make build         # 编译 bin/overstand 与 bin/standd
# 全局安装（/usr/local/bin）或免 sudo 安装到用户目录（~/.local/bin，推荐测试部署使用）
sudo make install
# make install INSTALL_DIR=~/.local/bin
overstand doctor   # 一次性列出本机缺失的依赖与修复命令
```

### 2. 按体检提示补齐宿主机依赖与基础镜像（首次执行一次）

如果 `overstand doctor` 提示缺少 `cloud-hypervisor` 或 `virtiofsd`：

```bash
make deps
# 免 sudo 将 cloud-hypervisor 装到 ~/.local/bin（仅缺失 virtiofsd 系统包时才需包管理器）
# make deps INSTALL_DIR=~/.local/bin
```

如果提示缺少基础 Guest 镜像，二选一即可：
- **方式 A（推荐）**：构建极简通用 Debian 基础镜像到 `~/.local/share/overstand/images/`：
  ```bash
  make rootfs
  ```
- **方式 B（自带镜像）**：将自备的 `vmlinux` 与原始 ext4 `rootfs.raw` 放到 `~/.local/share/overstand/images/`，或在启动时用 `--image ./rootfs.raw --kernel ./vmlinux`（或环境变量 `OVERSTAND_IMAGE` / `OVERSTAND_KERNEL` / `OVERSTAND_ROOTFS`）指定路径。

### 3. 启动沙箱、指定镜像 & 管理生命周期

```bash
# 1. 在项目目录下启动全功能联网沙箱（默认空闲 30m 自动停机，停机 2h 自动稀疏归档）
cd /path/to/your-project
overstand up -p 8080:8080

# 可选：结构化 JSON 输出或静默成功摘要（--json 与 -q/--quiet 互斥；错误、冲突清单、大文件提醒与重启进程重置 Notice 仍走 stderr）
overstand up --json
overstand up -q

# 可选：无挂载独立磁盘、额外只读数据目录挂载（/data/...）、自定义空闲阈值，或关闭自动停机
overstand up --work-dir none
overstand up --mount /path/to/corpus:/data/corpus,/path/to/logs:/data/logs
overstand up --mount /path/to/corpus --work-dir none   # 简写默认挂到 /data/corpus
overstand up --idle-stop 15m --idle-archive 1h
overstand up --idle-stop off

# 2. 通过 --image 指定已保存模板或本地 .raw 镜像文件
overstand up --image go
overstand up --image ./custom-rootfs.raw --kernel ./vmlinux

# 3. 直接通过标准 SSH 进入 /workspace 工作（若沙箱处于 stopped / archived 会自动解压唤醒并提示进程重置）
ssh overstand "uname -a && curl -I https://example.com"

# 4. 像 Dockerfile 一样按需构建工具链模板（如 eBPF / Go / Python / Node / Pi）
overstand template build -f templates/ebpf.Overstandfile --as ebpf
overstand up --image ebpf

# 5. 查看状态/空闲时长、手动停机/归档/触发空闲回收、查看日志或彻底销毁
overstand list
overstand stop
overstand archive
overstand gc --dry-run
overstand logs
overstand down
```

## 多端远端 KVM 宿主机 & 并行 `pi` 子 Agent

`overstand` 默认严格区分**本地**与**远端**：未设 `--default` 时，顶层 `overstand template`、`overstand list`、`overstand doctor`、`overstand uninstall` 仅操作本机；若在无 KVM 客户端显式标记了 `--default`，则 `up`、`list`、`doctor`、`template` 会无缝默认指向该远端（加 `--local` 操作本机，`uninstall` 始终锁死本机），本地沙箱与多台远端服务器沙箱亦可在不同会话中并行。

```bash
# 1. 登记一台或多台远端 Linux KVM 服务器并体检（自动探测远端 ~/.local/bin 与 /usr/local/bin）
overstand remote add lab dev@kvm-server
# 若个人私钥带密码且未开 ssh-agent，可在自己终端一次性传入 -i（及可选 -p 端口）完成专用免密公钥引导：
# （个人私钥路径与密码绝不写入 config.json，也不会暴露给 AI Agent）
# overstand remote add lab dev@kvm-server -i ~/.ssh/id_ed25519 -p 22
# 若本机是无 KVM 的 macOS，可加 --default 让无参 overstand up 默认落到该远端：
# overstand remote add lab dev@kvm-server --default
overstand remote show
overstand remote doctor -H lab
# 原子升级远端 overstand 二进制（规避后台 gc --watch 运行时 scp 报 ETXTBSY / Text file busy）：
# overstand remote upgrade -H lab

# 2. 管理远端模板（本地模板用 overstand template ...；远端模板用 overstand remote template ...）
overstand remote template build -H lab -f templates/pi.Overstandfile --as pi
overstand remote template list -H lab
# 单独删除远端某个模板：overstand remote template rm -H lab <name>

# 3. 按会话启动远端沙箱（仅当前会话的 ssh overstand / stop / down 自动连该远端，不影响其他本地终端）
overstand up --remote lab
# 若远端 KVM 宿主机管理员已本机登记只读数据目录白名单（在远端宿主机执行 `overstand mount allow corpus /mnt/datasets/corpus`）：
overstand remote mount list -H lab                     # 客户端仅支持只读查询允许挂载的别名（禁止远程 allow/rm）
overstand up --remote lab --mount corpus,logs          # 默认只读挂到 /data/corpus 与 /data/logs（纯 virtio-fs ro，无 OverlayFS）
ssh overstand "uname -a"

# 若远端 KVM 宿主机管理员已本机登记受限导出白名单（在远端宿主机执行 `overstand export allow results /mnt/xfs/exports/results --max-size 2GiB --max-total-size 20GiB`）：
overstand remote export list -H lab                    # 客户端仅支持只读查询允许导出的别名（禁止远程 allow/rm）
overstand remote export -H lab /workspace/out results/run-01 --json  # 远端宿主机直连本地 vsock 拉取落盘，零绕道本机带宽，只增不改

# 4. 在本机配置多 Profile 隔离凭证，通用 tmpfs 注入执行或并发派发沙箱内 pi 子 Agent
echo "$ANTHROPIC_API_KEY" | overstand auth set anthropic --key-stdin
overstand auth put --profile codex ./auth.json
overstand auth put --profile myapi ./secret.env --as .env
overstand exec --auth codex:CODEX_HOME -- codex exec "Run unit tests"
overstand exec -H lab --auth myapi --work-dir /workspace -- sh -c 'test -f "$OVERSTAND_AUTH_DIR/.env" && ./smoke.sh'

overstand agent run -R lab --task tests "Run go test -race ./... and summarize any failures." &
overstand agent run -R lab --task bench --work-dir none --mount corpus:/data/corpus "Analyze /data/corpus and summarize." &
wait

# 唤醒续跑同一子任务（已绑定远端路由，无需重复传 -R）
overstand agent run --task tests --continue "Re-run only the failing package with -v."

# 5. 查看与精细清理远端资源（严格按本机 client_id 隔离，绝不误删其他客户端或远端服务端安装）
overstand remote list -H lab                        # 查看本客户端在远端的沙箱（--all 查看全服）
overstand remote workspace list -H lab              # 查看远端工作区快照槽位、本地源目录、体积与挂载沙箱
overstand remote workspace rm -H lab <slot>         # 单独删除某个项目的远端工作区快照槽位
overstand remote workspace prune -H lab --dry-run   # 回收未引用的历史快照版本
overstand remote stop -H lab --all                  # 停止本客户端在该远端的所有运行中沙箱（archive --all 同理）
overstand remote down -H lab --all                  # 销毁本客户端在该远端的所有沙箱
overstand remote purge -H lab --dry-run             # 一键预览/清空本客户端在该远端的所有沙箱 + 快照
overstand remote rm lab --purge                     # 清空本客户端在该远端的数据并移除本地主机配置
```

查看完整参数与环境变量说明：
```bash
overstand --help
overstand remote --help
overstand auth --help
overstand exec --help
overstand agent --help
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

仓库内置了开箱即用的示例模板：`templates/ebpf.Overstandfile`、`templates/go.Overstandfile`、`templates/python.Overstandfile`、`templates/node.Overstandfile`、`templates/pi.Overstandfile`。

## 让 AI Agent 自动使用沙箱（零记名）

用 `overstand skill install` 一键将内嵌的 [`SKILL.md`](skills/overstand/SKILL.md) 安装到你的 Agent 技能目录（无需留在源码目录或手动拷贝）：

```bash
overstand skill install pi        # 安装到 ~/.pi/agent/skills/overstand/SKILL.md
overstand skill install --all     # 自动探测本机已装的 Agent（pi/claude/codex/opencode/gemini/antigravity）
overstand skill list              # 查看安装状态
```

安装后，Agent 全程只需要 `overstand up` → `ssh overstand "..."` / `overstand agent run --task ...` → `overstand stop` / `overstand archive` / `overstand down`，无需发明或记忆任何沙箱名：

- **T3 Code / Antigravity / pi / Codex CLI / Claude Code**：零配置，自动读取原生 `T3CODE_THREAD_ID` / `ANTIGRAVITY_CONVERSATION_ID` / `PI_SESSION_ID` / `CODEX_THREAD_ID` / `CODEX_SESSION_ID` / `CLAUDE_CODE_SESSION_ID`。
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
│   ├── overstand/          # CLI (doctor / remote / mount / export / auth / exec / agent / up / stop / archive / gc / list / env / down / logs / template / workspace / dial / net-daemon)
│   └── standd/             # 沙箱内静态守护进程 (OverlayFS/无挂载模式 + /data/... 纯只读数据挂载 + TUN 用户态网络 + 端口转发 + 生命周期控制 + 热更新 + 只读 Pull 导出 + AF_VSOCK SSH 桥接)
├── internal/
│   ├── agentauth/          # 多 Profile 受管凭证管理、安全内存 tar 打包、子任务会话键与通用 Guest tmpfs Fail-Closed 注入脚本
│   ├── chclient/           # Cloud Hypervisor Unix Socket REST API 客户端
│   ├── dialrelay/          # 远端 dial 透明可续连字节流中继（OSR1 序号帧、有界背压重放与断连恢复）
│   ├── exportproto/        # 主机 ↔ Guest vsock (2227) 只读 Pull 导出协议、双端内容净化与实时配额校验引擎
│   ├── guest/              # Guest 内核参数解析、多公钥注入、时钟同步、TUN 网卡配置、eBPF 文件系统与 OverlayFS 初始化
│   ├── netstack/           # 纯 Go 免 root 用户态 IPv4 网络栈 (gVisor netstack) 与宿主机端口转发
│   ├── remote/             # 无守护进程 OpenSSH 远端传输、跨机 dial 桥接与单基线 mirror 增量同步
│   ├── sandbox/            # 实例管理、受管工作区基线与 reflink 克隆、运行期热更新、优雅停机唤醒与稀疏归档、会话路由、模板构建、体检
│   ├── sshconfig/          # ~/.ssh/config `Host overstand *.overstand` 幂等管理与 Ed25519 免密密钥
│   ├── syncproto/          # 主机 ↔ Guest vsock 热更新协议、源码校验清单（manifest）与 Fail-Closed 冲突检测引擎
│   └── vsock/              # Cloud Hypervisor vsock 多路复用握手与原生 Linux AF_VSOCK 监听
├── plugins/
│   └── opencode/           # OpenCode `shell.env` 会话自动注入插件
├── templates/              # 可选 Overstandfile 模板配方 (ebpf / go / python / node / pi)
├── scripts/
│   ├── install-deps.sh     # 安装 cloud-hypervisor 与 virtiofsd
│   ├── build-guest-image.sh# 构建极简通用 Debian 基础镜像
│   └── uninstall.sh        # 一键清理沙箱、二进制、SSH 配置与本地数据
├── skills/
│   └── overstand/SKILL.md  # 面向 AI Agent 的零记名极简技能定义
└── Makefile
```

## 卸载

任意目录下直接通过 `overstand uninstall` 停止所有本地沙箱，并清理二进制、运行态 socket、下载缓存（`~/.cache/overstand`）、受管 SSH 配置块、本地数据（`~/.local/share/overstand`）与配置/凭证目录（`~/.config/overstand`）：

```bash
# 仅预览将执行的操作，不做实际修改
overstand uninstall --dry-run

# 若绑定了远端 KVM 服务器，本地只能清理“本客户端（client_id）”在远端创建的沙箱与工作区快照，绝不会越界卸载远端服务端本身
overstand remote purge --dry-run
overstand uninstall --clean-remote

# 保留 ~/.local/share/overstand 与 ~/.config/overstand（镜像、模板、SSH 密钥、远端配置与凭证）
overstand uninstall --keep-data

# 彻底卸载当前这台机器（含本地镜像、模板、配置与凭证；若要卸载远端服务器，请登录远端服务器执行 overstand uninstall）
overstand uninstall

# 同时删除安装目录中的 cloud-hypervisor 二进制与 OpenCode 插件
overstand uninstall --purge-deps
```

也保留了仓库脚本入口：`make uninstall`（支持 `INSTALL_DIR=~/.local/bin`、`DRY_RUN=1`、`KEEP_DATA=1`、`PURGE_DEPS=1`）或 `./scripts/uninstall.sh --dry-run --keep-data`。

> 注：已安装到各 AI Agent 目录的 Skill（如 `~/.pi/agent/skills/overstand`）**不会被卸载命令越界删除**，如需移除请单独执行 `overstand skill uninstall --all`。通过系统包管理器安装的 `virtiofsd`、`debootstrap`、`e2fsprogs` 亦不会自动卸载，如不再需要请使用 `apt`/`dnf` 手动移除。

## License

MIT
