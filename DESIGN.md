# Overstand 架构设计说明 (DESIGN.md)

`overstand` 是一个面向 AI Agent 的轻量级 Linux 系统级与 eBPF 开发沙箱管理器，基于 **Go + Cloud Hypervisor + virtiofsd + virtio-vsock** 构建。

名字取自“替身（Stand）”与统筹全局之意：主 Agent 在宿主机（或个人电脑）安全区坐镇，高危的内核态、系统权限、实验环境与并行子 Agent 全部交由沙箱内的“替身”环境承担。

## 一、核心设计原则

1. **对 Agent 零认知负担（Skill + 标准 SSH + 按需 `tmpfs` 注入）**
   - 大模型在预训练阶段已熟练掌握 `ssh`、`scp`、`rsync` 与标准 Shell；常规沙箱命令直接走 `ssh overstand`，仅在需要零落盘 `tmpfs` 临时凭据注入（或受控命令执行）时提供精简的 `overstand exec --auth <profile>[:<ENV_VAR>] -- <command...>`。
   - `overstand` 通过一份极简的 `skills/overstand/SKILL.md` 暴露生命周期命令（`overstand up`、`overstand list`、`overstand stop`、`overstand archive`、`overstand down`）、通用 `tmpfs` 凭据注入执行（`overstand exec`）与并发子 Agent 委派命令（`overstand agent run`）。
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
   - **正交的多只读数据目录挂载（`--mount`）与双重白名单硬边界**：
     - 与 `--work-dir`（可写 OverlayFS `/workspace` 或 `--work-dir none`）完全正交，`overstand up` 与 `overstand agent run` 支持 `--mount`（可重复传参、逗号分隔，省略目标时默认挂到 `/data/<name>`）挂载多个宿主机只读数据目录。
     - 每个 `--mount` 由宿主机启动独立的 `virtiofsd`（支持时强制 `--readonly`，独立 socket `virtiofs-m<n>.sock` 与日志 `virtiofs-m<n>.log`，写入 `VmConfig.Fs` Tag `rodata<n>`；存在任意 `--mount` 时即使 `--work-dir none` 也启用 `Memory.Shared = true`），通过内核命令行 `overstand.ro_mounts=<base64-json>` 传给 `standd`，由 `standd` 直接 `mount -t virtiofs -o ro` 挂载（**不套 OverlayFS**，零拷贝秒挂，Guest 完全不可写）。
     - **Guest 目标路径白名单（Fail-Closed）**：宿主机与 Guest `standd` 双端强制校验目标仅允许位于 `/data/` 下的非空子路径；拒绝 `/data` 根目录、`/data/` 之外路径、`..`/`.` 穿越、非绝对路径、重复目标以及父子嵌套目标。
     - **远端宿主机白名单（`$OVERSTAND_HOME/mounts.json`）**：宿主机管理员通过本机命令 `overstand mount allow <alias> <host-dir>` / `list` / `rm` 维护允许只读暴露的宿主机目录。远端客户端仅开放只读查询 `overstand remote mount list [-H <alias>] [--json]`，**刻意不提供**远程 `allow`/`rm`（服务端同时拒绝携带 `OVERSTAND_CLIENT_ID` 的写操作）。远端受控模式下（存在 `OVERSTAND_CLIENT_ID` 或 `--workspace-slot`），所有 `--mount` 源路径须为已登记的 `<alias>`、`<alias>/<subpath>` 或落入白名单真实目录树内的绝对路径，并经 `filepath.EvalSymlinks` + `filepath.Rel` 严格校验封死 `..` 与符号链接逃逸；未配置白名单或唤醒时白名单已被撤销均 Fail-Closed 拒绝。
     - **生命周期一致性**：`InstanceState` 持久化 `read_only_mounts`（含各 `virtiofsd` PID/Socket/Log），`stop` / `archive` / `down` / 唤醒完整启停与清理；若对已存在沙箱传入与现有挂载不一致的 `--mount`，Fail-Closed 报错并提示 `--recreate`。

3. **绝不开可写挂载，与受限单向 Pull 导出（Restricted Host Export）**
   - `overstand` 严禁向 Guest 暴露可写 `virtio-fs rw` 挂载，也不提供自动 `overstand diff` 双向源码写回；沙箱运行期间完全看不到宿主机导出目录，Guest 无法主动向宿主机写入任何字节。
   - 如需将沙箱内构建产物/评估结果安全落盘到宿主机（或远端 KVM 宿主机本地磁盘），仅支持外部显式单向 Pull 命令：`overstand export [--name <inst>] <guest-path> <alias>[/<subpath>] [--json]` 与 `overstand remote export [-H <alias>] [--name <inst>] <guest-path> <export-alias>[/<subpath>] [--json]`。
   - **零本机中转带宽（本地 `AF_VSOCK` Port `2227`）**：`standd` 监听只读导出端口 `AF_VSOCK` `2227`（内核参数 `overstand.export_port=`）；远端模式下客户端通过 SSH 仅下发指令并接收简洁摘要/JSON，实际数据流在 **远端宿主机 ↔ Guest（本地 `vsock`）** 之间直连完成，绝不经本机中转。若遇未升级 `standd` 的旧镜像，返回明确提示 `guest standd may be outdated; update /usr/local/bin/standd in the guest image`。
   - **独立导出白名单与只增不改（`$OVERSTAND_HOME/exports.json`）**：与只读挂载白名单 `mounts.json` 彻底隔离，由宿主机管理员通过严格锁死本机的 `overstand export allow <alias> <host-dir> [--max-size 2GiB] [--max-files 50000] [--max-total-size 20GiB]` / `list` / `rm` 管理（拒绝 `--remote`/`-R`/`-H` 及 `OVERSTAND_CLIENT_ID` 写操作，不被 `--default` 转发；远端客户端仅开放只读 `overstand remote export list`）。省略 `<subpath>` 时自动生成 `<instance>-<timestamp>-<rand>` 唯一子目录；指定 `<subpath>` 时严格校验无 `..`/前导 `/` / 控制字符并经 `filepath.EvalSymlinks` 校验父目录落于白名单真实目录树内，**目标已存在时立即 Fail-Closed 绝不覆盖**。写入过程在白名单目录级文件锁保护下先流式解包到同父目录隐藏临时目录 `.overstand-export-<rand>.tmp`，校验通过后再原子提交（目录 `rename`，单文件优先内核级 `link`+`unlink` 防覆盖），任何失败/超限由 `defer` 彻底清理不留脏数据。
   - **双重内容净化与三层配额（Fail-Closed）**：拒绝 `/` 与 `/proc`、`/sys`、`/dev` 等 Guest 伪文件系统；Guest 侧打包与宿主机侧解包双重校验，仅允许普通文件（`TypeReg`）与目录（`TypeDir`），严格拒绝符号链接（`TypeSymlink`）、硬链接（`TypeLink` / `nlink > 1`）、设备节点、FIFO、socket 与路径穿越，并强制剥离 `setuid`/`setgid`/`sticky` 特殊权限位（掩码至 `0o644`/`0o755`）。流式解包实时校验单次字节上限（`--max-size`）、单次条目上限（`--max-files`）以及导出根目录累计总字节上限（`currentTotal + exportedBytes <= --max-total-size`）。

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
│      ├── mount -t virtiofs -o ro rodata<n> /data/<...> (可选纯只读数据)   │
│      ├── 从 /proc/cmdline 读取多把公钥写入 /root/.ssh/authorized_keys     │
│      ├── 监听 AF_VSOCK Port 2226 ───► 免重启热更新 /workspace (upperdir) │
│      ├── 监听 AF_VSOCK Port 2227 ───► 只读净化 Pull 导出流 (无 rw 挂载)  │
│      └── 监听 AF_VSOCK Port 2222 ───► 转发至 127.0.0.1:22 [sshd]         │
└─────────────────────────────────────────────────────────────────────────┘
```

## 三、远端执行与并行 `pi` 子 Agent 架构（四层解耦）

面向“主 `pi` Agent 运行在个人电脑（macOS / 无 KVM Linux），实验环境与多个并行 `pi` 子 Agent 运行在远端 Linux KVM 服务器”的场景，`overstand` 通过四层边界解耦实现零常驻守护进程与最小暴露面：

1. **本地/远端严格分层、多主机管理与会话级路由（`internal/remote`）**
   - **默认本地、显式 `--default` 全链路无感**：未设 `--default` 时，顶层管理命令（`overstand template`、`overstand workspace`、`overstand mount`、`overstand export allow|list|rm`、`overstand list`、`overstand doctor`、`overstand uninstall`）严格操作本机；在无 KVM 客户端显式设置 `--default`（或 `OVERSTAND_HOST`）后，`overstand up`、`list`、`doctor`、`template` 自动默认路由至该远端（传 `--local` 强制操作本机，`uninstall`、`workspace`、`mount` 与 `export allow|list|rm` 始终锁死本机）。外层客户端到远端服务器的 SSH 通道默认启用短路径 `ControlMaster=auto`（`OVERSTAND_SSH_MUX=0` 可关闭）、`ConnectTimeout=8`（可用 `OVERSTAND_SSH_CONNECT_TIMEOUT` 覆盖正整数秒数）及 `ServerAliveInterval=15` / `ServerAliveCountMax=3` / `TCPKeepAlive=yes` 保活；内层 `Host overstand *.overstand` 保持 `ControlMaster no` 防串会话，并显式设置 `ServerAliveInterval 0`，将网络段保活与断连探测交由外层 SSH 与可续连 `dial` 中继承担，避免 VPN 闪断超过 45 秒时内层 SSH 提前终止正在重连的会话。常规远端命令与 `dial` 在外层 SSH 发生 exit 255 或连接/认证失败时，通过有界 `stderr` tee 调用 `DiagnoseRemoteDoctorError` 向 `stderr` 附加 `[overstand] hint:` 诊断（不污染 `stdout`，内部捕获探测不重复追加）。
   - **透明可续连远端 `dial` 字节流中继（`internal/dialrelay`，抗 VPN 断连）**：远端模式下，外层链路（`local -> remote`）易因 VPN 断开中断，而远端宿主机本机到沙箱的链路（`remote -> ch.vsock -> Guest sshd`）天然不受网络抖动影响。`overstand dial` 默认启用轻量级 `OSR1` 序号帧中继（可通过 `OVERSTAND_DIAL_RELAY=0` 关闭，宽限时长默认 `OVERSTAND_RELAY_TTL=10m`）：首次连接时在远端按需拉起脱离 `sshd` 会话组（`Setsid`）的按连接自退出子进程 `overstand dial-relay`，真正持有 `ch.vsock` 与 `flock` 会话租约，通过继承的 `socketpair` 完成零竞态、零磁盘/参数落盘的首次握手（128-bit 随机 token 仅随加密外层流在首帧 `Hello` 钉住）并监听 `0600` 短路径 Unix Socket。双端各自维护 8 MiB 有界重放缓冲与背压（缓冲满时暂停读上游，绝不丢弃任何内层加密字节）；外层 VPN 断开时远端保持 `ch.vsock` 存活，本地 `overstand dial` 自动清理僵死的外层 `ControlMaster` socket 并以 `ControlMaster=no` 退避重连 `overstand dial --relay <id> --attach`，接管任何半开旧连接并按字节偏移量重放缺失字节，对 `ssh overstand`、`scp`、`overstand exec` 与 `overstand agent run` 全链路无感恢复（无需修改 Guest 镜像或依赖 `tmux`）。正常退出或本地收到 `SIGINT`/`SIGTERM`/未忽略的 `SIGHUP`（如关闭终端窗口）时发送 `TypeClose` 立即释放 `vsock` 与租约，超期未重连则由 `DisconnectTTL` 自动退出并清理 socket 与租约；若远端为旧版二进制不识别 `--relay`，首轮自动静默回退至传统 `DialBridge`。
   - **严格目录优先、Fail-Closed 会话级本地/远端并发路由**：通过 `overstand up --remote [<alias>]`（或在无本地 KVM 的机器上显式设置 `--default` / `OVERSTAND_HOST`）启动远端沙箱时，本机在 `$OVERSTAND_HOME/remote-routes/routes.json` 记录当前会话（`SessionKey` + 进程祖先链 + 本地目录）到目标远端实例的路由绑定。后续该会话执行 `ssh overstand`（`overstand dial`）、`overstand stop`、`overstand archive`、`overstand logs`、`overstand down`（及未传 `-H` 的单实例 `overstand remote stop/archive/logs/down`）严格遵循“**可以失败，绝不串台**”的三级 Fail-Closed 路由优先级：
     1. 显式实例名（`<name>.overstand`、`--name`、`OVERSTAND_INSTANCE`）：精确匹配，找不到直接报错不回退；
     2. 当前目录（`cwd`）最长前缀匹配（仅匹配磁盘上真实存在的绑定目录）：命中 1 个直接路由；同目录命中多个时再在这批同目录沙箱内用会话环境变量（`OVERSTAND_SESSION`、`T3CODE_THREAD_ID`、`ANTIGRAVITY_CONVERSATION_ID`、`PI_SESSION_ID`、`CODEX_THREAD_ID` 等）或 Linux 进程祖先链消歧，仍不唯一则 Fail-Closed 报错列出候选；
     3. 当 `cwd` 未命中任何绑定目录时，**仅允许精确匹配当前会话拥有的 `--work-dir none`（无目录绑定）沙箱**；彻底不做“单实例跨仓库兜底”，也禁止会话反查跨目录串回到其他仓库的绑定沙箱，报错中明确列出当前目录、建议运行 `overstand up` 及已知沙箱的 `HOST/INSTANCE/WORK DIR` 与显式访问方式。
   - **陈旧路由隔离与三层自愈**：若远端路由记录的 `LocalWorkDir` 已从本机磁盘删除（`os.IsNotExist`），该路由被判定为陈旧（`stale: missing workdir`），严禁参与隐式 `cwd` 匹配或回退，并在 `overstand remote show`（含 `--json`）中明确标注；显式实例名（如 `ssh <name>.overstand`、`overstand down --name <name>`）仍可定位对应远端主机。配合远端 `$OVERSTAND_HOME/events.jsonl` 审计日志、`remote list` 借道校准、`not found` 即时摘除、`PruneStaleLocalRoutes` 与冲突时按需远端探测剪枝，仅在确认远端实例已销毁后安全摘除过期 `routes.json` 条目。
   - **结构化控制面协议（`UpResult` JSON 优先渲染）**：`overstand up` 本地与远端统一构建 `UpResult` JSON 结构，并由客户端独立的 `renderUpHuman` 从 `UpResult` 渲染人类可读文本，彻底摒弃从人类文本正则提取字段的脆弱契约。`overstand up` 支持互斥的 `--json` 与 `-q`/`--quiet`（同时传入时 Fail-Closed 报错）：
     - 远端 `runRemoteUp` 调用远端 `overstand up` 时始终自动附加 `--json`（绝不向远端传递 `-q`/`--quiet`），实时透传远端 `stderr` 至本地 `stderr`，反序列化 `UpResult` 后直接将精确的 `res.Name` 写入 `routes.json` 并补全 `host`/`host_alias` 元数据（仅当远端为未升级旧版二进制返回纯文本或拒识 `--json` 时，才安全回退兼容并通过 `ParseUpSandboxName` 提取实例名）；
     - 最终终端输出由本机标志统一决定：`--json` 输出规范 JSON 到 `stdout`；`-q`/`--quiet` 保持 `stdout` 静默，但若发生 `restarted_from` 唤醒重置则在 `stderr` 输出 `[overstand] notice:` 提醒（错误、冲突清单与大文件提醒均继续走 `stderr`）；默认调用 `renderUpHuman(os.Stdout, res)` 渲染一致的人类可读摘要。
   - **端到端加密内层 SSH 与按 `client_id` 清理边界**：启动时通过 `--authorized-key` 将本机 Ed25519 公钥直接注入 Guest `/root/.ssh/authorized_keys`，内层 SSH 在“本机 ↔ Guest `sshd`”之间端到端加密。所有由客户端创建的远端沙箱与快照槽位均标记 `OVERSTAND_CLIENT_ID`，客户端侧 `remote stop --all`、`remote archive --all`、`remote down --all`、`remote workspace rm`、`remote purge` 及隐式实例解析严格限制在本客户端资源范围内，绝不跨界操作远端服务端二进制、基础镜像、模板或其他客户端/宿主机本地沙箱。

2. **受管远端工作区：唯一基线目录（`mirror`）+ 独立 Reflink 克隆 + 运行期 `vsock` 免重启热更新（`internal/sandbox/workspace_slot.go`、`internal/remote/sync.go`、`internal/syncproto`）**
   - 远端 `virtiofsd` 严禁挂载服务器任意主机路径，只允许挂载受管目录 `$OVERSTAND_HOME/workspaces/<slot>/sandboxes/<name>`（服务端严格校验 slot 与沙箱标识符及 `filepath.Rel` 逃逸防护），或以 `--work-dir none` 启动纯独立磁盘沙箱。
   - **唯一基线目录（`mirror/`）与无变动跳过传输**：每个工作区槽位在远端仅维护一份 `$OVERSTAND_HOME/workspaces/<slot>/mirror/` 基线目录。本机同步前先计算受 `.gitignore`（完整支持 `!pattern` 反选规则与嵌套忽略文件）、`.overstandignore` 与 `-x`/`--exclude` 约束的本地工作区指纹并与远端已提交指纹比对：一致时直接跳过网络 `rsync`；有改动时将忽略规则转译为有序 `rsync` `merge` 过滤规则（CLI `-x` 优先级最高，搭配 `--delete-excluded`），仅跨网执行单向增量 `rsync -az --delete --delete-excluded` 原地更新 `mirror/`（`-x`/`--exclude` 在 `--sync-all` 下仍生效；同步前通过纯 Go 有界扫描提醒大文件/大目录；人类交互式 TTY 下将 `rsync` 实时进度（`--info=progress2` 或回退 `--progress`）输出至 `stderr`，而在非 TTY 或 `TERM=dumb`、`CI`（非空且非 `0`/`false`）、`OVERSTAND_NO_PROGRESS=1`/`true` 环境下自动关闭实时进度输出、仅输出简洁耗时）。
   - **新建沙箱：独立 Reflink 副本 + 只读 `virtio-fs`（`--cache always`）+ `OverlayFS`**：新建沙箱时，远端宿主机在 `mirror.lock` 保护下通过 `cp -a --reflink=auto` 从 `mirror/` 克隆出该沙箱专属的只读工作区 `$OVERSTAND_HOME/workspaces/<slot>/sandboxes/<name>/`（独立 inode，后续原地更新 `mirror/` 绝不影响运行中沙箱），并以 `virtiofsd --readonly --cache always` 挂为 Guest 的 `lowerdir`，上面叠加与本地模式对称的 `OverlayFS`（`upperdir` 在 Guest 本地 ext4 `rootfs.raw` 上，确保 `target/`、`node_modules/` 等构建产物保持原生盘性能与容量隔离）。
   - **运行期免重启热更新（经本地 `AF_VSOCK` 端口 `2226` 写 `upperdir`）与 Fail-Closed 冲突硬边界**：再次对运行中沙箱执行 `overstand up` 时，不再重启 VM 或换绑 `lowerdir`；先确保远端 `mirror/` 与本机对齐，再由远端宿主机经本地 `vsock`（端口 `2226`）向 Guest `standd` 发送目标清单并仅增量流式写入变化文件至 `/workspace`（OverlayFS `upperdir`），不重启 VM、不中断后台进程、不清空被忽略的构建产物。Guest 在 `/var/lib/overstand/sync-manifest.json` 维护已同步源码清单（首次热更新时自动由不可变 `/mnt/host-ro` 初始化），热更新前先比对当前 `/workspace` 与上次清单：若发现沙箱内有源码文件被修改、删除或存在新增路径冲突，立即 **Fail-Closed 中止同步并列出具体冲突路径**（零部分写入）；仅当显式传入 `--force` 时才用本机版本覆盖冲突文件（仍完整保留未跟踪构建产物）。传入 `--no-sync` 跳过 `rsync` 与 `vsock` 热更新直接复用现有沙箱；传入 `--recreate` 销毁并以全新 reflink 副本重建沙箱。
   - **完整资源清理**：仅支持“本机 → 远端基线 → Guest”单向流向；`overstand down` / `overstand remote down` 同步删除该沙箱专属的 `sandboxes/<name>/` reflink 目录；`overstand gc` 与 `overstand [remote] workspace prune` 自动回收孤立的 `sandboxes/` 残留目录、废弃临时目录、旧版未引用快照以及已无任何沙箱引用的闲置基线槽位；`overstand remote workspace rm` 与 `overstand remote purge` 完整清理对应槽位与沙箱，不留磁盘泄漏。

3. **并发子会话路由（`internal/agentauth`、`cmd/overstand/agent.go`）**
   - 单个主 `pi` 会话可通过 `overstand agent run --task <name> "<prompt>"` 并行派发 N 个隔离沙箱子 Agent。
   - 每个任务派生确定性子会话键 `OVERSTAND_SESSION=<parent-session>:task:<task-id>`，映射到独立 MicroVM 沙箱互不串扰；`pi` 会话历史持久化在 Guest 磁盘 `/var/lib/overstand/pi-sessions`，支持随时通过 `--task <name> --continue` 自动唤醒 `stopped`/`archived` 沙箱并续跑上下文。

4. **多 Profile 受管凭证隔离与通用 `tmpfs` 临时注入（`cmd/overstand/auth.go`、`cmd/overstand/exec.go`、`internal/agentauth`）**
   - 沙箱模板（如 `templates/pi.Overstandfile`）保持完全干净、零凭证打包。
   - 本地受管凭证按 Profile 存放在本机 `~/.config/overstand/credentials/<profile>`（`0700`/`0600`，严格校验 profile 名 `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$` 防路径穿越）；默认 profile 为 `pi`（兼容 `OVERSTAND_AGENT_AUTH_DIR`，与用户主 Agent 的 `~/.pi/agent` 物理隔离），由 `overstand auth set|put|login|status|clear [--profile <name>]` 管理。`pi` profile 仅打包 `auth.json`、`models.json`、`settings.json`，自定义 profile 安全打包目录内普通文件与受控子目录（拒绝符号链接与路径逃逸，强制保持 `0600`/`0700` 权限）。
   - `overstand exec [--name <inst>] [-R|--remote [<alias>]] [-H <alias>] [--local] [--auth <profile>[:<ENV_VAR>]] [--work-dir <guest-dir>] -- <command...>` 与 `overstand agent run` 复用同一套 `BuildGuestExecScript` 底层注入实现：仅从本机受管 profile 目录在内存中打包为 `tar` 字节流（零本机临时文件、零远端宿主机落盘），经端到端加密内层 SSH `stdin` 直传 Guest；Guest 脚本通过 `stat -f -c %T /run` 校验 `/run` 必须为 `tmpfs`/`ramfs`（不做 `swapon` 拦截，非内存盘时 Fail-Closed 退出 `78`），以 `umask 077` 创建 `0700` 目录 `/run/overstand/auth-<profile>-$$` 并注册 `trap 'rm -rf "$AUTH_DIR"' EXIT INT TERM HUP`，导出环境变量（`pi` 默认导出 `PI_CODING_AGENT_DIR` 与 `OVERSTAND_AUTH_DIR`，其他 profile 默认导出 `OVERSTAND_AUTH_DIR`，指定 `<profile>:<ENV_VAR>` 时校验合法环境变量名并导出指定变量），注入时将命令 `stdin` 重定向为 `</dev/null` 并透传 `stdout`/`stderr` 与退出码；进程退出即清零，停机或归档时绝不随磁盘持久化。

## 四、版本演进路线

- **v0.1**：最小可用闭环（CoW 克隆、`virtiofsd --readonly` + `OverlayFS`、免密 `ssh overstand`、`standd` `AF_VSOCK` 转发）。
- **v0.2 – v0.3**：免 root gVisor 用户态网络栈、零记名会话反查路由、`Overstandfile` 分层模板、`running -> stopped -> archived` 空闲分级回收与双端保稀疏 `zstd` 归档、`overstand doctor` 与内嵌 `SKILL.md`。
- **v0.4（当前主干）**：`--work-dir none` 无挂载模式与多公钥注入、无守护进程 OpenSSH 远端 KVM 宿主机路由、受管单向 `mirror` + Reflink 克隆 + `vsock` 热更新、多只读 `--mount` (`/data/...`)、严格目录优先 Fail-Closed 路由、多 Profile `overstand auth` 与通用 `overstand exec --auth` / `overstand agent run` `tmpfs` 临时注入。
- **后续规划**：Cloud Hypervisor Snapshot/Restore 亚秒级状态重置、VFIO/GPU 直通可选参数。
