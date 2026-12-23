# Overstand 协作与 GitHub 工作流规范

本规范吸收了 Apache OpenDAL 的高信噪比贡献标准与 AgentScout 的分支协作约定，用于保留关键设计决策、约束 PR/Issue 质量，并杜绝低信息量的“AI 味”文本。

## 核心原则

1. **人类注意力是最稀缺的资源**：无论是人还是 AI Agent 提交 Issue、PR 或 Review，都禁止堆砌空话、套话、重复复述 diff 或粘贴冗长无关日志。
2. **证据优先**：只陈述基于源码、真实运行结果或测试验证的事实。未实测的假设不得作为已确认 Bug 提交；只报告实际执行过的命令与测试结果。
3. **人类兜底与透明署名**：AI Agent 可以起草、自检、提交 PR 并响应 Review，但最终准确性、设计取舍与质量由人类提交者负责；凡 AI 实质参与的 PR 均需在 `AI Usage Statement` 中如实声明。

## 分支与合并规则

1. **禁止直接向 `main` push**：所有代码、脚本与文档改动必须在独立分支（或 worktree）中完成，通过 PR 合入 `main`。
2. **仅由项目负责人点击 Merge**：Agent 不得自行合并 PR。
3. **统一采用 Squash Merge**：`main` 分支的提交历史直接对应 PR 标题，因此 PR 标题必须严格遵循下文的命名规范。
4. **文档与契约同步**：凡触及架构边界、CLI 参数、隔离语义或 Agent 交互契约（AX）的改动，必须在同一 PR 中同步更新 `DESIGN.md`、`README.md` 或 `skills/overstand/SKILL.md`，不保留过时表述。

## PR 规范

### 标题（Conventional Commits）

格式：`<type>(<scope>): <简明祈使句，说明改了什么>`

- `type`：`feat` | `fix` | `refactor` | `perf` | `docs` | `test` | `ci` | `chore`
- `scope`（推荐，全局改动可省略）：`cli` | `sandbox` | `netstack` | `vsock` | `guest` | `sshconfig` | `template` | `skill` | `scripts` | `workflow`
- 良好示例：
  - `fix(sandbox): fail closed when two sessions share the same cwd`
  - `feat(cli): add --json output to overstand doctor`
  - `docs(skill): clarify offline --net none usage for agents`
- 禁止使用：`update code`、`fix bug`、`improve ux`、`some refactors` 等无信息量标题。

### 正文要求

按 `.github/pull_request_template.md` 填写，遵守以下约束：

- **写清 Rationale（为什么改）**：说明要解决的具体问题、关键取舍及拒绝的备选方案；若关联 Issue 已写清背景，直接引用，不要复制粘贴。
- **Changes 只列实质改动**：按模块概括核心变更，不要把每个文件的逐行 diff 翻译成自然语言。
- **明确 UX / AX 影响**：是否影响人类 CLI 体验、报错提示、`overstand doctor` 或 Agent 的 `SKILL.md`。
- **Verification 实话实说**：只列真正执行过的命令（如 `go test -race ./...`、宿主机实测步骤）及观察到的结果；禁止删弱断言来凑测试通过。
- **聚焦单一目标**：避免在同一 PR 中夹带无关格式化、顺手重构或未经共识的范围扩张。

## Issue 与决策留痕

1. **何时建 Issue**：
   - 未收敛的设计讨论、UX/AX 体验改进清单、或跨多 PR 的特性：建 Issue（跨多 PR 建 1 个 Tracking Issue，子 PR 用 `Part of #N`，收尾用 `Closes #N`，不拆碎片化子 Issue）。
   - 当场发现、单 PR 可直接闭环的小缺陷或文档修正：直接开分支提 PR，在 Rationale 中写清复现与原因，不必强行先建空壳 Issue。
2. **Issue 命名**：使用具体前缀与现象，如 `[Bug] netstack: ...`、`[UX/AX] doctor: ...`、`[Design] template: ...`，禁止模糊标题。
3. **Bug 报告门槛**：必须包含宿主机环境（内核版本、发行版、Go 版本）、最小复现步骤、实际结果与预期结果；仅凭阅读源码产生的怀疑请标明为待验证假设，而非已确认 Bug。
