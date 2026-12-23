# Overstand GitHub 协作规范

## 分支与合并

1. 禁止直接向 `main` push；所有代码、脚本与文档改动在独立分支（或 worktree）中完成，通过 PR 合入 `main`。
2. Merge 按钮仅由项目负责人点击；Agent 负责起草、自检、提交 PR 与响应 Review，不自行合并。
3. 统一采用 Squash Merge，`main` 的提交历史直接对应 PR 标题。
4. 触及架构边界、CLI 行为、隔离语义或 Agent 交互契约（AX）的改动，必须在同一 PR 中同步更新 `DESIGN.md`、`README.md` 或 `skills/overstand/SKILL.md`，不残留过时表述。

## 书写与验证约束

1. 禁止在 Issue、PR 或评论中写入空话、套话、逐行复述 diff 或粘贴冗长无关日志。
2. 只陈述基于源码、真实运行结果或测试验证的事实；未实测的假设不得作为已确认 Bug 提交。
3. 只报告实际执行过的命令与测试结果；禁止编造验证结论，禁止弱化或删除已有断言以凑通过。
4. 凡 AI 实质参与的 PR 必须在 `AI Usage Statement` 中如实声明；最终准确性与代码质量由人类提交者负责。

## PR 规范

### 标题

采用 Conventional Commits：`<type>(<scope>): <简明祈使句>`

- `type`：`feat` | `fix` | `refactor` | `perf` | `docs` | `test` | `ci` | `chore`
- `scope`（全局改动可省略）：`cli` | `sandbox` | `netstack` | `vsock` | `guest` | `sshconfig` | `template` | `skill` | `scripts` | `workflow`
- 正例：
  - `fix(sandbox): fail closed when two sessions share the same cwd`
  - `feat(cli): add --json output to overstand doctor`
  - `docs(skill): clarify --net none usage`
- 反例：`update code`、`fix bug`、`improve ux`、`some refactors`

### 正文

按 `.github/pull_request_template.md` 填写：

- **Rationale**：说明要解决的问题、取舍及拒绝的备选方案；关联 Issue 已说明的背景直接引用，不重复复制。
- **Changes**：按模块概括实质改动，不把 diff 翻译成自然语言。
- **User-Facing / AX Impact**：明确 CLI 参数、报错提示、`overstand doctor` 或 `skills/overstand/SKILL.md` 的变化；纯内部改动写 `None`。
- **Verification**：列出实际执行过的命令与结果。
- **单一目标**：不夹带无关格式化、顺手重构或未经共识的范围扩张。

## Issue 规范

1. **建 Issue 的场景**：未收敛的设计议题、UX/AX 体验改进、或跨多 PR 的特性（建 1 个 Tracking Issue，子 PR 用 `Part of #N`，收尾 PR 用 `Closes #N`，不拆碎片化子 Issue）。
2. **不建空壳 Issue**：当场发现、单 PR 可闭环的小修复或文档修正，直接开分支提 PR 并在 Rationale 写清背景与复现证据。
3. **标题格式**：`[Bug] <scope>: <具体现象>`、`[Design] <scope>: <具体议题>`、`[UX/AX] <scope>: <具体问题>`。
4. **Bug 证据门槛**：提供宿主机环境（内核、发行版、Go 版本）、最小复现步骤、实际结果与预期结果；仅凭源码推测的问题须明确标注为待验证假设。
