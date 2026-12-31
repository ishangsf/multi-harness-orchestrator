---
name: multi-harness-orchestrator
description: 接入、配置与控制本地 Multi-Harness Orchestrator（五岗位灵活异构互审与备用接管 + 多 Worktree 并发沙箱与 patch-id 智能变基 + 连续2次失败自动双引擎并行赛马 + 0-Token 符号微地图与硬门禁 + 实跑对抗挑刺 + 三档推理预算 + 班次晨检交接报告）。当用户要配置项目目录、配置前后端/备用接管与异构裁判绑定、打开粒子拓扑编排台、管理并发子批队列、触发赛马或挑刺、切换推理预算或生成交接报告时使用。
---

# Multi-Harness Orchestrator 编排技能（v1.11.0 · Project Brain · Playwright 真机验证 · 先审后合 & 自动拆批 DAG · Bombadil UI Fuzzing）

本插件内置自包含编排内核（默认工作区存储在 `~/.multi-harness-orchestrator/workspace/`），支持用户通过控制台 UI 或 `mho_configure` 手动指定任意外部编排器目录与本地端口（默认 `http://127.0.0.1:8787`），无任何硬编码本机路径。

## 核心编排特性（v1.11.0）

1. **四大高杠杆智能工程能力（Project Brain + Playwright 真机门禁 + 先审后合 & 自动拆批 DAG + Bombadil Fuzzing）**：
   - **Project Brain 持久记忆与架构摸底**：在 `state/<project>/brain/` 维护 Obsidian 兼容的 `gotchas.md` / `invariants.md` / `architecture.md`；回滚、审批退回或 Fuzzing 违例自动去重沉淀（上限防膨胀），每轮 0-Token 按路径与关键词精准召回 Top-5（≤1500 字符）注入 Worker Prompt；支持 `brain-survey` 一键 0-Token 摸底。
   - **前端/全栈 Playwright 无头真机 UI 门禁**：可选 `verify_profile` 仅对前端/全栈/`visual-parity` 切片触发轻量无头浏览器冒烟（零 `console.error` / `pageerror` / HTTP 5xx / 非白屏 / 刷新往返），通过不存图、失败留证截图，未装 Playwright 优雅跳过；支持 `verify-ui` 按需手动复验。
   - **`supervised` 先审后合入与一句话自动拆批 DAG**：支持项目级与子批级 `merge_mode: auto | supervised`；门禁与裁判全绿后保留分支进入 `🟠 需你介入 (Needs you)` 供一键 `approve-merge` 或 `reject-merge`（退回意见自动写入 Brain）；一句话建厂蓝图（`/api/factory/blueprint`）内置 0-Token Work-Conserving 初始子批 DAG 自动拆解。
   - **Interrogate Bombadil 自主 UI 属性 Fuzzing**：支持 `bombadil-fuzz` 模式动态探测本机 `bombadil` CLI，对运行中 Web 应用执行 15–180 秒自主探索并解析 Trace Shrinking 最小复现步骤沉淀到 Brain。
2. **三大实战稳健护栏（零测试拦截 + P0/P1/P2 收敛与 R2 异构仲裁 + 补丁自动续修）**：
   - **零测试空跑阻断**：自动解析 Maven Surefire / Node (Vitest/Jest/Mocha/`node --test`) / `unittest` / `pytest` / `go test` / `cargo test` 真实非跳过通过数，严防 `exit_code == 0` 空跑假绿。
   - **复核防发散与僵局仲裁**：裁判 `findings` 强制 P0/P1/P2 分级，仅含 P2 建议且硬门禁全绿时自动收敛放行并收入 `parked_followups`；检出移动球门震荡或连续绿门禁驳回时自动拉起第三异构模型担任 R2 独立仲裁官一锤定音。
   - **阻塞补丁脱敏落盘与自动 `git apply --index` 续修**：回滚/阻塞补丁过滤敏感与缓存路径并脱敏凭据落盘，下轮新建 Worktree 后自动 `git apply --index` 恢复暂存进入定点修复（支持纠偏口令“从零重写/忽略旧补丁”跳过）。
2. **软件工厂总览 + 5 列子批看板 + 并发微视窗 + 一句话建厂向导**：
   - 控制台支持 `🏭 总览 Factory Map ↔ 🎛 驾驶舱 Cockpit` 两级导航与全厂结果 KPI 栏（合入数/一次合入率/回滚率/活跃并发/需你介入）；子批队列支持 `📋 列表 ↔ 🗂 看板`（`Pending → Building → Proving → Needs you → Merged`），并发泳道提供微终端实时尾行流与一键放大日志；内置 0-Token 一句话建厂向导（`/api/factory/blueprint`）生成 4 格工厂蓝图后一键启动。
   - 全局「需你介入 (Needs you)」收件箱与 `orchestrator_action`（`retry-blocked` / `arena-blocked` / `retry-all-blocked`）支持一键对熔断子批触发双引擎赛马、解锁重试或人工放行。
2. **内置精选 `pstack` 执行剧本内核（零顶层 Skill 冲突）与本机协同**：
   - 每个子批支持指定场景剧本 `playbook`（`auto` / `feature` / `bug-fix` / `refactoring` / `perf-issue` / `visual-parity` / `tdd`），项目支持开关 `pstack_discipline`（默认开启，自动向 Worker 注入精简 `worker.md` 铁律与场景规则，向异构裁判注入 `Laziness Protocol` / `No-Slop` / `No-Comments` 审查视角）。
   - 若本机同时安装了独立版 `pstack` 插件，主控会话启动时（`mho_launch_supervisor(use_pstack=True)`）会自动检测并指引在架构拆解、影响面分析与错误规则沉淀时联动 `architect` / `blast-radius` / `correct`；未安装时使用内置精简内核无缝工作。
2. **开机前 5 秒自检 (`Preflight`) + 主控 Agent 专属跟踪会话与原生事件流**：
   - 每次新启任务前可运行 `preflight` 检查 Git 洁净度、磁盘余量、引擎安装与冷却、子批 DAG 屏障及夹具路径；支持通过 `mho_launch_supervisor` 选定主控 Agent（默认 `antigravity` 自动拉起全新独立会话）持续调用 `mho_watch_events` 接收原生轮次合入、回滚、赛马与阻断通知。
   - **明确护栏策略**：不设 Token/费用硬上限（仅做账本统计），不引入第三方 Webhook 通知，全部进度与异常均通过主 Agent 专属会话原生跟进；已完成历史项目保持只读归档。
2. **五岗位灵活异构模式（`role_heterogeneous`，默认） & Worktree 共享夹具联接**：
   - 抽象 5 个逻辑岗位：**后端 Agent (`backend_worker`)**、**前端 Agent (`frontend_worker`)**、**备用接管 Agent (`fallback_worker`)**、**异构审后端 (`backend_auditor`)**、**异构审前端 (`frontend_auditor`)**。
   - 支持 `worktree_link_paths` 将未跟踪的参考数据/测试夹具通过目录联接/符号链接零拷贝挂载进每个独立 Worktree，并在自动提交时精准排除，杜绝“主仓绿、沙箱红”。
3. **多 Worktree 无锁并发、一键拆 DAG 屏障与连续 2 次失败自动 `Arena` 赛马**：
   - `max_parallel_batches`（1~6 路）并行调度无路径冲突子批；检测到零冲突依赖屏障时支持 `optimize-dag` 一键拆除释放并发。
   - 连续 2 次失败自动升级 `Arena` 双引擎并行赛马 + `Attack-the-Premise` 协议；支持 `interrogate` 实跑证明挑刺、三档推理预算与晨检交接账本。

## 子批 DAG 最小真实依赖准则（避免伪串行卡并发）

编排 `mho_batches` 子批队列时，务必遵循 **Work-Conserving（不空转满并发）** 原则：
1. **用 `priority` 表达波次优先级，严禁用 `depends_on` 人为制造整波串行屏障**：
   - 将 P0 / P1 / P2 分别标为 `priority: "high" / "normal" / "low"`；并行调度器会自动优先领取高优先级子批，同时把剩余空闲并发槽位填给零冲突的下一优先级子批，避免整波干等单个慢子批。
2. **`depends_on` 仅声明硬接口 / 数据 / 类型依赖**：
   - 只在子批 B 真正调用子批 A 新增的 API/类型（例如前端 UI 依赖对应后端内核，或总回归门禁依赖全部前置子批）时写入 `depends_on`。
   - 若两个子批仅是共享同一份源码文件（如 `src/App.tsx`）而无调用先后要求，无需加硬依赖——调度器的 `batches_conflict()` 路径锁会自动错峰串行保护；共享进度文档（`PROGRESS.md` / `*_PROGRESS.md`）支持并发自动合并，不构成串行依赖。
3. **建队列后核对 `dag_diagnostics`**：
   - 关注 `max_theoretical_parallelism`、`hotspot_paths` 与 `disjoint_dep_warnings`；若提示存在零冲突依赖边阻塞并发，优先拆掉非必需波次屏障再启动自动轮转。

## MCP 工具清单（`multi-harness-orchestrator_mho`）

- `mho_launch_supervisor`：每次启动新任务时选定主控跟踪 Agent（`antigravity` / `agy` / `codex` / `dsh` / `none`），在环境支持时自动拉起全新 Antigravity 跟踪会话并执行 Preflight + 启动编排循环。
- `mho_watch_events`：供主控跟踪会话长轮询项目原生事件流（`task_started` / `round_merged` / `round_reverted` / `human_blocked` / `paused` / `done`）。
- `open_dashboard`：打开嵌入式控制台（支持多项目全局切换、粒子拓扑与卡片视图、可视化门禁试跑、可视化子批 DAG 表单、原生事件流与实时步数）。
- `mho_set_roles`：灵活配置五岗位引擎/模型覆盖、`max_parallel_batches`（1~6 路并发）、`strict_heterogeneous`、`guard_ports` 端口守护及 `cutoff_time` 定时优雅收口。
- `mho_batches`：查询、保存或更新项目的有序子批队列（支持 `role`、`depends_on`、`priority`、`allowed_paths` 路径白名单防越区与 `resume_batch_id` 断点续跑）。
- `mho_handoff`：一键生成含 **晨检重点关注（Attention）** 与 `decisions.tsv` 账本的 Markdown 班次交接报告。
- `mho_configure`：查看或修改用户级目录配置（`~/.multi-harness-orchestrator/settings.json`）。
- `mho_manage_project`：列出、添加、编辑或移除目标 Git 项目仓库目录（支持 `worktree_link_paths`、`gate_commands_json`、`merge_mode`、`brain_enabled` 无损更新）。
- `mho_overview`：查询全部 Harness、实时 Token/缓存命中率、ZCode Key 池、并发沙箱、Project Brain 摘要、待批准合入与子批队列进度。
- `orchestrator_action`：执行 `preflight` / `optimize-dag` / `brain-survey` / `verify-ui` / `bombadil-fuzz` / `approve-merge` / `reject-merge` / `retry-blocked` / `arena-blocked` / `retry-all-blocked` / `gate` / `dry-run` / `run-once` / `start` / `pause` / `stop` / `burst` / `steering` / `reset-cooldown` / `codex-iq` / `interrogate` / `cleanup-worktrees` / `arena-race` / `arena-best-of` / `budget`。
- `mho_switch_primary`：经典模式下切换主力执行层（`dsh` ↔ `zcode`）。
- `mho_update_model`：更新并持久化 `dsh` / `codex` / `agy` 的全局模型、通道或推理强度。
- `orchestrator_logs`：读取最新 Worker/裁判日志或项目 `PROGRESS.md`。
- `orchestrator_doctor`：运行环境检查及隔离临时目录 `PONG` 探活。
