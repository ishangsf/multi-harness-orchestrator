# Multi-Harness Orchestrator Plugin (v1.9.0)

零硬编码、开箱即用的多 Harness 异构并发与软件工厂自动化编排插件（支持 DeepSeek `dsh` / ZCode 多 Key 池 / Codex CLI / Antigravity `agy` 任意组合为前后端执行层、备用接管或异构只读裁判），提供 **两级软件工厂总览 + 5 列子批流水线看板 + 全局「需你介入」一键裁定 + 并发沙箱微视窗 + 一句话 4 格工厂蓝图向导**，内置精选 **`pstack` 6 大场景剧本与 `worker.md` 纪律内核（MIT 授权，零顶层 Skill 冲突）**、多 `git worktree` 并发沙箱、`patch-id` 智能等价变基、连续 2 次失败自动升级 `Arena` 双引擎并行赛马、开机前 Preflight 自检与主控 Agent 专属跟踪会话。

## v1.9.0 核心升级

- **#1 子批 5 列流水线看板 & 全局「需你介入 (Needs you)」收件箱**：子批队列新增 `📋 列表 ↔ 🗂 看板` 视图（`Pending` → `Building` → `Proving` → **`🟠 Needs you`** → `✓ Merged`），顶栏聚合展示全局阻塞项并支持一键 `🏟 赛马` / `↻ 重试` / `✓ 放行` / `全部重试`（MCP 同步支持 `retry-blocked` / `arena-blocked` / `retry-all-blocked`）。
- **#2 并发沙箱微视窗（Mini Computers Strip）**：每个活跃 Worktree 并发泳道渲染为独立暗色微终端卡片，实时显示最后 6 行工具/Shell 动作流、改动文件数、当前步数与实时计时器，点击 `放大日志 ↗` 一键切至该泳道全量结构化日志。
- **#3 结果 KPI 顶栏 & 两级导航（Factory Map ↔ Cockpit）**：顶部常驻结果导向 KPI 栏（`累计合入 + 一次合入率` / `沙箱回滚率` / `活跃并发` / `需你介入`）与 `🏭 总览 ↔ 🎛 驾驶舱` 切换（带面包屑导航、虚线 `+ 新建工厂` 卡片与只读历史归档区）。
- **#4 一句话新建软件工厂向导**：通过 `POST /api/factory/blueprint` 0-Token 即时将自然语言需求解析为 4 格可视化蓝图（`目标与 pstack 剧本` / `五岗位异构团队` / `5 阶段流水线与主控跟踪` / `自动探测的 0-Token 硬门禁`），确认后一键建厂并启动。
- **继承 v1.8.0 / v1.7.0 完整内核**：内置精选 `pstack` 6 大剧本与 `worker.md` 铁律、主控会话 `pstack` 协同、开机前 5 秒 `Preflight`、原生事件流（零费用硬上限、零第三方通知）、`worktree_link_paths` 共享夹具联接与历史项目只读归档。

## 安装步骤

### 方式 1：通过 Antigravity CLI 一键安装（推荐）

```bash
agy plugin install https://github.com/ishangsf/multi-harness-orchestrator
pip install -r ~/.gemini/config/plugins/multi-harness-orchestrator/runtime/requirements.txt mcp
```

### 方式 2：从 GitHub Releases 下载离线压缩包

1. 从 [Releases](https://github.com/ishangsf/multi-harness-orchestrator/releases) 下载最新 `multi-harness-orchestrator-v1.9.0-plugin.zip`，将压缩包内的 `multi-harness-orchestrator` 目录解压到 Antigravity 全局插件目录：
   - Windows: `%USERPROFILE%\.gemini\config\plugins\multi-harness-orchestrator`
   - macOS / Linux: `~/.gemini/config/plugins/multi-harness-orchestrator`
2. 安装 Python 依赖（仅需一次）：
   ```bash
   pip install -r runtime/requirements.txt mcp
   ```
3. 在 Antigravity 中重启或刷新插件，输入：
   > 打开 Multi-Harness 编排台

### 运行单元测试

```bash
cd runtime && python -m unittest discover -s tests -v
```

## 安全与许可说明

- 切勿在 `config.yaml` 中写入明文 API Key，请通过系统环境变量（如 `DEEPSEEK_API_KEY`）、`~/.dsh/.credentials.yaml` 或 ZCode 本地忽略池配置。
- 内置精选执行剧本与纪律规则改编自 `cursor/plugins/pstack`（MIT License），详见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。
