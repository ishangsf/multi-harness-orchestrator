# Multi-Harness Orchestrator Plugin (v1.8.0)

零硬编码、开箱即用的多 Harness 异构并发与双引擎赛马自动化编排插件（支持 DeepSeek `dsh` / ZCode 多 Key 池 / Codex CLI / Antigravity `agy` 任意组合为前后端执行层、备用接管或异构只读裁判），内置精选 **`pstack` 6 大场景剧本与 `worker.md` 纪律内核（MIT 授权，零顶层 Skill 冲突）**、多 `git worktree` 并发沙箱、`patch-id` 智能等价变基、连续 2 次失败自动升级 `Arena` 双引擎并行赛马、开机前 Preflight 自检、主控 Agent 专属跟踪会话与原生事件流及暗色毛玻璃粒子拓扑控制台。

## v1.8.0 核心升级

- **内置精选 `pstack` 执行剧本内核（方案 A · MIT 合规零冲突）**：新增 `runtime/orchestrator/playbooks.py`（附 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)），内置 `feature` / `bug-fix` / `refactoring` / `perf-issue` / `visual-parity` / `tdd` 6 大场景化剧本 + 精简 `worker.md` 铁律（最小改动、去废话注释、测试行为而非实现）+ 异构裁判 `Laziness / No-Slop` 审查视角；支持项目级 `pstack_discipline` 开关、`default_playbook` 默认剧本以及单子批指定 `playbook`（`auto` 自动识别）。
- **主控跟踪会话 `pstack` 深度协同**：自动探测本机是否已安装独立版 `pstack` 插件（无硬编码路径），在启动任务弹窗与 `mho_launch_supervisor(use_pstack=True)` 中无缝注入架构影响面分析（`architect` / `blast-radius`）、`Attack-the-Premise` 排障与规则沉淀协同指引；未安装本机 `pstack` 时自动回退内置精简内核。
- **暗色视觉精修 & 历史项目只读归档**：全站下拉框统一暗色 `color-scheme: dark` 与自绘毛玻璃项目选择器、主控 Agent 可视化卡片选择；已完成的历史项目收口为只读归档。
- **继承 v1.7.0 / v1.6.0 核心内核**：开机前 5 秒 `Preflight`、主控 Agent 专属跟踪会话与原生事件流（零费用硬上限、零第三方通知）、多项目全局切换器、可视化门禁试跑/静态规则/子批 DAG 表单编辑器与一键拆屏障、`worktree_link_paths` 共享夹具免拷贝联接、全引擎实时步数及增量自适应轮询 + 按需 Canvas 渲染。

## 安装步骤

### 方式 1：通过 Antigravity CLI 一键安装（推荐）

```bash
agy plugin install https://github.com/ishangsf/multi-harness-orchestrator
pip install -r ~/.gemini/config/plugins/multi-harness-orchestrator/runtime/requirements.txt mcp
```

### 方式 2：从 GitHub Releases 下载离线压缩包

1. 从 [Releases](https://github.com/ishangsf/multi-harness-orchestrator/releases) 下载最新 `multi-harness-orchestrator-v1.8.0-plugin.zip`，将压缩包内的 `multi-harness-orchestrator` 目录解压到 Antigravity 全局插件目录：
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
