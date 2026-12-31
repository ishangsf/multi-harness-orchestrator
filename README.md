# Multi-Harness Orchestrator Plugin (v1.11.0)

零硬编码、开箱即用的多 Harness 异构并发与软件工厂自动化编排插件（支持 DeepSeek `dsh` / ZCode 多 Key 池 / Codex CLI / Antigravity `agy` 任意组合为前后端执行层、备用接管、异构只读裁判与 R2 独立僵局仲裁），内置 **Project Brain 持久记忆与架构摸底 + Playwright 无头真机 UI 门禁 + `supervised` 先审后合入与自动拆批 DAG + Interrogate Bombadil 自主 UI Fuzzing**，完整继承零测试拦截、P0/P1/P2 收敛与 R2 异构仲裁、阻塞补丁自动续修、两级总览与 5 列流水线看板。

## v1.11.0 核心升级

- **Project Brain 持久记忆 + 0-Token 代码库架构摸底**：在 `state/<project>/brain/` 维护 Obsidian 兼容的 Markdown 记忆库（`gotchas.md`、`invariants.md`、`architecture.md`）；轮次回滚/审退/Bombadil 违例自动去重沉淀（上限防膨胀），每轮 0-Token 按路径+关键词精准召回 Top-5（≤1500 字符）注入 Worker Prompt，并提供一键 0-Token 架构摸底与 Brain 管理弹窗。
- **前端/全栈 Playwright 无头真机 UI 验收门禁**：可选 `verify_profile` 仅对前端/全栈/`visual-parity` 切片按需触发轻量浏览器冒烟（零 `console.error` / `pageerror` / HTTP 5xx / 非白屏 / 刷新往返），通过不留图、失败自动截图留证，未安装 Playwright 时安全跳过。
- **`supervised` 先审后合入模式 + 一句话自动拆批 DAG**：项目级与子批级支持 `merge_mode: auto | supervised`；门禁与裁判全绿后保留独立分支并推送到 `🟠 需你介入` 看板与全局收件箱，由人工一键「批准合入主干」或「附意见退回」（意见自动写入 Brain）；一句话建厂向导自动生成 Work-Conserving 初始子批 DAG 预览与一键写入。
- **Interrogate Bombadil 自主 UI 属性 Fuzzing**：Interrogate 弹窗支持一键切换 `⚔ 代码对抗实跑挑刺` 与 `🎲 Bombadil UI Fuzzing`，动态探测本机 `bombadil` CLI，执行 15–180 秒自主探索并提取 Trace Shrinking 最小复现步骤沉淀到 Project Brain。
- **继承 v1.10.0 / v1.9.0 / v1.8.0 完整护栏**：零测试空跑拦截、P0/P1/P2 收敛与 R2 异构仲裁、阻塞补丁脱敏落盘与 `git apply --index` 自动续修、5 列看板、并发微视窗、`pstack` 6 大剧本与主控 Agent 专属跟踪会话（无费用硬上限、无第三方通知、历史项目只读归档）。

## 安装步骤

### 方式 1：通过 Antigravity CLI 一键安装（推荐）

```bash
agy plugin install https://github.com/ishangsf/multi-harness-orchestrator
pip install -r ~/.gemini/config/plugins/multi-harness-orchestrator/runtime/requirements.txt mcp
```

### 方式 2：从 GitHub Releases 下载离线压缩包

1. 从 [Releases](https://github.com/ishangsf/multi-harness-orchestrator/releases) 下载最新 `multi-harness-orchestrator-v1.11.0-plugin.zip`，将压缩包内的 `multi-harness-orchestrator` 目录解压到 Antigravity 全局插件目录：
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
