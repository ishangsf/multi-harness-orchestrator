# Multi-Harness Orchestrator Plugin (v1.10.0)

零硬编码、开箱即用的多 Harness 异构并发与软件工厂自动化编排插件（支持 DeepSeek `dsh` / ZCode 多 Key 池 / Codex CLI / Antigravity `agy` 任意组合为前后端执行层、备用接管、异构只读裁判与 R2 独立僵局仲裁），内置 **零测试空跑阻断门禁 + P0/P1/P2 分级复核收敛与移动球门 R2 异构仲裁 + 阻塞补丁脱敏落盘与自动 `git apply --index` 续修**，并提供两级软件工厂总览、5 列流水线看板、并发微视窗、一句话 4 格蓝图向导与精选 `pstack` 剧本内核。

## v1.10.0 核心升级

- **零测试空跑拦截（`verify_nonzero_tests_output`）**：解析 Maven Surefire / Node (`node --test`, Vitest, Jest, Mocha, TAP) / Python `unittest` / `pytest` / `go test` / `cargo test` 真实非跳过通过数，彻底拦截 `exit_code == 0` 但实际执行/通过为 0 的空跑假绿；门禁明细直观展示实测用例数。
- **P0/P1/P2 分级复核收敛 + 移动球门震荡检测 + R2 异构僵局仲裁**：裁决 `findings` 引入 `P0`/`P1`/`P2`/`info` 严格分级；硬门禁全绿且仅剩 P2 建议时自动收敛放行并将 P2 收入 `parked_followups`；检测到移动球门震荡或连续绿门禁退回时自动派生第三异构模型进行 R2 独立仲裁，终结无意义返工循环。
- **阻塞补丁脱敏落盘 + 自动 `git apply --index` 续修**：自动剔除 `.env*` / `__pycache__` / `*.pyc` / `*.pem` 等不安全路径并脱敏单行密钥（私钥块 fail-closed 拒写），下轮新建 Worktree 后自动 `git apply --index`（带 `--3way` 回退与冲突自动还原）直接进入定点续修，无需从零重写。
- **继承 v1.9.0 / v1.8.0 / v1.7.0 完整能力**：两级总览/驾驶舱导航、结果 KPI 栏、5 列看板与全局「需你介入」收件箱、并发微视窗、一句话 4 格蓝图向导、`pstack` 6 大剧本与主控 Agent 专属跟踪会话（无费用硬上限、无第三方通知、历史项目只读归档）。

## 安装步骤

### 方式 1：通过 Antigravity CLI 一键安装（推荐）

```bash
agy plugin install https://github.com/ishangsf/multi-harness-orchestrator
pip install -r ~/.gemini/config/plugins/multi-harness-orchestrator/runtime/requirements.txt mcp
```

### 方式 2：从 GitHub Releases 下载离线压缩包

1. 从 [Releases](https://github.com/ishangsf/multi-harness-orchestrator/releases) 下载最新 `multi-harness-orchestrator-v1.10.0-plugin.zip`，将压缩包内的 `multi-harness-orchestrator` 目录解压到 Antigravity 全局插件目录：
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
