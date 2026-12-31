from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import replace
from datetime import datetime
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import yaml

from .adapters import HarnessManager, RunOutcome, detect_transient_upstream_error
from .batches import (
    analyze_batch_dag,
    append_decision_tsv_row,
    build_handoff_report,
    is_cutoff_reached,
    load_batches,
    normalize_cutoff_time,
    pick_next_batch,
    pick_parallel_batches,
    read_decisions_tsv,
    save_batches,
    summarize_batches,
)
from .bombadil_runner import detect_bombadil_cli, run_bombadil_ui_fuzz
from .brain import (
    append_brain_entry,
    auto_record_round_gotcha,
    delete_brain_entry,
    generate_codebase_survey,
    load_brain_snapshot,
    render_brain_prompt_section,
)
from .codemap import build_prioritized_git_diff
from .gates.common import check_disk_free_gb, collect_git_diff_between
from .gates.generic_gate import check_guard_ports, compute_command_progress, run_command_gate, snapshot_untracked_files
from .iq_probe import run_codex_iq_probe_with_confirm
from .models import (
    ALL_HARNESSES,
    AuditorVerdict,
    BatchItem,
    GateCommandConfig,
    MetricGateConfig,
    OrchestratorConfig,
    ProjectConfig,
    ProjectRuntimeState,
    RoleSlotConfig,
    RoundRecord,
    RoutingPolicy,
    StaticRuleConfig,
    VerifyProfileConfig,
)
from .playbooks import detect_local_pstack, list_playbooks_metadata, normalize_playbook, resolve_effective_playbook
from .prompts import build_auditor_prompt, build_deadlock_arbitration_prompt, build_interrogate_prompt, build_worker_prompt
from .provider_pool import ZCodeProviderPool
from .review_convergence import (
    apply_p2_convergence_gate,
    classify_verdict_findings,
    count_diff_insertions,
    detect_review_oscillation,
    steering_requests_fresh_start,
)
from .router import (
    apply_reasoning_budget,
    pick_idle_borrowed_worker,
    select_arbitrator_slot,
    select_arena_arms,
    select_auditor,
    select_auditor_candidates,
    select_auditor_slots,
    select_worker,
    select_worker_slot,
    validate_role_bindings,
)
from .state_store import StateStore, atomic_write_text, now_iso
from .verify_e2e import detect_playwright_runtime, run_playwright_verify_probe, should_run_verify_profile
from .worktree import (
    RoundWorktree,
    cleanup_orphan_worktrees,
    discard_supervised_branch,
    merge_supervised_branch,
)


def stabilize_progress_verdict(
    verdict_obj: AuditorVerdict,
    prev_pct: float | None,
    progress_made: bool,
    regressions: list[str],
    hard_gates_passed: bool,
    max_step_delta: float = 5.0,
) -> AuditorVerdict:
    """Clamp LLM-estimated progress_pct so empty rounds never jump and valid progress never drops."""
    raw = max(0.0, min(100.0, float(verdict_obj.progress_pct or 0.0)))
    upper_hard = 99.5 if hard_gates_passed else 99.0

    if not hard_gates_passed and raw > upper_hard:
        raw = upper_hard

    if prev_pct is None or prev_pct <= 0.0:
        verdict_obj.progress_pct = round(raw, 1)
        return verdict_obj

    prev = max(0.0, min(100.0, float(prev_pct)))
    if verdict_obj.verdict == "done" and hard_gates_passed:
        stabilized = 100.0
    elif regressions:
        stabilized = max(max(0.0, prev - 3.0), min(prev, raw))
    elif not progress_made:
        stabilized = min(prev, upper_hard)
    else:
        max_step = min(upper_hard, prev + max(0.5, float(max_step_delta)))
        stabilized = max(prev, min(max_step, raw))

    stabilized = round(stabilized, 1)
    if abs(stabilized - float(verdict_obj.progress_pct or 0.0)) >= 0.5:
        lo = max(0, int(round(stabilized)) - 3)
        hi = min(100, int(round(stabilized)) + 3)
        verdict_obj.progress_range = f"{lo}%-{hi}%"
    verdict_obj.progress_pct = stabilized
    return verdict_obj


def enrich_verdict_findings(
    verdict_obj: AuditorVerdict,
    *,
    worker_exit_code: int = 0,
    worker_timed_out: bool = False,
    quota_hit: bool = False,
    regressions: list[str] | None = None,
    hard_gates_passed: bool = True,
    hard_gate_blockers: list[str] | None = None,
    worktree_used: bool = False,
    worktree_merged: bool = False,
) -> AuditorVerdict:
    """Enforce deterministic machine-truth telemetry on structured audit findings.

    - Never allow a clean passing round (done/continue with zero hard anomalies) to carry
      stray `error` badges from free-form LLM wording.
    - Always surface objective machine-truth anomalies (timeout, non-zero exit, quota hit,
      hard-gate blockers, regressions, Worktree rollback, drift) as structured findings.
    """
    regs = [str(r).strip() for r in (regressions or []) if str(r).strip()]
    blockers = [str(b).strip() for b in (hard_gate_blockers or []) if str(b).strip()]
    has_hard_error = bool(
        worker_timed_out
        or int(worker_exit_code or 0) != 0
        or quota_hit
        or regs
        or not hard_gates_passed
        or verdict_obj.verdict == "human_blocked"
    )
    rolled_back = bool(worktree_used and not worktree_merged)

    normalized: list[dict[str, str]] = []
    for item in list(verdict_obj.findings or []):
        if not isinstance(item, dict):
            continue
        detail = str(item.get("detail") or "").strip()
        if not detail:
            continue
        lvl = str(item.get("level") or "info").strip().lower()
        if lvl not in ("pass", "info", "warn", "error"):
            lvl = "info"
        # Clean passing rounds cannot have error-level findings
        if lvl == "error" and not has_hard_error and verdict_obj.verdict in ("done", "continue") and not rolled_back:
            lvl = "info"
        entry: dict[str, str] = {"level": lvl, "detail": detail}
        title = str(item.get("title") or "").strip()
        if title:
            entry["title"] = title
        sev = str(item.get("severity") or "").strip()
        if sev:
            entry["severity"] = sev
        normalized.append(entry)

    existing_blobs = " ".join(f"{x.get('title', '')} {x.get('detail', '')}" for x in normalized).lower()
    prefix_findings: list[dict[str, str]] = []

    if worker_timed_out and "超时" not in existing_blobs and "timeout" not in existing_blobs:
        prefix_findings.append({"level": "error", "title": "执行超时", "detail": f"Worker 执行达到超时上限被终止（exit={worker_exit_code}）。"})
    elif int(worker_exit_code or 0) != 0 and f"exit={worker_exit_code}" not in existing_blobs and not (worktree_merged and hard_gates_passed):
        prefix_findings.append({"level": "error", "title": "非零退出", "detail": f"Worker 进程非正常退出（exit={worker_exit_code}）。"})

    if quota_hit and "限流" not in existing_blobs and "quota" not in existing_blobs:
        prefix_findings.append({"level": "error", "title": "配额/限流", "detail": "执行引擎触发上游配额或限流保护。"})

    if regs and not any(x.get("level") == "error" and ("回归" in x.get("detail", "") or "regress" in x.get("detail", "").lower()) for x in normalized):
        prefix_findings.append({"level": "error", "title": "硬门禁回归", "detail": "；".join(regs)})

    if not hard_gates_passed and blockers and not any(x.get("level") == "error" and "门禁" in (x.get("title", "") + x.get("detail", "")) for x in normalized):
        prefix_findings.append({"level": "error", "title": "硬门禁拦截", "detail": "；".join(blockers)})

    if rolled_back and not any("回滚" in (x.get("title", "") + x.get("detail", "")) for x in normalized):
        prefix_findings.append({"level": "warn", "title": "沙箱已回滚", "detail": "本轮 Worktree 未合入主分支，主分支保持 100% 干净。"})

    if verdict_obj.drift_detected and not any("偏航" in (x.get("title", "") + x.get("detail", "")) for x in normalized):
        prefix_findings.append({"level": "warn", "title": "检测到偏航", "detail": "裁判判定存在偏航或未按目标收敛迹象。"})

    verdict_obj.findings = prefix_findings + normalized
    return verdict_obj


class OrchestratorEngine:
    def __init__(self, cfg: OrchestratorConfig) -> None:
        self.cfg = cfg
        self.store = StateStore(cfg.base_dir)
        self.zcode_pool = ZCodeProviderPool(cfg.base_dir)
        self.harnesses = HarnessManager(cfg.harnesses)
        self._threads: dict[str, threading.Thread] = {}
        self._stop_events: dict[str, threading.Event] = {}
        self._cancel_worker_events: dict[str, threading.Event] = {}
        self._lane_cancel_events: dict[str, dict[str, threading.Event]] = {}
        self._active_lanes: dict[str, dict[str, dict[str, Any]]] = {}
        self._merge_locks: dict[str, threading.Lock] = {}
        self._round_seq: dict[str, int] = {}
        self._active_work_repo: dict[str, str] = {}
        self._gate_sem = threading.Semaphore(max(1, int(cfg.guardrails.max_concurrent_gates or 2)))
        self._verified_clean_heads: dict[str, tuple[str, dict[str, Any]]] = {}
        self._binary_info_cache: tuple[float, dict[str, dict[str, Any]]] | None = None
        self._runs_mtime_cache: dict[str, tuple[int, int, list[dict[str, Any]]]] = {}
        self._dsh_zstd_cache: dict[str, tuple[int, int, dict[str, Any]]] = {}
        self._stream_log_cache: dict[str, tuple[int, int, dict[str, Any]]] = {}
        self._progress_md_cache: dict[str, tuple[int, int, dict[str, Any]]] = {}
        self._git_status_cache: dict[str, tuple[float, list[str]]] = {}
        self._overview_rev: int = 1
        self._event_conds: dict[str, threading.Condition] = {}
        self._preflight_cache: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def _effective_worker_effort(self, explicit_effort: str, default_effort: str = "high") -> str:
        """Apply global 3-tier `reasoning_budget` (`small` / `medium` / `large`) to worker effort."""
        budget = getattr(self.cfg.guardrails, "reasoning_budget", "large") or "large"
        if budget == "large":
            return explicit_effort
        return apply_reasoning_budget(explicit_effort, budget, default_effort=default_effort)

    def _choose_auditor_effort(
        self,
        explicit_effort: str,
        *,
        hard_gates_passed: bool,
        regressions: list[str],
        diff_len: int,
        difficulty: str,
    ) -> str:
        """Select medium reasoning effort for clean routine diffs (<12KB) and shift by global 3-tier budget."""
        budget = getattr(self.cfg.guardrails, "reasoning_budget", "large") or "large"
        if explicit_effort:
            return apply_reasoning_budget(explicit_effort, budget, default_effort=explicit_effort)
        if not self.cfg.guardrails.adaptive_auditor_effort:
            return "" if budget == "large" else apply_reasoning_budget("high", budget)
        base = "medium" if (hard_gates_passed and not regressions and diff_len < 12000 and (difficulty or "routine") != "hard") else "high"
        return apply_reasoning_budget(base, budget, default_effort=base)

    def _run_gate_bounded(
        self,
        project: ProjectConfig,
        *,
        run_scripts: bool = True,
        allowed_paths: list[str] | None = None,
        head_before: str = "",
        ignore_untracked: set[str] | None = None,
        verified_clean_base: bool = False,
        targeted_related_only_paths: list[str] | None = None,
        role: str = "",
        playbook: str = "",
        run_verify_ui: bool = False,
    ) -> dict[str, Any]:
        """Run 0-Token hard gate with a bounded concurrency semaphore for heavy script checks (build/Vitest)."""
        if not run_scripts:
            return self._run_gate(
                project,
                run_scripts=False,
                allowed_paths=allowed_paths,
                head_before=head_before,
                ignore_untracked=ignore_untracked,
                verified_clean_base=verified_clean_base,
                role=role,
                playbook=playbook,
                run_verify_ui=False,
            )
        with self._gate_sem:
            return self._run_gate(
                project,
                run_scripts=True,
                allowed_paths=allowed_paths,
                head_before=head_before,
                ignore_untracked=ignore_untracked,
                verified_clean_base=verified_clean_base,
                targeted_related_only_paths=targeted_related_only_paths,
                role=role,
                playbook=playbook,
                run_verify_ui=run_verify_ui,
            )

    def _get_verified_head_metrics(self, project_id: str, head: str) -> dict[str, Any] | None:
        if not head or not self.cfg.guardrails.skip_g1_on_verified_head:
            return None
        with self._lock:
            cached = self._verified_clean_heads.get(project_id)
            if cached and cached[0] == head:
                return dict(cached[1])
        latest = self.store.load_metrics_latest(project_id)
        if latest and latest.get("hard_gates_passed"):
            g = latest.get("git") or {}
            if g.get("head") == head and int(g.get("tracked_dirty_count", 0)) == 0:
                with self._lock:
                    self._verified_clean_heads[project_id] = (head, dict(latest))
                return dict(latest)
        return None

    def _record_verified_head(self, project_id: str, metrics: dict[str, Any], head_override: str = "") -> None:
        if not metrics or not metrics.get("hard_gates_passed"):
            return
        g = metrics.get("git") or {}
        head = (head_override or str(g.get("head") or "")).strip()
        if head and int(g.get("tracked_dirty_count", 0)) == 0:
            snap = dict(metrics)
            if head_override:
                g_copy = dict(g)
                g_copy["head"] = head_override
                g_copy["short_head"] = head_override[:10]
                snap["git"] = g_copy
            with self._lock:
                self._verified_clean_heads[project_id] = (head, snap)

    def _predict_batch_worker_harness(self, project: ProjectConfig, batch: BatchItem) -> str:
        if batch.escalate_to:
            return batch.escalate_to.strip().lower()
        rpol = project.routing
        if rpol.mode == "role_heterogeneous":
            return (rpol.frontend_worker.harness if batch.role == "frontend" else rpol.backend_worker.harness).strip().lower()
        return (rpol.primary_worker or "dsh").strip().lower()

    def _active_harness_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        with self._lock:
            for proj_lanes in self._active_lanes.values():
                for ln in proj_lanes.values():
                    h = str(ln.get("harness") or ln.get("planned_harness") or "").strip().lower()
                    if h:
                        counts[h] = counts.get(h, 0) + 1
        return counts

    def _project_merge_lock(self, project_id: str) -> threading.Lock:
        with self._lock:
            lk = self._merge_locks.get(project_id)
            if lk is None:
                lk = threading.Lock()
                self._merge_locks[project_id] = lk
            return lk

    def _get_project(self, project_id: str) -> ProjectConfig:
        if project_id not in self.cfg.projects:
            raise KeyError(f"Unknown project: {project_id}")
        return self.cfg.projects[project_id]

    def _cached_binary_info(self, ttl: float = 60.0) -> dict[str, dict[str, Any]]:
        now_m = time.monotonic()
        with self._lock:
            if self._binary_info_cache is not None and (now_m - self._binary_info_cache[0]) < ttl:
                return self._binary_info_cache[1]
        info = self.harnesses.binary_info()
        with self._lock:
            self._binary_info_cache = (now_m, info)
        return info

    def _installed_map(self) -> dict[str, bool]:
        info = self._cached_binary_info()
        return {k: bool(v.get("installed")) for k, v in info.items()}

    def _cooldown_seconds(self, harness: str) -> int:
        if harness == "dsh":
            return self.cfg.harnesses.dsh_cooldown_seconds
        if harness == "zcode":
            return self.cfg.harnesses.zcode_cooldown_seconds
        if harness == "codex":
            return self.cfg.harnesses.codex_cooldown_seconds
        if harness == "agy":
            return self.cfg.harnesses.agy_cooldown_seconds
        return 600

    def _pool_ready_flag(self, exclude_ids: set[str] | None = None) -> bool | None:
        if not self.zcode_pool.has_definitions():
            return None
        return self.zcode_pool.has_ready_provider(exclude_ids=exclude_ids)

    def _extra_dirs_for(self, project: ProjectConfig) -> list[str] | None:
        dirs: list[str] = []
        if project.secondary_repo_path:
            dirs.append(project.secondary_repo_path)
        for ref in project.reference_paths:
            p = Path(ref)
            if p.is_dir():
                dirs.append(str(p))
            elif p.is_file():
                dirs.append(str(p.parent))
        # Expose project patches dir read-only so Warm Relay workers can inspect rolled-back round patches
        patches_dir = self.store.project_dir(project.id) / "patches"
        if patches_dir.is_dir():
            dirs.append(str(patches_dir))
        seen: set[str] = set()
        uniq: list[str] = []
        for d in dirs:
            key = d.lower()
            if key not in seen:
                seen.add(key)
                uniq.append(d)
        return uniq or None

    def _worktree_extra_link_paths(self, project: ProjectConfig) -> list[str]:
        """Collect relative repo-internal fixture paths to junction-link into each isolated Worktree (S-02)."""
        repo_root = Path(project.repo_path).resolve()
        out: list[str] = []
        seen: set[str] = set()

        def _add_rel(rel_str: str) -> None:
            clean = str(rel_str or "").strip().replace("\\", "/").lstrip("./").rstrip("/")
            if not clean or clean.startswith("..") or clean == ".git":
                return
            key = clean.lower()
            if key not in seen:
                seen.add(key)
                out.append(clean)

        for raw in project.worktree_link_paths or []:
            p_raw = Path(str(raw).strip())
            if p_raw.is_absolute():
                try:
                    _add_rel(p_raw.resolve().relative_to(repo_root).as_posix())
                except Exception:
                    continue
            else:
                _add_rel(str(raw))

        # Auto-link any reference_paths that live inside the repository itself (e.g. untracked fixtures/examples)
        for ref in project.reference_paths or []:
            try:
                rp = Path(ref).expanduser().resolve()
                rel = rp.relative_to(repo_root).as_posix()
                _add_rel(rel)
            except Exception:
                continue
        return out

    def _bump_overview_rev(self) -> int:
        with self._lock:
            self._overview_rev += 1
            return self._overview_rev

    def _project_event_cond(self, project_id: str) -> threading.Condition:
        with self._lock:
            cond = self._event_conds.get(project_id)
            if cond is None:
                cond = threading.Condition()
                self._event_conds[project_id] = cond
            return cond

    def _emit_project_event(
        self,
        project_id: str,
        kind: str,
        title: str,
        *,
        summary: str = "",
        severity: str = "info",
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a structured lifecycle event to the native Agent Event Inbox and wake waiting supervisor sessions."""
        evt = self.store.append_event(
            project_id,
            kind=kind,
            title=title,
            summary=summary,
            severity=severity,
            data=data,
        )
        self._bump_overview_rev()
        cond = self._project_event_cond(project_id)
        with cond:
            cond.notify_all()
        return evt

    def get_project_events(self, project_id: str, *, after_seq: int = 0, limit: int = 50) -> dict[str, Any]:
        project = self._get_project(project_id)
        pst = self.store.load_project_state(project)
        b_items, _ = load_batches(project, self.store.project_dir(project_id))
        t = self._threads.get(project_id)
        return {
            "project_id": project_id,
            "latest_seq": self.store.latest_event_seq(project_id),
            "project_status": pst.status,
            "loop_alive": bool(t and t.is_alive()),
            "done_batches": sum(1 for b in b_items if b.status == "done"),
            "total_batches": len(b_items),
            "supervisor_agent": pst.supervisor_agent,
            "supervisor_model": pst.supervisor_model,
            "supervisor_session_id": pst.supervisor_session_id,
            "events": self.store.list_events(project_id, after_seq=after_seq, limit=limit),
        }

    def wait_for_project_events(
        self,
        project_id: str,
        *,
        after_seq: int = 0,
        timeout: float = 25.0,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Long-poll wait for new native lifecycle events on a project (for Master Supervisor Agent sessions)."""
        self._get_project(project_id)
        wait_s = max(0.0, min(30.0, float(timeout or 0.0)))
        events = self.store.list_events(project_id, after_seq=after_seq, limit=limit)
        if not events and wait_s > 0.0:
            cond = self._project_event_cond(project_id)
            deadline = time.monotonic() + wait_s
            with cond:
                while self.store.latest_event_seq(project_id) <= int(after_seq or 0):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    cond.wait(timeout=min(rem, 5.0))
        res = self.get_project_events(project_id, after_seq=after_seq, limit=limit)
        res["timed_out"] = len(res["events"]) == 0
        return res

    def build_supervisor_prompt(
        self,
        project_id: str,
        *,
        supervisor_agent: str = "antigravity",
        extra_instructions: str = "",
        use_pstack: bool = True,
    ) -> str:
        """Build a dedicated Master Supervisor tracking session prompt for a newly launched task."""
        project = self._get_project(project_id)
        pst = self.store.load_project_state(project)
        b_items, _ = load_batches(project, self.store.project_dir(project_id))
        done_n = sum(1 for b in b_items if b.status == "done")
        pend_n = sum(1 for b in b_items if b.status == "pending")
        blk_n = sum(1 for b in b_items if b.status == "blocked")
        latest_seq = self.store.latest_event_seq(project_id)
        dash_url = f"http://127.0.0.1:8787/?project={project_id}"
        extra_block = f"\n## 用户补充指示\n{extra_instructions.strip()}\n" if extra_instructions.strip() else ""
        pstack_block = ""
        if use_pstack:
            pinfo = detect_local_pstack()
            if pinfo.get("installed"):
                pstack_block = (
                    f"\n## 🧠 pstack 深度工程协同（检测到本机已安装 pstack {pinfo.get('version') or ''} · {pinfo.get('skills_count', 0)} 个技能）\n"
                    f"- **架构拆解与影响面分析**：拆解新子批或重排白名单时，优先参考本机 `pstack` 的 `architect` / `blast-radius` 与最小真依赖原则，避免人为波次屏障。\n"
                    f"- **异常根因与规则沉淀**：若某子批连续回滚或 `human_blocked`，按 `Attack-the-Premise` 证伪共同前提；若发现重复出现的错误类型，调用 MHO `promote-rule`（对应 `/pstack:correct`）将其沉淀为 0-Token 静态红线规则。\n"
                    f"- **汇报风格**：遵循 `unslop` / `Prove It Works`——只报客观实测证据（提交哈希、硬门禁退出码、关键变更文件），不写空泛废话。\n"
                )
            else:
                pstack_block = (
                    "\n## 🧠 内置 pstack 工程监督纪律（精简内核模式）\n"
                    "- **Attack-the-Premise**：连续 2 次回滚时不要重复微调表面补丁，先证伪共同假设并在 `steering` 中给出根因方向。\n"
                    "- **Encode Lessons in Structure**：遇到重复出现的 AI 坏习惯（如兜底吞错、废话注释、弱化断言），及时通过 `/api/projects/{id}/promote-rule` 固化为 0-Token 静态规则。\n"
                    "- **Prove It Works & Unslop**：每次向用户汇报只给精确提交号、测试通过数与残余风险，拒绝冗长套话。\n"
                )
        return (
            f"你已被指定为 Multi-Harness Orchestrator 任务【{project.name} (`{project_id}`)】的专属主控跟踪 Agent（Master Supervisor）。\n\n"
            f"## 任务上下文\n"
            f"- 项目 ID：`{project_id}`\n"
            f"- 仓库路径：`{project.repo_path}`\n"
            f"- 进度清单：`{project.progress_file or 'PROGRESS.md'}`\n"
            f"- 并发度：`max_parallel_batches = {int(project.max_parallel_batches or 1)}`\n"
            f"- 子批队列：共 `{len(b_items)}` 批（已完成 `{done_n}` / 待执行 `{pend_n}` / 阻塞 `{blk_n}`）\n"
            f"- pstack 纪律内核：`{'已启用' if project.pstack_discipline else '已关闭'}`（默认剧本：`{project.default_playbook or 'auto'}`）\n"
            f"- 编排台链接：{dash_url}\n"
            f"- 当前事件游标：`after_seq = {latest_seq}`\n"
            f"- 监督模式：`{supervisor_agent}` 主会话原生消息跟踪（不设 Token/费用硬上限，不走第三方通知）\n"
            f"{extra_block}{pstack_block}\n"
            f"## 你的核心职责（请立即开始跟踪）\n"
            f"1. **监听原生事件流**：持续调用 MCP 工具 `mho_watch_events(project_id=\"{project_id}\", after_seq={latest_seq}, wait_seconds=25)`（或 HTTP `GET http://127.0.0.1:8787/api/projects/{project_id}/events/wait?after_seq=<seq>&timeout=25`），每次用返回的最新 `latest_seq` 推进游标。\n"
            f"2. **关键节点实时汇报**：每当收到 `round_merged`、`round_reverted`、`arena_triggered`、`human_blocked`、`paused`、`done` 事件时，向用户简明汇报本轮合入/回滚进展、变更提交和下一步状态。\n"
            f"3. **异常介入与辅助排障**：\n"
            f"   - 若收到 `round_reverted` 或 `human_blocked`，立即用 `orchestrator_logs(project_id=\"{project_id}\")` 与 `mho_overview()` 定位根因，向用户给出明确诊断与建议；必要时经用户确认后用 `orchestrator_action` 下发 `steering` 纠偏指令、调整队列或恢复轮转。\n"
            f"   - 若编排器仍在正常推进且无异常事件，继续静默等待下一批事件，避免无意义刷屏。\n"
            f"4. **终局收口交接**：收到 `done` 事件后，调用 `mho_handoff(project_id=\"{project_id}\")` 获取完整晨检交接报告并向用户输出最终总结。\n"
        )

    def bind_supervisor_session(
        self,
        project_id: str,
        *,
        supervisor_agent: str = "antigravity",
        supervisor_model: str = "",
        supervisor_session_id: str = "",
        extra_instructions: str = "",
        use_pstack: bool = True,
    ) -> dict[str, Any]:
        """Bind a dedicated Master Supervisor Agent session to this project task."""
        agent_clean = str(supervisor_agent or "none").strip().lower()
        if agent_clean not in ("antigravity", "agy", "codex", "dsh", "none"):
            raise ValueError("supervisor_agent 须为 antigravity / agy / codex / dsh / none")
        project = self._get_project(project_id)
        started_ts = now_iso() if agent_clean != "none" else ""
        with self._lock:
            pst = self.store.load_project_state(project)
            pst.supervisor_agent = "" if agent_clean == "none" else agent_clean
            pst.supervisor_model = "" if agent_clean == "none" else str(supervisor_model or "").strip()
            pst.supervisor_session_id = "" if agent_clean == "none" else str(supervisor_session_id or "").strip()
            pst.supervisor_started_at = started_ts
            pst.supervisor_use_pstack = bool(use_pstack)
            self.store.save_project_state(pst)
        prompt_txt = self.build_supervisor_prompt(
            project_id,
            supervisor_agent=agent_clean,
            extra_instructions=extra_instructions,
            use_pstack=bool(use_pstack),
        )
        if agent_clean != "none":
            self._emit_project_event(
                project_id,
                "supervisor_bound",
                f"已绑定主控跟踪 Agent: {agent_clean}",
                summary=(
                    f"会话 ID: {pst.supervisor_session_id}"
                    if pst.supervisor_session_id
                    else f"已生成专属主会话跟踪提示词（模型档位: {pst.supervisor_model or '默认'} · pstack协同={'开' if use_pstack else '关'}）"
                ),
                severity="info",
                data={
                    "supervisor_agent": pst.supervisor_agent,
                    "supervisor_model": pst.supervisor_model,
                    "supervisor_session_id": pst.supervisor_session_id,
                    "supervisor_use_pstack": pst.supervisor_use_pstack,
                },
            )
        else:
            self._bump_overview_rev()
        return {
            "project_id": project_id,
            "supervisor_agent": pst.supervisor_agent,
            "supervisor_model": pst.supervisor_model,
            "supervisor_session_id": pst.supervisor_session_id,
            "supervisor_started_at": pst.supervisor_started_at,
            "supervisor_use_pstack": pst.supervisor_use_pstack,
            "pstack_info": detect_local_pstack(),
            "dashboard_url": f"http://127.0.0.1:8787/?project={project_id}",
            "prompt": prompt_txt,
        }

    def run_preflight(self, project_id: str) -> dict[str, Any]:
        """Run a fast (<5s) pre-start Preflight health check (S-01) covering repo, git cleanliness, disk, harnesses, DAG, and fixtures."""
        import subprocess as _sp

        project = self._get_project(project_id)
        repo_dir = Path(project.repo_path)
        checks: list[dict[str, Any]] = []
        flags = 0x08000000 if os.name == "nt" else 0

        # 1. Repository path & Git worktree cleanliness
        if not repo_dir.is_dir():
            checks.append({
                "id": "repo_exists",
                "label": "目标仓库目录",
                "status": "fail",
                "detail": f"目录不存在: {repo_dir}",
                "fix_hint": "请在项目配置中修正 repo_path 路径",
            })
        else:
            checks.append({
                "id": "repo_exists",
                "label": "目标仓库目录",
                "status": "pass",
                "detail": str(repo_dir),
            })
            if (repo_dir / ".git").exists():
                try:
                    gs = _sp.run(
                        ["git", "-C", str(repo_dir), "status", "--porcelain"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=4,
                        creationflags=flags,
                    )
                    lines = [ln for ln in (gs.stdout or "").splitlines() if ln.strip()]
                    tracked_dirty = [ln for ln in lines if not ln.startswith("??")]
                    untracked_cnt = len(lines) - len(tracked_dirty)
                    if tracked_dirty:
                        checks.append({
                            "id": "git_clean",
                            "label": "Git 主分支洁净度",
                            "status": "fail" if self.cfg.guardrails.worktree_isolation else "warn",
                            "detail": f"存在 {len(tracked_dirty)} 个未提交的已跟踪改动文件（将阻止 Worktree 隔离/并发启动）",
                            "fix_hint": "请先在目标仓库执行 git commit 或 git stash 后再启动",
                        })
                    else:
                        extra_note = f"（另有 {untracked_cnt} 个未跟踪文件，已自动保护）" if untracked_cnt else "工作区干净"
                        checks.append({
                            "id": "git_clean",
                            "label": "Git 主分支洁净度",
                            "status": "pass",
                            "detail": extra_note,
                        })
                except Exception as exc:
                    checks.append({
                        "id": "git_clean",
                        "label": "Git 主分支洁净度",
                        "status": "warn",
                        "detail": f"git status 检查超时或异常: {exc}",
                    })
            else:
                checks.append({
                    "id": "git_clean",
                    "label": "Git 主分支洁净度",
                    "status": "warn",
                    "detail": "非 Git 仓库，将无法启用 Worktree 隔离与多路并发",
                })

        # 2. Disk free space
        free_gb = check_disk_free_gb(project.repo_path) if repo_dir.is_dir() else 0.0
        min_gb = float(self.cfg.guardrails.min_free_disk_gb or 2.0)
        if free_gb < min_gb:
            checks.append({
                "id": "disk_space",
                "label": "磁盘剩余空间",
                "status": "fail",
                "detail": f"剩余 {free_gb} GB < 最低阈值 {min_gb} GB",
                "fix_hint": "点击「清理孤儿 Worktree」或释放磁盘空间",
            })
        else:
            checks.append({
                "id": "disk_space",
                "label": "磁盘剩余空间",
                "status": "pass",
                "detail": f"剩余 {free_gb} GB（阈值 ≥ {min_gb} GB）",
            })

        # 3. Required harnesses availability, cooldown & credentials
        bin_info = self._cached_binary_info(ttl=15.0)
        h_states = self.store.load_harnesses()
        now_ts = time.time()
        rpol = project.routing
        if rpol.mode == "role_heterogeneous":
            needed_workers = [rpol.backend_worker.harness, rpol.frontend_worker.harness]
            if rpol.fallback_worker.harness:
                needed_workers.append(rpol.fallback_worker.harness)
            needed_auditors = [rpol.backend_auditor.harness, rpol.frontend_auditor.harness]
        else:
            needed_workers = [rpol.primary_worker, rpol.escalation_worker]
            needed_auditors = list(rpol.auditor_pool or [])
        needed_all = list(dict.fromkeys(h for h in [*needed_workers, *needed_auditors] if h in ALL_HARNESSES))
        ready_workers: list[str] = []
        missing_h: list[str] = []
        cooling_h: list[str] = []
        for h in needed_all:
            installed = bool((bin_info.get(h) or {}).get("installed"))
            st_h = h_states.get(h)
            rem = max(0, int((st_h.cooldown_until if st_h else 0.0) - now_ts))
            if not installed:
                missing_h.append(h)
            elif rem > 0:
                cooling_h.append(f"{h}({rem}s)")
            elif h in needed_workers:
                if h == "zcode" and self._pool_ready_flag() is False:
                    cooling_h.append("zcode(Key池冷却中)")
                else:
                    ready_workers.append(h)

        if not ready_workers:
            checks.append({
                "id": "harnesses_ready",
                "label": "执行引擎就绪度",
                "status": "fail",
                "detail": f"无立即可用的执行引擎（缺失: {', '.join(missing_h) or '无'}；冷却中: {', '.join(cooling_h) or '无'}）",
                "fix_hint": "请重置冷却中的引擎或在五岗位路由中切换到已安装引擎",
            })
        elif missing_h or cooling_h:
            checks.append({
                "id": "harnesses_ready",
                "label": "执行引擎就绪度",
                "status": "warn",
                "detail": f"可用执行器: {', '.join(ready_workers)}；受限引擎: {', '.join(missing_h + cooling_h)}",
                "fix_hint": "建议重置冷却或检查缺失 CLI 路径，否则将降级由备选引擎执行",
            })
        else:
            checks.append({
                "id": "harnesses_ready",
                "label": "执行引擎就绪度",
                "status": "pass",
                "detail": f"全部关联引擎就绪（{', '.join(needed_all)}）",
            })

        # 4. Role conflicts & Batch DAG barrier diagnostics
        if rpol.mode == "role_heterogeneous" and rpol.strict_heterogeneous:
            r_conflicts = validate_role_bindings(
                rpol.backend_worker,
                rpol.frontend_worker,
                rpol.backend_auditor,
                rpol.frontend_auditor,
                strict_heterogeneous=True,
                fallback_worker=rpol.fallback_worker,
            )
            if r_conflicts:
                checks.append({
                    "id": "role_conflicts",
                    "label": "异构互审角色校验",
                    "status": "fail",
                    "detail": "；".join(r_conflicts),
                    "fix_hint": "请在五岗位配置中确保执行与裁判使用不同引擎",
                })

        b_items, _ = load_batches(project, self.store.project_dir(project_id))
        if b_items:
            pend = [b for b in b_items if b.status == "pending"]
            blk = [b for b in b_items if b.status == "blocked"]
            done = [b for b in b_items if b.status == "done"]
            dag = analyze_batch_dag(b_items)
            disjoint_w = dag.get("disjoint_dep_warnings") or []
            if len(done) == len(b_items):
                checks.append({
                    "id": "batches_ready",
                    "label": "有序子批队列 & DAG",
                    "status": "warn",
                    "detail": f"全部 {len(b_items)} 个子批均已标记 done，启动后会立即收敛完成",
                    "fix_hint": "如需新任务，请先在队列编辑器中重置或追加新子批",
                })
            elif not pend and blk:
                checks.append({
                    "id": "batches_ready",
                    "label": "有序子批队列 & DAG",
                    "status": "fail",
                    "detail": f"无待执行子批，存在 {len(blk)} 个阻塞子批（{', '.join(b.id for b in blk[:4])}）",
                    "fix_hint": "请先在子批队列中将阻塞项重置为 pending 或触发赛马",
                })
            elif disjoint_w:
                checks.append({
                    "id": "batches_ready",
                    "label": "有序子批队列 & DAG",
                    "status": "warn",
                    "detail": f"待执行 {len(pend)} 批（峰值并发 {dag.get('max_theoretical_parallelism', 1)} 路），检测到 {len(disjoint_w)} 条零冲突依赖屏障",
                    "fix_hint": "可点击「⚡ 一键拆屏障」提升并发吞吐",
                })
            else:
                checks.append({
                    "id": "batches_ready",
                    "label": "有序子批队列 & DAG",
                    "status": "pass",
                    "detail": f"待执行 {len(pend)}/{len(b_items)} 批，理论峰值并发 {dag.get('max_theoretical_parallelism', 1)} 路，关键链 {dag.get('critical_path_len', 0)} 步",
                })

        # 5. Worktree extra fixture link paths check (S-02)
        extra_links = self._worktree_extra_link_paths(project)
        if extra_links and repo_dir.is_dir():
            missing_links = [rel for rel in extra_links if not (repo_dir / rel).exists()]
            if missing_links:
                checks.append({
                    "id": "worktree_fixtures",
                    "label": "Worktree 共享数据/夹具挂载",
                    "status": "warn",
                    "detail": f"以下挂载路径在主仓中不存在: {', '.join(missing_links[:4])}",
                    "fix_hint": "请在项目配置中核对 worktree_link_paths",
                })
            else:
                checks.append({
                    "id": "worktree_fixtures",
                    "label": "Worktree 共享数据/夹具挂载",
                    "status": "pass",
                    "detail": f"已就绪 {len(extra_links)} 个目录/文件将自动联接到 Worktree（{', '.join(extra_links[:3])}）",
                })

        # 6. Hard gates configured
        if not project.gate_commands:
            checks.append({
                "id": "hard_gates",
                "label": "0-Token 硬门禁配置",
                "status": "warn",
                "detail": "尚未配置任何 gate_commands 验证命令，建议至少配置构建或单测门禁",
                "fix_hint": "可在项目配置中可视化新增并试跑硬门禁命令",
            })
        else:
            checks.append({
                "id": "hard_gates",
                "label": "0-Token 硬门禁配置",
                "status": "pass",
                "detail": f"已配置 {len(project.gate_commands)} 条硬门禁（{', '.join(g.name for g in project.gate_commands[:4])}）",
            })

        fail_cnt = sum(1 for c in checks if c["status"] == "fail")
        warn_cnt = sum(1 for c in checks if c["status"] == "warn")
        report = {
            "project_id": project_id,
            "ok": fail_cnt == 0,
            "has_warnings": warn_cnt > 0,
            "fail_count": fail_cnt,
            "warn_count": warn_cnt,
            "checked_at": now_iso(),
            "checks": checks,
            "summary": (
                f"发现 {fail_cnt} 项阻塞错误，请先修复再启动"
                if fail_cnt > 0
                else (f"全部必检项通过（含 {warn_cnt} 条优化提示）" if warn_cnt > 0 else "全部开机前检查通过，可立即启动")
            ),
        }
        with self._lock:
            self._preflight_cache[project_id] = report
        return report

    def test_single_gate(self, project_id: str, gate_payload: dict[str, Any]) -> dict[str, Any]:
        """Dry-run a single gate command directly inside the project repo for UI verification (U-02)."""
        import shlex
        import subprocess as _sp

        project = self._get_project(project_id)
        repo_dir = Path(project.repo_path).resolve()
        if not repo_dir.is_dir():
            raise ValueError(f"目标仓库目录不存在: {repo_dir}")

        raw_cmd = gate_payload.get("command")
        if isinstance(raw_cmd, list):
            cmd_list = [str(x) for x in raw_cmd if str(x).strip()]
        elif isinstance(raw_cmd, str):
            cmd_list = shlex.split(raw_cmd.strip(), posix=(os.name != "nt"))
        else:
            cmd_list = []
        if not cmd_list:
            raise ValueError("门禁命令不能为空")

        rel_cwd = str(gate_payload.get("cwd") or ".").strip() or "."
        run_cwd = (repo_dir / rel_cwd).resolve()
        if not run_cwd.is_dir():
            raise ValueError(f"工作目录不存在: {run_cwd}")

        timeout_s = max(5, min(180, int(gate_payload.get("timeout_seconds") or 60)))
        name = str(gate_payload.get("name") or "test_gate").strip() or "test_gate"
        env = os.environ.copy()
        if os.name == "nt":
            env["PATH"] = r"C:\Program Files\nodejs;" + str(Path.home() / "AppData" / "Roaming" / "npm") + ";" + (env.get("PATH") or "")
        raw_env = gate_payload.get("env")
        if isinstance(raw_env, dict):
            for k, v in raw_env.items():
                env[str(k)] = str(v)

        t0 = time.monotonic()
        flags = 0x08000000 if os.name == "nt" else 0
        try:
            res = _sp.run(
                cmd_list,
                cwd=str(run_cwd),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                env=env,
                creationflags=flags,
            )
            dur = round(time.monotonic() - t0, 2)
            return {
                "project_id": project_id,
                "name": name,
                "command": cmd_list,
                "cwd": rel_cwd,
                "passed": res.returncode == 0,
                "exit_code": int(res.returncode),
                "timed_out": False,
                "duration_seconds": dur,
                "stdout_tail": (res.stdout or "")[-2000:],
                "stderr_tail": (res.stderr or "")[-2000:],
            }
        except _sp.TimeoutExpired as exc:
            dur = round(time.monotonic() - t0, 2)
            return {
                "project_id": project_id,
                "name": name,
                "command": cmd_list,
                "cwd": rel_cwd,
                "passed": False,
                "exit_code": -1,
                "timed_out": True,
                "duration_seconds": dur,
                "stdout_tail": (exc.stdout or "")[-1200:] if isinstance(exc.stdout, str) else "",
                "stderr_tail": f"试跑超时（>{timeout_s}s）",
            }
        except FileNotFoundError as exc:
            raise ValueError(f"找不到可执行命令: {cmd_list[0]} ({exc})") from exc

    def delete_static_rule(self, project_id: str, rule_name: str) -> dict[str, Any]:
        """Remove a static forbidden_pattern rule by name and persist config.yaml (U-02)."""
        target = str(rule_name or "").strip()
        if not target:
            raise ValueError("规则名称不能为空")
        with self._lock:
            project = self._get_project(project_id)
            before_n = len(project.forbidden_patterns)
            project.forbidden_patterns = [r for r in project.forbidden_patterns if r.name != target]
            if len(project.forbidden_patterns) == before_n:
                raise KeyError(f"未找到静态规则: {target}")
            self._persist_config_yaml()
            self._bump_overview_rev()
            return {
                "project_id": project_id,
                "deleted": target,
                "total_rules": len(project.forbidden_patterns),
                "forbidden_patterns": [r.__dict__ for r in project.forbidden_patterns],
            }

    def optimize_batch_dag(self, project_id: str) -> dict[str, Any]:
        """Automatically relax zero-conflict artificial wave barriers flagged by analyze_batch_dag (U-03)."""
        with self._project_merge_lock(project_id):
            with self._lock:
                project = self._get_project(project_id)
                p_dir = self.store.project_dir(project_id)
                items, _ = load_batches(project, p_dir)
                if not items:
                    return {
                        "project_id": project_id,
                        "removed_edges": [],
                        "removed_count": 0,
                        "before": analyze_batch_dag([]),
                        "after": analyze_batch_dag([]),
                        "batches": summarize_batches([], project),
                    }
                before_dag = analyze_batch_dag(items)
                by_id = {b.id: b for b in items}
                removed_edges: list[dict[str, str]] = []
                for _pass in range(5):
                    cur_dag = analyze_batch_dag(items)
                    warns = cur_dag.get("disjoint_dep_warnings") or []
                    if not warns:
                        break
                    pass_removed = 0
                    for w in warns:
                        bid = str(w.get("batch") or "")
                        dep_id = str(w.get("depends_on") or "")
                        target_b = by_id.get(bid)
                        if target_b is not None and dep_id in (target_b.depends_on or []):
                            target_b.depends_on = [d for d in target_b.depends_on if d != dep_id]
                            removed_edges.append({"batch": bid, "removed_depends_on": dep_id})
                            pass_removed += 1
                    if pass_removed == 0:
                        break
                if removed_edges:
                    save_batches(project, p_dir, items)
                    append_decision_tsv_row(
                        p_dir,
                        phase="dag_optimize",
                        decision=f"Relaxed {len(removed_edges)} disjoint DAG wave barrier(s)",
                        why="Remove zero-overlap artificial depends_on edges to unlock parallelism",
                        evidence=", ".join(f"{e['batch']}-x->{e['removed_depends_on']}" for e in removed_edges[:6]),
                        result="optimized",
                    )
                    self._bump_overview_rev()
                after_dag = analyze_batch_dag(items)
                return {
                    "project_id": project_id,
                    "removed_edges": removed_edges,
                    "removed_count": len(removed_edges),
                    "before": before_dag,
                    "after": after_dag,
                    "batches": summarize_batches(items, project),
                }

    def _run_gate(
        self,
        project: ProjectConfig,
        run_scripts: bool = True,
        *,
        allowed_paths: list[str] | None = None,
        head_before: str = "",
        ignore_untracked: set[str] | None = None,
        verified_clean_base: bool = False,
        targeted_related_only_paths: list[str] | None = None,
        role: str = "",
        playbook: str = "",
        run_verify_ui: bool = False,
    ) -> dict[str, Any]:
        metrics = run_command_gate(
            project,
            run_scripts=run_scripts,
            allowed_paths=allowed_paths,
            head_before=head_before,
            ignore_untracked=ignore_untracked,
            verified_clean_base=verified_clean_base,
            enable_related_pregate=bool(self.cfg.guardrails.fast_related_test_pregate),
            targeted_related_only_paths=targeted_related_only_paths,
        )
        # Optional on-demand real-browser Playwright smoke verification (ONLY for UI/fullstack/visual-parity slices)
        if (
            run_scripts
            and run_verify_ui
            and metrics.get("hard_gates_passed")
            and should_run_verify_profile(project.verify_profile, role=role, playbook=playbook)
        ):
            vres = run_playwright_verify_probe(
                project.verify_profile,
                project.repo_path,
                self.store.project_dir(project.id) / "verify_artifacts",
                role=role,
                playbook=playbook,
            )
            metrics.setdefault("details", {})["verify_e2e"] = vres
            metrics.setdefault("summary", {})["verify_e2e_passed"] = bool(vres.get("passed"))
            if vres.get("ran") and not vres.get("passed"):
                metrics["hard_gates_passed"] = False
                metrics.setdefault("hard_gate_blockers", []).append(vres.get("summary") or "Playwright UI verification failed")
        return metrics

    @staticmethod
    def _effective_merge_mode(project: ProjectConfig, batch: BatchItem | None = None) -> str:
        if batch is not None and getattr(batch, "merge_mode", "inherit") in ("auto", "supervised"):
            return str(batch.merge_mode)
        pm = str(getattr(project, "merge_mode", "auto") or "auto").strip().lower()
        return "supervised" if pm == "supervised" else "auto"

    def _render_worker_brain_section(
        self,
        project: ProjectConfig,
        *,
        allowed_paths: list[str] | None = None,
        slice_hint: str = "",
    ) -> str:
        if not bool(getattr(project, "brain_enabled", True)):
            return ""
        return render_brain_prompt_section(
            self.store.project_dir(project.id),
            allowed_paths=allowed_paths,
            slice_hint=slice_hint,
        )

    def _record_supervised_approval(
        self,
        project: ProjectConfig,
        *,
        round_num: int,
        batch: BatchItem | None,
        sup_info: dict[str, Any],
        worker_name: str,
        auditor_name: str,
        verdict_obj: AuditorVerdict,
        metrics_after: dict[str, Any],
    ) -> dict[str, Any]:
        bid = batch.id if batch is not None else ""
        apr_id = f"apr-r{round_num}-{bid.lower() or 'main'}"
        item = {
            "id": apr_id,
            "project_id": project.id,
            "project_name": project.name,
            "round_id": round_num,
            "batch_id": bid,
            "title": (batch.title if batch is not None else f"Round #{round_num} 变更"),
            "branch_name": sup_info.get("branch_name", ""),
            "base_head": sup_info.get("base_head", ""),
            "head_commit": sup_info.get("head_commit", ""),
            "shortstat": sup_info.get("shortstat", ""),
            "files_changed": list(sup_info.get("files_changed") or []),
            "worker_harness": worker_name,
            "auditor_harness": auditor_name,
            "auditor_reason": (verdict_obj.reason or "")[:360],
            "test_evidence": dict((metrics_after.get("summary") or {}).get("command_test_evidence") or {}),
            "created_at": now_iso(),
        }
        items = [x for x in self.store.load_pending_approvals(project.id) if x.get("id") != apr_id and (not bid or x.get("batch_id") != bid)]
        items.append(item)
        self.store.save_pending_approvals(project.id, items)
        append_decision_tsv_row(
            self.store.project_dir(project.id),
            phase=bid or f"round_{round_num}",
            decision=f"R{round_num} supervised branch held for human approval ({sup_info.get('branch_name', '')})",
            why=sup_info.get("shortstat") or verdict_obj.reason[:140],
            evidence=str(sup_info.get("head_commit") or "")[:10],
            result="awaiting_approval",
        )
        self._emit_project_event(
            project.id,
            "awaiting_approval",
            f"R{round_num} {bid or ''} 待人工审批合入主干".strip(),
            summary=f"硬门禁与异构裁判已通过（{sup_info.get('shortstat') or '分支已就绪'}），请前往「需你介入」收件箱一键批准合入或退回。",
            severity="warn",
            data={"approval_id": apr_id, "batch_id": bid, "branch_name": sup_info.get("branch_name", "")},
        )
        return item

    def _compute_progress(
        self, project: ProjectConfig, prev: dict[str, Any] | None, curr: dict[str, Any]
    ) -> tuple[bool, list[str], dict[str, Any]]:
        return compute_command_progress(prev, curr, metric_gate=project.metric_gate)

    @contextmanager
    def _acquire_related_repo_locks(self, project: ProjectConfig) -> Iterator[None]:
        """Acquire sorted locks for this project and any sibling projects touching the same repo."""
        def _norm(p: str) -> str:
            return str(Path(p).resolve()).lower() if p else ""

        my_repos = {x for x in (_norm(project.repo_path), _norm(project.secondary_repo_path)) if x}
        lock_ids = {project.id}
        for other_id, other in self.cfg.projects.items():
            other_repos = {x for x in (_norm(other.repo_path), _norm(other.secondary_repo_path)) if x}
            if my_repos & other_repos:
                lock_ids.add(other_id)

        with ExitStack() as stack:
            for lid in sorted(lock_ids):
                stack.enter_context(self.store.repo_lock(lid))
            yield

    def run_gate_only(self, project_id: str, run_scripts: bool = True) -> dict[str, Any]:
        project = self._get_project(project_id)
        metrics = self._run_gate(project, run_scripts=run_scripts)
        self.store.save_metrics(project_id, metrics)
        st = self.store.load_project_state(project)
        st.last_head = (metrics.get("git") or {}).get("short_head", st.last_head)
        self.store.save_project_state(st)
        return metrics

    def run_dry_run(self, project_id: str, live_auditor: bool = False) -> dict[str, Any]:
        project = self._get_project(project_id)
        st = self.store.load_project_state(project)
        metrics = self.run_gate_only(project_id, run_scripts=True)
        prev = self.store.load_metrics_prev(project_id)
        progress_made, regressions, delta = self._compute_progress(project, prev, metrics)

        installed = self._installed_map()
        h_states = self.store.load_harnesses()
        chosen_worker, worker_reason = select_worker(
            project, st, h_states, installed, zcode_pool_has_ready=self._pool_ready_flag()
        )
        chosen_auditor, auditor_reason = select_auditor(project, h_states, installed)

        next_round = st.round_count + 1
        prompts_dir = self.store.prompts_dir(project_id)
        worker_prompt = build_worker_prompt(
            project, st, metrics, next_round, self.cfg.guardrails.worker_timeout_minutes, worker_harness=chosen_worker or ""
        )
        worker_prompt_file = prompts_dir / f"dryrun_r{next_round}_worker.md"
        atomic_write_text(worker_prompt_file, worker_prompt)

        auditor_prompt = build_auditor_prompt(
            project=project,
            state=st,
            metrics_before=prev,
            metrics_after=metrics,
            git_diff_summary="(dry-run: read-only inspection against latest snapshot)",
            progress_made=progress_made,
            regressions=regressions,
            worker_harness=chosen_worker or "none",
            worker_outcome_summary="Dry-run mode: no Worker was executed.",
        )
        auditor_prompt_file = prompts_dir / f"dryrun_r{next_round}_auditor.md"
        atomic_write_text(auditor_prompt_file, auditor_prompt)

        auditor_result: dict[str, Any] | None = None
        if live_auditor and chosen_auditor:
            log_path = self.store.logs_dir(project_id) / f"dryrun_r{next_round}_auditor_{chosen_auditor}.log"
            outcome = self.harnesses.run_auditor(
                harness=chosen_auditor,
                repo_path=project.repo_path,
                prompt_file=auditor_prompt_file,
                prompt_text=auditor_prompt,
                schema_path=Path(self.cfg.schema_path),
                log_path=log_path,
                timeout_seconds=self.cfg.guardrails.auditor_timeout_minutes * 60,
                extra_dirs=self._extra_dirs_for(project),
            )
            auditor_result = {
                "harness": outcome.harness,
                "exit_code": outcome.exit_code,
                "timed_out": outcome.timed_out,
                "quota_hit": outcome.quota_hit,
                "log_path": outcome.log_path,
                "structured_json": outcome.structured_json,
                "error_message": outcome.error_message,
            }

        return {
            "project_id": project_id,
            "disk_free_gb": metrics.get("disk_free_gb"),
            "hard_gates_passed": metrics.get("hard_gates_passed"),
            "routing_preview": {
                "worker": chosen_worker,
                "worker_reason": worker_reason,
                "auditor": chosen_auditor,
                "auditor_reason": auditor_reason,
            },
            "delta": delta,
            "worker_prompt_file": str(worker_prompt_file),
            "auditor_prompt_file": str(auditor_prompt_file),
            "metrics_summary": metrics.get("summary"),
            "live_auditor_result": auditor_result,
        }

    def _save_round_state(
        self,
        project: ProjectConfig,
        st: ProjectRuntimeState,
        consumed_steering: str | None = None,
    ) -> None:
        with self.store._lock:
            fresh = self.store.load_project_state(project)
            st.burst_mode = fresh.burst_mode
            if consumed_steering is not None:
                st.manual_steering = "" if fresh.manual_steering == consumed_steering else fresh.manual_steering
            else:
                st.manual_steering = fresh.manual_steering
            # Preserve live Master Supervisor session bindings set concurrently by the user/API
            if fresh.supervisor_agent:
                st.supervisor_agent = fresh.supervisor_agent
                st.supervisor_model = fresh.supervisor_model
                st.supervisor_session_id = fresh.supervisor_session_id
                st.supervisor_started_at = fresh.supervisor_started_at
                st.supervisor_use_pstack = fresh.supervisor_use_pstack
            self.store.save_project_state(st)
        self._bump_overview_rev()

    def _parse_iso_ts(self, iso_str: str | None) -> float:
        if not iso_str:
            return 0.0
        try:
            return datetime.fromisoformat(iso_str).timestamp()
        except Exception:
            return 0.0

    def run_codex_iq_check(
        self,
        confirm_on_suspect: bool = True,
        trigger: str = "manual",
        cancel_event: threading.Event | None = None,
        on_pid: Any = None,
    ) -> dict[str, Any]:
        res = run_codex_iq_probe_with_confirm(
            cfg=self.cfg.harnesses,
            log_dir=self.store.state_root / "iq_logs",
            timeout_seconds=180,
            confirm_on_suspect=confirm_on_suspect,
            cancel_event=cancel_event,
            on_pid=on_pid,
        )
        res["trigger"] = trigger
        self.store.save_codex_iq_result(res)
        if res.get("status") == "degraded":
            self.store.mark_harness_cooldown("codex", self._cooldown_seconds("codex"), f"IQ probe failed: {res.get('summary', '')}")
        elif res.get("status") == "quota_hit":
            self.store.mark_harness_cooldown("codex", self._cooldown_seconds("codex"), "IQ probe hit quota", quota_hit=True)
        elif res.get("status") == "pass":
            self.store.clear_harness_cooldown("codex")
        return res

    def _should_run_codex_iq_check(self, project_id: str, st: ProjectRuntimeState) -> tuple[bool, str]:
        every_n = int(self.cfg.guardrails.codex_iq_check_every_n_rounds or 0)
        if every_n <= 0:
            return False, ""
        latest = self.store.load_codex_iq_latest()
        if not latest:
            return True, "initial baseline Codex IQ check"
        if str(latest.get("status") or "") in ("degraded", "warn", "error", "quota_hit"):
            return True, f"previous IQ probe status was {latest.get('status')}"
        iq_ts = self._parse_iso_ts(str(latest.get("timestamp") or ""))
        if iq_ts > 0 and (time.time() - iq_ts) >= 7200:
            return True, "periodic 2h Codex IQ check"
        runs = self.store.list_runs(project_id, limit=50)
        codex_since = sum(
            1
            for r in runs
            if str(r.get("worker_harness") or "").lower() == "codex"
            and self._parse_iso_ts(str(r.get("finished_at") or r.get("started_at") or "")) > iq_ts
        )
        if codex_since >= every_n:
            return True, f"reached {codex_since} Codex rounds since last IQ check"
        return False, ""

    def _active_provider_label(self, worker_name: str, pool_tag: str = "", model_override: str = "") -> str:
        if pool_tag:
            return pool_tag
        if model_override:
            return model_override
        if worker_name == "dsh":
            return f"{self.cfg.harnesses.dsh_provider}/{self.cfg.harnesses.dsh_model}"
        if worker_name == "codex":
            return f"{self.cfg.harnesses.codex_model} ({self.cfg.harnesses.codex_effort})"
        if worker_name == "agy":
            return self.cfg.harnesses.agy_model
        return ""

    def _maybe_resume_salvage_patch(
        self,
        project: ProjectConfig,
        wt: RoundWorktree | None,
        *,
        patch_file: str,
        steering_text: str,
        round_num: int,
        batch_id: str = "",
    ) -> dict[str, Any] | None:
        """Auto-apply sanitized blocked/rolled-back patch via `git apply --index` into a fresh worktree (v1.10.0)."""
        if not bool(getattr(self.cfg.guardrails, "resume_from_blocked_patch", True)):
            return None
        if wt is None or not wt.active:
            return None
        p_str = str(patch_file or "").strip()
        if not p_str:
            return None
        if steering_requests_fresh_start(steering_text):
            return {
                "applied": False,
                "mode": "skipped_fresh_start",
                "patch_path": p_str,
                "patch_name": Path(p_str).name,
                "files": [],
                "shortstat": "",
                "reason": "steering_requested_fresh_start",
            }
        res = wt.apply_salvage_patch_to_index(p_str)
        if res.get("applied"):
            p_dir = self.store.project_dir(project.id)
            append_decision_tsv_row(
                p_dir,
                phase=batch_id or f"round_{round_num}",
                decision=f"R{round_num} auto-resumed blocked patch via {res['mode']}",
                why=res.get("shortstat") or f"{len(res.get('files') or [])} staged file(s)",
                evidence=res.get("patch_name") or p_str,
                result="patch_resumed",
            )
            self._emit_project_event(
                project.id,
                "patch_resumed",
                f"R{round_num} {batch_id or ''} 已自动续修阻塞补丁 ({res['mode']})".strip(),
                summary=f"已通过 git apply --index 恢复 {res.get('patch_name')}（{res.get('shortstat') or '已暂存'}），进入定点修复模式。",
                severity="info",
                data={
                    "round_id": round_num,
                    "batch_id": batch_id,
                    "mode": res["mode"],
                    "patch_name": res.get("patch_name") or "",
                    "files": list(res.get("files") or [])[:15],
                },
            )
        return res

    def _apply_convergence_and_deadlock_arbitration(
        self,
        *,
        project: ProjectConfig,
        exec_project: ProjectConfig,
        state: ProjectRuntimeState,
        verdict_obj: AuditorVerdict,
        metrics_after: dict[str, Any],
        git_diff: str,
        regressions: list[str],
        has_new_commit: bool,
        worker_name: str,
        auditor_name: str,
        round_num: int,
        batch_id: str,
        reject_history: list[dict[str, Any]],
        prompts_dir: Path,
        logs_dir: Path,
        cancel_ev: threading.Event,
        on_pid: Any = None,
        extra_dirs: list[str] | None = None,
    ) -> tuple[AuditorVerdict, dict[str, Any], list[dict[str, Any]]]:
        """Run P0/P1/P2 convergence gate, moving-goalpost oscillation detection, and R2 heterogeneous deadlock arbitration (v1.10.0)."""
        hard_ok = bool(metrics_after.get("hard_gates_passed"))
        conv_on = bool(getattr(self.cfg.guardrails, "review_convergence_mode", True))
        arb_on = bool(getattr(self.cfg.guardrails, "auto_arbitrate_on_review_deadlock", True))
        updated_hist = [dict(x) for x in (reject_history or []) if isinstance(x, dict)][-4:]

        # 1. P0/P1/P2 deterministic convergence gate (P2-only with green hard gates -> park & release!)
        conv_res = apply_p2_convergence_gate(
            verdict_obj,
            hard_gates_passed=hard_ok,
            regressions=regressions,
            has_code_change=has_new_commit,
            enabled=conv_on,
        )
        if conv_res.get("overridden"):
            parked_p2 = list(conv_res.get("parked_p2") or [])
            append_decision_tsv_row(
                self.store.project_dir(project.id),
                phase=batch_id or f"round_{round_num}",
                decision=f"R{round_num} P2-only convergence gate released patch",
                why="; ".join(parked_p2[:3])[:180],
                evidence=f"0 P0/P1 blockers, {len(parked_p2)} P2 parked",
                result="p2_converged",
            )
            self._emit_project_event(
                project.id,
                "p2_converged",
                f"R{round_num} {batch_id or ''} P2 收敛门禁放行".strip(),
                summary=f"硬门禁全绿且无 P0/P1 阻断，已自动将 {len(parked_p2)} 条 P2 建议转入 parked_followups 并合入主干。",
                severity="success",
                data={"round_id": round_num, "batch_id": batch_id, "parked_p2": parked_p2[:6]},
            )
            return verdict_obj, {"mode": "p2_advisory_override", "parked_p2": parked_p2}, updated_hist

        # 2. Track consecutive green-gate rejections & run moving-goalpost oscillation detection + R2 heterogeneous arbitration
        if verdict_obj.verdict == "correct" and hard_ok and not regressions and has_new_commit and auditor_name:
            cls = conv_res.get("classification") or classify_verdict_findings(verdict_obj)
            rej_entry = {
                "round": round_num,
                "auditor": auditor_name,
                "summary": (verdict_obj.reason or "")[:360],
                "blocking_issues": list(cls.get("blocking") or [verdict_obj.correction_prompt or verdict_obj.reason])[:4],
                "diff_insertions": count_diff_insertions(git_diff),
                "hard_gates_passed": True,
            }
            updated_hist = [*updated_hist, rej_entry][-4:]

            osc_hit, osc_reason = detect_review_oscillation(updated_hist)
            deadlock_hit = len(updated_hist) >= 2
            trigger_reason = (
                f"移动球门震荡：{osc_reason}"
                if osc_hit
                else (f"连续 {len(updated_hist)} 轮 0-Token 硬门禁全绿仍被复核退回（僵局仲裁）" if deadlock_hit else "")
            )
            if arb_on and trigger_reason:
                arb_slot = select_arbitrator_slot(
                    project,
                    self.store.load_harnesses(),
                    self._installed_map(),
                    worker_harness=worker_name,
                    auditor_harness=auditor_name,
                    zcode_pool_has_ready=self._pool_ready_flag(),
                )
                if arb_slot is not None:
                    arb_h = str(arb_slot["harness"])
                    arb_model = str(arb_slot.get("model_override") or "")
                    arb_effort = str(arb_slot.get("effort_override") or "")
                    arb_prompt = build_deadlock_arbitration_prompt(
                        exec_project,
                        state,
                        metrics_after,
                        git_diff,
                        worker_harness=worker_name,
                        rejecting_auditor=auditor_name,
                        latest_rejection_verdict=verdict_obj.to_dict(),
                        reject_history=updated_hist,
                        trigger_reason=trigger_reason,
                    )
                    arb_prompt_file = prompts_dir / f"round_{round_num}_arbitrator_{arb_h}.md"
                    arb_log_file = logs_dir / f"round_{round_num}_arbitrator_{arb_h}.log"
                    atomic_write_text(arb_prompt_file, arb_prompt)
                    self.store.mark_harness_used(arb_h)
                    arb_out = self.harnesses.run_auditor(
                        harness=arb_h,
                        repo_path=exec_project.repo_path,
                        prompt_file=arb_prompt_file,
                        prompt_text=arb_prompt,
                        schema_path=Path(self.cfg.schema_path),
                        log_path=arb_log_file,
                        timeout_seconds=self.cfg.guardrails.auditor_timeout_minutes * 60,
                        cancel_event=cancel_ev,
                        on_pid=on_pid,
                        extra_dirs=extra_dirs,
                        model_override=arb_model,
                        effort_override=arb_effort or "high",
                    )
                    if arb_out.structured_json:
                        arb_v = AuditorVerdict.from_dict(arb_out.structured_json)
                        apply_p2_convergence_gate(
                            arb_v,
                            hard_gates_passed=hard_ok,
                            regressions=regressions,
                            has_code_change=has_new_commit,
                            enabled=conv_on,
                        )
                        if arb_v.verdict in ("continue", "done"):
                            merged_parked = list(verdict_obj.parked_followups or [])
                            seen_p = {x.strip().lower() for x in merged_parked if x.strip()}
                            for pf in list(arb_v.parked_followups or []):
                                if pf.strip().lower() not in seen_p:
                                    seen_p.add(pf.strip().lower())
                                    merged_parked.append(pf)
                            verdict_obj.verdict = "continue"
                            verdict_obj.drift_detected = False
                            verdict_obj.correction_prompt = ""
                            verdict_obj.parked_followups = merged_parked
                            verdict_obj.reason = (
                                f"[R2 异构仲裁 ({arb_h}) 放行 · {trigger_reason}] {arb_v.reason}"
                            ).strip()
                            if arb_v.findings:
                                verdict_obj.findings = list(arb_v.findings)
                            arb_meta = {
                                "triggered": True,
                                "arbitrator": arb_h,
                                "ruling": "release",
                                "trigger_reason": trigger_reason,
                                "oscillation": osc_hit,
                                "log_path": str(arb_log_file),
                            }
                            append_decision_tsv_row(
                                self.store.project_dir(project.id),
                                phase=batch_id or f"round_{round_num}",
                                decision=f"R{round_num} R2 arbitrator ({arb_h}) released deadlock",
                                why=f"{trigger_reason} | {arb_v.reason[:120]}",
                                evidence=arb_log_file.name,
                                result="arbitrated_merge",
                            )
                            self._emit_project_event(
                                project.id,
                                "deadlock_arbitrated",
                                f"R{round_num} {batch_id or ''} R2 异构仲裁 ({arb_h}) 放行合入".strip(),
                                summary=f"{trigger_reason}；独立仲裁 {arb_h} 判定无 P0/P1 真缺陷，已放行合入。",
                                severity="success",
                                data={"round_id": round_num, "batch_id": batch_id, **arb_meta},
                            )
                            return verdict_obj, arb_meta, updated_hist
                        else:
                            if arb_v.correction_prompt:
                                verdict_obj.correction_prompt = arb_v.correction_prompt
                            if arb_v.findings:
                                verdict_obj.findings = list(arb_v.findings)
                            verdict_obj.reason = (
                                f"[R2 异构仲裁 ({arb_h}) 维持退回 · {trigger_reason}] {arb_v.reason}"
                            ).strip()
                            arb_meta = {
                                "triggered": True,
                                "arbitrator": arb_h,
                                "ruling": "uphold_reject",
                                "trigger_reason": trigger_reason,
                                "oscillation": osc_hit,
                                "log_path": str(arb_log_file),
                            }
                            append_decision_tsv_row(
                                self.store.project_dir(project.id),
                                phase=batch_id or f"round_{round_num}",
                                decision=f"R{round_num} R2 arbitrator ({arb_h}) upheld rejection",
                                why=f"{trigger_reason} | {arb_v.reason[:120]}",
                                evidence=arb_log_file.name,
                                result="arbitrated_reject",
                            )
                            self._emit_project_event(
                                project.id,
                                "deadlock_arbitrated",
                                f"R{round_num} {batch_id or ''} R2 异构仲裁 ({arb_h}) 维持退回".strip(),
                                summary=f"独立仲裁 {arb_h} 确认存在 P0/P1 真缺陷，已锁定收敛修复清单。",
                                severity="warn",
                                data={"round_id": round_num, "batch_id": batch_id, **arb_meta},
                            )
                            return verdict_obj, arb_meta, updated_hist

        return verdict_obj, {}, updated_hist

    def run_single_round(self, project_id: str, batch_id: str = "") -> RoundRecord:
        project = self._get_project(project_id)
        cancel_ev = self._cancel_worker_events.setdefault(project_id, threading.Event())
        cancel_ev.clear()

        started_at = now_iso()
        t0 = time.monotonic()

        with self._acquire_related_repo_locks(project):
            st = self.store.load_project_state(project)
            consumed_steering = st.manual_steering
            round_num = st.round_count + 1

            # Resolve optional sub-batch item (deterministic ordered queue with scope guard)
            batch_items, _ = load_batches(project, self.store.project_dir(project_id))
            active_batch: BatchItem | None = None
            if batch_items:
                target_bid = (batch_id or st.resume_batch_id or "").strip()
                active_batch = pick_next_batch(batch_items, resume_batch_id=target_bid)
                if active_batch is None:
                    if all(b.status == "done" for b in batch_items):
                        st.status = "done"
                        st.active_phase = ""
                        st.active_batch_id = ""
                        st.blocking_reason = ""
                        self.store.save_project_state(st)
                        raise RuntimeError("所有子批已全部完成（done）")
                    st.status = "human_blocked"
                    st.active_phase = ""
                    st.blocking_reason = "没有满足前置依赖的待执行子批（存在阻塞或依赖未完成）"
                    self.store.save_project_state(st)
                    raise RuntimeError(st.blocking_reason)
                active_batch.status = "running"
                save_batches(project, self.store.project_dir(project_id), batch_items)
                st.active_batch_id = active_batch.id
                st.resume_batch_id = active_batch.id
                st.active_role = active_batch.role
                batch_goal = f"[子批 {active_batch.id} · {active_batch.module} · {active_batch.role}] {active_batch.title}"
                if active_batch.goal:
                    batch_goal += f"：{active_batch.goal}"
                if active_batch.allowed_paths:
                    batch_goal += f"（严格路径白名单：{', '.join(active_batch.allowed_paths)}，严禁修改白名单外文件）"
                st.next_slice = batch_goal
                st.failure_history = list(active_batch.failure_history or [])
                st.review_reject_history = list(active_batch.review_reject_history or [])
                if active_batch.last_patch_file:
                    st.last_patch_file = active_batch.last_patch_file
                    st.last_patch_base_head = active_batch.last_patch_base_head
                # Auto-upgrade to dual-engine Arena horse-racing in worktree mode when consecutive_failures >= threshold
                arena_thresh = int(getattr(self.cfg.guardrails, "arena_auto_after_failures", 2) or 0)
                if self.cfg.guardrails.worktree_isolation and (
                    active_batch.strategy in ("arena_race", "arena_best_of")
                    or (arena_thresh > 0 and int(active_batch.consecutive_failures or 0) >= arena_thresh)
                ):
                    arms = select_arena_arms(
                        project,
                        self.store.load_harnesses(),
                        self._installed_map(),
                        role=active_batch.role,
                        zcode_pool_has_ready=self._pool_ready_flag(),
                    )
                    if len(arms) >= 2:
                        return self._run_arena_dual_race_batch(project_id, active_batch, round_num, cancel_ev, arms=arms)
            else:
                st.active_batch_id = ""

            st.status = "running"
            st.active_phase = "gate"
            st.active_started_at = started_at
            st.last_error = ""
            self._save_round_state(project, st)

            # Disk guardrail
            free_gb = check_disk_free_gb(project.repo_path)
            if free_gb < self.cfg.guardrails.min_free_disk_gb:
                st.status = "human_blocked"
                st.active_phase = ""
                st.blocking_reason = f"Low disk space: {free_gb} GB < {self.cfg.guardrails.min_free_disk_gb} GB"
                self.store.save_project_state(st)
                raise RuntimeError(st.blocking_reason)

            # 1. Pre-round deterministic 0-token gate
            # Optional transactional git worktree isolation (set up BEFORE G1 scripts so
            # test side-effects never dirty main_repo and skip worktree isolation!)
            wt: RoundWorktree | None = None
            wt_used = False
            exec_project = project
            if self.cfg.guardrails.worktree_isolation:
                cand_wt = RoundWorktree(
                    main_repo=project.repo_path,
                    state_project_dir=self.store.project_dir(project_id),
                    project_id=project_id,
                    round_num=round_num,
                    extra_link_paths=self._worktree_extra_link_paths(project),
                )
                if cand_wt.setup():
                    wt = cand_wt
                    wt_used = True
                    exec_project = replace(project, repo_path=str(wt.worktree_dir))

            self._active_work_repo[project_id] = exec_project.repo_path
            try:
                metrics_before = self._run_gate(exec_project, run_scripts=True)
                self.store.save_metrics(project_id, metrics_before)
                git_before = metrics_before.get("git") or {}
                head_before = git_before.get("head", "")
                short_head_before = git_before.get("short_head", head_before[:10])
                extra_dirs = list(self._extra_dirs_for(project) or [])
                if st.last_patch_file and Path(st.last_patch_file).is_file():
                    extra_dirs.append(str(Path(st.last_patch_file).parent))
                untracked_before = snapshot_untracked_files(Path(exec_project.repo_path))

                return self._execute_round_body(
                    project=project,
                    exec_project=exec_project,
                    st=st,
                    round_num=round_num,
                    started_at=started_at,
                    t0=t0,
                    consumed_steering=consumed_steering,
                    metrics_before=metrics_before,
                    head_before=head_before,
                    short_head_before=short_head_before,
                    extra_dirs=extra_dirs or None,
                    cancel_ev=cancel_ev,
                    wt=wt,
                    wt_used=wt_used,
                    active_batch=active_batch,
                    untracked_before=untracked_before,
                )
            finally:
                self._active_work_repo.pop(project_id, None)
                if wt is not None:
                    wt.cleanup()

    def _execute_round_body(
        self,
        *,
        project: ProjectConfig,
        exec_project: ProjectConfig,
        st: ProjectRuntimeState,
        round_num: int,
        started_at: str,
        t0: float,
        consumed_steering: str,
        metrics_before: dict[str, Any],
        head_before: str,
        short_head_before: str,
        extra_dirs: list[str] | None,
        cancel_ev: threading.Event,
        wt: RoundWorktree | None,
        wt_used: bool,
        active_batch: BatchItem | None = None,
        untracked_before: set[str] | None = None,
    ) -> RoundRecord:
        project_id = project.id
        worktree_merged = False

        # 2. Select execution-layer Worker (supports both classic & flexible 4-role heterogeneous routing)
        installed = self._installed_map()
        h_states = self.store.load_harnesses()
        explicit_role = active_batch.role if active_batch is not None else ""
        worker_name, worker_reason, worker_slot_meta = select_worker_slot(
            project,
            st,
            h_states,
            installed,
            role=explicit_role,
            zcode_pool_has_ready=self._pool_ready_flag(),
        )
        resolved_role = str(worker_slot_meta.get("role") or explicit_role or "")
        worker_model_ov = str(worker_slot_meta.get("model_override") or "")
        worker_effort_ov = str(worker_slot_meta.get("effort_override") or "")
        st.active_role = resolved_role
        if not worker_name:
            st.status = "human_blocked"
            st.active_phase = ""
            st.active_provider = ""
            st.blocking_reason = f"No available Worker harness: {worker_reason}"
            self.store.save_project_state(st)
            raise RuntimeError(st.blocking_reason)

        # Optional Codex anti-degradation IQ probe
        if worker_name == "codex":
            need_iq, iq_trigger = self._should_run_codex_iq_check(project_id, st)
            if need_iq:
                st.active_phase = "iq_check"
                st.active_harness = "codex"
                st.active_provider = f"{self.cfg.harnesses.codex_model} · IQ Check"
                self._save_round_state(project, st)
                iq_res = self.run_codex_iq_check(confirm_on_suspect=True, trigger=iq_trigger, cancel_event=cancel_ev)
                if str(iq_res.get("status") or "") in ("degraded", "quota_hit"):
                    st.status = "human_blocked"
                    st.active_phase = ""
                    st.active_harness = ""
                    st.active_provider = ""
                    st.blocking_reason = f"Codex IQ probe halted round: {iq_res.get('summary', '')}"
                    self._save_round_state(project, st)
                    raise RuntimeError(st.blocking_reason)

        # Auto-apply sanitized blocked/rolled-back patch via `git apply --index` into this fresh worktree (v1.10.0)
        resumed_patch_info = self._maybe_resume_salvage_patch(
            project,
            wt,
            patch_file=st.last_patch_file,
            steering_text=consumed_steering or st.manual_steering,
            round_num=round_num,
            batch_id=(active_batch.id if active_batch is not None else ""),
        )
        salvage_patch_mode = str((resumed_patch_info or {}).get("mode") or "")

        # Build stateless Worker prompt (referencing the execution repo path)
        prompts_dir = self.store.prompts_dir(project_id)
        logs_dir = self.store.logs_dir(project_id)
        brain_sec = self._render_worker_brain_section(
            project,
            allowed_paths=(active_batch.allowed_paths if active_batch is not None else None),
            slice_hint=st.next_slice,
        )
        worker_prompt = build_worker_prompt(
            exec_project,
            st,
            metrics_before,
            round_num,
            self.cfg.guardrails.worker_timeout_minutes,
            worker_harness=worker_name,
            allowed_paths=(active_batch.allowed_paths if active_batch is not None else None),
            playbook=(active_batch.playbook if active_batch is not None else ""),
            auto_resumed_patch_info=resumed_patch_info,
            brain_section=brain_sec,
        )
        worker_prompt_file = prompts_dir / f"round_{round_num}_worker.md"
        atomic_write_text(worker_prompt_file, worker_prompt)

        def _on_pid(pid: int | None) -> None:
            cur = self.store.load_project_state(project)
            cur.active_pid = pid
            self.store.save_project_state(cur)

        # 3. Run Worker with rate-limit rotation & cross-harness failover
        worker_outcome: RunOutcome | None = None
        tried_pool_ids: set[str] = set()
        max_attempts = 4
        for attempt in range(max_attempts):
            selected_pool_entry: dict[str, str] | None = None
            personal_cfg_override: str | None = None
            provider_tag = ""

            if worker_name == "zcode" and self.zcode_pool.has_definitions():
                selected_pool_entry = self.zcode_pool.acquire(project_id, exclude_ids=tried_pool_ids)
                if selected_pool_entry is None:
                    h_states = self.store.load_harnesses()
                    fallback_w, fb_reason = select_worker(
                        project, st, h_states, installed, force_escalate=True, zcode_pool_has_ready=False
                    )
                    if fallback_w and fallback_w != "zcode":
                        worker_name = fallback_w
                        worker_reason = f"ZCode pool exhausted -> {fb_reason}"
                    else:
                        st.status = "human_blocked"
                        st.active_phase = ""
                        st.blocking_reason = "All ZCode pool keys rate-limited and no escalation worker available"
                        self._save_round_state(project, st)
                        raise RuntimeError(st.blocking_reason)
                else:
                    provider_tag = selected_pool_entry["name"]
                    personal_cfg_override = self.zcode_pool.write_provider_config_file(
                        selected_pool_entry,
                        self.store.project_dir(project_id) / "zcode_provider_config.json",
                    )

            st.active_phase = "worker"
            st.active_harness = worker_name
            st.active_provider = self._active_provider_label(worker_name, provider_tag, model_override=worker_model_ov)
            suffix = f"_{selected_pool_entry['id']}" if selected_pool_entry else ""
            st.last_worker_log = str(logs_dir / f"round_{round_num}_worker_{worker_name}{suffix}.log")
            self._save_round_state(project, st)
            self.store.mark_harness_used(worker_name)

            try:
                worker_outcome = self.harnesses.run_worker(
                    harness=worker_name,
                    repo_path=exec_project.repo_path,
                    prompt_file=worker_prompt_file,
                    prompt_text=worker_prompt,
                    log_path=Path(st.last_worker_log),
                    timeout_seconds=self.cfg.guardrails.worker_timeout_minutes * 60,
                    enable_headless_browser=project.enable_headless_browser,
                    zcode_provider_id=project.zcode_provider_id,
                    personal_provider_config_override=personal_cfg_override,
                    abort_on_rate_limit_hits=self.cfg.guardrails.zcode_max_429_before_rotate if worker_name == "zcode" else 0,
                    cancel_event=cancel_ev,
                    on_pid=_on_pid,
                    extra_dirs=extra_dirs,
                    model_override=worker_model_ov,
                    effort_override=self._effective_worker_effort(worker_effort_ov),
                    idle_timeout_seconds=self.cfg.guardrails.worker_idle_timeout_seconds,
                    zero_edit_timeout_seconds=self.cfg.guardrails.zero_edit_stall_minutes * 60,
                    base_head=head_before,
                    role=resolved_role,
                )
            finally:
                if selected_pool_entry is not None:
                    self.zcode_pool.release(selected_pool_entry["id"], project_id)

            if worker_outcome.cancelled or worker_outcome.timed_out:
                break

            if worker_outcome.quota_hit:
                if worker_name == "zcode" and selected_pool_entry is not None:
                    tried_pool_ids.add(selected_pool_entry["id"])
                    self.zcode_pool.mark_rate_limited(
                        selected_pool_entry["id"],
                        self._cooldown_seconds("zcode"),
                        f"429/rate-limit on {selected_pool_entry['name']}",
                    )
                    if attempt + 1 < max_attempts:
                        worker_reason = f"rotated after 429 on {selected_pool_entry['name']}"
                        continue
                else:
                    self.store.mark_harness_cooldown(
                        worker_name,
                        self._cooldown_seconds(worker_name),
                        worker_outcome.error_message or "Quota or rate limit detected",
                        quota_hit=True,
                    )
                    if attempt + 1 < max_attempts:
                        h_states = self.store.load_harnesses()
                        next_worker, reason2 = select_worker(
                            project,
                            st,
                            h_states,
                            installed,
                            force_escalate=st.pending_escalation,
                            zcode_pool_has_ready=self._pool_ready_flag(exclude_ids=tried_pool_ids),
                        )
                        if next_worker and next_worker != worker_name:
                            worker_name = next_worker
                            worker_reason = f"failover after quota hit: {reason2}"
                            continue
            break

        assert worker_outcome is not None

        if worker_outcome.cancelled:
            if wt is not None and wt.active:
                patch_p = wt.export_patch(exclude_paths=project.protected_paths)
                if patch_p:
                    st.last_patch_file = patch_p
                    st.last_patch_base_head = wt.base_head
            st.round_count = round_num
            st.last_worker = worker_name
            st.last_run_at = now_iso()
            st.active_phase = ""
            st.active_harness = ""
            st.active_provider = ""
            st.active_started_at = ""
            st.active_pid = None
            st.status = "paused"
            self._save_round_state(project, st)
            cancel_verdict = AuditorVerdict(
                verdict="cancelled",
                progress_pct=float((st.last_verdict or {}).get("progress_pct", 0.0)),
                progress_range=str((st.last_verdict or {}).get("progress_range", "")),
                drift_detected=False,
                next_slice=st.next_slice,
                correction_prompt="",
                reason="Round cancelled by operator.",
                blocking_reason="",
            )
            rec = RoundRecord(
                round_id=round_num,
                project_id=project_id,
                started_at=started_at,
                finished_at=now_iso(),
                worker_harness=worker_name,
                auditor_harness="",
                head_before=short_head_before,
                head_after=short_head_before,
                worker_exit_code=worker_outcome.exit_code,
                worker_timed_out=False,
                quota_hit=False,
                progress_made=False,
                regressions=[],
                verdict=cancel_verdict.to_dict(),
                worker_log=worker_outcome.log_path,
                auditor_log="",
                duration_seconds=round(time.monotonic() - t0, 1),
                worker_usage=dict(worker_outcome.usage or {}),
                worktree_used=wt_used,
                worktree_merged=False,
            )
            self.store.append_run(rec)
            return rec

        # 4. Post-round deterministic hard gate (runs inside isolated worktree when active; includes scope & guard_ports)
        st.active_phase = "gate"
        st.active_harness = ""
        self._save_round_state(project, st)
        batch_allowed = active_batch.allowed_paths if active_batch is not None else []
        metrics_after = self._run_gate(
            exec_project,
            run_scripts=True,
            allowed_paths=batch_allowed,
            head_before=head_before,
            ignore_untracked=untracked_before,
            verified_clean_base=bool(metrics_before.get("hard_gates_passed")),
            role=resolved_role,
            playbook=(active_batch.playbook if active_batch is not None else project.default_playbook),
            run_verify_ui=True,
        )
        git_after = metrics_after.get("git") or {}
        sum_after = metrics_after.get("summary") or {}
        # Host-side worktree commit fallback: sandboxed Workers (e.g. dsh) cannot write
        # main_repo/.git/worktrees/<round>/index.lock; when G2 hard gates pass cleanly
        # with zero static/protected/scope violations, commit on the isolated worktree branch
        # BEFORE Auditor review (master stays 100% untouched until Auditor approves merge).
        if (
            wt is not None
            and wt.active
            and not worker_outcome.cancelled
            and bool(metrics_after.get("hard_gates_passed"))
            and int(sum_after.get("protected_dirty_count", 0)) == 0
            and int(sum_after.get("scope_violations_count", 0)) == 0
            and int(sum_after.get("static_violations_total", 0)) == 0
            and (int(git_after.get("tracked_dirty_count", 0)) > 0 or int(git_after.get("untracked_count", 0)) > 0)
        ):
            slice_hint = " ".join((st.next_slice or f"round {round_num} changes").split())[:72]
            committed_ok, _ = wt.commit_pending_changes(
                f"chore(r{round_num}): {slice_hint}",
                ignore_untracked=untracked_before,
            )
            if committed_ok:
                metrics_after = self._run_gate(
                    exec_project,
                    run_scripts=False,
                    allowed_paths=batch_allowed,
                    head_before=head_before,
                    ignore_untracked=untracked_before,
                )
                # Preserve the verified G2 script command outcomes from just seconds ago
                metrics_after["hard_gates_passed"] = True
                metrics_after["summary"] = dict(sum_after)
                git_after = metrics_after.get("git") or {}

        self.store.save_metrics(project_id, metrics_after)
        head_after = git_after.get("head", "")
        short_head_after = git_after.get("short_head", head_after[:10])

        progress_made, regressions, _delta = self._compute_progress(project, metrics_before, metrics_after)
        if int(sum_after.get("scope_violations_count", 0)) > 0:
            sv = (metrics_after.get("details") or {}).get("scope_violations") or []
            regressions.append(f"Scope guard violation: {', '.join(sv[:5])}")
        git_diff = build_prioritized_git_diff(exec_project.repo_path, head_before, head_after)

        # 5. Independent read-only Judge (Auditor) with TRUE in-round failover & strict heterogeneous anti-self-audit
        h_states = self.store.load_harnesses()
        worker_eff_model = worker_model_ov or self._active_provider_label(worker_name)
        auditor_slots = select_auditor_slots(
            project,
            h_states,
            installed,
            role=resolved_role,
            worker_harness=worker_name,
            worker_model=worker_eff_model,
            zcode_pool_has_ready=self._pool_ready_flag(),
        )
        verdict_obj: AuditorVerdict | None = None
        auditor_name: str | None = None
        auditor_model_used = ""
        auditor_log_path = str(logs_dir / f"round_{round_num}_auditor_none.log")
        auditor_usage: dict[str, int] = {}
        auditor_failures: list[str] = []

        usage_line = f"usage: {worker_outcome.usage}\n" if worker_outcome.usage else ""
        wt_line = f"worktree_isolated={wt_used}\n" if wt_used else ""
        role_line = f"role={resolved_role}, batch_id={active_batch.id if active_batch else '-'}\n" if (resolved_role or active_batch) else ""
        worker_summary = (
            f"harness={worker_name} ({worker_reason}), exit_code={worker_outcome.exit_code}, "
            f"timed_out={worker_outcome.timed_out}, quota_hit={worker_outcome.quota_hit}\n"
            f"{role_line}{wt_line}{usage_line}"
            f"Output tail:\n{worker_outcome.output_text[-1800:]}"
        )
        auditor_prompt = build_auditor_prompt(
            project=exec_project,
            state=st,
            metrics_before=metrics_before,
            metrics_after=metrics_after,
            git_diff_summary=git_diff,
            progress_made=progress_made,
            regressions=regressions,
            worker_harness=worker_name,
            worker_outcome_summary=worker_summary,
            playbook=(active_batch.playbook if active_batch is not None else ""),
            reject_history=list(st.review_reject_history or []),
            convergence_mode=bool(getattr(self.cfg.guardrails, "review_convergence_mode", True)),
        )
        auditor_prompt_file = prompts_dir / f"round_{round_num}_auditor.md"
        atomic_write_text(auditor_prompt_file, auditor_prompt)

        for cand_slot in auditor_slots:
            cand_auditor = str(cand_slot["harness"])
            cand_aud_model = str(cand_slot.get("model_override") or "")
            cand_aud_effort = str(cand_slot.get("effort_override") or "")
            auditor_name = cand_auditor
            auditor_model_used = cand_aud_model or self._active_provider_label(cand_auditor)
            auditor_log_path = str(logs_dir / f"round_{round_num}_auditor_{cand_auditor}.log")
            st.active_phase = "auditor"
            st.active_harness = cand_auditor
            st.active_provider = auditor_model_used
            st.last_auditor_log = auditor_log_path
            self._save_round_state(project, st)
            self.store.mark_harness_used(cand_auditor)

            eff_aud_effort = self._choose_auditor_effort(
                cand_aud_effort,
                hard_gates_passed=bool(metrics_after.get("hard_gates_passed")),
                regressions=regressions,
                diff_len=len(git_diff),
                difficulty=st.next_slice_difficulty,
            )
            aud_outcome = self.harnesses.run_auditor(
                harness=cand_auditor,
                repo_path=exec_project.repo_path,
                prompt_file=auditor_prompt_file,
                prompt_text=auditor_prompt,
                schema_path=Path(self.cfg.schema_path),
                log_path=Path(auditor_log_path),
                timeout_seconds=self.cfg.guardrails.auditor_timeout_minutes * 60,
                cancel_event=cancel_ev,
                on_pid=_on_pid,
                extra_dirs=extra_dirs,
                model_override=cand_aud_model,
                effort_override=eff_aud_effort,
            )
            if aud_outcome.quota_hit:
                self.store.mark_harness_cooldown(
                    cand_auditor,
                    self._cooldown_seconds(cand_auditor),
                    "Auditor quota or rate limit hit",
                    quota_hit=True,
                )
            if aud_outcome.structured_json:
                verdict_obj = AuditorVerdict.from_dict(aud_outcome.structured_json)
                auditor_usage = dict(aud_outcome.usage or {})
                break
            auditor_failures.append(
                f"{cand_auditor}(exit={aud_outcome.exit_code}, to={aud_outcome.timed_out}, quota={aud_outcome.quota_hit})"
            )

        if verdict_obj is None:
            fail_detail = "; ".join(auditor_failures) if auditor_failures else "no auditor available"
            verdict_obj = AuditorVerdict(
                verdict="correct" if regressions else "continue",
                progress_pct=float((st.last_verdict or {}).get("progress_pct", 0.0)),
                progress_range=str((st.last_verdict or {}).get("progress_range", "")),
                drift_detected=bool(regressions),
                next_slice=st.next_slice or "Continue with the next incomplete bounded slice",
                correction_prompt="; ".join(regressions) if regressions else "",
                reason=f"所有可用裁判均未返回有效 JSON（{fail_detail}），已回退至确定性硬门禁结果。",
                blocking_reason="",
            )

        # 6. Hard-gate override: NEVER accept `done` while required hard gates fail
        if verdict_obj.verdict == "done" and not metrics_after.get("hard_gates_passed"):
            verdict_obj.verdict = "correct"
            verdict_obj.drift_detected = True
            verdict_obj.correction_prompt = (
                (verdict_obj.correction_prompt + " ").strip()
                + "Hard gates have NOT all passed (hard_gates_passed=false). Fix remaining blockers before claiming done."
            ).strip()
            verdict_obj.reason = "[Hard-Gate Blocked Done] " + verdict_obj.reason

        # 6.2 P0/P1/P2 severity convergence gate + moving-goalpost oscillation detection + R2 heterogeneous deadlock arbitration
        has_new_commit_any = bool(head_after and head_before and head_after != head_before)
        verdict_obj, arb_meta, updated_rej_hist = self._apply_convergence_and_deadlock_arbitration(
            project=project,
            exec_project=exec_project,
            state=st,
            verdict_obj=verdict_obj,
            metrics_after=metrics_after,
            git_diff=git_diff,
            regressions=regressions,
            has_new_commit=has_new_commit_any,
            worker_name=worker_name,
            auditor_name=auditor_name or "",
            round_num=round_num,
            batch_id=(active_batch.id if active_batch is not None else ""),
            reject_history=list(st.review_reject_history or []),
            prompts_dir=prompts_dir,
            logs_dir=logs_dir,
            cancel_ev=cancel_ev,
            on_pid=_on_pid,
            extra_dirs=extra_dirs,
        )
        st.review_reject_history = updated_rej_hist

        # 6.5 Transactional worktree commit/rollback/supervised-hold decision (protects main branch from broken/dirty rounds)
        awaiting_supervised_approval = False
        if wt is not None and wt.active:
            wt_dirty = int(git_after.get("tracked_dirty_count", 0))
            has_new_commit = bool(head_after and head_before and head_after != head_before)
            eligible_to_merge = (
                bool(metrics_after.get("hard_gates_passed"))
                and not regressions
                and verdict_obj.verdict in ("continue", "done")
                and has_new_commit
                and wt_dirty == 0
            )
            if eligible_to_merge:
                if self._effective_merge_mode(project, active_batch) == "supervised":
                    sup_info = wt.prepare_supervised_branch()
                    if sup_info:
                        awaiting_supervised_approval = True
                        self._record_supervised_approval(
                            project,
                            round_num=round_num,
                            batch=active_batch,
                            sup_info=sup_info,
                            worker_name=worker_name,
                            auditor_name=auditor_name or "",
                            verdict_obj=verdict_obj,
                            metrics_after=metrics_after,
                        )
                        st.last_patch_file = ""
                        st.last_patch_base_head = ""
                        st.review_reject_history = []
                        short_head_after = short_head_before
                        verdict_obj.reason = "[Supervised 待人工审批合入] " + verdict_obj.reason
                else:
                    merged_ok, merge_msg = wt.merge_into_main()
                    if merged_ok:
                        worktree_merged = True
                        st.last_patch_file = ""
                        st.last_patch_base_head = ""
                        st.review_reject_history = []
                    else:
                        patch_p = wt.export_patch(exclude_paths=project.protected_paths)
                        st.last_patch_file = patch_p
                        st.last_patch_base_head = wt.base_head if patch_p else ""
                        short_head_after = short_head_before
                        verdict_obj.verdict = "correct"
                        verdict_obj.reason = f"[Worktree Merge Failed: {merge_msg}] " + verdict_obj.reason
                        progress_made = False
            else:
                patch_p = wt.export_patch(exclude_paths=project.protected_paths)
                st.last_patch_file = patch_p
                st.last_patch_base_head = wt.base_head if patch_p else ""
                if (wt.last_patch_meta or {}).get("skipped_sensitive"):
                    self._emit_project_event(
                        project_id,
                        "blocked_patch_sensitive",
                        f"R{round_num} 阻塞补丁命中敏感模式，已跳过落盘",
                        summary="检测到私钥或不可安全脱敏凭据，拒绝将未脱敏补丁写入磁盘。",
                        severity="warn",
                    )
                if bool(getattr(project, "brain_enabled", True)):
                    auto_record_round_gotcha(
                        self.store.project_dir(project_id),
                        round_id=round_num,
                        batch_id=(active_batch.id if active_batch is not None else ""),
                        allowed_paths=batch_allowed,
                        blockers=list(metrics_after.get("hard_gate_blockers") or []),
                        regressions=regressions,
                        correction_prompt=verdict_obj.correction_prompt,
                        reason=verdict_obj.reason,
                    )
                short_head_after = short_head_before
                if has_new_commit or wt_dirty > 0:
                    verdict_obj.reason = verdict_obj.reason + "（隔离 worktree 已自动回滚，主分支保持干净未受污染）"
                clean_metrics = self._run_gate(project, run_scripts=False)
                clean_metrics["hard_gates_passed"] = metrics_before.get("hard_gates_passed", True)
                clean_metrics["summary"] = metrics_before.get("summary", clean_metrics.get("summary", {}))
                self.store.save_metrics(project_id, clean_metrics)

        # 7. Deterministic progress stabilization
        prev_pct_raw = (st.last_verdict or {}).get("progress_pct")
        prev_pct_val = float(prev_pct_raw) if isinstance(prev_pct_raw, (int, float)) else None
        stabilize_progress_verdict(
            verdict_obj,
            prev_pct=prev_pct_val,
            progress_made=progress_made,
            regressions=regressions,
            hard_gates_passed=bool(metrics_after.get("hard_gates_passed")),
        )

        # 8. Escalation & circuit breaker
        if awaiting_supervised_approval or (progress_made and not regressions and (not wt_used or worktree_merged)):
            st.consecutive_no_progress = 0
            st.pending_escalation = False
        else:
            st.consecutive_no_progress += 1

        need_escalate = (
            verdict_obj.verdict == "escalate_worker"
            or bool(regressions)
            or st.consecutive_no_progress >= self.cfg.guardrails.max_consecutive_no_progress
        )
        if need_escalate:
            if (
                worker_name == project.routing.escalation_worker
                and st.consecutive_no_progress >= self.cfg.guardrails.max_consecutive_no_progress + 1
            ):
                verdict_obj.verdict = "human_blocked"
                verdict_obj.blocking_reason = (
                    verdict_obj.blocking_reason
                    or f"Escalated worker ({worker_name}) stalled for {st.consecutive_no_progress} rounds: {'; '.join(regressions)}"
                )
            else:
                st.pending_escalation = True

        # Update sub-batch status if this round executed a queued batch
        if active_batch is not None:
            b_list, _ = load_batches(project, self.store.project_dir(project_id))
            for b in b_list:
                if b.id == active_batch.id:
                    if awaiting_supervised_approval:
                        b.status = "awaiting_approval"
                        b.last_error = ""
                        b.last_patch_file = ""
                        b.last_patch_base_head = ""
                        b.consecutive_failures = 0
                        b.review_reject_history = []
                    elif bool(metrics_after.get("hard_gates_passed")) and not regressions and verdict_obj.verdict in ("continue", "done") and (not wt_used or worktree_merged):
                        if self._is_batch_unchecked_in_progress(project, b.id):
                            b.status = "pending"
                            b.last_commit = short_head_after
                            b.last_error = f"切片 {short_head_after} 已合入主分支，但 {project.progress_file} 中 {b.id} 尚未勾选 [x]，继续下一切片收口"
                            b.escalate_to = ""
                            b.consecutive_failures = 0
                        else:
                            b.status = "done"
                            b.last_commit = short_head_after
                            b.last_error = ""
                            b.last_patch_file = ""
                            b.last_patch_base_head = ""
                            b.escalate_to = ""
                            b.consecutive_failures = 0
                            b.failure_history = []
                            b.review_reject_history = []
                            if b.strategy == "arena_race":
                                b.strategy = "auto"
                    elif verdict_obj.verdict == "human_blocked":
                        b.status = "blocked"
                        b.last_error = verdict_obj.blocking_reason or verdict_obj.reason
                        b.last_patch_file = st.last_patch_file or b.last_patch_file
                        b.last_patch_base_head = st.last_patch_base_head or b.last_patch_base_head
                        b.review_reject_history = list(st.review_reject_history or [])
                        b.escalate_to = ""
                    else:
                        b.consecutive_failures = int(b.consecutive_failures or 0) + 1
                        err_sig = f"[r{round_num}/{worker_name}] {(verdict_obj.correction_prompt or verdict_obj.reason)[:140]}"
                        b.failure_history = [*(b.failure_history or []), err_sig][-4:]
                        b.review_reject_history = list(st.review_reject_history or [])
                        if st.last_patch_file:
                            b.last_patch_file = st.last_patch_file
                            b.last_patch_base_head = st.last_patch_base_head
                        b.status = "pending"
                        b.last_error = verdict_obj.correction_prompt or verdict_obj.reason
                        if (
                            verdict_obj.verdict == "escalate_worker"
                            or worker_outcome.timed_out
                            or worker_outcome.exit_code != 0
                            or (worker_name == "dsh" and verdict_obj.verdict == "correct")
                        ):
                            b.escalate_to = self._resolve_fallback_target(project, worker_name, verdict_obj.recommended_worker)
                    break
            save_batches(project, self.store.project_dir(project_id), b_list)
            nxt_b = pick_next_batch(b_list)
            st.resume_batch_id = nxt_b.id if nxt_b else ""
            if b_list and all(b.status == "done" for b in b_list) and bool(metrics_after.get("hard_gates_passed")):
                verdict_obj.verdict = "done"
                verdict_obj.progress_pct = 100.0
                verdict_obj.progress_range = "100%"
            elif nxt_b is not None and verdict_obj.verdict == "done":
                # Batch succeeded, but more batches remain in queue -> keep loop moving
                verdict_obj.verdict = "continue"

        enrich_verdict_findings(
            verdict_obj,
            worker_exit_code=worker_outcome.exit_code,
            worker_timed_out=worker_outcome.timed_out,
            quota_hit=worker_outcome.quota_hit,
            regressions=regressions,
            hard_gates_passed=bool(metrics_after.get("hard_gates_passed")),
            hard_gate_blockers=list(metrics_after.get("hard_gate_blockers") or []),
            worktree_used=wt_used,
            worktree_merged=worktree_merged,
        )

        # Persist updated state
        st.round_count = round_num
        st.last_worker = worker_name
        st.last_auditor = auditor_name or ""
        st.last_verdict = verdict_obj.to_dict()
        st.last_head = short_head_after
        st.last_run_at = now_iso()
        st.next_slice = verdict_obj.next_slice or st.next_slice
        st.pending_correction = verdict_obj.correction_prompt if verdict_obj.verdict in ("correct", "escalate_worker") else ""
        st.next_slice_difficulty = "routine" if verdict_obj.verdict == "done" else verdict_obj.slice_difficulty
        st.recommended_worker = "" if verdict_obj.verdict == "done" else verdict_obj.recommended_worker
        st.active_phase = ""
        st.active_harness = ""
        st.active_role = ""
        st.active_batch_id = ""
        st.active_provider = ""
        st.active_started_at = ""
        st.active_pid = None

        if verdict_obj.verdict == "done":
            st.status = "done"
            st.blocking_reason = ""
        elif verdict_obj.verdict == "human_blocked":
            st.status = "human_blocked"
            st.blocking_reason = verdict_obj.blocking_reason or verdict_obj.reason
        else:
            st.status = "idle"

        self._save_round_state(project, st, consumed_steering=consumed_steering)

        rec = RoundRecord(
            round_id=round_num,
            project_id=project_id,
            started_at=started_at,
            finished_at=now_iso(),
            worker_harness=worker_name,
            auditor_harness=auditor_name or "",
            head_before=short_head_before,
            head_after=short_head_after,
            worker_exit_code=worker_outcome.exit_code,
            worker_timed_out=worker_outcome.timed_out,
            quota_hit=worker_outcome.quota_hit,
            progress_made=progress_made,
            regressions=regressions,
            verdict=verdict_obj.to_dict(),
            worker_log=worker_outcome.log_path,
            auditor_log=auditor_log_path,
            duration_seconds=round(time.monotonic() - t0, 1),
            worker_usage=dict(worker_outcome.usage or {}),
            auditor_usage=auditor_usage,
            worktree_used=wt_used,
            worktree_merged=worktree_merged,
            slice_difficulty=verdict_obj.slice_difficulty,
            role=resolved_role,
            batch_id=active_batch.id if active_batch else "",
            worker_model=worker_eff_model,
            auditor_model=auditor_model_used,
            arbitration=arb_meta,
            salvage_patch_mode=salvage_patch_mode,
        )
        self.store.append_run(rec)
        append_decision_tsv_row(
            self.store.project_dir(project_id),
            phase=active_batch.id if active_batch else f"round_{round_num}",
            decision=f"R{round_num} ({worker_name}->{auditor_name or '-'}) verdict={verdict_obj.verdict}",
            why=verdict_obj.reason[:180],
            evidence=f"commit {short_head_after}" if short_head_after != short_head_before else f"log {Path(worker_outcome.log_path).name}",
            result="merged" if (worktree_merged or short_head_after != short_head_before) else ("reverted" if wt_used else verdict_obj.verdict),
        )
        ev_kind = "round_merged" if (worktree_merged or short_head_after != short_head_before) else "round_reverted"
        ev_sev = "success" if ev_kind == "round_merged" else "warn"
        if verdict_obj.verdict == "done":
            ev_kind = "done"
            ev_sev = "success"
        elif verdict_obj.verdict == "human_blocked":
            ev_kind = "human_blocked"
            ev_sev = "error"
        self._emit_project_event(
            project_id,
            ev_kind,
            f"R{round_num} {active_batch.id if active_batch else ''} {verdict_obj.verdict} ({worker_name}→{auditor_name or '-'})".strip(),
            summary=verdict_obj.reason[:260],
            severity=ev_sev,
            data={
                "round_id": round_num,
                "batch_id": active_batch.id if active_batch else "",
                "worker": worker_name,
                "auditor": auditor_name or "",
                "verdict": verdict_obj.verdict,
                "progress_pct": verdict_obj.progress_pct,
                "head_after": short_head_after,
                "merged": bool(worktree_merged or short_head_after != short_head_before),
                "duration_seconds": rec.duration_seconds,
            },
        )
        return rec

    def _allocate_round_num(self, project: ProjectConfig) -> int:
        with self._lock:
            st = self.store.load_project_state(project)
            cur_max = max(int(st.round_count or 0), int(self._round_seq.get(project.id, 0)))
            nxt = cur_max + 1
            self._round_seq[project.id] = nxt
            return nxt

    def _set_lane_info(self, project_id: str, batch_id: str, **updates: Any) -> None:
        with self._lock:
            proj_lanes = self._active_lanes.setdefault(project_id, {})
            slot = proj_lanes.setdefault(batch_id, {"batch_id": batch_id})
            slot.update(updates)
            self._overview_rev += 1

    def _clear_lane_info(self, project_id: str, batch_id: str) -> None:
        with self._lock:
            proj_lanes = self._active_lanes.get(project_id)
            if proj_lanes:
                proj_lanes.pop(batch_id, None)
                if not proj_lanes:
                    self._active_lanes.pop(project_id, None)
            self._overview_rev += 1

    def _sync_lanes_to_state(self, project: ProjectConfig) -> None:
        """Mirror the primary active lane onto ProjectRuntimeState for backward-compatible topology/cards."""
        with self._lock:
            lanes = list((self._active_lanes.get(project.id) or {}).values())
            if not lanes:
                return
            lanes.sort(key=lambda x: int(x.get("round_num") or 0))
            lead = lanes[0]
            st = self.store.load_project_state(project)
            st.status = "running"
            st.active_batch_id = str(lead.get("batch_id") or "")
            st.active_role = str(lead.get("role") or "")
            st.active_phase = str(lead.get("phase") or "worker")
            st.active_harness = str(lead.get("harness") or "")
            st.active_provider = str(lead.get("provider") or "")
            st.active_started_at = str(lead.get("started_at") or st.active_started_at)
            if lead.get("batch_id"):
                st.next_slice = f"[子批 {lead['batch_id']} · {lead.get('role') or 'backend'}] {lead.get('title') or ''}".strip()
            if lead.get("worker_log"):
                st.last_worker_log = str(lead["worker_log"])
            if lead.get("auditor_log"):
                st.last_auditor_log = str(lead["auditor_log"])
            self.store.save_project_state(st)

    def _run_parallel_batch_round(
        self,
        project_id: str,
        batch: BatchItem,
        round_num: int,
        cancel_ev: threading.Event,
        borrowed_worker: tuple[str, str, str] | None = None,
    ) -> RoundRecord:
        """Execute one isolated sub-batch in its own Worktree, then serialize through Rebase + Gate + Merge Queue."""
        project = self._get_project(project_id)
        arena_thresh = int(getattr(self.cfg.guardrails, "arena_auto_after_failures", 2) or 0)
        if batch.strategy in ("arena_race", "arena_best_of") or (
            arena_thresh > 0 and int(batch.consecutive_failures or 0) >= arena_thresh
        ):
            arms = select_arena_arms(
                project,
                self.store.load_harnesses(),
                self._installed_map(),
                role=batch.role,
                zcode_pool_has_ready=self._pool_ready_flag(),
            )
            if len(arms) >= 2:
                return self._run_arena_dual_race_batch(project_id, batch, round_num, cancel_ev, arms=arms)

        started_at = now_iso()
        t0 = time.monotonic()

        batch_goal = f"[子批 {batch.id} · {batch.module} · {batch.role}] {batch.title}"
        if batch.goal:
            batch_goal += f"：{batch.goal}"
        if batch.allowed_paths:
            batch_goal += f"（严格路径白名单：{', '.join(batch.allowed_paths)}，严禁修改白名单外文件；当前为多 Worktree 并发模式，严禁触碰其他子批负责的源码文件）"

        self._set_lane_info(
            project_id,
            batch.id,
            round_num=round_num,
            title=batch.title,
            role=batch.role,
            phase="gate",
            harness="",
            planned_harness=self._predict_batch_worker_harness(project, batch),
            provider="",
            started_at=started_at,
            worktree_dir="",
            worker_log="",
            auditor_log="",
            pid=None,
        )
        self._sync_lanes_to_state(project)

        # Disk guardrail
        free_gb = check_disk_free_gb(project.repo_path)
        if free_gb < self.cfg.guardrails.min_free_disk_gb:
            self._clear_lane_info(project_id, batch.id)
            raise RuntimeError(f"Low disk space: {free_gb} GB < {self.cfg.guardrails.min_free_disk_gb} GB")

        # 1. Briefly acquire in-process merge lock ONLY to snapshot base state and create an isolated RoundWorktree
        wt: RoundWorktree | None = None
        lane_state: ProjectRuntimeState
        with self._project_merge_lock(project_id):
            base_st = self.store.load_project_state(project)
            lane_state = ProjectRuntimeState.from_dict(base_st.to_dict(), project_id)
            lane_state.active_batch_id = batch.id
            lane_state.active_role = batch.role
            lane_state.next_slice = batch_goal
            lane_state.pending_correction = batch.last_error or ""
            lane_state.last_patch_file = batch.last_patch_file or ""
            lane_state.last_patch_base_head = batch.last_patch_base_head or ""
            lane_state.failure_history = list(batch.failure_history or [])
            lane_state.review_reject_history = list(batch.review_reject_history or [])
            lane_state.active_started_at = started_at
            lane_state.pending_escalation = bool(batch.escalate_to)
            lane_state.recommended_worker = batch.escalate_to or ""
            cand_wt = RoundWorktree(
                main_repo=project.repo_path,
                state_project_dir=self.store.project_dir(project_id),
                project_id=project_id,
                round_num=round_num,
                extra_link_paths=self._worktree_extra_link_paths(project),
            )
            if not cand_wt.setup():
                # Cleanly revert batch status to pending if worktree could not be created
                b_list, _ = load_batches(project, self.store.project_dir(project_id))
                for b in b_list:
                    if b.id == batch.id and b.status == "running":
                        b.status = "pending"
                        b.last_error = f"Worktree setup skipped: {cand_wt.skip_reason}"
                save_batches(project, self.store.project_dir(project_id), b_list)
                self._clear_lane_info(project_id, batch.id)
                raise RuntimeError(f"Parallel lane {batch.id} requires clean worktree: {cand_wt.skip_reason}")
            wt = cand_wt

        exec_project = replace(project, repo_path=str(wt.worktree_dir))
        self._set_lane_info(project_id, batch.id, worktree_dir=str(wt.worktree_dir))
        worktree_merged = False

        try:
            # 2. Isolated G1 pre-gate: skip redundant full test scripts when base HEAD was already gate-verified
            quick_before = self._run_gate(exec_project, run_scripts=False)
            git_before = quick_before.get("git") or {}
            head_before = git_before.get("head", "")
            cached_g1 = (
                self._get_verified_head_metrics(project_id, head_before)
                if int(git_before.get("tracked_dirty_count", 0)) == 0
                else None
            )
            if cached_g1 is not None:
                metrics_before = dict(cached_g1)
                metrics_before["git"] = git_before
                metrics_before["g1_reused_verified_head"] = True
            else:
                metrics_before = self._run_gate_bounded(exec_project, run_scripts=True)
                self._record_verified_head(project_id, metrics_before)
                git_before = metrics_before.get("git") or {}
                head_before = git_before.get("head", "")
            short_head_before = git_before.get("short_head", head_before[:10])
            extra_dirs = list(self._extra_dirs_for(project) or [])
            if lane_state.last_patch_file and Path(lane_state.last_patch_file).is_file():
                extra_dirs.append(str(Path(lane_state.last_patch_file).parent))
            untracked_before = snapshot_untracked_files(Path(exec_project.repo_path))

            # Auto-apply sanitized blocked/rolled-back patch via `git apply --index` into this fresh lane worktree (v1.10.0)
            resumed_patch_info = self._maybe_resume_salvage_patch(
                project,
                wt,
                patch_file=lane_state.last_patch_file,
                steering_text=lane_state.manual_steering,
                round_num=round_num,
                batch_id=batch.id,
            )
            salvage_patch_mode = str((resumed_patch_info or {}).get("mode") or "")

            # 3. Select Worker for this batch's role (honoring idle-role borrowing when active)
            installed = self._installed_map()
            h_states = self.store.load_harnesses()
            if borrowed_worker and borrowed_worker[0] and not lane_state.pending_escalation:
                worker_name = borrowed_worker[0]
                worker_model_ov = borrowed_worker[1]
                worker_effort_ov = borrowed_worker[2]
                resolved_role = batch.role or "backend"
                worker_reason = f"idle_role_borrowing ({resolved_role} -> {worker_name})"
                is_fallback_lane = False
            else:
                worker_name, worker_reason, worker_slot_meta = select_worker_slot(
                    project,
                    lane_state,
                    h_states,
                    installed,
                    role=batch.role,
                    zcode_pool_has_ready=self._pool_ready_flag(),
                )
                resolved_role = str(worker_slot_meta.get("role") or batch.role or "")
                worker_model_ov = str(worker_slot_meta.get("model_override") or "")
                worker_effort_ov = str(worker_slot_meta.get("effort_override") or "")
                is_fallback_lane = bool(worker_slot_meta.get("is_fallback"))
            if not worker_name:
                raise RuntimeError(f"No available Worker harness for {batch.id}: {worker_reason}")

            prompts_dir = self.store.prompts_dir(project_id)
            logs_dir = self.store.logs_dir(project_id)
            lane_brain_sec = self._render_worker_brain_section(
                project,
                allowed_paths=batch.allowed_paths,
                slice_hint=lane_state.next_slice,
            )
            worker_prompt = build_worker_prompt(
                exec_project,
                lane_state,
                metrics_before,
                round_num,
                self.cfg.guardrails.worker_timeout_minutes,
                worker_harness=worker_name,
                allowed_paths=batch.allowed_paths,
                playbook=batch.playbook,
                auto_resumed_patch_info=resumed_patch_info,
                brain_section=lane_brain_sec,
            )
            worker_prompt_file = prompts_dir / f"round_{round_num}_worker.md"
            atomic_write_text(worker_prompt_file, worker_prompt)

            def _on_lane_pid(pid: int | None) -> None:
                self._set_lane_info(project_id, batch.id, pid=pid)

            worker_outcome: RunOutcome | None = None
            tried_pool_ids: set[str] = set()
            max_attempts = 4
            for attempt in range(max_attempts):
                selected_pool_entry: dict[str, str] | None = None
                personal_cfg_override: str | None = None
                provider_tag = ""
                if worker_name == "zcode" and self.zcode_pool.has_definitions():
                    selected_pool_entry = self.zcode_pool.acquire(f"{project_id}:{batch.id}", exclude_ids=tried_pool_ids)
                    if selected_pool_entry is None:
                        h_states = self.store.load_harnesses()
                        fallback_w, fb_reason = select_worker(
                            project, lane_state, h_states, installed, force_escalate=True, zcode_pool_has_ready=False
                        )
                        if fallback_w and fallback_w != "zcode":
                            worker_name = fallback_w
                            worker_reason = f"ZCode pool exhausted -> {fb_reason}"
                        else:
                            raise RuntimeError(f"All ZCode pool keys rate-limited for {batch.id}")
                    else:
                        provider_tag = selected_pool_entry["name"]
                        personal_cfg_override = self.zcode_pool.write_provider_config_file(
                            selected_pool_entry,
                            self.store.project_dir(project_id) / f"zcode_provider_config_{batch.id}.json",
                        )

                eff_provider = self._active_provider_label(worker_name, provider_tag, model_override=worker_model_ov)
                suffix = f"_{selected_pool_entry['id']}" if selected_pool_entry else ""
                worker_log_path = str(logs_dir / f"round_{round_num}_worker_{worker_name}{suffix}.log")
                self._set_lane_info(
                    project_id,
                    batch.id,
                    phase="worker",
                    harness=worker_name,
                    provider=eff_provider,
                    worker_log=worker_log_path,
                    is_fallback=is_fallback_lane,
                )
                self._sync_lanes_to_state(project)
                self.store.mark_harness_used(worker_name)

                try:
                    worker_outcome = self.harnesses.run_worker(
                        harness=worker_name,
                        repo_path=exec_project.repo_path,
                        prompt_file=worker_prompt_file,
                        prompt_text=worker_prompt,
                        log_path=Path(worker_log_path),
                        timeout_seconds=self.cfg.guardrails.worker_timeout_minutes * 60,
                        enable_headless_browser=project.enable_headless_browser,
                        zcode_provider_id=project.zcode_provider_id,
                        personal_provider_config_override=personal_cfg_override,
                        abort_on_rate_limit_hits=self.cfg.guardrails.zcode_max_429_before_rotate if worker_name == "zcode" else 0,
                        cancel_event=cancel_ev,
                        on_pid=_on_lane_pid,
                        extra_dirs=extra_dirs or None,
                        model_override=worker_model_ov,
                        effort_override=self._effective_worker_effort(worker_effort_ov),
                        idle_timeout_seconds=self.cfg.guardrails.worker_idle_timeout_seconds,
                        zero_edit_timeout_seconds=self.cfg.guardrails.zero_edit_stall_minutes * 60,
                        base_head=head_before,
                        role=resolved_role,
                    )
                finally:
                    if selected_pool_entry is not None:
                        self.zcode_pool.release(selected_pool_entry["id"], f"{project_id}:{batch.id}")

                if worker_outcome.cancelled or worker_outcome.timed_out:
                    break
                if worker_outcome.quota_hit:
                    if worker_name == "zcode" and selected_pool_entry is not None:
                        tried_pool_ids.add(selected_pool_entry["id"])
                        self.zcode_pool.mark_rate_limited(
                            selected_pool_entry["id"],
                            self._cooldown_seconds("zcode"),
                            f"429/rate-limit on {selected_pool_entry['name']}",
                        )
                        if attempt + 1 < max_attempts:
                            continue
                    else:
                        self.store.mark_harness_cooldown(
                            worker_name,
                            self._cooldown_seconds(worker_name),
                            worker_outcome.error_message or "Quota or rate limit detected",
                            quota_hit=True,
                        )
                        if attempt + 1 < max_attempts:
                            h_states = self.store.load_harnesses()
                            next_w, r2 = select_worker(
                                project,
                                lane_state,
                                h_states,
                                installed,
                                force_escalate=True,
                                zcode_pool_has_ready=self._pool_ready_flag(exclude_ids=tried_pool_ids),
                            )
                            if next_w and next_w != worker_name:
                                worker_name = next_w
                                worker_reason = f"failover after quota hit: {r2}"
                                continue
                elif worker_outcome.exit_code != 0 and detect_transient_upstream_error(
                    (worker_outcome.output_text or "") + "\n" + (worker_outcome.error_message or ""),
                    worker_outcome.exit_code,
                    timed_out=worker_outcome.timed_out,
                    codex_jsonl=(worker_name == "codex"),
                ):
                    self.store.mark_harness_cooldown(
                        worker_name,
                        min(180, self._cooldown_seconds(worker_name)),
                        worker_outcome.error_message or "Upstream 502/503/504 transient service outage",
                        quota_hit=False,
                    )
                    if attempt + 1 < max_attempts:
                        h_states = self.store.load_harnesses()
                        next_w, r2 = select_worker(
                            project,
                            lane_state,
                            h_states,
                            installed,
                            force_escalate=True,
                            zcode_pool_has_ready=self._pool_ready_flag(exclude_ids=tried_pool_ids),
                        )
                        if next_w and next_w != worker_name:
                            worker_name = next_w
                            worker_reason = f"failover after transient upstream outage: {r2}"
                            continue
                break

            assert worker_outcome is not None

            if worker_outcome.cancelled:
                patch_p = wt.export_patch(exclude_paths=project.protected_paths)
                with self._project_merge_lock(project_id):
                    b_list, _ = load_batches(project, self.store.project_dir(project_id))
                    for b in b_list:
                        if b.id == batch.id:
                            b.status = "pending"
                            b.last_error = "Cancelled by operator"
                            if patch_p:
                                b.last_patch_file = patch_p
                                b.last_patch_base_head = wt.base_head
                    save_batches(project, self.store.project_dir(project_id), b_list)
                    st_cur = self.store.load_project_state(project)
                    st_cur.round_count = max(st_cur.round_count, round_num)
                    if patch_p:
                        st_cur.last_patch_file = patch_p
                    self.store.save_project_state(st_cur)
                cancel_v = AuditorVerdict(
                    verdict="cancelled",
                    progress_pct=float((lane_state.last_verdict or {}).get("progress_pct", 0.0)),
                    progress_range=str((lane_state.last_verdict or {}).get("progress_range", "")),
                    drift_detected=False,
                    next_slice=lane_state.next_slice,
                    correction_prompt="",
                    reason=f"Parallel lane {batch.id} cancelled by operator.",
                    blocking_reason="",
                )
                rec = RoundRecord(
                    round_id=round_num,
                    project_id=project_id,
                    started_at=started_at,
                    finished_at=now_iso(),
                    worker_harness=worker_name,
                    auditor_harness="",
                    head_before=short_head_before,
                    head_after=short_head_before,
                    worker_exit_code=worker_outcome.exit_code,
                    worker_timed_out=False,
                    quota_hit=False,
                    progress_made=False,
                    regressions=[],
                    verdict=cancel_v.to_dict(),
                    worker_log=worker_outcome.log_path,
                    auditor_log="",
                    duration_seconds=round(time.monotonic() - t0, 1),
                    worker_usage=dict(worker_outcome.usage or {}),
                    worktree_used=True,
                    worktree_merged=False,
                    role=resolved_role,
                    batch_id=batch.id,
                    worker_model=worker_model_ov or self._active_provider_label(worker_name),
                )
                self.store.append_run(rec)
                return rec

            # 4. Isolated G2 post-gate inside this lane's worktree
            self._set_lane_info(project_id, batch.id, phase="gate", harness="")
            self._sync_lanes_to_state(project)
            # Fast-path zero-diff detection: if Worker timed out / failed with ZERO new commits and ZERO dirty/untracked
            # changes, skip the expensive 4-minute G2 build+test rerun and skip wasting an auditor call — immediately
            # escalate this batch to a stronger engine on the next round.
            quick_metrics = self._run_gate(
                exec_project,
                run_scripts=False,
                allowed_paths=batch.allowed_paths,
                head_before=head_before,
                ignore_untracked=untracked_before,
            )
            quick_git = quick_metrics.get("git") or {}
            quick_sum = quick_metrics.get("summary") or {}
            zero_code_change = (
                (quick_git.get("head", "") == head_before)
                and int(quick_git.get("tracked_dirty_count", 0)) == 0
                and int(quick_git.get("untracked_count", 0)) == 0
                and int(quick_sum.get("scope_violations_count", 0)) == 0
            )
            if zero_code_change and (worker_outcome.timed_out or worker_outcome.exit_code != 0):
                metrics_after = quick_metrics
                metrics_after["hard_gates_passed"] = bool(metrics_before.get("hard_gates_passed", True))
                metrics_after["summary"] = dict(metrics_before.get("summary") or quick_sum)
            else:
                metrics_after = self._run_gate_bounded(
                    exec_project,
                    run_scripts=True,
                    allowed_paths=batch.allowed_paths,
                    head_before=head_before,
                    ignore_untracked=untracked_before,
                    verified_clean_base=(cached_g1 is not None),
                    role=resolved_role,
                    playbook=batch.playbook,
                    run_verify_ui=True,
                )
            git_after = metrics_after.get("git") or {}
            sum_after = metrics_after.get("summary") or {}
            if (
                not worker_outcome.cancelled
                and bool(metrics_after.get("hard_gates_passed"))
                and int(sum_after.get("protected_dirty_count", 0)) == 0
                and int(sum_after.get("scope_violations_count", 0)) == 0
                and int(sum_after.get("static_violations_total", 0)) == 0
                and (int(git_after.get("tracked_dirty_count", 0)) > 0 or int(git_after.get("untracked_count", 0)) > 0)
            ):
                slice_hint = " ".join((batch.title or f"batch {batch.id}").split())[:72]
                committed_ok, _ = wt.commit_pending_changes(
                    f"chore(r{round_num}/{batch.id}): {slice_hint}",
                    ignore_untracked=untracked_before,
                )
                if committed_ok:
                    metrics_after = self._run_gate(
                        exec_project,
                        run_scripts=False,
                        allowed_paths=batch.allowed_paths,
                        head_before=head_before,
                        ignore_untracked=untracked_before,
                    )
                    metrics_after["hard_gates_passed"] = True
                    metrics_after["summary"] = dict(sum_after)
                    git_after = metrics_after.get("git") or {}

            head_after = git_after.get("head", "")
            short_head_after = git_after.get("short_head", head_after[:10])
            progress_made, regressions, _delta = self._compute_progress(project, metrics_before, metrics_after)
            if int(sum_after.get("scope_violations_count", 0)) > 0:
                sv = (metrics_after.get("details") or {}).get("scope_violations") or []
                regressions.append(f"Scope guard violation: {', '.join(sv[:5])}")
            git_diff = build_prioritized_git_diff(exec_project.repo_path, head_before, head_after)

            # 5. Isolated Independent Read-Only Auditor Review (runs concurrently across lanes)
            # Zero-diff timeout/error fast-fail: skip paying an Auditor round when Worker produced zero edits.
            h_states = self.store.load_harnesses()
            worker_eff_model = worker_model_ov or self._active_provider_label(worker_name)
            verdict_obj: AuditorVerdict | None = None
            auditor_name: str | None = None
            auditor_model_used = ""
            auditor_log_path = str(logs_dir / f"round_{round_num}_auditor_none.log")
            auditor_usage: dict[str, int] = {}
            auditor_failures: list[str] = []

            if zero_code_change and (worker_outcome.timed_out or worker_outcome.exit_code != 0):
                esc_target = self._resolve_fallback_target(project, worker_name)
                verdict_obj = AuditorVerdict(
                    verdict="escalate_worker",
                    progress_pct=float((lane_state.last_verdict or {}).get("progress_pct", 0.0)),
                    progress_range=str((lane_state.last_verdict or {}).get("progress_range", "")),
                    drift_detected=False,
                    next_slice=lane_state.next_slice,
                    correction_prompt=(
                        f"上轮 Worker ({worker_name}) 超时/异常退出（exit={worker_outcome.exit_code}, timed_out={worker_outcome.timed_out}）且零代码改动，已跳过重复 G2/裁判并自动升级由 {esc_target} 接管。"
                        "请在前 5 分钟内完成定向取证，立即进入编码、单测与提交，避免陷入长循环探索。"
                    ),
                    reason=f"Worker {worker_name} 超时/异常退出（exit={worker_outcome.exit_code}, timed_out={worker_outcome.timed_out}）且零代码改动，已 0-Token 快速回滚并升级至 {esc_target}。",
                    blocking_reason="",
                    slice_difficulty="hard",
                    recommended_worker=esc_target,
                )
            else:
                auditor_slots = select_auditor_slots(
                    project,
                    h_states,
                    installed,
                    role=resolved_role,
                    worker_harness=worker_name,
                    worker_model=worker_eff_model,
                    zcode_pool_has_ready=self._pool_ready_flag(),
                )

                usage_line = f"usage: {worker_outcome.usage}\n" if worker_outcome.usage else ""
                worker_summary = (
                    f"harness={worker_name} ({worker_reason}), exit_code={worker_outcome.exit_code}, "
                    f"timed_out={worker_outcome.timed_out}, quota_hit={worker_outcome.quota_hit}\n"
                    f"role={resolved_role}, batch_id={batch.id}, parallel_lane=True\n"
                    f"worktree_isolated=True\n{usage_line}"
                    f"Output tail:\n{worker_outcome.output_text[-1800:]}"
                )
                auditor_prompt = build_auditor_prompt(
                    project=exec_project,
                    state=lane_state,
                    metrics_before=metrics_before,
                    metrics_after=metrics_after,
                    git_diff_summary=git_diff,
                    progress_made=progress_made,
                    regressions=regressions,
                    worker_harness=worker_name,
                    worker_outcome_summary=worker_summary,
                    playbook=batch.playbook,
                    reject_history=list(lane_state.review_reject_history or []),
                    convergence_mode=bool(getattr(self.cfg.guardrails, "review_convergence_mode", True)),
                )
                auditor_prompt_file = prompts_dir / f"round_{round_num}_auditor.md"
                atomic_write_text(auditor_prompt_file, auditor_prompt)

                for cand_slot in auditor_slots:
                    cand_auditor = str(cand_slot["harness"])
                    cand_aud_model = str(cand_slot.get("model_override") or "")
                    cand_aud_effort = str(cand_slot.get("effort_override") or "")
                    auditor_name = cand_auditor
                    auditor_model_used = cand_aud_model or self._active_provider_label(cand_auditor)
                    auditor_log_path = str(logs_dir / f"round_{round_num}_auditor_{cand_auditor}.log")
                    self._set_lane_info(
                        project_id,
                        batch.id,
                        phase="auditor",
                        harness=cand_auditor,
                        provider=auditor_model_used,
                        auditor_log=auditor_log_path,
                    )
                    self._sync_lanes_to_state(project)
                    self.store.mark_harness_used(cand_auditor)

                    eff_aud_effort = self._choose_auditor_effort(
                        cand_aud_effort,
                        hard_gates_passed=bool(metrics_after.get("hard_gates_passed")),
                        regressions=regressions,
                        diff_len=len(git_diff),
                        difficulty=lane_state.next_slice_difficulty,
                    )
                    aud_outcome = self.harnesses.run_auditor(
                        harness=cand_auditor,
                        repo_path=exec_project.repo_path,
                        prompt_file=auditor_prompt_file,
                        prompt_text=auditor_prompt,
                        schema_path=Path(self.cfg.schema_path),
                        log_path=Path(auditor_log_path),
                        timeout_seconds=self.cfg.guardrails.auditor_timeout_minutes * 60,
                        cancel_event=cancel_ev,
                        on_pid=_on_lane_pid,
                        extra_dirs=extra_dirs or None,
                        model_override=cand_aud_model,
                        effort_override=eff_aud_effort,
                    )
                    if aud_outcome.quota_hit:
                        self.store.mark_harness_cooldown(
                            cand_auditor,
                            self._cooldown_seconds(cand_auditor),
                            "Auditor quota or rate limit hit",
                            quota_hit=True,
                        )
                    if aud_outcome.structured_json:
                        verdict_obj = AuditorVerdict.from_dict(aud_outcome.structured_json)
                        auditor_usage = dict(aud_outcome.usage or {})
                        break
                    auditor_failures.append(
                        f"{cand_auditor}(exit={aud_outcome.exit_code}, to={aud_outcome.timed_out}, quota={aud_outcome.quota_hit})"
                    )

            if verdict_obj is None:
                fail_detail = "; ".join(auditor_failures) if auditor_failures else "no auditor available"
                verdict_obj = AuditorVerdict(
                    verdict="correct" if regressions else "continue",
                    progress_pct=float((lane_state.last_verdict or {}).get("progress_pct", 0.0)),
                    progress_range=str((lane_state.last_verdict or {}).get("progress_range", "")),
                    drift_detected=bool(regressions),
                    next_slice=lane_state.next_slice,
                    correction_prompt="; ".join(regressions) if regressions else "",
                    reason=f"所有可用裁判均未返回有效 JSON（{fail_detail}），已回退至确定性硬门禁结果。",
                    blocking_reason="",
                )

            if verdict_obj.verdict == "done" and not metrics_after.get("hard_gates_passed"):
                verdict_obj.verdict = "correct"
                verdict_obj.drift_detected = True
                verdict_obj.reason = "[Hard-Gate Blocked Done] " + verdict_obj.reason

            # 5.5 P0/P1/P2 severity convergence gate + moving-goalpost oscillation detection + R2 heterogeneous deadlock arbitration
            has_new_commit = bool(head_after and head_before and head_after != head_before)
            verdict_obj, arb_meta, updated_lane_rej_hist = self._apply_convergence_and_deadlock_arbitration(
                project=project,
                exec_project=exec_project,
                state=lane_state,
                verdict_obj=verdict_obj,
                metrics_after=metrics_after,
                git_diff=git_diff,
                regressions=regressions,
                has_new_commit=has_new_commit,
                worker_name=worker_name,
                auditor_name=auditor_name or "",
                round_num=round_num,
                batch_id=batch.id,
                reject_history=list(lane_state.review_reject_history or []),
                prompts_dir=prompts_dir,
                logs_dir=logs_dir,
                cancel_ev=cancel_ev,
                on_pid=_on_lane_pid,
                extra_dirs=extra_dirs or None,
            )

            # 6. OPTIMISTIC LOCK-FREE REBASE & ATOMIC CAS MERGE:
            # Rebase onto moved main AND run full 0-Token post-rebase G2 OUTSIDE `_project_merge_lock` so sibling
            # lanes never queue behind a 3.5-minute mutex! Acquire `_project_merge_lock` ONLY for the <50ms CAS
            # fast-forward check (`wt.merge_into_main()`), retrying up to 3 times if main moves concurrently.
            self._set_lane_info(project_id, batch.id, phase="merging", harness="")
            self._sync_lanes_to_state(project)
            wt_dirty = int(git_after.get("tracked_dirty_count", 0))
            eligible_to_merge = (
                bool(metrics_after.get("hard_gates_passed"))
                and not regressions
                and verdict_obj.verdict in ("continue", "done")
                and has_new_commit
                and wt_dirty == 0
            )
            merge_failure_reason = ""
            trunk_churn_deferred = False
            rebase_skip_note = ""
            awaiting_supervised_approval = False
            if eligible_to_merge:
                max_merge_attempts = 3
                for merge_attempt in range(max_merge_attempts):
                    reb_ok, rebased, reb_msg = wt.rebase_onto_main()
                    if not reb_ok:
                        merge_failure_reason = f"[Merge Queue Rebase Conflict: {reb_msg}] "
                        break
                    if rebased:
                        # pstack `patch-id` + impact-aware post-rebase verification:
                        # 1. `docs_only_skip`: code patch-id unchanged & trunk only edited PROGRESS.md / disjoint leaf tests -> 0s skip!
                        # 2. `disjoint_targeted`: code patch-id unchanged & uncoupled modules -> fast build + `vitest related`!
                        # 3. `full_reverify`: shared/coupled code or config changed -> full 100% G2 suite!
                        impact = str((wt.last_rebase_meta or {}).get("impact_level") or "full_reverify")
                        if impact == "docs_only_skip":
                            prev_sum_ok = dict(metrics_after.get("summary") or {})
                            metrics_rebase = self._run_gate(
                                exec_project,
                                run_scripts=False,
                                allowed_paths=batch.allowed_paths,
                                head_before=wt.base_head,
                                ignore_untracked=untracked_before,
                                verified_clean_base=True,
                            )
                            if (
                                int((metrics_rebase.get("summary") or {}).get("protected_dirty_count", 0)) == 0
                                and int((metrics_rebase.get("summary") or {}).get("scope_violations_count", 0)) == 0
                                and int((metrics_rebase.get("summary") or {}).get("static_violations_total", 0)) == 0
                            ):
                                metrics_rebase["hard_gates_passed"] = True
                                metrics_rebase["summary"] = prev_sum_ok
                                rebase_skip_note = "patch-id identical & docs-only trunk delta (0s smart skip)"
                        elif impact == "disjoint_targeted":
                            comb_paths = list((wt.last_rebase_meta or {}).get("combined_code_files") or [])
                            metrics_rebase = self._run_gate_bounded(
                                exec_project,
                                run_scripts=True,
                                allowed_paths=batch.allowed_paths,
                                head_before=wt.base_head,
                                ignore_untracked=untracked_before,
                                verified_clean_base=True,
                                targeted_related_only_paths=comb_paths or None,
                            )
                            rebase_skip_note = f"patch-id identical & disjoint modules ({len(comb_paths)} files targeted check)"
                        else:
                            metrics_rebase = self._run_gate_bounded(
                                exec_project,
                                run_scripts=True,
                                allowed_paths=batch.allowed_paths,
                                head_before=wt.base_head,
                                ignore_untracked=untracked_before,
                                verified_clean_base=True,
                            )
                        if not metrics_rebase.get("hard_gates_passed"):
                            blockers_str = "; ".join(metrics_rebase.get("hard_gate_blockers") or [])
                            merge_failure_reason = f"[Post-Rebase Hard-Gate Failed: {blockers_str}] "
                            break
                        metrics_after = metrics_rebase

                    # Supervised autonomy mode (Noodle-inspired): hold verified branch for human sign-off instead of auto ff-merge
                    if self._effective_merge_mode(project, batch) == "supervised":
                        sup_info = wt.prepare_supervised_branch()
                        if sup_info:
                            awaiting_supervised_approval = True
                            with self._project_merge_lock(project_id):
                                self._record_supervised_approval(
                                    project,
                                    round_num=round_num,
                                    batch=batch,
                                    sup_info=sup_info,
                                    worker_name=worker_name,
                                    auditor_name=auditor_name or "",
                                    verdict_obj=verdict_obj,
                                    metrics_after=metrics_after,
                                )
                            break

                    # Short <50ms atomic CAS fast-forward inside `_project_merge_lock`
                    retry_cas = False
                    with self._project_merge_lock(project_id):
                        merged_ok, merge_msg = wt.merge_into_main()
                        if merged_ok:
                            worktree_merged = True
                            short_head_after = merge_msg[:10]
                            self.store.save_metrics(project_id, metrics_after)
                            self._record_verified_head(project_id, metrics_after, head_override=merge_msg)
                        elif "main repo HEAD moved" in merge_msg:
                            if merge_attempt + 1 < max_merge_attempts:
                                retry_cas = True
                            else:
                                # pstack autopilot-full Step 5: hold & re-sequence after 3rd trunk-move rebase without penalizing batch
                                trunk_churn_deferred = True
                        else:
                            merge_failure_reason = f"[Worktree Merge Failed: {merge_msg}] "
                    if worktree_merged or not retry_cas:
                        break

            exported_patch = "" if (worktree_merged or awaiting_supervised_approval) else wt.export_patch(exclude_paths=project.protected_paths)
            if not worktree_merged and not awaiting_supervised_approval and bool(getattr(project, "brain_enabled", True)):
                auto_record_round_gotcha(
                    self.store.project_dir(project_id),
                    round_id=round_num,
                    batch_id=batch.id,
                    allowed_paths=batch.allowed_paths,
                    blockers=list(metrics_after.get("hard_gate_blockers") or []),
                    regressions=regressions,
                    correction_prompt=verdict_obj.correction_prompt,
                    reason=merge_failure_reason or verdict_obj.reason,
                )
            if not worktree_merged and (wt.last_patch_meta or {}).get("skipped_sensitive"):
                self._emit_project_event(
                    project_id,
                    "blocked_patch_sensitive",
                    f"R{round_num} [{batch.id}] 阻塞补丁命中敏感模式，已跳过落盘",
                    summary="检测到私钥或不可安全脱敏凭据，拒绝将未脱敏补丁写入磁盘。",
                    severity="warn",
                )

            with self._project_merge_lock(project_id):
                st = self.store.load_project_state(project)
                if worktree_merged:
                    st.last_patch_file = ""
                    st.last_patch_base_head = ""
                else:
                    st.last_patch_file = exported_patch
                    st.last_patch_base_head = wt.base_head if exported_patch else ""
                    short_head_after = short_head_before
                    if merge_failure_reason:
                        verdict_obj.verdict = "correct"
                        verdict_obj.reason = merge_failure_reason + verdict_obj.reason
                        progress_made = False
                    elif has_new_commit or wt_dirty > 0:
                        verdict_obj.reason = verdict_obj.reason + "（并发隔离 worktree 已自动回滚，主分支保持干净未受污染）"

                if verdict_obj.verdict == "continue" and not has_new_commit and wt_dirty == 0 and not regressions:
                    # Guard against auditor fallback returning 'continue' on zero-diff runs without escalating
                    verdict_obj.verdict = "escalate_worker"
                    verdict_obj.recommended_worker = self._resolve_fallback_target(project, worker_name)

                # Update ONLY this batch's status in batches.json without touching sibling running batches
                b_list, _ = load_batches(project, self.store.project_dir(project_id))
                for b in b_list:
                    if b.id == batch.id:
                        if awaiting_supervised_approval:
                            b.status = "awaiting_approval"
                            b.last_error = ""
                            b.last_patch_file = ""
                            b.last_patch_base_head = ""
                            b.escalate_to = ""
                            b.consecutive_failures = 0
                            b.review_reject_history = []
                        elif worktree_merged:
                            if self._is_batch_unchecked_in_progress(project, b.id):
                                b.status = "pending"
                                b.last_commit = short_head_after
                                b.last_error = f"切片 {short_head_after} 已合入主分支，但 {project.progress_file} 中 {b.id} 尚未勾选 [x]，继续下一切片收口"
                                b.last_patch_file = ""
                                b.escalate_to = ""
                                b.consecutive_failures = 0
                            else:
                                b.status = "done"
                                b.last_commit = short_head_after
                                b.last_error = ""
                                b.last_patch_file = ""
                                b.last_patch_base_head = ""
                                b.escalate_to = ""
                                b.consecutive_failures = 0
                                b.failure_history = []
                                b.review_reject_history = []
                                if b.strategy == "arena_race":
                                    b.strategy = "auto"
                        elif trunk_churn_deferred:
                            # Trunk moved 3 times consecutively during merge prep -> re-queue cleanly without failure penalty
                            b.status = "pending"
                            b.last_patch_file = exported_patch or b.last_patch_file
                            b.last_patch_base_head = (wt.base_head if exported_patch else b.last_patch_base_head)
                            b.last_error = "主分支高频合入触发第 3 次变基避让，已无损放回队列重排（附带已验补丁热接力）"
                        elif (
                            zero_code_change
                            and (
                                worker_outcome.quota_hit
                                or detect_transient_upstream_error(
                                    (worker_outcome.output_text or "") + "\n" + (worker_outcome.error_message or ""),
                                    worker_outcome.exit_code,
                                    timed_out=worker_outcome.timed_out,
                                    codex_jsonl=(worker_name == "codex"),
                                )
                            )
                        ):
                            # Pure upstream outage / quota hit with zero edits -> re-queue without burning code-failure budget
                            b.status = "pending"
                            b.escalate_to = self._resolve_fallback_target(project, worker_name, verdict_obj.recommended_worker)
                            b.last_error = f"[{worker_name} 上游限流或 503 服务波动（零改动），已自动冷却并改派 {b.escalate_to or '备选引擎'}，不计入代码失败次数]"
                        elif verdict_obj.verdict == "human_blocked":
                            b.status = "blocked"
                            b.last_error = verdict_obj.blocking_reason or verdict_obj.reason
                            b.last_patch_file = st.last_patch_file or b.last_patch_file
                            b.last_patch_base_head = st.last_patch_base_head or b.last_patch_base_head
                            b.review_reject_history = list(updated_lane_rej_hist)
                            b.escalate_to = ""
                        else:
                            b.consecutive_failures = int(b.consecutive_failures or 0) + 1
                            err_sig = f"[r{round_num}/{worker_name}] {(verdict_obj.correction_prompt or verdict_obj.reason)[:140]}"
                            b.failure_history = [*(b.failure_history or []), err_sig][-4:]
                            b.review_reject_history = list(updated_lane_rej_hist)
                            if st.last_patch_file:
                                b.last_patch_file = st.last_patch_file
                                b.last_patch_base_head = st.last_patch_base_head
                            arena_thresh = int(getattr(self.cfg.guardrails, "arena_auto_after_failures", 2) or 0)
                            # User policy: after 2 consecutive failures, auto-upgrade next attempt to dual-engine Arena parallel race!
                            # Trip hard human_blocked circuit-breaker only if it STILL fails after the Arena upgrade (or when Arena disabled).
                            can_auto_arena = arena_thresh > 0 and b.consecutive_failures == arena_thresh and len(
                                select_arena_arms(project, self.store.load_harnesses(), self._installed_map(), role=b.role, zcode_pool_has_ready=self._pool_ready_flag())
                            ) >= 2
                            if can_auto_arena:
                                b.status = "pending"
                                b.strategy = "arena_race"
                                b.last_error = (
                                    f"[已连续 {b.consecutive_failures} 轮未合入，下轮已自动升级为 🏟 双引擎 Arena 并行赛马 + 强制前提证伪] "
                                    + (verdict_obj.correction_prompt or verdict_obj.reason)
                                )
                            elif b.consecutive_failures >= (arena_thresh + 1 if arena_thresh > 0 else 2):
                                b.status = "blocked"
                                b.last_error = f"[连续 {b.consecutive_failures} 轮（含 Arena 赛马）未合入，已自动熔断等待人工确认] " + (verdict_obj.correction_prompt or verdict_obj.reason)
                                verdict_obj.verdict = "human_blocked"
                                verdict_obj.blocking_reason = b.last_error
                            else:
                                b.status = "pending"
                                b.last_error = verdict_obj.correction_prompt or verdict_obj.reason
                                if (
                                    verdict_obj.verdict == "escalate_worker"
                                    or worker_outcome.timed_out
                                    or worker_outcome.exit_code != 0
                                    or (worker_name == "dsh" and verdict_obj.verdict == "correct")
                                ):
                                    b.escalate_to = self._resolve_fallback_target(project, worker_name, verdict_obj.recommended_worker)
                        break
                save_batches(project, self.store.project_dir(project_id), b_list)

                done_cnt = sum(1 for b in b_list if b.status == "done")
                total_cnt = len(b_list)
                if total_cnt > 0 and done_cnt == total_cnt and worktree_merged:
                    verdict_obj.verdict = "done"
                    verdict_obj.progress_pct = 100.0
                    verdict_obj.progress_range = "100%"
                else:
                    if total_cnt > 0 and worktree_merged:
                        verdict_obj.progress_pct = max(
                            float((st.last_verdict or {}).get("progress_pct", 0.0)),
                            round((done_cnt / total_cnt) * 100.0, 1),
                        )
                    if verdict_obj.verdict == "done":
                        verdict_obj.verdict = "continue"

                prev_pct_raw = (st.last_verdict or {}).get("progress_pct")
                prev_pct_val = float(prev_pct_raw) if isinstance(prev_pct_raw, (int, float)) else None
                stabilize_progress_verdict(
                    verdict_obj,
                    prev_pct=prev_pct_val,
                    progress_made=worktree_merged,
                    regressions=regressions,
                    hard_gates_passed=bool(metrics_after.get("hard_gates_passed")),
                    max_step_delta=15.0,
                )
                enrich_verdict_findings(
                    verdict_obj,
                    worker_exit_code=worker_outcome.exit_code,
                    worker_timed_out=worker_outcome.timed_out,
                    quota_hit=worker_outcome.quota_hit,
                    regressions=regressions,
                    hard_gates_passed=bool(metrics_after.get("hard_gates_passed")),
                    hard_gate_blockers=list(metrics_after.get("hard_gate_blockers") or []),
                    worktree_used=True,
                    worktree_merged=worktree_merged,
                )

                st.round_count = max(int(st.round_count or 0), round_num)
                st.last_worker = worker_name
                st.last_auditor = auditor_name or ""
                st.last_verdict = verdict_obj.to_dict()
                if worktree_merged:
                    st.last_head = short_head_after
                    st.consecutive_no_progress = 0
                st.last_run_at = now_iso()
                nxt_b = pick_next_batch(b_list)
                st.resume_batch_id = nxt_b.id if nxt_b else ""
                if total_cnt > 0 and done_cnt == total_cnt and worktree_merged:
                    st.status = "done"
                    st.blocking_reason = ""
                self.store.save_project_state(st)

                rec = RoundRecord(
                    round_id=round_num,
                    project_id=project_id,
                    started_at=started_at,
                    finished_at=now_iso(),
                    worker_harness=worker_name,
                    auditor_harness=auditor_name or "",
                    head_before=short_head_before,
                    head_after=short_head_after,
                    worker_exit_code=worker_outcome.exit_code,
                    worker_timed_out=worker_outcome.timed_out,
                    quota_hit=worker_outcome.quota_hit,
                    progress_made=worktree_merged,
                    regressions=regressions,
                    verdict=verdict_obj.to_dict(),
                    worker_log=worker_outcome.log_path,
                    auditor_log=auditor_log_path,
                    duration_seconds=round(time.monotonic() - t0, 1),
                    worker_usage=dict(worker_outcome.usage or {}),
                    auditor_usage=auditor_usage,
                    worktree_used=True,
                    worktree_merged=worktree_merged,
                    slice_difficulty=verdict_obj.slice_difficulty,
                    role=resolved_role,
                    batch_id=batch.id,
                    worker_model=worker_eff_model,
                    auditor_model=auditor_model_used,
                    arbitration=arb_meta,
                    salvage_patch_mode=salvage_patch_mode,
                )
                self.store.append_run(rec)
                why_note = verdict_obj.reason[:160]
                if rebase_skip_note:
                    why_note = f"[{rebase_skip_note}] {why_note}"[:180]
                append_decision_tsv_row(
                    self.store.project_dir(project_id),
                    phase=batch.id,
                    decision=f"R{round_num} ({worker_name}->{auditor_name or '-'}) verdict={verdict_obj.verdict}",
                    why=why_note,
                    evidence=f"commit {short_head_after}" if worktree_merged else (Path(exported_patch).name if exported_patch else f"r{round_num}"),
                    result="merged" if worktree_merged else ("deferred_churn" if trunk_churn_deferred else "reverted"),
                )
                ev_kind = "done" if (total_cnt > 0 and done_cnt == total_cnt and worktree_merged) else (
                    "round_merged" if worktree_merged else (
                        "human_blocked" if verdict_obj.verdict == "human_blocked" else "round_reverted"
                    )
                )
                ev_sev = "success" if ev_kind in ("done", "round_merged") else ("error" if ev_kind == "human_blocked" else "warn")
                self._emit_project_event(
                    project_id,
                    ev_kind,
                    f"R{round_num} [{batch.id}] {'合入主干' if worktree_merged else '回滚/重试'} ({worker_name}→{auditor_name or '-'})",
                    summary=verdict_obj.reason[:260],
                    severity=ev_sev,
                    data={
                        "round_id": round_num,
                        "batch_id": batch.id,
                        "worker": worker_name,
                        "auditor": auditor_name or "",
                        "verdict": verdict_obj.verdict,
                        "progress_pct": verdict_obj.progress_pct,
                        "head_after": short_head_after,
                        "merged": worktree_merged,
                        "done_batches": done_cnt,
                        "total_batches": total_cnt,
                        "duration_seconds": rec.duration_seconds,
                    },
                )
                return rec
        finally:
            self._clear_lane_info(project_id, batch.id)
            with self._lock:
                evs = self._lane_cancel_events.get(project_id)
                if evs:
                    evs.pop(batch.id, None)
            if wt is not None:
                wt.cleanup()

    def _run_arena_dual_race_batch(
        self,
        project_id: str,
        batch: BatchItem,
        round_num_a: int,
        cancel_ev: threading.Event,
        *,
        arms: list[dict[str, str]],
    ) -> RoundRecord:
        """Execute 2 distinct heterogeneous Worker engines concurrently in isolated Worktrees (`pstack` Arena / Race).

        Auto-triggered after `arena_auto_after_failures` (default 2) consecutive failures or when
        `batch.strategy` is `arena_race` / `arena_best_of`. First verified G2 + Heterogeneous-Auditor
        winner immediately cancels the slower arm (`arena_race`) and merges into `main`.
        """
        project = self._get_project(project_id)
        with self._lock:
            self._round_seq[project.id] = max(int(self._round_seq.get(project.id, 0)), int(round_num_a))
        round_num_b = self._allocate_round_num(project)
        arm_specs = [
            ("A", round_num_a, arms[0], f"{batch.id}#A", "arena_a"),
            ("B", round_num_b, arms[1], f"{batch.id}#B", "arena_b"),
        ]
        is_best_of = batch.strategy == "arena_best_of"
        started_at = now_iso()

        batch_goal = f"[子批 {batch.id} · {batch.module} · {batch.role} · 🏟 Arena双引擎赛马] {batch.title}"
        if batch.goal:
            batch_goal += f"：{batch.goal}"
        if batch.allowed_paths:
            batch_goal += f"（严格路径白名单：{', '.join(batch.allowed_paths)}，严禁修改白名单外文件）"

        wts: dict[str, RoundWorktree] = {}
        base_st_snapshot: dict[str, Any] = {}
        with self._project_merge_lock(project_id):
            base_st = self.store.load_project_state(project)
            base_st_snapshot = base_st.to_dict()
            for lbl, r_num, _sl, _lkey, sfx in arm_specs:
                c_wt = RoundWorktree(
                    main_repo=project.repo_path,
                    state_project_dir=self.store.project_dir(project_id),
                    project_id=project_id,
                    round_num=r_num,
                    suffix=sfx,
                    extra_link_paths=self._worktree_extra_link_paths(project),
                )
                if not c_wt.setup():
                    for prev_wt in wts.values():
                        prev_wt.cleanup()
                    raise RuntimeError(f"Arena arm {lbl} worktree setup failed: {c_wt.skip_reason}")
                wts[lbl] = c_wt

        winner_lock = threading.Lock()
        winner_claimed = threading.Event()
        arm_cancels = {"A": threading.Event(), "B": threading.Event()}
        arm_results: dict[str, dict[str, Any]] = {}

        def _forward_parent_cancel() -> None:
            while not winner_claimed.is_set() and not (arm_cancels["A"].is_set() and arm_cancels["B"].is_set()):
                if cancel_ev.is_set():
                    arm_cancels["A"].set()
                    arm_cancels["B"].set()
                    break
                time.sleep(0.3)

        threading.Thread(target=_forward_parent_cancel, daemon=True).start()

        def _execute_arm(lbl: str, r_num: int, slot: dict[str, str], lane_key: str) -> None:
            t_arm = time.monotonic()
            arm_started = now_iso()
            wt_arm = wts[lbl]
            my_cancel = arm_cancels[lbl]
            peer_cancel = arm_cancels["B" if lbl == "A" else "A"]
            w_name = slot["harness"]
            w_model_ov = slot.get("model_override") or ""
            w_effort_ov = slot.get("effort_override") or ""
            exec_proj = replace(project, repo_path=str(wt_arm.worktree_dir))

            arm_state = ProjectRuntimeState.from_dict(base_st_snapshot, project_id)
            arm_state.active_batch_id = batch.id
            arm_state.active_role = batch.role
            arm_state.next_slice = batch_goal
            arm_state.pending_correction = batch.last_error or ""
            arm_state.last_patch_file = batch.last_patch_file or ""
            arm_state.failure_history = list(batch.failure_history or [])
            arm_state.active_started_at = arm_started

            self._set_lane_info(
                project_id,
                lane_key,
                round_num=r_num,
                title=f"🏟 赛马{lbl} · {batch.title}",
                role=batch.role,
                phase="worker",
                harness=w_name,
                planned_harness=w_name,
                provider=self._active_provider_label(w_name, model_override=w_model_ov),
                started_at=arm_started,
                worktree_dir=str(wt_arm.worktree_dir),
                is_fallback=(w_name == project.routing.fallback_worker.harness),
                arena_arm=lbl,
            )
            self._sync_lanes_to_state(project)

            quick_b = self._run_gate(exec_proj, run_scripts=False)
            git_b = quick_b.get("git") or {}
            head_b = git_b.get("head", "")
            short_b = git_b.get("short_head", head_b[:10])
            cached_g1 = self._get_verified_head_metrics(project_id, head_b) if int(git_b.get("tracked_dirty_count", 0)) == 0 else None
            metrics_b = dict(cached_g1, git=git_b) if cached_g1 is not None else self._run_gate_bounded(exec_proj, run_scripts=True)
            untracked_b = snapshot_untracked_files(Path(exec_proj.repo_path))
            extra_dirs = list(self._extra_dirs_for(project) or [])

            prompts_dir = self.store.prompts_dir(project_id)
            logs_dir = self.store.logs_dir(project_id)
            w_prompt = build_worker_prompt(
                exec_proj,
                arm_state,
                metrics_b,
                r_num,
                self.cfg.guardrails.worker_timeout_minutes,
                worker_harness=w_name,
                allowed_paths=batch.allowed_paths,
                arena_arm_label=f"Arm {lbl} ({w_name}) vs Rival Arm ({arms[1 if lbl == 'A' else 0]['harness']})",
                playbook=batch.playbook,
            )
            w_prompt_file = prompts_dir / f"round_{r_num}_arena_{lbl.lower()}_worker.md"
            atomic_write_text(w_prompt_file, w_prompt)
            w_log = logs_dir / f"round_{r_num}_arena_{lbl.lower()}_worker_{w_name}.log"
            self._set_lane_info(project_id, lane_key, worker_log=str(w_log))
            self.store.mark_harness_used(w_name)

            w_out = self.harnesses.run_worker(
                harness=w_name,
                repo_path=exec_proj.repo_path,
                prompt_file=w_prompt_file,
                prompt_text=w_prompt,
                log_path=w_log,
                timeout_seconds=self.cfg.guardrails.worker_timeout_minutes * 60,
                enable_headless_browser=project.enable_headless_browser,
                cancel_event=my_cancel,
                on_pid=lambda pid: self._set_lane_info(project_id, lane_key, pid=pid),
                extra_dirs=extra_dirs or None,
                model_override=w_model_ov,
                effort_override=self._effective_worker_effort(w_effort_ov),
                idle_timeout_seconds=self.cfg.guardrails.worker_idle_timeout_seconds,
                zero_edit_timeout_seconds=self.cfg.guardrails.zero_edit_stall_minutes * 60,
                base_head=head_b,
                role=batch.role,
            )

            if w_out.cancelled or (winner_claimed.is_set() and not is_best_of):
                sup_v = AuditorVerdict(
                    verdict="cancelled",
                    progress_pct=float((arm_state.last_verdict or {}).get("progress_pct", 0.0)),
                    progress_range="",
                    drift_detected=False,
                    next_slice="",
                    correction_prompt="",
                    reason=f"Arena 赛马泳道 {lbl} ({w_name}) 已由率先通关的对手泳道抢先撞线终止（立省后续门禁与裁判耗时）。",
                    blocking_reason="",
                )
                arm_results[lbl] = {
                    "passed": False,
                    "superseded": True,
                    "round_num": r_num,
                    "started_at": arm_started,
                    "duration_s": round(time.monotonic() - t_arm, 1),
                    "worker_name": w_name,
                    "worker_model": w_model_ov or self._active_provider_label(w_name),
                    "worker_outcome": w_out,
                    "auditor_name": "",
                    "auditor_model": "",
                    "auditor_log": "",
                    "auditor_usage": {},
                    "head_before": head_b,
                    "short_head_before": short_b,
                    "head_after": head_b,
                    "short_head_after": short_b,
                    "metrics_after": metrics_b,
                    "regressions": [],
                    "verdict_obj": sup_v,
                    "diff_len": 0,
                    "untracked_before": untracked_b,
                }
                return

            self._set_lane_info(project_id, lane_key, phase="gate", harness="")
            cur_untracked = snapshot_untracked_files(Path(exec_proj.repo_path))
            new_untracked = {
                p for p in (cur_untracked - untracked_b)
                if not (p.startswith("__pycache__/") or "/__pycache__/" in p or p.endswith((".pyc", ".pyo")))
            }
            quick_a = self._run_gate(
                exec_proj,
                run_scripts=False,
                allowed_paths=batch.allowed_paths,
                head_before=head_b,
                ignore_untracked=untracked_b,
            )
            q_git = quick_a.get("git") or {}
            zero_edit = (
                q_git.get("head", "") == head_b
                and int(q_git.get("tracked_dirty_count", 0)) == 0
                and len(new_untracked) == 0
            )
            if zero_edit and (w_out.timed_out or w_out.quota_hit or w_out.exit_code != 0):
                metrics_a = quick_a
                metrics_a["hard_gates_passed"] = False
                metrics_a["hard_gate_blockers"] = [f"Worker {w_name} produced zero code edits (exit={w_out.exit_code}, timed_out={w_out.timed_out})"]
            else:
                metrics_a = self._run_gate_bounded(
                    exec_proj,
                    run_scripts=True,
                    allowed_paths=batch.allowed_paths,
                    head_before=head_b,
                    ignore_untracked=untracked_b,
                    verified_clean_base=True,
                )
            git_a = metrics_a.get("git") or {}
            sum_a = metrics_a.get("summary") or {}
            if (
                not w_out.cancelled
                and not w_out.quota_hit
                and bool(metrics_a.get("hard_gates_passed"))
                and int(sum_a.get("protected_dirty_count", 0)) == 0
                and int(sum_a.get("scope_violations_count", 0)) == 0
                and int(sum_a.get("static_violations_total", 0)) == 0
                and (int(git_a.get("tracked_dirty_count", 0)) > 0 or len(new_untracked) > 0)
            ):
                ok_c, _ = wt_arm.commit_pending_changes(
                    f"chore(r{r_num}/{batch.id}-arena-{lbl}): {batch.title[:60]}",
                    ignore_untracked=untracked_b,
                )
                if ok_c:
                    metrics_a = self._run_gate(exec_proj, run_scripts=False, allowed_paths=batch.allowed_paths, head_before=head_b, ignore_untracked=untracked_b)
                    metrics_a["hard_gates_passed"] = True
                    metrics_a["summary"] = dict(sum_a)
                    git_a = metrics_a.get("git") or {}

            head_a = git_a.get("head", "")
            short_a = git_a.get("short_head", head_a[:10])
            prog_made, regs, _ = self._compute_progress(project, metrics_b, metrics_a)
            has_commit = bool(head_a and head_b and head_a != head_b) and int(git_a.get("tracked_dirty_count", 0)) == 0
            git_diff = build_prioritized_git_diff(exec_proj.repo_path, head_b, head_a)

            aud_name = ""
            aud_model = ""
            aud_log = ""
            aud_usage: dict[str, int] = {}
            verdict_obj: AuditorVerdict | None = None

            if bool(metrics_a.get("hard_gates_passed")) and not regs and has_commit:
                aud_slots = select_auditor_slots(
                    project,
                    self.store.load_harnesses(),
                    self._installed_map(),
                    role=batch.role,
                    worker_harness=w_name,
                    zcode_pool_has_ready=self._pool_ready_flag(),
                )
                aud_prompt = build_auditor_prompt(
                    project=exec_proj,
                    state=arm_state,
                    metrics_before=metrics_b,
                    metrics_after=metrics_a,
                    git_diff_summary=git_diff,
                    progress_made=prog_made,
                    regressions=regs,
                    worker_harness=w_name,
                    worker_outcome_summary=f"Arena Arm {lbl} ({w_name}), exit={w_out.exit_code}\nOutput tail:\n{w_out.output_text[-1200:]}",
                    playbook=batch.playbook,
                )
                aud_pfile = prompts_dir / f"round_{r_num}_arena_{lbl.lower()}_auditor.md"
                atomic_write_text(aud_pfile, aud_prompt)
                for c_slot in aud_slots:
                    c_aud = str(c_slot["harness"])
                    aud_name = c_aud
                    aud_model = str(c_slot.get("model_override") or "") or self._active_provider_label(c_aud)
                    aud_log = str(logs_dir / f"round_{r_num}_arena_{lbl.lower()}_auditor_{c_aud}.log")
                    self._set_lane_info(project_id, lane_key, phase="auditor", harness=c_aud, provider=aud_model)
                    a_out = self.harnesses.run_auditor(
                        harness=c_aud,
                        repo_path=exec_proj.repo_path,
                        prompt_file=aud_pfile,
                        prompt_text=aud_prompt,
                        schema_path=Path(self.cfg.schema_path),
                        log_path=Path(aud_log),
                        timeout_seconds=self.cfg.guardrails.auditor_timeout_minutes * 60,
                        cancel_event=my_cancel,
                        extra_dirs=extra_dirs or None,
                        model_override=str(c_slot.get("model_override") or ""),
                        effort_override=self._choose_auditor_effort(
                            str(c_slot.get("effort_override") or ""),
                            hard_gates_passed=True,
                            regressions=[],
                            diff_len=len(git_diff),
                            difficulty="hard",
                        ),
                    )
                    if a_out.structured_json:
                        verdict_obj = AuditorVerdict.from_dict(a_out.structured_json)
                        aud_usage = dict(a_out.usage or {})
                        break

            if verdict_obj is None:
                verdict_obj = AuditorVerdict(
                    verdict="correct",
                    progress_pct=float((arm_state.last_verdict or {}).get("progress_pct", 0.0)),
                    progress_range="",
                    drift_detected=bool(regs),
                    next_slice=arm_state.next_slice,
                    correction_prompt="; ".join(regs or (metrics_a.get("hard_gate_blockers") or []) or ["Arena 泳道未生成有效通过提交"]),
                    reason=f"Arena 泳道 {lbl} ({w_name}) 未通过硬门禁或无有效提交（exit={w_out.exit_code}, timed_out={w_out.timed_out}）。",
                    blocking_reason="",
                )

            arm_passed = bool(metrics_a.get("hard_gates_passed")) and not regs and has_commit and verdict_obj.verdict in ("continue", "done")
            if arm_passed and not is_best_of:
                with winner_lock:
                    if not winner_claimed.is_set():
                        winner_claimed.set()
                        peer_cancel.set()

            arm_results[lbl] = {
                "passed": arm_passed,
                "superseded": False,
                "round_num": r_num,
                "started_at": arm_started,
                "duration_s": round(time.monotonic() - t_arm, 1),
                "worker_name": w_name,
                "worker_model": w_model_ov or self._active_provider_label(w_name),
                "worker_outcome": w_out,
                "auditor_name": aud_name,
                "auditor_model": aud_model,
                "auditor_log": aud_log,
                "auditor_usage": aud_usage,
                "head_before": head_b,
                "short_head_before": short_b,
                "head_after": head_a,
                "short_head_after": short_a,
                "metrics_after": metrics_a,
                "regressions": regs,
                "verdict_obj": verdict_obj,
                "diff_len": len(git_diff),
                "untracked_before": untracked_b,
            }

        try:
            self._clear_lane_info(project_id, batch.id)
            threads = [
                threading.Thread(target=_execute_arm, args=(lbl, r_num, sl, lkey), name=f"arena-{project_id}-{batch.id}-{lbl}", daemon=True)
                for lbl, r_num, sl, lkey, _sfx in arm_specs
            ]
            for th in threads:
                th.start()
            for th in threads:
                th.join()

            passing_arms = [lbl for lbl in ("A", "B") if (arm_results.get(lbl) or {}).get("passed")]
            chosen_lbl = ""
            if len(passing_arms) == 1:
                chosen_lbl = passing_arms[0]
            elif len(passing_arms) == 2:
                # Laziness Protocol tie-breaker: prefer cleaner, smaller verified diff
                chosen_lbl = "A" if arm_results["A"]["diff_len"] <= arm_results["B"]["diff_len"] else "B"

            merged_lbl = ""
            merged_head_short = ""
            if chosen_lbl:
                win = arm_results[chosen_lbl]
                wt_win = wts[chosen_lbl]
                exec_win = replace(project, repo_path=str(wt_win.worktree_dir))
                for _arena_attempt in range(3):
                    reb_ok, rebased, _ = wt_win.rebase_onto_main()
                    gate_ok = reb_ok
                    if reb_ok and rebased:
                        impact = str((wt_win.last_rebase_meta or {}).get("impact_level") or "full_reverify")
                        if impact != "docs_only_skip":
                            m_reb = self._run_gate_bounded(
                                exec_win,
                                run_scripts=True,
                                allowed_paths=batch.allowed_paths,
                                head_before=wt_win.base_head,
                                ignore_untracked=win["untracked_before"],
                                verified_clean_base=True,
                            )
                            gate_ok = bool(m_reb.get("hard_gates_passed"))
                            if gate_ok:
                                win["metrics_after"] = m_reb
                    if not gate_ok:
                        break
                    retry_cas = False
                    with self._project_merge_lock(project_id):
                        m_ok, m_msg = wt_win.merge_into_main()
                        if m_ok:
                            merged_lbl = chosen_lbl
                            merged_head_short = m_msg[:10]
                            self.store.save_metrics(project_id, win["metrics_after"])
                            self._record_verified_head(project_id, win["metrics_after"], head_override=m_msg)
                        elif "main repo HEAD moved" in m_msg and _arena_attempt + 1 < 3:
                            retry_cas = True
                    if merged_lbl or not retry_cas:
                        break

            best_patch = ""
            if not merged_lbl:
                for lbl in ("A", "B"):
                    if lbl in wts:
                        p_cand = wts[lbl].export_patch()
                        if p_cand:
                            best_patch = p_cand
                            break

            primary_lbl = merged_lbl or chosen_lbl or "A"
            primary_res = arm_results[primary_lbl]
            final_records: list[RoundRecord] = []

            with self._project_merge_lock(project_id):
                st = self.store.load_project_state(project)
                b_list, _ = load_batches(project, self.store.project_dir(project_id))
                for b in b_list:
                    if b.id == batch.id:
                        if merged_lbl:
                            b.status = "done"
                            b.last_commit = merged_head_short
                            b.last_error = ""
                            b.last_patch_file = ""
                            b.escalate_to = ""
                            b.consecutive_failures = 0
                            b.failure_history = []
                            b.strategy = "auto"
                        else:
                            b.consecutive_failures = int(b.consecutive_failures or 0) + 1
                            b.status = "blocked"
                            b.last_patch_file = best_patch or b.last_patch_file
                            b.last_error = f"[Arena 双引擎赛马 ({arms[0]['harness']} vs {arms[1]['harness']}) 均未通过硬门禁，已熔断待人工复核] " + (
                                primary_res["verdict_obj"].correction_prompt or primary_res["verdict_obj"].reason
                            )
                        break
                save_batches(project, self.store.project_dir(project_id), b_list)

                done_cnt = sum(1 for b in b_list if b.status == "done")
                total_cnt = len(b_list)

                for lbl in ("A", "B"):
                    ar = arm_results.get(lbl)
                    if not ar:
                        continue
                    vo: AuditorVerdict = ar["verdict_obj"]
                    is_m = (lbl == merged_lbl)
                    if is_m:
                        rival_lbl = "B" if lbl == "A" else "A"
                        rival_h = (arm_results.get(rival_lbl) or {}).get("worker_name", "-")
                        vo.reason = f"[🏟 Arena 双引擎赛马胜出：{ar['worker_name']} 击败 {rival_h}] " + vo.reason
                        if total_cnt > 0 and done_cnt == total_cnt:
                            vo.verdict = "done"
                            vo.progress_pct = 100.0
                        else:
                            vo.verdict = "continue"
                            if total_cnt > 0:
                                vo.progress_pct = round((done_cnt / total_cnt) * 100.0, 1)
                    elif not merged_lbl and lbl == primary_lbl:
                        vo.verdict = "human_blocked"
                        vo.blocking_reason = f"Arena 双引擎赛马均未合入（{arms[0]['harness']} vs {arms[1]['harness']}）"

                    if not ar.get("superseded"):
                        enrich_verdict_findings(
                            vo,
                            worker_exit_code=ar["worker_outcome"].exit_code,
                            worker_timed_out=ar["worker_outcome"].timed_out,
                            quota_hit=ar["worker_outcome"].quota_hit,
                            regressions=ar["regressions"],
                            hard_gates_passed=bool(ar["metrics_after"].get("hard_gates_passed")),
                            hard_gate_blockers=list(ar["metrics_after"].get("hard_gate_blockers") or []),
                            worktree_used=True,
                            worktree_merged=is_m,
                        )
                    rec_arm = RoundRecord(
                        round_id=ar["round_num"],
                        project_id=project_id,
                        started_at=ar["started_at"],
                        finished_at=now_iso(),
                        worker_harness=ar["worker_name"],
                        auditor_harness=ar["auditor_name"],
                        head_before=ar["short_head_before"],
                        head_after=merged_head_short if is_m else ar["short_head_before"],
                        worker_exit_code=ar["worker_outcome"].exit_code,
                        worker_timed_out=ar["worker_outcome"].timed_out,
                        quota_hit=ar["worker_outcome"].quota_hit,
                        progress_made=is_m,
                        regressions=ar["regressions"],
                        verdict=vo.to_dict(),
                        worker_log=ar["worker_outcome"].log_path,
                        auditor_log=ar["auditor_log"],
                        duration_seconds=ar["duration_s"],
                        worker_usage=dict(ar["worker_outcome"].usage or {}),
                        auditor_usage=ar["auditor_usage"],
                        worktree_used=True,
                        worktree_merged=is_m,
                        slice_difficulty="hard",
                        role=batch.role,
                        batch_id=batch.id,
                        worker_model=ar["worker_model"],
                        auditor_model=ar["auditor_model"],
                    )
                    self.store.append_run(rec_arm)
                    if is_m or (not merged_lbl and lbl == primary_lbl):
                        final_records.append(rec_arm)

                win_rec = final_records[0]
                st.round_count = max(int(st.round_count or 0), round_num_a, round_num_b)
                st.last_worker = win_rec.worker_harness
                st.last_auditor = win_rec.auditor_harness
                st.last_verdict = win_rec.verdict
                if merged_lbl:
                    st.last_head = merged_head_short
                    st.consecutive_no_progress = 0
                elif not merged_lbl:
                    st.status = "human_blocked"
                    st.blocking_reason = str(win_rec.verdict.get("blocking_reason") or "")
                if total_cnt > 0 and done_cnt == total_cnt and merged_lbl:
                    st.status = "done"
                    st.blocking_reason = ""
                st.last_run_at = now_iso()
                self.store.save_project_state(st)

                append_decision_tsv_row(
                    self.store.project_dir(project_id),
                    phase=f"arena:{batch.id}",
                    decision=(
                        f"Arena dual-race won by {win_rec.worker_harness} ({arms[0]['harness']} vs {arms[1]['harness']})"
                        if merged_lbl
                        else f"Arena dual-race both arms failed ({arms[0]['harness']} vs {arms[1]['harness']})"
                    ),
                    why=str(win_rec.verdict.get("reason") or "")[:180],
                    evidence=f"commit {merged_head_short}" if merged_lbl else (Path(best_patch).name if best_patch else f"r{round_num_a}/r{round_num_b}"),
                    result="merged" if merged_lbl else "human_blocked",
                )
                self._emit_project_event(
                    project_id,
                    "done" if (total_cnt > 0 and done_cnt == total_cnt and merged_lbl) else ("round_merged" if merged_lbl else "human_blocked"),
                    f"🏟 Arena 赛马 [{batch.id}] {'胜出合入: ' + win_rec.worker_harness if merged_lbl else '双路均未通过已熔断'}",
                    summary=str(win_rec.verdict.get("reason") or "")[:260],
                    severity="success" if merged_lbl else "error",
                    data={
                        "batch_id": batch.id,
                        "arms": [arms[0]["harness"], arms[1]["harness"]],
                        "winner": win_rec.worker_harness if merged_lbl else "",
                        "head_after": merged_head_short,
                        "merged": bool(merged_lbl),
                    },
                )
                return win_rec
        finally:
            for _, _, _, lkey, _ in arm_specs:
                self._clear_lane_info(project_id, lkey)
            self._clear_lane_info(project_id, batch.id)
            for w_obj in wts.values():
                w_obj.cleanup()

    def start_loop(
        self,
        project_id: str,
        *,
        run_preflight: bool = False,
        supervisor_agent: str = "",
        supervisor_model: str = "",
        supervisor_session_id: str = "",
        extra_instructions: str = "",
        use_pstack: bool = True,
    ) -> bool:
        project = self._get_project(project_id)
        if supervisor_agent:
            self.bind_supervisor_session(
                project_id,
                supervisor_agent=supervisor_agent,
                supervisor_model=supervisor_model,
                supervisor_session_id=supervisor_session_id,
                extra_instructions=extra_instructions,
                use_pstack=use_pstack,
            )
        if run_preflight:
            pf = self.run_preflight(project_id)
            if not pf.get("ok"):
                failed_details = [c["detail"] for c in (pf.get("checks") or []) if c.get("status") == "fail"]
                msg = "开机前检查未通过：" + "；".join(failed_details[:3])
                self._emit_project_event(
                    project_id,
                    "preflight_blocked",
                    "开机前检查拦截启动",
                    summary=msg,
                    severity="error",
                    data={"checks": pf.get("checks") or []},
                )
                raise RuntimeError(msg)

        with self._lock:
            existing = self._threads.get(project_id)
            if existing and existing.is_alive():
                return False
            stop_ev = threading.Event()
            self._stop_events[project_id] = stop_ev
            st = self.store.load_project_state(project)
            st.status = "running"
            st.blocking_reason = ""
            st.last_error = ""
            self.store.save_project_state(st)
            loop_started_dt = datetime.now()
            self._emit_project_event(
                project_id,
                "task_started",
                f"启动自动轮转：{project.name}",
                summary=(
                    f"并发度={int(project.max_parallel_batches or 1)}"
                    + (f" · 主控跟踪={st.supervisor_agent}" if st.supervisor_agent else "")
                ),
                severity="info",
                data={
                    "max_parallel_batches": int(project.max_parallel_batches or 1),
                    "supervisor_agent": st.supervisor_agent,
                    "supervisor_session_id": st.supervisor_session_id,
                },
            )

            def _loop() -> None:
                def _current_project() -> ProjectConfig:
                    return self.cfg.projects.get(project_id) or project

                def _run_parallel_coordinator() -> None:
                    proj_cur = _current_project()
                    with self._acquire_related_repo_locks(proj_cur):
                        # Clean any stale "running" flags left over from an interrupted prior session
                        with self._project_merge_lock(project_id):
                            b_clean, _ = load_batches(proj_cur, self.store.project_dir(project_id))
                            changed_stale = False
                            for b in b_clean:
                                if b.status == "running":
                                    b.status = "pending"
                                    changed_stale = True
                            if changed_stale:
                                save_batches(proj_cur, self.store.project_dir(project_id), b_clean)

                        lane_threads: dict[str, threading.Thread] = {}
                        lane_errors: dict[str, str] = {}
                        lane_fail_counts: dict[str, int] = {}

                        def _lane_runner(
                            b_item: BatchItem,
                            r_num: int,
                            c_ev: threading.Event,
                            bw_override: tuple[str, str, str] | None = None,
                        ) -> None:
                            try:
                                self._run_parallel_batch_round(project_id, b_item, r_num, c_ev, borrowed_worker=bw_override)
                                lane_fail_counts.pop(b_item.id, None)
                            except Exception as exc:
                                lane_errors[b_item.id] = str(exc)[:400]
                                fails = lane_fail_counts.get(b_item.id, 0) + 1
                                lane_fail_counts[b_item.id] = fails
                                try:
                                    p_now = _current_project()
                                    with self._project_merge_lock(project_id):
                                        b_now, _ = load_batches(p_now, self.store.project_dir(project_id))
                                        for bx in b_now:
                                            if bx.id == b_item.id and bx.status == "running":
                                                bx.status = "blocked" if fails >= 3 else "pending"
                                                bx.last_error = str(exc)[:300]
                                        save_batches(p_now, self.store.project_dir(project_id), b_now)
                                except Exception:
                                    pass

                        consecutive_empty_errors = 0
                        while True:
                            proj_cur = _current_project()
                            # Reap finished lane threads
                            for bid in [k for k, th in lane_threads.items() if not th.is_alive()]:
                                lane_threads.pop(bid, None)

                            cur_chk = self.store.load_project_state(proj_cur)
                            eff_cutoff = (cur_chk.cutoff_time or proj_cur.cutoff_time or "").strip()
                            cutoff_hit = bool(eff_cutoff and is_cutoff_reached(eff_cutoff, datetime.now(), loop_started_dt))

                            if stop_ev.is_set() or cutoff_hit:
                                if not lane_threads:
                                    if cutoff_hit:
                                        cur_chk.status = "paused"
                                        cur_chk.active_phase = ""
                                        cur_chk.active_harness = ""
                                        cur_chk.last_error = f"已到达截止时间 {eff_cutoff}，优雅停止领取新并发子批"
                                        self.store.save_project_state(cur_chk)
                                    break
                                time.sleep(1)
                                continue

                            max_p = max(1, min(6, int(proj_cur.max_parallel_batches or 1)))
                            free_slots = max(0, max_p - len(lane_threads))
                            all_done = False
                            to_spawn: list[tuple[BatchItem, int, threading.Event, tuple[str, str, str] | None]] = []
                            if free_slots > 0:
                                with self._project_merge_lock(project_id):
                                    b_items, _ = load_batches(proj_cur, self.store.project_dir(project_id))
                                    if b_items and all(b.status == "done" for b in b_items):
                                        all_done = True
                                    else:
                                        picked_raw = pick_parallel_batches(
                                            b_items,
                                            free_slots,
                                            running_ids=set(lane_threads.keys()),
                                            resume_batch_id=cur_chk.resume_batch_id,
                                        )
                                        # Enforce per-harness concurrency caps AND borrow idle heterogeneous role workers
                                        caps = self.cfg.guardrails.per_harness_max_concurrency or {}
                                        h_counts = self._active_harness_counts()
                                        h_states_now = self.store.load_harnesses()
                                        inst_now = self._installed_map()
                                        pool_ready_now = self._pool_ready_flag()
                                        picked: list[tuple[BatchItem, tuple[str, str, str] | None]] = []
                                        for cand in picked_raw:
                                            ph = self._predict_batch_worker_harness(proj_cur, cand)
                                            borrowed_meta: tuple[str, str, str] | None = None
                                            if not cand.escalate_to and h_counts.get(ph, 0) >= 1:
                                                bh, bm, be = pick_idle_borrowed_worker(
                                                    proj_cur,
                                                    batch_role=cand.role,
                                                    primary_harness=ph,
                                                    active_harness_counts=h_counts,
                                                    per_harness_caps=caps,
                                                    harness_states=h_states_now,
                                                    installed_map=inst_now,
                                                    zcode_pool_has_ready=pool_ready_now,
                                                )
                                                if bh:
                                                    ph = bh
                                                    borrowed_meta = (bh, bm, be)
                                            cap = max(1, int(caps.get(ph, max_p) or max_p))
                                            if h_counts.get(ph, 0) < cap:
                                                picked.append((cand, borrowed_meta))
                                                h_counts[ph] = h_counts.get(ph, 0) + 1
                                        if picked:
                                            picked_ids = {x[0].id for x in picked}
                                            for bx in b_items:
                                                if bx.id in picked_ids:
                                                    bx.status = "running"
                                            save_batches(proj_cur, self.store.project_dir(project_id), b_items)
                                            for b_item, bw_meta in picked:
                                                r_num = self._allocate_round_num(proj_cur)
                                                c_ev = threading.Event()
                                                with self._lock:
                                                    self._lane_cancel_events.setdefault(project_id, {})[b_item.id] = c_ev
                                                to_spawn.append((b_item, r_num, c_ev, bw_meta))

                            for b_item, r_num, c_ev, bw_meta in to_spawn:
                                th = threading.Thread(
                                    target=_lane_runner,
                                    args=(b_item, r_num, c_ev, bw_meta),
                                    name=f"lane-{project_id}-{b_item.id}-r{r_num}",
                                    daemon=True,
                                )
                                lane_threads[b_item.id] = th
                                th.start()
                            spawned_now = len(to_spawn)

                            if all_done and not lane_threads:
                                cur_done = self.store.load_project_state(proj_cur)
                                cur_done.status = "done"
                                cur_done.active_phase = ""
                                cur_done.active_harness = ""
                                cur_done.active_batch_id = ""
                                cur_done.blocking_reason = ""
                                self.store.save_project_state(cur_done)
                                self._emit_project_event(
                                    project_id,
                                    "done",
                                    f"全部子批已收敛完成：{proj_cur.name}",
                                    summary="所有有序子批状态均为 done，自动轮转已安全收口。",
                                    severity="success",
                                )
                                break

                            if not lane_threads and spawned_now == 0:
                                if lane_errors:
                                    consecutive_empty_errors += 1
                                    err_summary = "; ".join(f"{k}: {v}" for k, v in list(lane_errors.items())[:3])
                                    lane_errors.clear()
                                    if consecutive_empty_errors >= 2:
                                        cur_err = self.store.load_project_state(proj_cur)
                                        cur_err.status = "human_blocked"
                                        cur_err.active_phase = ""
                                        cur_err.blocking_reason = f"并发泳道异常中止：{err_summary}"
                                        self.store.save_project_state(cur_err)
                                        self._emit_project_event(
                                            project_id,
                                            "human_blocked",
                                            "并发泳道异常中止（需人工确认）",
                                            summary=cur_err.blocking_reason[:260],
                                            severity="error",
                                        )
                                        break
                                else:
                                    cur_blk = self.store.load_project_state(proj_cur)
                                    cur_blk.status = "human_blocked"
                                    cur_blk.active_phase = ""
                                    cur_blk.blocking_reason = "没有满足前置依赖的待执行子批（存在阻塞或依赖未完成）"
                                    self.store.save_project_state(cur_blk)
                                    self._emit_project_event(
                                        project_id,
                                        "human_blocked",
                                        "子批依赖阻塞（需人工确认）",
                                        summary=cur_blk.blocking_reason,
                                        severity="error",
                                    )
                                    break

                            self._sync_lanes_to_state(proj_cur)
                            time.sleep(0.25)

                        # Final cleanup of runtime state when parallel coordinator exits
                        proj_end = _current_project()
                        cur_end = self.store.load_project_state(proj_end)
                        if cur_end.status == "running":
                            cur_end.status = "paused"
                        cur_end.active_phase = ""
                        cur_end.active_harness = ""
                        cur_end.active_role = ""
                        cur_end.active_batch_id = ""
                        cur_end.active_pid = None
                        self.store.save_project_state(cur_end)

                # Parallel multi-worktree DAG coordinator when max_parallel_batches > 1 + worktree_isolation + batches
                proj_init = _current_project()
                b_init, _ = load_batches(proj_init, self.store.project_dir(project_id))
                if proj_init.max_parallel_batches > 1 and self.cfg.guardrails.worktree_isolation and b_init:
                    _run_parallel_coordinator()
                    return

                # Standard sequential loop (hot-upgrades to parallel coordinator between rounds if max_parallel_batches > 1)
                while not stop_ev.is_set():
                    proj_cur = _current_project()
                    if proj_cur.max_parallel_batches > 1 and self.cfg.guardrails.worktree_isolation:
                        b_now, _ = load_batches(proj_cur, self.store.project_dir(project_id))
                        if b_now:
                            _run_parallel_coordinator()
                            return
                    cur_chk = self.store.load_project_state(proj_cur)
                    eff_cutoff = (cur_chk.cutoff_time or proj_cur.cutoff_time or "").strip()
                    if eff_cutoff and is_cutoff_reached(eff_cutoff, datetime.now(), loop_started_dt):
                        cur_chk.status = "paused"
                        cur_chk.active_phase = ""
                        cur_chk.active_harness = ""
                        cur_chk.last_error = f"已到达截止时间 {eff_cutoff}，优雅停止领取新轮次（可查看交接报告）"
                        self.store.save_project_state(cur_chk)
                        break
                    try:
                        rec = self.run_single_round(project_id)
                    except Exception as exc:
                        cur = self.store.load_project_state(_current_project())
                        if cur.status != "human_blocked":
                            cur.status = "error"
                        cur.last_error = str(exc)[:400]
                        cur.active_phase = ""
                        cur.active_harness = ""
                        cur.active_role = ""
                        cur.active_batch_id = ""
                        cur.active_pid = None
                        self.store.save_project_state(cur)
                        break

                    v = (rec.verdict or {}).get("verdict")
                    proj_post = _current_project()
                    cur_after = self.store.load_project_state(proj_post)
                    if v in ("done", "human_blocked") or cur_after.status == "human_blocked" or stop_ev.is_set():
                        break

                    eff_cutoff_post = (cur_after.cutoff_time or proj_post.cutoff_time or "").strip()
                    if eff_cutoff_post and is_cutoff_reached(eff_cutoff_post, datetime.now(), loop_started_dt):
                        cur_after.status = "paused"
                        cur_after.active_phase = ""
                        cur_after.last_error = f"本轮已安全收口，到达截止时间 {eff_cutoff_post} 停领新轮次"
                        self.store.save_project_state(cur_after)
                        break

                    cur = self.store.load_project_state(proj_post)
                    cur.status = "running"
                    cur.active_phase = "sleeping"
                    self.store.save_project_state(cur)
                    for _ in range(self.cfg.guardrails.round_cooldown_seconds):
                        if stop_ev.is_set():
                            break
                        time.sleep(1)

                cur = self.store.load_project_state(_current_project())
                if cur.status == "running":
                    cur.status = "paused"
                    cur.active_phase = ""
                    self.store.save_project_state(cur)

            t = threading.Thread(target=_loop, name=f"loop-{project_id}", daemon=True)
            self._threads[project_id] = t
            t.start()
            return True

    def pause_loop(self, project_id: str) -> None:
        project = self._get_project(project_id)
        with self._lock:
            ev = self._stop_events.get(project_id)
            if ev:
                ev.set()
            st = self.store.load_project_state(project)
            if st.status == "running" and st.active_phase == "sleeping":
                st.status = "paused"
                st.active_phase = ""
                self.store.save_project_state(st)
        self._emit_project_event(
            project_id,
            "paused",
            "已请求优雅暂停轮转",
            summary="当前在途子批安全收口后将停止领取新任务。",
            severity="info",
        )

    def stop_current_worker(self, project_id: str) -> None:
        project = self._get_project(project_id)
        with self._lock:
            if project_id in self._stop_events:
                self._stop_events[project_id].set()
            if project_id in self._cancel_worker_events:
                self._cancel_worker_events[project_id].set()
            for lane_ev in (self._lane_cancel_events.get(project_id) or {}).values():
                lane_ev.set()
            st = self.store.load_project_state(project)
            if st.status == "running":
                st.status = "paused"
                self.store.save_project_state(st)
        self._emit_project_event(
            project_id,
            "paused",
            "已强停当前在途 Worker",
            summary="在途子进程已收到终止信号，主分支保持未污染。",
            severity="warn",
        )

    def toggle_burst(self, project_id: str, enabled: bool) -> ProjectRuntimeState:
        project = self._get_project(project_id)
        st = self.store.load_project_state(project)
        st.burst_mode = bool(enabled)
        self.store.save_project_state(st)
        self._bump_overview_rev()
        return st

    def inject_steering(self, project_id: str, text: str) -> ProjectRuntimeState:
        project = self._get_project(project_id)
        st = self.store.load_project_state(project)
        st.manual_steering = text.strip()
        self.store.save_project_state(st)
        self._bump_overview_rev()
        return st

    @staticmethod
    def _latest_dsh_session_file(repo_path: str) -> Path | None:
        slug = "--" + repo_path.replace(":\\", "-").replace(":/", "-").replace("\\", "-").replace("/", "-") + "--"
        sdir = Path.home() / ".dsh" / "sessions" / slug
        if not sdir.is_dir():
            return None
        files = sorted(sdir.rglob("session.jsonl.zstd"), key=lambda f: f.stat().st_mtime, reverse=True)
        return files[0] if files else None

    @staticmethod
    def _resolve_fallback_target(project: ProjectConfig, failed_worker: str, recommended: str = "") -> str:
        """Pick the takeover harness when a worker fails/times out, prioritizing the dedicated fallback_worker (e.g. codex)."""
        fb = (project.routing.fallback_worker.harness if project.routing.fallback_worker else "").strip().lower()
        rec = (recommended or "").strip().lower()
        esc = (project.routing.escalation_worker or "").strip().lower()
        fw = (failed_worker or "").strip().lower()
        for cand in (fb, rec, esc, "codex", "agy"):
            if cand and cand != fw and cand in ALL_HARNESSES:
                return cand
        return "codex" if fw != "codex" else "agy"

    def _aggregate_harness_token_stats(self, project_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Aggregate real-time cumulative + live in-flight Token & Cache Hit metrics per harness."""
        stats: dict[str, dict[str, Any]] = {
            h: {
                "input_tokens": 0,
                "cached_input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "live_tokens": 0,
                "live_cached_tokens": 0,
                "cache_hit_pct": 0.0,
                "runs_counted": 0,
            }
            for h in ALL_HARNESSES
        }

        def _add(h_name: str, usage: Any, *, is_live: bool = False) -> None:
            h = (h_name or "").strip().lower()
            if h not in stats or not isinstance(usage, dict):
                return
            inp = int(usage.get("input_tokens") or 0)
            cached = int(usage.get("cached_input_tokens") or 0)
            outp = int(usage.get("output_tokens") or 0)
            raw_tot = int(usage.get("total_tokens") or 0)
            # Codex's `input_tokens` already includes `cached_input_tokens`; agy's `total_tokens` omits `cached_input_tokens`.
            if h == "codex" and inp > 0 and cached <= inp:
                tot = raw_tot if raw_tot > 0 else (inp + outp)
            elif h == "agy":
                tot = max(raw_tot, inp + cached + outp)
            else:
                tot = raw_tot or (inp + cached + outp)
            if tot <= 0 and inp <= 0 and cached <= 0 and outp <= 0:
                return
            row = stats[h]
            row["input_tokens"] += inp
            row["cached_input_tokens"] += cached
            row["output_tokens"] += outp
            row["total_tokens"] += tot
            if is_live:
                row["live_tokens"] += tot
                row["live_cached_tokens"] += cached
            else:
                row["runs_counted"] += 1

        for pid in project_ids:
            all_runs = self._cached_list_runs(pid)
            for r in all_runs:
                _add(str(r.get("worker_harness") or ""), r.get("worker_usage"))
                _add(str(r.get("auditor_harness") or ""), r.get("auditor_usage"))

            # Include live in-flight DSH session usage via `(mtime_ns, size)` single-decompression cache
            lanes = list((self._active_lanes.get(pid) or {}).values())
            for ln in lanes:
                if str(ln.get("harness") or "").lower() == "dsh":
                    wd = str(ln.get("worktree_dir") or "").strip()
                    if wd:
                        sfile = self._latest_dsh_session_file(wd)
                        if sfile:
                            parsed_sess = self._parse_dsh_session_cached(sfile)
                            _add("dsh", parsed_sess.get("usage"), is_live=True)

        for h, row in stats.items():
            inp = row["input_tokens"]
            cached = row["cached_input_tokens"]
            # Codex reports cached_input_tokens as a subset of input_tokens; dsh/agy report them disjointly.
            denom = inp if (h == "codex" and inp > 0 and cached <= inp) else (inp + cached)
            row["cache_hit_pct"] = round((cached / denom) * 100.0, 1) if denom > 0 else 0.0
        return stats

    def _cached_list_runs(self, project_id: str) -> list[dict[str, Any]]:
        """Read `runs.jsonl` with `(mtime_ns, size)` memoization to eliminate redundant disk parsing on 2s polls."""
        p = self.store.project_dir(project_id) / "runs.jsonl"
        if not p.is_file():
            return []
        try:
            st = p.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return []
        with self._lock:
            cached = self._runs_mtime_cache.get(project_id)
            if cached and cached[0] == sig[0] and cached[1] == sig[1]:
                return cached[2]
        try:
            rows = self.store.list_runs(project_id, limit=1000)
        except Exception:
            rows = []
        with self._lock:
            self._runs_mtime_cache[project_id] = (sig[0], sig[1], rows)
        return rows

    def _parse_dsh_session_cached(self, sfile: Path) -> dict[str, Any]:
        """Decompress and parse a `.zstd` DSH session file ONCE per `(mtime_ns, size)` for both tokens & live steps."""
        empty: dict[str, Any] = {
            "usage": {"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            "step": 0,
            "recent_tools": [],
            "last_action": "",
            "recent_lines": [],
        }
        try:
            st = sfile.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return empty
        key = str(sfile)
        with self._lock:
            cached = self._dsh_zstd_cache.get(key)
            if cached and cached[0] == sig[0] and cached[1] == sig[1]:
                return cached[2]
        try:
            from compression import zstd as _zstd
            import json as _json

            raw_text = _zstd.decompress(sfile.read_bytes()).decode("utf-8", errors="replace")
            lu = {"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
            max_step = 0
            tools: list[str] = []
            recent_lines: list[str] = []
            last_action = ""
            for raw_ln in raw_text.splitlines():
                if not raw_ln.strip():
                    continue
                try:
                    obj = _json.loads(raw_ln)
                except Exception:
                    continue
                d = obj.get("data") or {}
                if isinstance(d.get("step"), int) and d["step"] > max_step:
                    max_step = d["step"]
                o_type = obj.get("type")
                if o_type == "assistant/chunk":
                    ch = d.get("chunk") or {}
                    if ch.get("type") == "usage":
                        u = ch.get("usage") or {}
                        lu["input_tokens"] += int(u.get("inputTokens") or 0)
                        lu["cached_input_tokens"] += int(u.get("cacheReadTokens") or 0)
                        lu["output_tokens"] += int(u.get("outputTokens") or 0)
                elif o_type == "tool/call" and d.get("name"):
                    tname = str(d["name"])
                    tools.append(tname)
                    raw_args = str(d.get("arguments") or "")
                    arg_hint = ""
                    try:
                        aobj = _json.loads(raw_args) if raw_args.startswith("{") else {}
                        for k in ("file_path", "path", "command", "pattern", "binary_path", "target"):
                            if aobj.get(k):
                                val = str(aobj[k]).replace("\\", "/")
                                arg_hint = val.split("/")[-1] if "/" in val and k != "command" else val[:60]
                                break
                    except Exception:
                        pass
                    last_action = f"{tname} {arg_hint}".strip()
                    step_lbl = d.get("step", max_step)
                    recent_lines.append(f"[Step {step_lbl}] {last_action}"[:110])
            lu["total_tokens"] = lu["input_tokens"] + lu["cached_input_tokens"] + lu["output_tokens"]
            parsed = {
                "usage": lu,
                "step": max_step,
                "recent_tools": tools[-6:],
                "last_action": last_action,
                "recent_lines": recent_lines[-6:],
            }
            with self._lock:
                if len(self._dsh_zstd_cache) >= 32:
                    self._dsh_zstd_cache.clear()
                self._dsh_zstd_cache[key] = (sig[0], sig[1], parsed)
            return parsed
        except Exception:
            return empty

    def _parse_progress_md_cached(self, pf: Path) -> dict[str, Any]:
        """Parse PROGRESS.md checklist with `(mtime_ns, size)` caching."""
        empty: dict[str, Any] = {"checklist_items": [], "checklist_done": 0, "checklist_total": 0}
        try:
            st = pf.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return empty
        key = str(pf)
        with self._lock:
            cached = self._progress_md_cache.get(key)
            if cached and cached[0] == sig[0] and cached[1] == sig[1]:
                return cached[2]
        try:
            txt = pf.read_text(encoding="utf-8", errors="replace")
            items: list[dict[str, Any]] = []
            cur_section = ""
            cur_priority = ""
            for raw_ln in txt.splitlines():
                hm = re.match(r"^\s*#{2,4}\s+(.+?)\s*$", raw_ln)
                if hm:
                    sec = re.sub(r"[`*_]", "", hm.group(1)).strip()
                    cur_section = re.sub(r"\s*[（(].*?[)）]\s*$", "", sec).strip()
                    pm = re.search(r"\b(P[0-3])\b", cur_section)
                    cur_priority = pm.group(1) if pm else ""
                    continue
                cm_top = re.match(r"^[-*]\s+\[([xX ])\]\s+(.+?)\s*$", raw_ln)
                if cm_top:
                    done = cm_top.group(1).lower() == "x"
                    text = re.sub(r"\s+", " ", cm_top.group(2)).strip().replace("**", "")
                    pm_item = re.search(r"\b(P[0-3])\b", text)
                    prio = cur_priority or (pm_item.group(1) if pm_item else "")
                    items.append(
                        {
                            "done": done,
                            "text": text,
                            "section": cur_section or "任务清单",
                            "priority": prio,
                            "sub_items": [],
                        }
                    )
                    continue
                cm_sub = re.match(r"^\s+[-*]\s+\[([xX ])\]\s+(.+?)\s*$", raw_ln)
                if cm_sub and items:
                    sub_done = cm_sub.group(1).lower() == "x"
                    sub_text = re.sub(r"\s+", " ", cm_sub.group(2)).strip().replace("**", "")
                    items[-1]["sub_items"].append({"done": sub_done, "text": sub_text})
            parsed = {
                "checklist_items": items,
                "checklist_done": sum(1 for it in items if it["done"]),
                "checklist_total": len(items),
            }
            with self._lock:
                self._progress_md_cache[key] = (sig[0], sig[1], parsed)
            return parsed
        except Exception:
            return empty

    def _cached_git_modified_files(self, repo_dir: str, ttl: float = 2.5) -> list[str]:
        now_m = time.monotonic()
        with self._lock:
            cached = self._git_status_cache.get(repo_dir)
            if cached and (now_m - cached[0]) < ttl:
                return cached[1]
        mods: list[str] = []
        try:
            import subprocess as _sp

            gs = _sp.run(
                ["git", "-C", repo_dir, "status", "--porcelain"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                creationflags=0x08000000 if os.name == "nt" else 0,
            )
            if gs.returncode == 0:
                mods = [ln[3:].strip() for ln in gs.stdout.splitlines() if len(ln) > 3][:12]
        except Exception:
            mods = []
        with self._lock:
            self._git_status_cache[repo_dir] = (now_m, mods)
        return mods

    def _is_batch_unchecked_in_progress(self, project: ProjectConfig, batch_id: str) -> bool:
        """Return True if project.progress_file explicitly lists a top-level unchecked `- [ ] <batch_id>` item.

        Prevents prematurely marking a batch `done` when only a partial foundational slice merged.
        """
        if not project.progress_file or not batch_id:
            return False
        pf = Path(project.repo_path) / project.progress_file
        if not pf.is_file():
            return False
        try:
            import re as _re

            txt = pf.read_text(encoding="utf-8", errors="replace")
            pat = _re.compile(
                rf"^[-*]\s+\[\s\]\s+(?:\*\*|`)?{_re.escape(batch_id)}(?:\*\*|`)?(?:\s|\[|：|:|$)",
                _re.IGNORECASE,
            )
            return any(pat.match(ln) for ln in txt.splitlines())
        except Exception:
            return False

    def _primary_active_repo(self, project: ProjectConfig) -> str:
        """Resolve the active execution directory (single-lane worktree, primary parallel lane worktree, or main repo)."""
        direct = self._active_work_repo.get(project.id)
        if direct and Path(direct).is_dir():
            return direct
        with self._lock:
            lanes = list((self._active_lanes.get(project.id) or {}).values())
        lanes.sort(key=lambda x: int(x.get("round_num") or 0))
        for ln in lanes:
            wd = str(ln.get("worktree_dir") or "").strip()
            if wd and Path(wd).is_dir():
                return wd
        return project.repo_path

    def _parse_stream_log_cached(self, log_path: str, harness: str) -> dict[str, Any]:
        """Parse live in-flight Codex JSONL / AGY stream-json / DSH JSON logs with `(mtime_ns, size)` caching (P-03)."""
        empty: dict[str, Any] = {"step": 0, "recent_tools": [], "last_action": "", "recent_lines": []}
        if not log_path:
            return empty
        p = Path(log_path)
        if not p.is_file():
            return empty
        try:
            st = p.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return empty
        h = str(harness or "").strip().lower()
        cache_key = f"{h}:{log_path}"
        with self._lock:
            cached = self._stream_log_cache.get(cache_key)
            if cached and cached[0] == sig[0] and cached[1] == sig[1]:
                return cached[2]

        import json as _json

        step = 0
        tools: list[str] = []
        recent_lines: list[str] = []
        last_action = ""
        try:
            # Read tail up to 256 KB so massive logs stay O(1) fast on every poll
            with p.open("rb") as fh:
                if sig[1] > 262144:
                    fh.seek(sig[1] - 262144)
                    fh.readline()  # align to next newline
                raw_text = fh.read().decode("utf-8", errors="replace")

            for raw_ln in raw_text.splitlines():
                s = raw_ln.strip()
                if not s or not s.startswith("{"):
                    continue
                try:
                    evt = _json.loads(s)
                except Exception:
                    continue
                if not isinstance(evt, dict):
                    continue

                if h == "codex":
                    et = str(evt.get("type") or "")
                    if et in ("turn.started", "turn.completed"):
                        step += 1
                    elif et in ("item.started", "item.completed"):
                        item = evt.get("item") if isinstance(evt.get("item"), dict) else {}
                        itype = str(item.get("type") or "")
                        if itype == "command_execution":
                            if et == "item.started":
                                step += 1
                            cmd_txt = str(item.get("command") or "").strip()
                            tools.append("shell")
                            last_action = f"shell {cmd_txt[:70]}".strip()
                            if et == "item.started":
                                recent_lines.append(f"$ {cmd_txt[:96]}")
                            elif item.get("exit_code") is not None:
                                ec = item.get("exit_code")
                                recent_lines.append(f"[exit {ec}] {cmd_txt[:82]}")
                        elif itype == "file_change":
                            if et == "item.completed":
                                step += 1
                            changes = item.get("changes") if isinstance(item.get("changes"), list) else []
                            first_p = ""
                            if changes and isinstance(changes[0], dict):
                                first_p = str(changes[0].get("path") or "").replace("\\", "/").split("/")[-1]
                            tools.append("edit")
                            last_action = f"edit {first_p or f'{len(changes)} file(s)'}".strip()
                            recent_lines.append(f"[edit] {first_p or f'{len(changes)} file(s)'}")
                        elif itype == "mcp_tool_call":
                            tname = str(item.get("tool") or item.get("name") or "mcp")
                            tools.append(tname)
                            last_action = f"mcp {tname}"
                            recent_lines.append(f"[mcp] {tname}")
                        elif itype == "reasoning" and item.get("text"):
                            txt = str(item["text"]).replace("\n", " ").strip()
                            if txt and not last_action:
                                last_action = f"思考: {txt[:64]}"
                        elif itype == "agent_message" and item.get("text"):
                            txt = str(item["text"]).replace("\n", " ").strip()
                            if txt:
                                last_action = f"输出: {txt[:68]}"
                                recent_lines.append(f"» {txt[:96]}")
                elif h == "agy":
                    ev = str(evt.get("event") or evt.get("type") or "")
                    if ev == "step_update" and isinstance(evt.get("step_update"), dict):
                        su = evt["step_update"]
                        s_idx = su.get("step_index") or su.get("index")
                        if isinstance(s_idx, int) and s_idx + 1 > step:
                            step = s_idx + 1
                        else:
                            step += 1
                        tname = str(su.get("tool_name") or su.get("name") or su.get("kind") or su.get("type") or "").strip()
                        state_s = str(su.get("state") or "").strip()
                        if tname:
                            tools.append(tname)
                            arg_hint = ""
                            args_obj = su.get("arguments") or su.get("input") or {}
                            if isinstance(args_obj, dict):
                                for k in ("file_path", "path", "Path", "command", "CommandLine", "query"):
                                    if args_obj.get(k):
                                        v = str(args_obj[k]).replace("\\", "/")
                                        arg_hint = v.split("/")[-1] if "/" in v and "command" not in k.lower() else v[:56]
                                        break
                            last_action = f"{tname} {arg_hint}".strip()
                            recent_lines.append(f"[Step {step}] {last_action}"[:110])
                        elif state_s:
                            last_action = f"step #{step} ({state_s})"
                    elif ev in ("tool_use", "tool_call", "function_call"):
                        step += 1
                        tname = str(evt.get("name") or evt.get("tool") or (evt.get("tool_call") or {}).get("name") or "tool")
                        tools.append(tname)
                        last_action = f"{tname}"
                        recent_lines.append(f"[Step {step}] {tname}")
                    elif ev in ("delta", "text", "assistant") and (evt.get("text") or evt.get("content")):
                        txt = str(evt.get("text") or evt.get("content") or "").replace("\n", " ").strip()
                        if txt:
                            last_action = f"输出: {txt[:68]}"
                            recent_lines.append(f"» {txt[:96]}")
                else:
                    et = str(evt.get("type") or "")
                    if et == "tool_call":
                        step += 1
                        tname = str(evt.get("name") or (evt.get("tool") or "tool"))
                        tools.append(tname)
                        last_action = f"{tname}"
                        recent_lines.append(f"[Step {step}] {tname}")
                    elif et == "status" and evt.get("phase") == "step_end":
                        step += 1
        except Exception:
            return empty

        parsed = {
            "step": step,
            "recent_tools": tools[-6:],
            "last_action": last_action,
            "recent_lines": recent_lines[-6:],
        }
        with self._lock:
            if len(self._stream_log_cache) >= 64:
                self._stream_log_cache.clear()
            self._stream_log_cache[cache_key] = (sig[0], sig[1], parsed)
        return parsed

    def _collect_lane_live_telemetry(self, project: ProjectConfig, lane: dict[str, Any]) -> dict[str, Any]:
        """Extract live step/tool/action/tail telemetry for any active lane across dsh, codex, and agy (P-03 / v1.9.0)."""
        h = str(lane.get("harness") or "").strip().lower()
        phase = str(lane.get("phase") or "").strip().lower()
        if phase == "auditor":
            alog = str(lane.get("auditor_log") or "")
            if alog and h in ("codex", "agy", "dsh"):
                return self._parse_stream_log_cached(alog, h)
            return {"step": 0, "recent_tools": [], "last_action": "", "recent_lines": []}
        if h == "dsh":
            wd = str(lane.get("worktree_dir") or project.repo_path)
            sfile = self._latest_dsh_session_file(wd) or self._latest_dsh_session_file(project.repo_path)
            if sfile:
                parsed = self._parse_dsh_session_cached(sfile)
                return {
                    "step": parsed.get("step", 0),
                    "recent_tools": parsed.get("recent_tools", []),
                    "last_action": parsed.get("last_action", ""),
                    "recent_lines": parsed.get("recent_lines", []),
                }
        wlog = str(lane.get("worker_log") or "")
        if wlog and h in ("codex", "agy", "dsh"):
            return self._parse_stream_log_cached(wlog, h)
        return {"step": 0, "recent_tools": [], "last_action": "", "recent_lines": []}

    def _collect_live_activity(self, project: ProjectConfig, pst: ProjectRuntimeState) -> dict[str, Any]:
        """Lightweight intra-round live telemetry backed by `(mtime_ns, size)` & 2.5s TTL caches across dsh/codex/agy."""
        out: dict[str, Any] = {
            "step": 0,
            "recent_tools": [],
            "last_action": "",
            "modified_files": [],
            "checklist_done": 0,
            "checklist_total": 0,
            "checklist_items": [],
        }
        active_repo = self._primary_active_repo(project)
        if project.progress_file:
            pf_main = Path(project.repo_path) / project.progress_file
            pf_active = Path(active_repo) / project.progress_file
            pf = pf_main if pf_main.is_file() else pf_active
            if pf.is_file():
                out.update(self._parse_progress_md_cached(pf))
        if pst.status != "running":
            return out
        out["modified_files"] = self._cached_git_modified_files(active_repo)

        # Prefer primary active parallel lane telemetry when running in multi-worktree mode
        with self._lock:
            lanes = sorted(
                [dict(v) for v in (self._active_lanes.get(project.id) or {}).values()],
                key=lambda x: int(x.get("round_num") or 0),
            )
        if lanes:
            tel = self._collect_lane_live_telemetry(project, lanes[0])
            if tel.get("step") or tel.get("last_action"):
                out.update(tel)
                return out

        h = str(pst.active_harness or "").strip().lower()
        if h == "dsh":
            sfile = self._latest_dsh_session_file(active_repo) or self._latest_dsh_session_file(project.repo_path)
            if sfile:
                parsed_sess = self._parse_dsh_session_cached(sfile)
                out["step"] = parsed_sess.get("step", 0)
                out["recent_tools"] = parsed_sess.get("recent_tools", [])
                out["last_action"] = parsed_sess.get("last_action", "")
                return out
        active_log = pst.last_auditor_log if pst.active_phase == "auditor" else pst.last_worker_log
        if active_log and h in ("codex", "agy", "dsh"):
            out.update(self._parse_stream_log_cached(active_log, h))
        return out

    def get_overview(self, *, since_rev: int = 0, compact: bool = True) -> dict[str, Any]:
        h_states = self.store.load_harnesses()
        now_ts = time.time()
        any_running = any(bool(t and t.is_alive()) for t in self._threads.values()) or bool(self._active_lanes)
        any_cooldown = any(st.cooldown_until > now_ts for st in h_states.values())
        cur_rev = int(self._overview_rev)
        if since_rev > 0 and since_rev == cur_rev and not any_running and not any_cooldown:
            return {
                "unchanged": True,
                "rev": cur_rev,
                "timestamp": now_iso(),
            }

        bin_info = self._cached_binary_info()

        assigned_roles: dict[str, list[str]] = {name: [] for name in ALL_HARNESSES}
        for pcfg in self.cfg.projects.values():
            rpol = pcfg.routing
            if rpol.mode == "role_heterogeneous":
                for rtag, slot in (
                    ("backend_worker", rpol.backend_worker),
                    ("frontend_worker", rpol.frontend_worker),
                    ("fallback_worker", rpol.fallback_worker),
                    ("backend_auditor", rpol.backend_auditor),
                    ("frontend_auditor", rpol.frontend_auditor),
                ):
                    if slot.harness in assigned_roles and rtag not in assigned_roles[slot.harness]:
                        assigned_roles[slot.harness].append(rtag)
            else:
                pw = rpol.primary_worker
                ew = rpol.escalation_worker
                if pw in assigned_roles and "primary_worker" not in assigned_roles[pw]:
                    assigned_roles[pw].append("primary_worker")
                if ew in assigned_roles and ew != pw and "escalation_worker" not in assigned_roles[ew]:
                    assigned_roles[ew].append("escalation_worker")
                for idx, aud in enumerate(rpol.auditor_pool or []):
                    if aud not in assigned_roles:
                        continue
                    role_tag = "primary_auditor" if idx == 0 else "fallback_auditor"
                    if role_tag not in assigned_roles[aud]:
                        assigned_roles[aud].append(role_tag)

        zpool_summary = self.zcode_pool.get_config_sanitized(now_ts=now_ts)
        global_token_stats = self._aggregate_harness_token_stats(list(self.cfg.projects.keys()))
        harnesses_out: dict[str, Any] = {}
        for name in ALL_HARNESSES:
            st = h_states[name]
            rem = max(0, int(st.cooldown_until - now_ts)) if st.cooldown_until > now_ts else 0
            roles = assigned_roles.get(name, [])
            binfo = dict(bin_info[name])
            if name == "zcode":
                if zpool_summary["total"] > 0:
                    m_lbl = zpool_summary["model_id"] or "multi-key"
                    binfo["model"] = f"{m_lbl} ({zpool_summary['ready']}/{zpool_summary['total']} Keys)"
                else:
                    binfo["model"] = "未配置 Key 池"
            cfg_meta: dict[str, Any] = {}
            if name == "dsh":
                cfg_meta = {
                    "provider": self.cfg.harnesses.dsh_provider,
                    "model": self.cfg.harnesses.dsh_model,
                    "reasoning_effort": self.cfg.harnesses.dsh_reasoning_effort,
                    "base_url": self.cfg.harnesses.dsh_base_url,
                    "api_key_env": self.cfg.harnesses.dsh_api_key_env,
                }
            elif name == "codex":
                cfg_meta = {
                    "model": self.cfg.harnesses.codex_model,
                    "effort": self.cfg.harnesses.codex_effort,
                }
            elif name == "agy":
                cfg_meta = {
                    "model": self.cfg.harnesses.agy_model,
                    "effort": self.cfg.harnesses.agy_effort,
                }
            elif name == "zcode":
                cfg_meta = {
                    "base_url": zpool_summary["base_url"],
                    "model_id": zpool_summary["model_id"],
                    "total_keys": zpool_summary["total"],
                    "ready_keys": zpool_summary["ready"],
                }
            harnesses_out[name] = {
                **st.to_dict(),
                **binfo,
                "cooldown_remaining_seconds": rem,
                "assigned": len(roles) > 0,
                "roles": roles,
                "config": cfg_meta,
                "token_stats": global_token_stats.get(name, {}),
            }

        projects_out: list[dict[str, Any]] = []
        today_prefix = datetime.now().strftime("%Y-%m-%d")
        global_merged = 0
        global_reverted = 0
        global_effective_runs = 0
        global_today_merged = 0
        global_active_lanes = 0
        global_needs_you_items: list[dict[str, Any]] = []

        for pid, pcfg in self.cfg.projects.items():
            pst = self.store.load_project_state(pcfg)
            latest_m = self.store.load_metrics_latest(pid)
            t = self._threads.get(pid)
            loop_alive = bool(t and t.is_alive())
            is_archived_done = compact and pst.status == "done" and not loop_alive
            all_cached_runs = self._cached_list_runs(pid)
            total_runs_count = len(all_cached_runs)

            p_merged = 0
            p_reverted = 0
            p_eff = 0
            p_today_merged = 0
            for r in all_cached_runs:
                v_str = str((r.get("verdict") or {}).get("verdict") or "").strip().lower()
                if v_str == "cancelled":
                    continue
                p_eff += 1
                is_m = bool(r.get("worktree_merged")) or (not bool(r.get("worktree_used")) and bool(r.get("progress_made")))
                if is_m:
                    p_merged += 1
                    if str(r.get("finished_at") or "").startswith(today_prefix):
                        p_today_merged += 1
                elif bool(r.get("worktree_used")):
                    p_reverted += 1
            global_merged += p_merged
            global_reverted += p_reverted
            global_effective_runs += p_eff
            global_today_merged += p_today_merged
            if is_archived_done:
                runs = []
                for r in all_cached_runs[:3]:
                    v_raw = r.get("verdict") if isinstance(r.get("verdict"), dict) else {}
                    runs.append(
                        {
                            "round_id": r.get("round_id"),
                            "project_id": r.get("project_id"),
                            "batch_id": r.get("batch_id", ""),
                            "role": r.get("role", ""),
                            "started_at": r.get("started_at", ""),
                            "finished_at": r.get("finished_at", ""),
                            "duration_seconds": r.get("duration_seconds", 0),
                            "worker_harness": r.get("worker_harness", ""),
                            "auditor_harness": r.get("auditor_harness", ""),
                            "worker_model": r.get("worker_model", ""),
                            "auditor_model": r.get("auditor_model", ""),
                            "head_before": r.get("head_before", ""),
                            "head_after": r.get("head_after", ""),
                            "worktree_used": bool(r.get("worktree_used")),
                            "worktree_merged": bool(r.get("worktree_merged")),
                            "worker_usage": r.get("worker_usage") or {},
                            "auditor_usage": r.get("auditor_usage") or {},
                            "regressions": r.get("regressions") or [],
                            "verdict": {
                                "verdict": v_raw.get("verdict", ""),
                                "progress_pct": v_raw.get("progress_pct", 0),
                                "reason": str(v_raw.get("reason") or "")[:240],
                                "slice_difficulty": v_raw.get("slice_difficulty", "routine"),
                            },
                        }
                    )
            else:
                runs = all_cached_runs[:20]
            stop_ev = self._stop_events.get(pid)
            pause_requested = bool(loop_alive and stop_ev and stop_ev.is_set())
            b_items, _ = load_batches(pcfg, self.store.project_dir(pid))
            batches_sum = summarize_batches(b_items, pcfg, compact=compact)
            next_b = pick_next_batch(b_items, resume_batch_id=pst.resume_batch_id) if b_items else None
            preview_role = next_b.role if next_b else ""
            preview_worker, preview_reason, preview_meta = select_worker_slot(
                pcfg, pst, h_states, self._installed_map(), role=preview_role, zcode_pool_has_ready=self._pool_ready_flag()
            )
            preview_auditor, _ = select_auditor(
                pcfg,
                h_states,
                self._installed_map(),
                role=str(preview_meta.get("role") or preview_role),
                worker_harness=preview_worker or "",
                zcode_pool_has_ready=self._pool_ready_flag(),
            )
            rpol = pcfg.routing
            role_conflicts = (
                validate_role_bindings(
                    rpol.backend_worker,
                    rpol.frontend_worker,
                    rpol.backend_auditor,
                    rpol.frontend_auditor,
                    strict_heterogeneous=rpol.strict_heterogeneous,
                    fallback_worker=rpol.fallback_worker,
                )
                if rpol.mode == "role_heterogeneous"
                else []
            )
            guard_ports_live = check_guard_ports(pcfg.guard_ports, timeout=0.25) if pcfg.guard_ports else []
            proj_token_stats = self._aggregate_harness_token_stats([pid])
            lanes_raw = sorted(
                [dict(v) for v in (self._active_lanes.get(pid) or {}).values()],
                key=lambda x: int(x.get("round_num") or 0),
            )
            for ln in lanes_raw:
                tel = self._collect_lane_live_telemetry(pcfg, ln)
                ln["live_step"] = tel.get("step", 0)
                ln["live_last_action"] = tel.get("last_action", "")
                ln["live_recent_tools"] = tel.get("recent_tools", [])
                ln["live_tail"] = list(tel.get("recent_lines") or [])[-6:]
                wd = str(ln.get("worktree_dir") or "").strip()
                mods_ln = self._cached_git_modified_files(wd) if (wd and Path(wd).is_dir()) else []
                ln["live_modified_files"] = mods_ln[:5]
                ln["live_modified_count"] = len(mods_ln)

            p_active_cnt = len(lanes_raw) if lanes_raw else (1 if pst.status == "running" else 0)
            global_active_lanes += p_active_cnt
            p_blocked_batches = [b for b in b_items if b.status == "blocked"]
            p_pending_approvals = self.store.load_pending_approvals(pid)
            p_needs_you_cnt = 0
            for apr in p_pending_approvals:
                p_needs_you_cnt += 1
                global_needs_you_items.append(
                    {
                        "project_id": pid,
                        "project_name": pcfg.name,
                        "kind": "pending_approval",
                        "approval_id": apr.get("id", ""),
                        "batch_id": apr.get("batch_id", ""),
                        "title": apr.get("title") or f"待审批合入 · {apr.get('branch_name', '')}",
                        "reason": apr.get("auditor_reason") or "已通过 0-Token 硬门禁与异构裁判，等待人工审批合入主干",
                        "branch_name": apr.get("branch_name", ""),
                        "shortstat": apr.get("shortstat", ""),
                        "files_changed": list(apr.get("files_changed") or [])[:12],
                        "can_arena": False,
                    }
                )
            for bb in p_blocked_batches:
                p_needs_you_cnt += 1
                global_needs_you_items.append(
                    {
                        "project_id": pid,
                        "project_name": pcfg.name,
                        "kind": "blocked_batch",
                        "batch_id": bb.id,
                        "title": bb.title,
                        "reason": (bb.last_error or "连续未合入已自动熔断")[:260],
                        "consecutive_failures": int(bb.consecutive_failures or 0),
                        "playbook": bb.playbook,
                        "can_arena": True,
                    }
                )
            if pst.status == "human_blocked" and not p_blocked_batches:
                p_needs_you_cnt += 1
                global_needs_you_items.append(
                    {
                        "project_id": pid,
                        "project_name": pcfg.name,
                        "kind": "human_blocked",
                        "batch_id": pst.active_batch_id or "",
                        "title": f"{pcfg.name} 已熔断等待人工确认",
                        "reason": (pst.blocking_reason or pst.last_error or "需人工确认或下发纠偏指令")[:260],
                        "consecutive_failures": int(pst.consecutive_no_progress or 0),
                        "playbook": pcfg.default_playbook,
                        "can_arena": False,
                    }
                )
            p_kpis = {
                "total_runs": total_runs_count,
                "merged_count": p_merged,
                "reverted_count": p_reverted,
                "merge_rate_pct": round((p_merged / p_eff) * 100.0, 1) if p_eff > 0 else 0.0,
                "rollback_rate_pct": round((p_reverted / p_eff) * 100.0, 1) if p_eff > 0 else 0.0,
                "today_merged": p_today_merged,
                "needs_you_count": p_needs_you_cnt,
                "active_lanes_count": p_active_cnt,
            }
            p_brain = load_brain_snapshot(self.store.project_dir(pid))
            projects_out.append(
                {
                    "config": {
                        "id": pcfg.id,
                        "name": pcfg.name,
                        "repo_path": pcfg.repo_path,
                        "progress_file": pcfg.progress_file,
                        "gate_type": pcfg.gate_type,
                        "worktree_link_paths": list(pcfg.worktree_link_paths),
                        "gate_commands_count": len(pcfg.gate_commands),
                        "forbidden_patterns_count": len(pcfg.forbidden_patterns),
                        "pstack_discipline": bool(pcfg.pstack_discipline),
                        "default_playbook": pcfg.default_playbook,
                        "merge_mode": str(getattr(pcfg, "merge_mode", "auto") or "auto"),
                        "brain_enabled": bool(getattr(pcfg, "brain_enabled", True)),
                        "verify_profile": {
                            "enabled": bool(pcfg.verify_profile.enabled),
                            "base_url": pcfg.verify_profile.base_url,
                            "routes": list(pcfg.verify_profile.routes),
                            "roles": list(pcfg.verify_profile.roles),
                            "feature_map_file": pcfg.verify_profile.feature_map_file,
                        },
                        "mode": rpol.mode,
                        "strict_heterogeneous": rpol.strict_heterogeneous,
                        "primary_worker": rpol.primary_worker,
                        "escalation_worker": rpol.escalation_worker,
                        "auditor_pool": rpol.auditor_pool,
                        "roles": {
                            "backend_worker": {"harness": rpol.backend_worker.harness, "model": rpol.backend_worker.model, "effort": rpol.backend_worker.effort},
                            "frontend_worker": {"harness": rpol.frontend_worker.harness, "model": rpol.frontend_worker.model, "effort": rpol.frontend_worker.effort},
                            "fallback_worker": {"harness": rpol.fallback_worker.harness, "model": rpol.fallback_worker.model, "effort": rpol.fallback_worker.effort},
                            "backend_auditor": {"harness": rpol.backend_auditor.harness, "model": rpol.backend_auditor.model, "effort": rpol.backend_auditor.effort},
                            "frontend_auditor": {"harness": rpol.frontend_auditor.harness, "model": rpol.frontend_auditor.model, "effort": rpol.frontend_auditor.effort},
                        },
                        "role_conflicts": role_conflicts,
                        "guard_ports": list(pcfg.guard_ports),
                        "guard_ports_live": guard_ports_live,
                        "cutoff_time": pst.cutoff_time or pcfg.cutoff_time,
                        "max_parallel_batches": int(pcfg.max_parallel_batches or 1),
                    },
                    "state": pst.to_dict(),
                    "loop_alive": loop_alive,
                    "pause_requested": pause_requested,
                    "latest_event_seq": self.store.latest_event_seq(pid),
                    "active_lanes": lanes_raw,
                    "next_worker_preview": preview_worker,
                    "next_worker_reason": preview_reason,
                    "next_auditor_preview": preview_auditor,
                    "next_role_preview": str(preview_meta.get("role") or preview_role),
                    "metrics": latest_m,
                    "batches": batches_sum,
                    "live_activity": self._collect_live_activity(pcfg, pst),
                    "kpis": p_kpis,
                    "pending_approvals": p_pending_approvals,
                    "brain_summary": {
                        "gotchas_count": p_brain["gotchas_count"],
                        "invariants_count": p_brain["invariants_count"],
                        "has_architecture": p_brain["has_architecture"],
                        "brain_dir": p_brain["brain_dir"],
                    },
                    "harness_token_stats": proj_token_stats,
                    "recent_runs": runs,
                    "total_runs_count": total_runs_count,
                }
            )

        factory_kpis = {
            "total_projects": len(projects_out),
            "active_projects": sum(1 for p in projects_out if (p.get("state") or {}).get("status") != "done"),
            "completed_projects": sum(1 for p in projects_out if (p.get("state") or {}).get("status") == "done"),
            "active_lanes": global_active_lanes,
            "total_runs": sum(int(p.get("total_runs_count") or 0) for p in projects_out),
            "merged_count": global_merged,
            "reverted_count": global_reverted,
            "merge_rate_pct": round((global_merged / global_effective_runs) * 100.0, 1) if global_effective_runs > 0 else 0.0,
            "rollback_rate_pct": round((global_reverted / global_effective_runs) * 100.0, 1) if global_effective_runs > 0 else 0.0,
            "today_merged": global_today_merged,
            "needs_you_count": len(global_needs_you_items),
        }

        return {
            "rev": cur_rev,
            "unchanged": False,
            "timestamp": now_iso(),
            "factory_kpis": factory_kpis,
            "needs_you_items": global_needs_you_items,
            "guardrails": {
                "min_free_disk_gb": self.cfg.guardrails.min_free_disk_gb,
                "max_consecutive_no_progress": self.cfg.guardrails.max_consecutive_no_progress,
                "worker_timeout_minutes": self.cfg.guardrails.worker_timeout_minutes,
                "auditor_timeout_minutes": self.cfg.guardrails.auditor_timeout_minutes,
                "codex_iq_check_every_n_rounds": self.cfg.guardrails.codex_iq_check_every_n_rounds,
                "worktree_isolation": self.cfg.guardrails.worktree_isolation,
                "reasoning_budget": self.cfg.guardrails.reasoning_budget,
                "arena_auto_after_failures": self.cfg.guardrails.arena_auto_after_failures,
                "review_convergence_mode": bool(getattr(self.cfg.guardrails, "review_convergence_mode", True)),
                "auto_arbitrate_on_review_deadlock": bool(getattr(self.cfg.guardrails, "auto_arbitrate_on_review_deadlock", True)),
                "resume_from_blocked_patch": bool(getattr(self.cfg.guardrails, "resume_from_blocked_patch", True)),
            },
            "harnesses": harnesses_out,
            "codex_iq": {
                "latest": self.store.load_codex_iq_latest(),
                "history": self.store.list_codex_iq_history(limit=10),
                "every_n_rounds": self.cfg.guardrails.codex_iq_check_every_n_rounds,
            },
            "zcode_pool": zpool_summary,
            "pstack_info": detect_local_pstack(),
            "bombadil_info": detect_bombadil_cli(),
            "playbooks": list_playbooks_metadata(),
            "projects": projects_out,
            "milestones": self.cfg.milestones,
        }

    def _persist_config_yaml(self) -> None:
        cfg_file = Path(self.cfg.base_dir) / "config.yaml"
        if not cfg_file.is_file():
            return
        raw = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            return
        gr_sec = raw.setdefault("guardrails", {})
        if isinstance(gr_sec, dict):
            gr_sec["reasoning_budget"] = self.cfg.guardrails.reasoning_budget
            gr_sec["arena_auto_after_failures"] = int(self.cfg.guardrails.arena_auto_after_failures)
        hr = raw.setdefault("harnesses", {})
        if isinstance(hr, dict):
            dsh_sec = hr.setdefault("dsh", {})
            if isinstance(dsh_sec, dict):
                dsh_sec["provider"] = self.cfg.harnesses.dsh_provider
                dsh_sec["model"] = self.cfg.harnesses.dsh_model
                dsh_sec["reasoning_effort"] = self.cfg.harnesses.dsh_reasoning_effort
                dsh_sec["base_url"] = self.cfg.harnesses.dsh_base_url
                dsh_sec["api_key_env"] = self.cfg.harnesses.dsh_api_key_env
            codex_sec = hr.setdefault("codex", {})
            if isinstance(codex_sec, dict):
                codex_sec["model"] = self.cfg.harnesses.codex_model
                codex_sec["effort"] = self.cfg.harnesses.codex_effort
            agy_sec = hr.setdefault("agy", {})
            if isinstance(agy_sec, dict):
                agy_sec["model"] = self.cfg.harnesses.agy_model
                agy_sec["effort"] = self.cfg.harnesses.agy_effort

        projs = raw.setdefault("projects", {})
        if isinstance(projs, dict):
            for pid, pcfg in self.cfg.projects.items():
                p_sec = projs.get(pid)
                if isinstance(p_sec, dict):
                    p_sec["guard_ports"] = list(pcfg.guard_ports)
                    p_sec["cutoff_time"] = pcfg.cutoff_time
                    p_sec["max_parallel_batches"] = int(pcfg.max_parallel_batches or 1)
                    p_sec["pstack_discipline"] = bool(pcfg.pstack_discipline)
                    p_sec["default_playbook"] = pcfg.default_playbook
                    if pcfg.worktree_link_paths:
                        p_sec["worktree_link_paths"] = list(pcfg.worktree_link_paths)
                    else:
                        p_sec.pop("worktree_link_paths", None)
                    p_sec["forbidden_patterns"] = [
                        {
                            "name": sr.name,
                            "pattern": sr.pattern,
                            "glob": sr.glob,
                            "max_allowed": sr.max_allowed,
                            **({"fix_hint": sr.fix_hint} if sr.fix_hint else {}),
                        }
                        for sr in pcfg.forbidden_patterns
                    ]
                    r_sec = p_sec.setdefault("routing", {})
                    if isinstance(r_sec, dict):
                        rpol = pcfg.routing
                        r_sec["mode"] = rpol.mode
                        r_sec["strict_heterogeneous"] = bool(rpol.strict_heterogeneous)
                        r_sec["allow_idle_role_borrowing"] = bool(rpol.allow_idle_role_borrowing)
                        r_sec["primary_worker"] = rpol.primary_worker
                        r_sec["escalation_worker"] = rpol.escalation_worker
                        r_sec["burst_mode"] = bool(rpol.burst_mode)
                        r_sec["auto_escalate"] = bool(rpol.auto_escalate)
                        r_sec["auditor_pool"] = list(rpol.auditor_pool)
                        r_sec["backend_worker"] = {"harness": rpol.backend_worker.harness, "model": rpol.backend_worker.model, "effort": rpol.backend_worker.effort}
                        r_sec["frontend_worker"] = {"harness": rpol.frontend_worker.harness, "model": rpol.frontend_worker.model, "effort": rpol.frontend_worker.effort}
                        r_sec["fallback_worker"] = {"harness": rpol.fallback_worker.harness, "model": rpol.fallback_worker.model, "effort": rpol.fallback_worker.effort}
                        r_sec["backend_auditor"] = {"harness": rpol.backend_auditor.harness, "model": rpol.backend_auditor.model, "effort": rpol.backend_auditor.effort}
                        r_sec["frontend_auditor"] = {"harness": rpol.frontend_auditor.harness, "model": rpol.frontend_auditor.model, "effort": rpol.frontend_auditor.effort}

        atomic_write_text(cfg_file, yaml.safe_dump(raw, allow_unicode=True, sort_keys=False))
        self._bump_overview_rev()

    @staticmethod
    def _set_user_env_var(var_name: str, var_value: str) -> None:
        os.environ[var_name] = var_value
        if os.name == "nt":
            try:
                import winreg  # type: ignore[import-not-found]

                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, var_name, 0, winreg.REG_SZ, var_value)
            except Exception:
                pass

    def update_harness_config(self, name: str, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            h = self.cfg.harnesses
            if name == "dsh":
                if updates.get("provider") is not None:
                    h.dsh_provider = str(updates["provider"]).strip()
                if updates.get("model") is not None:
                    h.dsh_model = str(updates["model"]).strip()
                if updates.get("reasoning_effort") is not None:
                    h.dsh_reasoning_effort = str(updates["reasoning_effort"]).strip()
                if updates.get("base_url") is not None:
                    h.dsh_base_url = str(updates["base_url"]).strip()
                if updates.get("api_key_env") is not None:
                    h.dsh_api_key_env = str(updates["api_key_env"]).strip()
                raw_key = str(updates.get("api_key_value") or "").strip()
                if raw_key and h.dsh_api_key_env:
                    self._set_user_env_var(h.dsh_api_key_env, raw_key)
            elif name == "codex":
                if updates.get("model") is not None:
                    h.codex_model = str(updates["model"]).strip()
                if updates.get("effort") is not None:
                    h.codex_effort = str(updates["effort"]).strip()
            elif name == "agy":
                if updates.get("model") is not None:
                    h.agy_model = str(updates["model"]).strip()
                if updates.get("effort") is not None:
                    h.agy_effort = str(updates["effort"]).strip()
            else:
                raise ValueError(f"Unsupported harness for config update: {name}")
            self._persist_config_yaml()
            return self.harnesses.binary_info()[name]

    def update_project_routing(
        self,
        project_id: str,
        *,
        mode: str | None = None,
        strict_heterogeneous: bool | None = None,
        primary_worker: str | None = None,
        escalation_worker: str | None = None,
        auditor_pool: list[str] | None = None,
        roles: dict[str, Any] | None = None,
        guard_ports: list[int] | None = None,
        cutoff_time: str | None = None,
        max_parallel_batches: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            project = self._get_project(project_id)
            rpol = project.routing
            new_mode = rpol.mode
            if mode is not None:
                m_clean = str(mode).strip().lower()
                if m_clean not in ("classic", "role_heterogeneous"):
                    raise ValueError(f"Invalid routing mode: {mode}")
                new_mode = m_clean
            new_strict = rpol.strict_heterogeneous if strict_heterogeneous is None else bool(strict_heterogeneous)

            def _merge_slot(cur: RoleSlotConfig, raw: Any) -> RoleSlotConfig:
                if raw is None:
                    return cur
                if isinstance(raw, str):
                    h = raw.strip().lower()
                    if h not in ALL_HARNESSES:
                        raise ValueError(f"Invalid harness: {h}")
                    return RoleSlotConfig(harness=h, model=cur.model, effort=cur.effort)
                if isinstance(raw, dict):
                    h = str(raw.get("harness") or cur.harness).strip().lower()
                    if h not in ALL_HARNESSES:
                        raise ValueError(f"Invalid harness: {h}")
                    mdl = str(raw.get("model") if raw.get("model") is not None else cur.model).strip()
                    eff = str(raw.get("effort") if raw.get("effort") is not None else cur.effort).strip()
                    return RoleSlotConfig(harness=h, model=mdl, effort=eff)
                return cur

            bw = _merge_slot(rpol.backend_worker, (roles or {}).get("backend_worker"))
            fw = _merge_slot(rpol.frontend_worker, (roles or {}).get("frontend_worker"))
            fbw = _merge_slot(rpol.fallback_worker, (roles or {}).get("fallback_worker"))
            ba = _merge_slot(rpol.backend_auditor, (roles or {}).get("backend_auditor"))
            fa = _merge_slot(rpol.frontend_auditor, (roles or {}).get("frontend_auditor"))

            if new_mode == "role_heterogeneous" and new_strict:
                conflicts = validate_role_bindings(bw, fw, ba, fa, strict_heterogeneous=True, fallback_worker=fbw)
                if conflicts:
                    raise ValueError("；".join(conflicts))

            rpol.mode = new_mode
            rpol.strict_heterogeneous = new_strict
            rpol.backend_worker = bw
            rpol.frontend_worker = fw
            rpol.fallback_worker = fbw
            rpol.backend_auditor = ba
            rpol.frontend_auditor = fa

            if primary_worker is not None:
                pw = str(primary_worker).strip()
                if pw not in ALL_HARNESSES:
                    raise ValueError(f"Invalid primary_worker: {pw}")
                rpol.primary_worker = pw
            if escalation_worker is not None:
                ew = str(escalation_worker).strip()
                if ew not in ALL_HARNESSES:
                    raise ValueError(f"Invalid escalation_worker: {ew}")
                rpol.escalation_worker = ew
            if auditor_pool is not None:
                cleaned = [str(x).strip() for x in auditor_pool if str(x).strip() in ALL_HARNESSES]
                if not cleaned:
                    raise ValueError("auditor_pool must contain at least one valid harness")
                rpol.auditor_pool = cleaned
            if guard_ports is not None:
                valid_ports: list[int] = []
                for p in guard_ports:
                    try:
                        pn = int(p)
                        if 1 <= pn <= 65535 and pn not in valid_ports:
                            valid_ports.append(pn)
                    except (TypeError, ValueError):
                        pass
                project.guard_ports = valid_ports
            if cutoff_time is not None:
                norm_cut = normalize_cutoff_time(cutoff_time)
                project.cutoff_time = norm_cut
                pst = self.store.load_project_state(project)
                pst.cutoff_time = norm_cut
                self.store.save_project_state(pst)
            if max_parallel_batches is not None:
                try:
                    mp = int(max_parallel_batches)
                except (TypeError, ValueError) as exc:
                    raise ValueError("max_parallel_batches must be an integer between 1 and 6") from exc
                if not (1 <= mp <= 6):
                    raise ValueError("并发度 max_parallel_batches 须在 1~6 之间")
                project.max_parallel_batches = mp

            self._persist_config_yaml()
            return {
                "project_id": project.id,
                "mode": rpol.mode,
                "strict_heterogeneous": rpol.strict_heterogeneous,
                "primary_worker": rpol.primary_worker,
                "escalation_worker": rpol.escalation_worker,
                "auditor_pool": rpol.auditor_pool,
                "roles": {
                    "backend_worker": {"harness": bw.harness, "model": bw.model, "effort": bw.effort},
                    "frontend_worker": {"harness": fw.harness, "model": fw.model, "effort": fw.effort},
                    "fallback_worker": {"harness": fbw.harness, "model": fbw.model, "effort": fbw.effort},
                    "backend_auditor": {"harness": ba.harness, "model": ba.model, "effort": ba.effort},
                    "frontend_auditor": {"harness": fa.harness, "model": fa.model, "effort": fa.effort},
                },
                "guard_ports": list(project.guard_ports),
                "cutoff_time": project.cutoff_time,
                "max_parallel_batches": int(project.max_parallel_batches or 1),
            }

    def get_project_batches(self, project_id: str) -> dict[str, Any]:
        project = self._get_project(project_id)
        items, path = load_batches(project, self.store.project_dir(project_id))
        summary = summarize_batches(items, project)
        summary["file_path"] = str(path)
        return summary

    def save_project_batches(self, project_id: str, raw_batches: list[dict[str, Any]], resume_batch_id: str | None = None) -> dict[str, Any]:
        with self._project_merge_lock(project_id):
            with self._lock:
                project = self._get_project(project_id)
                active_lane_ids = set((self._active_lanes.get(project_id) or {}).keys())
                parsed: list[BatchItem] = []
                seen: set[str] = set()
                for idx, entry in enumerate(raw_batches or [], 1):
                    if not isinstance(entry, dict):
                        continue
                    item = BatchItem.from_dict(entry)
                    if not item.id:
                        item.id = f"B-{idx:02d}"
                    if item.id in seen:
                        raise ValueError(f"重复的子批 ID: {item.id}")
                    seen.add(item.id)
                    if item.id in active_lane_ids and item.status != "running":
                        item.status = "running"
                    parsed.append(item)
                path = save_batches(project, self.store.project_dir(project_id), parsed)
                if resume_batch_id is not None:
                    pst = self.store.load_project_state(project)
                    pst.resume_batch_id = str(resume_batch_id).strip()
                    self.store.save_project_state(pst)
                summary = summarize_batches(parsed, project)
                summary["file_path"] = str(path)
                self._bump_overview_rev()
                return summary

    def update_project_batch(self, project_id: str, batch_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        with self._project_merge_lock(project_id):
            with self._lock:
                project = self._get_project(project_id)
                items, _ = load_batches(project, self.store.project_dir(project_id))
                found = False
                for b in items:
                    if b.id == batch_id:
                        found = True
                        if updates.get("status") in ("pending", "running", "awaiting_approval", "done", "blocked"):
                            b.status = str(updates["status"])
                        if updates.get("role") in ("backend", "frontend", "fullstack"):
                            b.role = str(updates["role"])
                        if updates.get("merge_mode") in ("inherit", "auto", "supervised"):
                            b.merge_mode = str(updates["merge_mode"])
                        if updates.get("title") is not None:
                            b.title = str(updates["title"]).strip() or b.title
                        if updates.get("goal") is not None:
                            b.goal = str(updates["goal"]).strip()
                        if updates.get("module") is not None:
                            b.module = str(updates["module"]).strip() or b.module
                        if updates.get("allowed_paths") is not None and isinstance(updates["allowed_paths"], list):
                            b.allowed_paths = [str(x).strip() for x in updates["allowed_paths"] if str(x).strip()]
                        if updates.get("depends_on") is not None and isinstance(updates["depends_on"], list):
                            b.depends_on = [str(x).strip() for x in updates["depends_on"] if str(x).strip() and str(x).strip() != batch_id]
                        if updates.get("priority") is not None:
                            prio = str(updates["priority"]).strip().lower()
                            if prio in ("high", "normal", "low"):
                                b.priority = prio
                        if updates.get("strategy") in ("auto", "standard", "arena_race", "arena_best_of"):
                            b.strategy = str(updates["strategy"])
                        if updates.get("playbook") is not None:
                            b.playbook = normalize_playbook(updates.get("playbook"))
                        break
                if not found:
                    raise KeyError(f"Unknown batch: {batch_id}")
                save_batches(project, self.store.project_dir(project_id), items)
                if updates.get("set_resume"):
                    pst = self.store.load_project_state(project)
                    pst.resume_batch_id = batch_id
                    self.store.save_project_state(pst)
                self._bump_overview_rev()
                return summarize_batches(items, project)

    def generate_handoff_report(self, project_id: str) -> dict[str, Any]:
        project = self._get_project(project_id)
        pst = self.store.load_project_state(project)
        metrics = self.store.load_metrics_latest(project_id)
        runs = self.store.list_runs(project_id, limit=50)
        p_dir = self.store.project_dir(project_id)
        b_items, _ = load_batches(project, p_dir)
        batches_sum = summarize_batches(b_items, project)
        iq_latest = self.store.load_codex_iq_latest()
        interrogate_file = p_dir / "interrogate_latest.json"
        interrogate_latest = None
        if interrogate_file.is_file():
            try:
                import json as _json

                interrogate_latest = _json.loads(interrogate_file.read_text(encoding="utf-8"))
            except Exception:
                interrogate_latest = None
        return build_handoff_report(
            project,
            pst.to_dict(),
            metrics,
            runs,
            batches_sum,
            iq_latest=iq_latest,
            state_project_dir=p_dir,
            interrogate_latest=interrogate_latest,
        )

    def update_reasoning_budget(self, budget: str) -> dict[str, Any]:
        """Set global 3-tier reasoning budget (`small` | `medium` | `large`, modeled on `pstack` `/setup-pstack`)."""
        b = str(budget or "").strip().lower()
        if b not in ("small", "medium", "large"):
            raise ValueError("reasoning_budget 须为 small / medium / large")
        with self._lock:
            self.cfg.guardrails.reasoning_budget = b
            self._persist_config_yaml()
        return {"reasoning_budget": b}

    def promote_static_rule(
        self,
        project_id: str,
        *,
        name: str,
        pattern: str,
        glob: str = "**/*",
        max_allowed: int = 0,
        fix_hint: str = "",
    ) -> dict[str, Any]:
        """Promote a recurring agent mistake class into a 0-Token static rule with `fix_hint` (`pstack` `/correct`)."""
        r_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name or "").strip()).strip("_")
        if not r_name:
            raise ValueError("规则名称不能为空")
        pat = str(pattern or "").strip()
        if not pat:
            raise ValueError("正则表达式 pattern 不能为空")
        try:
            re.compile(pat)
        except re.error as exc:
            raise ValueError(f"无效正则表达式: {exc}") from exc

        with self._lock:
            project = self._get_project(project_id)
            new_rule = StaticRuleConfig(
                name=r_name,
                pattern=pat,
                glob=str(glob or "**/*").strip() or "**/*",
                max_allowed=max(0, int(max_allowed or 0)),
                fix_hint=str(fix_hint or "").strip(),
            )
            replaced = False
            for idx, existing in enumerate(project.forbidden_patterns):
                if existing.name == r_name:
                    project.forbidden_patterns[idx] = new_rule
                    replaced = True
                    break
            if not replaced:
                project.forbidden_patterns.append(new_rule)
            self._persist_config_yaml()
            append_decision_tsv_row(
                self.store.project_dir(project_id),
                phase="correct",
                decision=f"Promoted 0-Token static rule '{r_name}' ({new_rule.glob})",
                why=new_rule.fix_hint or "Encode recurring mistake class in deterministic hard gate",
                evidence=f"pattern={pat[:60]}",
                result="updated" if replaced else "added",
            )
            return {"project_id": project_id, "rule": new_rule.__dict__, "total_rules": len(project.forbidden_patterns)}

    def cleanup_project_worktrees(self, project_id: str) -> dict[str, Any]:
        """Reclaim orphan worktrees & branches safely while protecting active lanes and archiving any WIP (`pstack` `worktree-cleanup`)."""
        project = self._get_project(project_id)
        pinned: set[str] = set()
        with self._lock:
            if self._active_work_repo.get(project_id):
                pinned.add(self._active_work_repo[project_id])
            for ln in (self._active_lanes.get(project_id) or {}).values():
                wd = str(ln.get("worktree_dir") or "").strip()
                if wd:
                    pinned.add(wd)
        res = cleanup_orphan_worktrees(
            main_repo=project.repo_path,
            state_project_dir=self.store.project_dir(project_id),
            active_worktree_dirs=pinned,
        )
        if res.get("pruned_count"):
            append_decision_tsv_row(
                self.store.project_dir(project_id),
                phase="cleanup",
                decision=f"Pruned {res['pruned_count']} orphan worktree(s)",
                why="Reclaim disk safely without touching active lanes or losing WIP",
                evidence=f"reclaimed={res.get('reclaimed_mb', 0)}MB",
                result="clean",
            )
        return res

    def trigger_arena_batch(self, project_id: str, batch_id: str, strategy: str = "arena_race") -> dict[str, Any]:
        """Mark a batch for dual-engine Arena horse-racing and start/resume execution."""
        strat = strategy if strategy in ("arena_race", "arena_best_of") else "arena_race"
        with self._lock:
            project = self._get_project(project_id)
            p_dir = self.store.project_dir(project_id)
            items, _ = load_batches(project, p_dir)
            target = None
            for b in items:
                if b.id == batch_id:
                    b.strategy = strat
                    if b.status in ("blocked", "done"):
                        b.status = "pending"
                    target = b
                    break
            if target is None:
                raise KeyError(f"Unknown batch: {batch_id}")
            save_batches(project, p_dir, items)
            pst = self.store.load_project_state(project)
            pst.resume_batch_id = batch_id
            if pst.status in ("human_blocked", "done", "error"):
                pst.status = "idle"
                pst.blocking_reason = ""
            self.store.save_project_state(pst)
        return {"project_id": project_id, "batch_id": batch_id, "strategy": strat}

    def run_interrogate_audit(
        self,
        project_id: str,
        scope_ref: str = "",
        *,
        mode: str = "adversarial",
        url: str = "",
        duration_seconds: int = 45,
        spec_file: str = "",
    ) -> dict[str, Any]:
        """Run multi-model adversarial prove-by-run interrogation OR Bombadil autonomous UI fuzzing (v1.11.0)."""
        import json as _json
        import subprocess as _sp

        from .adapters import extract_structured_json

        project = self._get_project(project_id)
        p_dir = self.store.project_dir(project_id)

        if str(mode or "adversarial").strip().lower() == "bombadil_fuzz":
            target_url = str(url or "").strip() or str(project.verify_profile.base_url or "").strip()
            fuzz_res = run_bombadil_ui_fuzz(
                url=target_url,
                repo_path=project.repo_path,
                state_project_dir=p_dir,
                duration_seconds=duration_seconds,
                spec_file=spec_file,
            )
            atomic_write_text(p_dir / "interrogate_latest.json", _json.dumps(fuzz_res, ensure_ascii=False, indent=2))
            if bool(getattr(project, "brain_enabled", True)):
                for vf in (fuzz_res.get("verified_findings") or [])[:3]:
                    try:
                        append_brain_entry(
                            p_dir,
                            category="gotcha",
                            title=str(vf.get("title") or "Bombadil UI 属性违例"),
                            body=str(vf.get("verified_output") or "")[:600],
                            paths=[],
                            tags=["bombadil", "ui-fuzz"],
                            source="interrogate_bombadil",
                        )
                    except ValueError:
                        pass
            self._emit_project_event(
                project_id,
                "interrogate_bombadil",
                f"Bombadil UI 挑刺完成（捕获 {len(fuzz_res.get('verified_findings') or [])} 项违例）",
                summary=str(fuzz_res.get("summary") or "")[:240],
                severity="warn" if fuzz_res.get("verified_findings") else "info",
            )
            return fuzz_res

        arms = select_arena_arms(
            project,
            self.store.load_harnesses(),
            self._installed_map(),
            role="backend",
            max_arms=2,
            zcode_pool_has_ready=self._pool_ready_flag(),
        )
        if not arms:
            raise RuntimeError("当前无可用执行引擎用于 Interrogate 对抗挑刺")

        # Determine diff scope (default: last merged commit range `HEAD~1..HEAD` or explicit `scope_ref`)
        flags = 0x08000000 if os.name == "nt" else 0
        head_cur = _sp.run(["git", "-C", project.repo_path, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10, creationflags=flags).stdout.strip()
        base_ref = (scope_ref or "").strip()
        if not base_ref:
            prev_res = _sp.run(["git", "-C", project.repo_path, "rev-parse", "HEAD~1"], capture_output=True, text=True, timeout=10, creationflags=flags)
            base_ref = prev_res.stdout.strip() if prev_res.returncode == 0 else head_cur
        diff_txt = build_prioritized_git_diff(project.repo_path, base_ref, head_cur, max_chars=20000)
        scope_desc = f"Repository `{project.name}` commit range `{base_ref[:8]}..{head_cur[:8]}`"

        r_base = self._allocate_round_num(project)
        raw_candidates: list[dict[str, Any]] = []
        dropped_by_harness: dict[str, int] = {}

        def _probe_arm(idx: int, slot: dict[str, str]) -> None:
            h_name = slot["harness"]
            wt_probe = RoundWorktree(
                project.repo_path,
                p_dir,
                project_id,
                r_base,
                suffix=f"interrogate_{idx}_{h_name}",
                extra_link_paths=self._worktree_extra_link_paths(project),
            )
            if not wt_probe.setup():
                return
            try:
                p_txt = build_interrogate_prompt(replace(project, repo_path=str(wt_probe.worktree_dir)), scope_desc, diff_txt)
                p_file = self.store.prompts_dir(project_id) / f"interrogate_{r_base}_{h_name}.md"
                atomic_write_text(p_file, p_txt)
                l_file = self.store.logs_dir(project_id) / f"interrogate_{r_base}_{h_name}.log"
                out = self.harnesses.run_worker(
                    harness=h_name,
                    repo_path=str(wt_probe.worktree_dir),
                    prompt_file=p_file,
                    prompt_text=p_txt,
                    log_path=l_file,
                    timeout_seconds=min(600, self.cfg.guardrails.auditor_timeout_minutes * 90),
                    model_override=slot.get("model_override") or "",
                    effort_override=self._effective_worker_effort(slot.get("effort_override") or "high"),
                    base_head=head_cur,
                )
                parsed = extract_structured_json(out.output_text, required_key="findings") or {}
                for f_item in (parsed.get("findings") or []) if isinstance(parsed, dict) else []:
                    if isinstance(f_item, dict):
                        raw_candidates.append({**f_item, "adversary": h_name})
            finally:
                wt_probe.cleanup()

        probe_threads = [threading.Thread(target=_probe_arm, args=(i, sl), daemon=True) for i, sl in enumerate(arms[:2], 1)]
        for th in probe_threads:
            th.start()
        for th in probe_threads:
            th.join()

        # Deterministic host re-verification inside a pristine throwaway worktree (`A finding survives ONLY when a run proves it`)
        verified_findings: list[dict[str, Any]] = []
        wt_verify = RoundWorktree(
            project.repo_path,
            p_dir,
            project_id,
            r_base,
            suffix="interrogate_verify",
            extra_link_paths=self._worktree_extra_link_paths(project),
        )
        if raw_candidates and wt_verify.setup():
            try:
                env = os.environ.copy()
                if os.name == "nt":
                    env["PATH"] = r"C:\Program Files\nodejs;" + str(Path.home() / "AppData" / "Roaming" / "npm") + ";" + (env.get("PATH") or "")
                for cand in raw_candidates:
                    adv = str(cand.get("adversary") or "unknown")
                    rcmd = str(cand.get("repro_command") or "").strip()
                    if not rcmd:
                        dropped_by_harness[adv] = dropped_by_harness.get(adv, 0) + 1
                        continue
                    try:
                        vres = _sp.run(
                            rcmd,
                            cwd=str(wt_verify.worktree_dir),
                            shell=True,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=60,
                            env=env,
                            creationflags=flags,
                        )
                        if vres.returncode != 0:
                            verified_findings.append(
                                {
                                    "title": str(cand.get("title") or "Verified defect"),
                                    "repro_command": rcmd,
                                    "exit_code": vres.returncode,
                                    "verified_output": ((vres.stdout or "") + "\n" + (vres.stderr or "")).strip()[-600:],
                                    "expected_behavior": str(cand.get("expected_behavior") or ""),
                                    "adversary": adv,
                                }
                            )
                        else:
                            dropped_by_harness[adv] = dropped_by_harness.get(adv, 0) + 1
                    except Exception:
                        dropped_by_harness[adv] = dropped_by_harness.get(adv, 0) + 1
            finally:
                wt_verify.cleanup()
        else:
            for cand in raw_candidates:
                adv = str(cand.get("adversary") or "unknown")
                dropped_by_harness[adv] = dropped_by_harness.get(adv, 0) + 1

        report = {
            "project_id": project_id,
            "checked_at": now_iso(),
            "scope": f"{base_ref[:10]}..{head_cur[:10]}",
            "adversaries": [a["harness"] for a in arms[:2]],
            "verified_findings": verified_findings,
            "verified_count": len(verified_findings),
            "dropped_by_harness": dropped_by_harness,
            "dropped_total": sum(dropped_by_harness.values()),
        }
        atomic_write_text(p_dir / "interrogate_latest.json", _json.dumps(report, ensure_ascii=False, indent=2))
        append_decision_tsv_row(
            p_dir,
            phase="interrogate",
            decision=f"Adversarial prove-by-run on {base_ref[:7]}..{head_cur[:7]} ({', '.join(report['adversaries'])})",
            why=f"Verified {len(verified_findings)} repro-proven finding(s), dropped {report['dropped_total']} unverified claim(s)",
            evidence="interrogate_latest.json",
            result="issues_found" if verified_findings else "no_verified_findings",
        )
        return report

    @staticmethod
    def _preset_gates_and_rules(preset: str, repo_dir: Path) -> tuple[list[GateCommandConfig], list[StaticRuleConfig]]:
        p = (preset or "generic_git").strip().lower()
        py_exe = sys.executable or "python"
        npm_cmd = "npm.cmd" if os.name == "nt" else "npm"
        gates: list[GateCommandConfig] = []
        rules: list[StaticRuleConfig] = [
            StaticRuleConfig(name="no_blocker_placeholder", pattern=r"TODO\(BLOCKER\)|FIXME\(BLOCKER\)", glob="**/*", max_allowed=0),
        ]
        if p in ("python", "fullstack_py_node"):
            py_cwd = "backend" if (repo_dir / "backend").is_dir() else "."
            gates.append(GateCommandConfig(name="python_compileall", command=[py_exe, "-m", "compileall", "-q", "."], cwd=py_cwd, timeout_seconds=120, required=True))
            if (repo_dir / py_cwd / "tests").is_dir() or (repo_dir / "tests").is_dir():
                gates.append(GateCommandConfig(name="python_unittest", command=[py_exe, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=py_cwd, timeout_seconds=180, required=True))
            rules.append(StaticRuleConfig(name="no_not_implemented", pattern=r"raise\s+NotImplementedError\(", glob="**/*.py", max_allowed=0))
        if p in ("node_vite", "fullstack_py_node"):
            fe_cwd = "frontend" if (repo_dir / "frontend" / "package.json").is_file() else "."
            gates.append(GateCommandConfig(name="frontend_build", command=[npm_cmd, "run", "build"], cwd=fe_cwd, timeout_seconds=180, required=True))
            rules.append(StaticRuleConfig(name="no_ts_ignore", pattern=r"@ts-ignore|@ts-nocheck", glob="**/*.{ts,tsx,vue}", max_allowed=0))
            rules.append(StaticRuleConfig(name="no_debugger", pattern=r"\bdebugger\b", glob="**/*.{js,ts,tsx,vue}", max_allowed=0))
        if not gates:
            gates.append(GateCommandConfig(name="git_repo_ok", command=["git", "rev-parse", "--is-inside-work-tree"], cwd=".", timeout_seconds=30, required=True))
        return gates, rules

    def get_settings_info(self) -> dict[str, Any]:
        cfg_file = Path(self.cfg.base_dir) / "config.yaml"
        runtime_dir = Path(__file__).resolve().parent.parent
        projs = []
        for pid, pcfg in self.cfg.projects.items():
            t = self._threads.get(pid)
            projs.append(
                {
                    "id": pid,
                    "name": pcfg.name,
                    "repo_path": pcfg.repo_path,
                    "repo_exists": Path(pcfg.repo_path).is_dir(),
                    "progress_file": pcfg.progress_file,
                    "guide_file": pcfg.guide_file,
                    "reference_paths": list(pcfg.reference_paths),
                    "worktree_link_paths": list(pcfg.worktree_link_paths),
                    "protected_paths": list(pcfg.protected_paths),
                    "gate_commands_count": len(pcfg.gate_commands),
                    "gate_commands": [
                        {
                            "name": gc.name,
                            "command": list(gc.command),
                            "cwd": gc.cwd,
                            "timeout_seconds": gc.timeout_seconds,
                            "required": gc.required,
                            **({"env": dict(gc.env)} if gc.env else {}),
                        }
                        for gc in pcfg.gate_commands
                    ],
                    "forbidden_patterns": [
                        {
                            "name": sr.name,
                            "pattern": sr.pattern,
                            "glob": sr.glob,
                            "max_allowed": sr.max_allowed,
                            "fix_hint": sr.fix_hint,
                        }
                        for sr in pcfg.forbidden_patterns
                    ],
                    "primary_worker": pcfg.routing.primary_worker,
                    "escalation_worker": pcfg.routing.escalation_worker,
                    "fallback_worker": pcfg.routing.fallback_worker.harness,
                    "auditor_pool": list(pcfg.routing.auditor_pool),
                    "max_parallel_batches": int(pcfg.max_parallel_batches or 1),
                    "pstack_discipline": bool(pcfg.pstack_discipline),
                    "default_playbook": pcfg.default_playbook,
                    "running": bool(t and t.is_alive()),
                }
            )
        return {
            "base_dir": self.cfg.base_dir,
            "config_path": str(cfg_file),
            "runtime_dir": str(runtime_dir),
            "worktree_isolation": self.cfg.guardrails.worktree_isolation,
            "pstack_info": detect_local_pstack(),
            "playbooks": list_playbooks_metadata(),
            "projects": projs,
        }

    @staticmethod
    def _serialize_project_config(
        pcfg: ProjectConfig,
        existing_raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Serialize every ProjectConfig field cleanly while preserving any unknown YAML keys."""
        out: dict[str, Any] = dict(existing_raw) if isinstance(existing_raw, dict) else {}
        out["name"] = pcfg.name
        out["repo_path"] = pcfg.repo_path
        out["gate_type"] = pcfg.gate_type
        out["progress_file"] = pcfg.progress_file

        for opt_key, opt_val in (
            ("secondary_repo_path", pcfg.secondary_repo_path),
            ("work_notes_dir", pcfg.work_notes_dir),
            ("guide_file", pcfg.guide_file),
            ("reference_paths", pcfg.reference_paths),
            ("worktree_link_paths", pcfg.worktree_link_paths),
            ("zcode_provider_id", pcfg.zcode_provider_id),
            ("batches_file", pcfg.batches_file),
        ):
            if opt_val:
                out[opt_key] = list(opt_val) if isinstance(opt_val, list) else opt_val
            else:
                out.pop(opt_key, None)

        if pcfg.enable_headless_browser or "enable_headless_browser" in out:
            out["enable_headless_browser"] = bool(pcfg.enable_headless_browser)

        out["protected_paths"] = list(pcfg.protected_paths)
        out["gate_commands"] = [
            {
                "name": gc.name,
                "command": list(gc.command),
                "cwd": gc.cwd,
                **({"env": dict(gc.env)} if gc.env else {}),
                "timeout_seconds": gc.timeout_seconds,
                "required": gc.required,
                **({"zero_test_check": gc.zero_test_check} if getattr(gc, "zero_test_check", "auto") not in ("", "auto") else {}),
            }
            for gc in pcfg.gate_commands
        ]
        out["forbidden_patterns"] = [
            {
                "name": sr.name,
                "pattern": sr.pattern,
                "glob": sr.glob,
                "max_allowed": sr.max_allowed,
                **({"fix_hint": sr.fix_hint} if sr.fix_hint else {}),
            }
            for sr in pcfg.forbidden_patterns
        ]
        out["worker_rules"] = list(pcfg.worker_rules)
        out["auditor_rules"] = list(pcfg.auditor_rules)

        rpol = pcfg.routing
        r_prev = out.get("routing") if isinstance(out.get("routing"), dict) else {}
        r_out = dict(r_prev)
        r_out.update(
            {
                "mode": rpol.mode,
                "strict_heterogeneous": bool(rpol.strict_heterogeneous),
                "allow_idle_role_borrowing": bool(rpol.allow_idle_role_borrowing),
                "primary_worker": rpol.primary_worker,
                "escalation_worker": rpol.escalation_worker,
                "burst_mode": bool(rpol.burst_mode),
                "auto_escalate": bool(rpol.auto_escalate),
                "auditor_pool": list(rpol.auditor_pool),
                "backend_worker": {"harness": rpol.backend_worker.harness, "model": rpol.backend_worker.model, "effort": rpol.backend_worker.effort},
                "frontend_worker": {"harness": rpol.frontend_worker.harness, "model": rpol.frontend_worker.model, "effort": rpol.frontend_worker.effort},
                "fallback_worker": {"harness": rpol.fallback_worker.harness, "model": rpol.fallback_worker.model, "effort": rpol.fallback_worker.effort},
                "backend_auditor": {"harness": rpol.backend_auditor.harness, "model": rpol.backend_auditor.model, "effort": rpol.backend_auditor.effort},
                "frontend_auditor": {"harness": rpol.frontend_auditor.harness, "model": rpol.frontend_auditor.model, "effort": rpol.frontend_auditor.effort},
            }
        )
        out["routing"] = r_out
        out["guard_ports"] = list(pcfg.guard_ports)
        out["cutoff_time"] = pcfg.cutoff_time
        out["max_parallel_batches"] = max(1, min(6, int(pcfg.max_parallel_batches or 1)))
        out["pstack_discipline"] = bool(pcfg.pstack_discipline)
        out["default_playbook"] = normalize_playbook(pcfg.default_playbook)
        out["merge_mode"] = str(getattr(pcfg, "merge_mode", "auto") or "auto")
        out["brain_enabled"] = bool(getattr(pcfg, "brain_enabled", True))
        vp = getattr(pcfg, "verify_profile", None)
        if vp is not None and (vp.enabled or vp.base_url or "verify_profile" in out):
            out["verify_profile"] = {
                "enabled": bool(vp.enabled),
                "base_url": vp.base_url,
                "start_command": list(vp.start_command),
                "cwd": vp.cwd,
                "routes": list(vp.routes),
                "roles": list(vp.roles),
                "feature_map_file": vp.feature_map_file,
                "fail_on_console_error": bool(vp.fail_on_console_error),
                "fail_on_page_error": bool(vp.fail_on_page_error),
                "fail_on_http_5xx": bool(vp.fail_on_http_5xx),
                "check_reload_roundtrip": bool(vp.check_reload_roundtrip),
                "keep_artifacts_on_pass": bool(vp.keep_artifacts_on_pass),
                "timeout_seconds": int(vp.timeout_seconds),
            }

        mg = pcfg.metric_gate
        if mg.enabled or mg.command or "metric_gate" in out:
            mg_out: dict[str, Any] = {
                "enabled": bool(mg.enabled),
                "name": mg.name,
                "command": list(mg.command),
                "cwd": mg.cwd,
                "pattern": mg.pattern,
                "direction": mg.direction,
                "min_delta": float(mg.min_delta),
                "samples": int(mg.samples),
                "timeout_seconds": int(mg.timeout_seconds),
            }
            if mg.target is not None:
                mg_out["target"] = float(mg.target)
            out["metric_gate"] = mg_out
        return out

    def upsert_project(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_id_in = str(payload.get("id") or payload.get("project_id") or "").strip().lower()
        repo_raw = str(payload.get("repo_path") or "").strip().strip('"').strip("'")

        with self._lock:
            existing_by_id = self.cfg.projects.get(raw_id_in) if raw_id_in else None
            if not repo_raw:
                if existing_by_id is not None:
                    repo_raw = existing_by_id.repo_path
                else:
                    raise ValueError("repo_path 不能为空")
            repo_dir = Path(repo_raw).expanduser().resolve()
            if not repo_dir.is_dir():
                raise ValueError(f"目标目录不存在: {repo_dir}")

            raw_id = raw_id_in or (re.sub(r"[^a-z0-9_-]+", "-", repo_dir.name.lower()).strip("-_") or "project")
            if not re.match(r"^[a-z0-9][a-z0-9_-]{0,63}$", raw_id):
                raise ValueError("项目 ID 仅允许小写字母、数字、短横线或下划线，且以字母或数字开头")

            existing = self.cfg.projects.get(raw_id)
            name = str(payload.get("name") or (existing.name if existing else repo_dir.name)).strip() or raw_id
            progress_file = str(payload.get("progress_file") if payload.get("progress_file") is not None else (existing.progress_file if existing else "PROGRESS.md")).strip()
            guide_file = str(payload.get("guide_file") if payload.get("guide_file") is not None else (existing.guide_file if existing else "")).strip()
            ref_paths = [str(Path(str(x).strip()).expanduser().resolve()) for x in (payload.get("reference_paths") or []) if str(x).strip()] if payload.get("reference_paths") is not None else (list(existing.reference_paths) if existing else [])
            wt_link_paths = [str(x).strip().replace("\\", "/") for x in (payload.get("worktree_link_paths") or []) if str(x).strip()] if payload.get("worktree_link_paths") is not None else (list(existing.worktree_link_paths) if existing else [])
            protected_paths = [str(x).strip() for x in (payload.get("protected_paths") or []) if str(x).strip()] if payload.get("protected_paths") is not None else (list(existing.protected_paths) if existing else [])

            preset = str(payload.get("preset") or "").strip().lower()
            if payload.get("gate_commands") is not None:
                import shlex as _shlex

                gate_cmds: list[GateCommandConfig] = []
                for idx, gc in enumerate(payload.get("gate_commands") or []):
                    if not isinstance(gc, dict) or not gc.get("command"):
                        continue
                    cval = gc["command"]
                    clist = [str(x) for x in cval] if isinstance(cval, list) else _shlex.split(str(cval).strip(), posix=(os.name != "nt"))
                    if not clist:
                        continue
                    raw_env = gc.get("env")
                    gc_env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
                    gate_cmds.append(
                        GateCommandConfig(
                            name=str(gc.get("name") or f"gate_{idx + 1}"),
                            command=clist,
                            cwd=str(gc.get("cwd") or "."),
                            timeout_seconds=int(gc.get("timeout_seconds") or 180),
                            required=bool(gc.get("required", True)),
                            env=gc_env,
                            zero_test_check=str(gc.get("zero_test_check") or "auto").strip().lower(),
                        )
                    )
                static_rules = list(existing.forbidden_patterns) if existing else self._preset_gates_and_rules(preset or "generic_git", repo_dir)[1]
            elif existing and not preset:
                gate_cmds = list(existing.gate_commands)
                static_rules = list(existing.forbidden_patterns)
            else:
                gate_cmds, static_rules = self._preset_gates_and_rules(preset or "generic_git", repo_dir)

            if payload.get("forbidden_patterns") is not None:
                parsed_rules: list[StaticRuleConfig] = []
                for idx, sr in enumerate(payload.get("forbidden_patterns") or []):
                    if not isinstance(sr, dict) or not str(sr.get("pattern") or "").strip():
                        continue
                    pat_str = str(sr.get("pattern") or "").strip()
                    try:
                        re.compile(pat_str)
                    except re.error as exc:
                        raise ValueError(f"静态规则正则表达式无效 ({sr.get('name') or idx + 1}): {exc}") from exc
                    parsed_rules.append(
                        StaticRuleConfig(
                            name=str(sr.get("name") or f"rule_{idx + 1}").strip() or f"rule_{idx + 1}",
                            pattern=pat_str,
                            glob=str(sr.get("glob") or "**/*").strip() or "**/*",
                            max_allowed=max(0, int(sr.get("max_allowed") or 0)),
                            fix_hint=str(sr.get("fix_hint") or "").strip(),
                        )
                    )
                static_rules = parsed_rules

            if existing is not None:
                routing = existing.routing
                if payload.get("mode") is not None:
                    m_clean = str(payload.get("mode") or "").strip().lower()
                    if m_clean not in ("classic", "role_heterogeneous"):
                        raise ValueError(f"Invalid routing mode: {payload.get('mode')}")
                    routing.mode = m_clean
                if payload.get("strict_heterogeneous") is not None:
                    routing.strict_heterogeneous = bool(payload.get("strict_heterogeneous"))
                if payload.get("primary_worker"):
                    pw = str(payload.get("primary_worker")).strip().lower()
                    if pw not in ALL_HARNESSES:
                        raise ValueError(f"Invalid primary_worker: {pw}")
                    routing.primary_worker = pw
                if payload.get("escalation_worker"):
                    ew = str(payload.get("escalation_worker")).strip().lower()
                    if ew not in ALL_HARNESSES:
                        raise ValueError(f"Invalid escalation_worker: {ew}")
                    routing.escalation_worker = ew
                if payload.get("auditor_pool") is not None:
                    cleaned_pool = [str(x).strip().lower() for x in (payload.get("auditor_pool") or []) if str(x).strip().lower() in ALL_HARNESSES]
                    if not cleaned_pool:
                        raise ValueError("auditor_pool must contain at least one valid harness")
                    routing.auditor_pool = cleaned_pool
            else:
                pw_init = str(payload.get("primary_worker") or "dsh").strip().lower() or "dsh"
                if pw_init not in ALL_HARNESSES:
                    raise ValueError(f"Invalid primary_worker: {pw_init}")
                ew_init = str(payload.get("escalation_worker") or "codex").strip().lower() or "codex"
                if ew_init not in ALL_HARNESSES:
                    raise ValueError(f"Invalid escalation_worker: {ew_init}")
                mode_init = str(payload.get("mode") or "role_heterogeneous").strip().lower()
                if mode_init not in ("classic", "role_heterogeneous"):
                    mode_init = "role_heterogeneous"
                pool_init = [str(x).strip().lower() for x in (payload.get("auditor_pool") or ["agy", "codex", "dsh"]) if str(x).strip().lower() in ALL_HARNESSES] or ["agy", "codex", "dsh"]
                routing = RoutingPolicy(
                    mode=mode_init,
                    primary_worker=pw_init,
                    escalation_worker=ew_init,
                    strict_heterogeneous=bool(payload.get("strict_heterogeneous", True)),
                    auditor_pool=pool_init,
                    backend_worker=RoleSlotConfig(harness=pw_init),
                    frontend_worker=RoleSlotConfig(harness="agy"),
                    fallback_worker=RoleSlotConfig(harness=ew_init),
                    backend_auditor=RoleSlotConfig(harness="agy"),
                    frontend_auditor=RoleSlotConfig(harness="codex"),
                )

            if payload.get("guard_ports") is not None:
                guard_ports: list[int] = []
                for p in payload.get("guard_ports") or []:
                    try:
                        pn = int(p)
                        if 1 <= pn <= 65535 and pn not in guard_ports:
                            guard_ports.append(pn)
                    except (TypeError, ValueError):
                        pass
            else:
                guard_ports = list(existing.guard_ports) if existing else []

            if payload.get("cutoff_time") is not None:
                cutoff_time = normalize_cutoff_time(str(payload.get("cutoff_time") or ""))
            else:
                cutoff_time = existing.cutoff_time if existing else ""

            if payload.get("batches_file") is not None:
                batches_file = str(payload.get("batches_file") or "").strip()
            else:
                batches_file = existing.batches_file if existing else ""

            if payload.get("max_parallel_batches") is not None:
                try:
                    mp = int(payload.get("max_parallel_batches"))
                except (TypeError, ValueError) as exc:
                    raise ValueError("max_parallel_batches must be an integer between 1 and 6") from exc
                if not (1 <= mp <= 6):
                    raise ValueError("并发度 max_parallel_batches 须在 1~6 之间")
                max_parallel_batches = mp
            else:
                max_parallel_batches = max(1, min(6, int(existing.max_parallel_batches or 1))) if existing else 1

            if payload.get("pstack_discipline") is not None:
                pstack_discipline = bool(payload.get("pstack_discipline"))
            else:
                pstack_discipline = bool(existing.pstack_discipline) if existing else True

            if payload.get("default_playbook") is not None:
                default_playbook = normalize_playbook(payload.get("default_playbook"))
            else:
                default_playbook = existing.default_playbook if existing else "auto"

            if payload.get("merge_mode") is not None:
                mm_clean = str(payload.get("merge_mode") or "auto").strip().lower()
                merge_mode = "supervised" if mm_clean == "supervised" else "auto"
            else:
                merge_mode = existing.merge_mode if existing else "auto"

            if payload.get("brain_enabled") is not None:
                brain_enabled = bool(payload.get("brain_enabled"))
            else:
                brain_enabled = bool(existing.brain_enabled) if existing else True

            if isinstance(payload.get("verify_profile"), dict):
                vpr = payload["verify_profile"]
                prev_vp = existing.verify_profile if existing else VerifyProfileConfig()
                sc_raw = vpr.get("start_command")
                if sc_raw is None:
                    sc_list = list(prev_vp.start_command)
                elif isinstance(sc_raw, list):
                    sc_list = [str(x) for x in sc_raw if str(x).strip()]
                else:
                    sc_list = [x for x in str(sc_raw).split() if x]
                verify_profile = VerifyProfileConfig(
                    enabled=bool(vpr.get("enabled", prev_vp.enabled)),
                    base_url=str(vpr.get("base_url", prev_vp.base_url) or "").strip(),
                    start_command=sc_list,
                    cwd=str(vpr.get("cwd", prev_vp.cwd) or "."),
                    routes=[str(r).strip() for r in (vpr.get("routes") if vpr.get("routes") is not None else prev_vp.routes) if str(r).strip()] or ["/"],
                    roles=[str(r).strip().lower() for r in (vpr.get("roles") if vpr.get("roles") is not None else prev_vp.roles) if str(r).strip()] or ["frontend", "fullstack"],
                    feature_map_file=str(vpr.get("feature_map_file", prev_vp.feature_map_file) or "").strip(),
                    fail_on_console_error=bool(vpr.get("fail_on_console_error", prev_vp.fail_on_console_error)),
                    fail_on_page_error=bool(vpr.get("fail_on_page_error", prev_vp.fail_on_page_error)),
                    fail_on_http_5xx=bool(vpr.get("fail_on_http_5xx", prev_vp.fail_on_http_5xx)),
                    check_reload_roundtrip=bool(vpr.get("check_reload_roundtrip", prev_vp.check_reload_roundtrip)),
                    keep_artifacts_on_pass=bool(vpr.get("keep_artifacts_on_pass", prev_vp.keep_artifacts_on_pass)),
                    timeout_seconds=max(15, int(vpr.get("timeout_seconds", prev_vp.timeout_seconds) or 60)),
                )
            else:
                verify_profile = existing.verify_profile if existing else VerifyProfileConfig()

            progress_label = progress_file or "PROGRESS.md"
            worker_rules = list(existing.worker_rules) if existing else [
                "每轮只完成一个有界切片，跑通全部 0-Token 硬门禁后再创建本地 git commit（严禁 git push / amend / reset --hard）。",
                f"同步更新 {progress_label} 中的已完成勾选与验证结果。",
            ]
            auditor_rules = list(existing.auditor_rules) if existing else [
                "全部 reason / next_slice / correction_prompt / blocking_reason 请使用简洁清晰的简体中文。",
                "只有当全部必需硬门禁通过且目标已核实完成时才可判 done。",
            ]

            if existing is not None:
                existing.name = name
                existing.repo_path = str(repo_dir)
                existing.reference_paths = ref_paths
                existing.worktree_link_paths = wt_link_paths
                existing.guide_file = guide_file
                existing.progress_file = progress_file
                existing.worker_rules = worker_rules
                existing.auditor_rules = auditor_rules
                existing.gate_commands = gate_cmds
                existing.protected_paths = protected_paths
                existing.forbidden_patterns = static_rules
                existing.routing = routing
                existing.guard_ports = guard_ports
                existing.cutoff_time = cutoff_time
                existing.batches_file = batches_file
                existing.max_parallel_batches = max_parallel_batches
                existing.pstack_discipline = pstack_discipline
                existing.default_playbook = default_playbook
                existing.merge_mode = merge_mode
                existing.brain_enabled = brain_enabled
                existing.verify_profile = verify_profile
                pcfg = existing
            else:
                pcfg = ProjectConfig(
                    id=raw_id,
                    name=name,
                    repo_path=str(repo_dir),
                    gate_type="command",
                    reference_paths=ref_paths,
                    worktree_link_paths=wt_link_paths,
                    guide_file=guide_file,
                    progress_file=progress_file,
                    worker_rules=worker_rules,
                    auditor_rules=auditor_rules,
                    gate_commands=gate_cmds,
                    protected_paths=protected_paths,
                    forbidden_patterns=static_rules,
                    routing=routing,
                    guard_ports=guard_ports,
                    cutoff_time=cutoff_time,
                    batches_file=batches_file,
                    max_parallel_batches=max_parallel_batches,
                    metric_gate=MetricGateConfig(),
                    pstack_discipline=pstack_discipline,
                    default_playbook=default_playbook,
                    merge_mode=merge_mode,
                    brain_enabled=brain_enabled,
                    verify_profile=verify_profile,
                )
            self.cfg.projects[raw_id] = pcfg

            # Persist project entry into config.yaml without dropping existing concurrency/role/guardrail fields
            cfg_file = Path(self.cfg.base_dir) / "config.yaml"
            raw_yaml: dict[str, Any] = {}
            if cfg_file.is_file():
                loaded = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    raw_yaml = loaded
            projs_sec = raw_yaml.setdefault("projects", {})
            if not isinstance(projs_sec, dict):
                projs_sec = {}
                raw_yaml["projects"] = projs_sec
            projs_sec[raw_id] = self._serialize_project_config(pcfg, existing_raw=projs_sec.get(raw_id))
            atomic_write_text(cfg_file, yaml.safe_dump(raw_yaml, allow_unicode=True, sort_keys=False))

            init_goal = str(payload.get("initial_goal") or "").strip()
            if init_goal:
                st = self.store.load_project_state(pcfg)
                st.next_slice = init_goal
                self.store.save_project_state(st)

            self._bump_overview_rev()
            return {
                "project_id": raw_id,
                "name": pcfg.name,
                "repo_path": pcfg.repo_path,
                "progress_file": pcfg.progress_file,
                "gate_commands_count": len(pcfg.gate_commands),
                "forbidden_patterns_count": len(pcfg.forbidden_patterns),
                "worktree_link_paths": list(pcfg.worktree_link_paths),
                "max_parallel_batches": int(pcfg.max_parallel_batches or 1),
                "pstack_discipline": bool(pcfg.pstack_discipline),
                "default_playbook": pcfg.default_playbook,
                "merge_mode": pcfg.merge_mode,
                "brain_enabled": bool(pcfg.brain_enabled),
                "verify_profile_enabled": bool(pcfg.verify_profile.enabled),
                "fallback_worker": pcfg.routing.fallback_worker.harness,
                "config_path": str(cfg_file),
            }

    def delete_project(self, project_id: str) -> dict[str, Any]:
        with self._lock:
            if project_id not in self.cfg.projects:
                raise KeyError(f"Unknown project: {project_id}")
            t = self._threads.get(project_id)
            if t and t.is_alive():
                raise RuntimeError(f"项目 {project_id} 正在运行中，请先暂停或强停后再移除")
            del self.cfg.projects[project_id]
            cfg_file = Path(self.cfg.base_dir) / "config.yaml"
            if cfg_file.is_file():
                raw_yaml = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}
                if isinstance(raw_yaml, dict) and isinstance(raw_yaml.get("projects"), dict):
                    raw_yaml["projects"].pop(project_id, None)
                    atomic_write_text(cfg_file, yaml.safe_dump(raw_yaml, allow_unicode=True, sort_keys=False))
            self._bump_overview_rev()
            return {"deleted": project_id}

    def resolve_needs_you(
        self,
        project_id: str,
        *,
        action: str = "retry",
        batch_id: str = "",
        steering: str = "",
        auto_start: bool = False,
    ) -> dict[str, Any]:
        """Resolve blocked batches or human_blocked state from the Needs-You inbox / Kanban column in one click (v1.9.0)."""
        act = str(action or "retry").strip().lower()
        if act not in ("retry", "arena", "skip_done", "retry_all"):
            raise ValueError("action 须为 retry / arena / skip_done / retry_all")
        resolved_ids: list[str] = []
        with self._project_merge_lock(project_id):
            with self._lock:
                project = self._get_project(project_id)
                p_dir = self.store.project_dir(project_id)
                items, _ = load_batches(project, p_dir)
                target_bid = str(batch_id or "").strip()
                if act == "retry_all":
                    for b in items:
                        if b.status == "blocked":
                            b.status = "pending"
                            b.consecutive_failures = 0
                            b.last_error = ""
                            resolved_ids.append(b.id)
                elif target_bid:
                    found = False
                    for b in items:
                        if b.id == target_bid:
                            found = True
                            if act == "skip_done":
                                b.status = "done"
                                b.last_commit = b.last_commit or "human-approved"
                                b.last_error = ""
                            elif act == "arena":
                                b.status = "pending"
                                b.strategy = "arena_race"
                                b.last_error = ""
                            else:
                                b.status = "pending"
                                b.consecutive_failures = 0
                                b.last_error = ""
                            resolved_ids.append(b.id)
                            break
                    if not found:
                        raise KeyError(f"Unknown batch: {target_bid}")
                if resolved_ids:
                    save_batches(project, p_dir, items)
                pst = self.store.load_project_state(project)
                if steering.strip():
                    pst.manual_steering = steering.strip()
                if pst.status in ("human_blocked", "error", "paused"):
                    pst.status = "idle"
                    pst.blocking_reason = ""
                    pst.last_error = ""
                    pst.consecutive_no_progress = 0
                if target_bid and act in ("retry", "arena"):
                    pst.resume_batch_id = target_bid
                self.store.save_project_state(pst)
                append_decision_tsv_row(
                    p_dir,
                    phase=target_bid or "needs_you",
                    decision=f"Human resolved via '{act}' ({', '.join(resolved_ids) or 'project_gate'})",
                    why=steering.strip()[:160] or "Manual sign-off from Needs-You inbox",
                    evidence=f"action={act}",
                    result="resolved",
                )
        self._emit_project_event(
            project_id,
            "human_resolved",
            f"人工已处理阻塞项 ({act}): {', '.join(resolved_ids) or project_id}",
            summary=steering.strip()[:220] or "已解除阻塞状态，恢复就绪。",
            severity="info",
            data={"action": act, "resolved_batches": resolved_ids},
        )
        started = False
        if auto_start:
            try:
                started = self.start_loop(project_id)
            except Exception:
                started = False
        return {
            "project_id": project_id,
            "action": act,
            "resolved_batches": resolved_ids,
            "started": started,
        }

    def get_project_brain(self, project_id: str) -> dict[str, Any]:
        self._get_project(project_id)
        return load_brain_snapshot(self.store.project_dir(project_id))

    def add_project_brain_entry(
        self,
        project_id: str,
        *,
        category: str = "gotcha",
        title: str,
        body: str,
        paths: list[str] | None = None,
        tags: list[str] | None = None,
        source: str = "manual",
    ) -> dict[str, Any]:
        self._get_project(project_id)
        entry = append_brain_entry(
            self.store.project_dir(project_id),
            category=category,
            title=title,
            body=body,
            paths=paths,
            tags=tags,
            source=source,
        )
        self._bump_overview_rev()
        return {"entry": entry.to_dict(), "brain": load_brain_snapshot(self.store.project_dir(project_id))}

    def delete_project_brain_entry(self, project_id: str, entry_id: str) -> dict[str, Any]:
        self._get_project(project_id)
        deleted = delete_brain_entry(self.store.project_dir(project_id), entry_id)
        if not deleted:
            raise KeyError(f"Brain entry not found: {entry_id}")
        self._bump_overview_rev()
        return {"deleted": entry_id, "brain": load_brain_snapshot(self.store.project_dir(project_id))}

    def run_project_codebase_survey(self, project_id: str) -> dict[str, Any]:
        project = self._get_project(project_id)
        survey = generate_codebase_survey(project.repo_path, self.store.project_dir(project_id), write_to_brain=True)
        self._bump_overview_rev()
        return survey

    def run_project_verify_ui(
        self,
        project_id: str,
        *,
        force: bool = True,
        keep_screenshots: bool = False,
        role: str = "frontend",
        playbook: str = "",
    ) -> dict[str, Any]:
        project = self._get_project(project_id)
        prof = project.verify_profile
        if keep_screenshots and prof is not None:
            prof = VerifyProfileConfig(
                enabled=prof.enabled,
                base_url=prof.base_url,
                start_command=list(prof.start_command),
                cwd=prof.cwd,
                routes=list(prof.routes),
                roles=list(prof.roles),
                feature_map_file=prof.feature_map_file,
                fail_on_console_error=prof.fail_on_console_error,
                fail_on_page_error=prof.fail_on_page_error,
                fail_on_http_5xx=prof.fail_on_http_5xx,
                check_reload_roundtrip=prof.check_reload_roundtrip,
                keep_artifacts_on_pass=True,
                timeout_seconds=prof.timeout_seconds,
            )
        vres = run_playwright_verify_probe(
            prof,
            project.repo_path,
            self.store.project_dir(project_id) / "verify_artifacts",
            role=role,
            playbook=playbook,
            force=force,
        )
        self._emit_project_event(
            project_id,
            "verify_ui",
            f"Playwright 真机验证{'通过' if vres.get('passed') else '失败'}",
            summary=str(vres.get("summary") or "")[:240],
            severity="success" if vres.get("passed") else "error",
            data={"screenshots": vres.get("screenshots") or []},
        )
        return vres

    def approve_pending_merge(self, project_id: str, approval_id: str) -> dict[str, Any]:
        """Approve and merge a supervised worktree branch into main_repo (Noodle supervised autonomy mode)."""
        with self._project_merge_lock(project_id):
            project = self._get_project(project_id)
            approvals = self.store.load_pending_approvals(project_id)
            target = next((a for a in approvals if a.get("id") == approval_id), None)
            if target is None:
                raise KeyError(f"Pending approval not found: {approval_id}")
            br = str(target.get("branch_name") or "").strip()
            ok, head_or_err = merge_supervised_branch(project.repo_path, br)
            if not ok:
                raise RuntimeError(f"批准合入失败: {head_or_err}")
            short_head = head_or_err[:10]
            remaining = [a for a in approvals if a.get("id") != approval_id]
            self.store.save_pending_approvals(project_id, remaining)

            bid = str(target.get("batch_id") or "").strip()
            if bid:
                p_dir = self.store.project_dir(project_id)
                b_list, _ = load_batches(project, p_dir)
                for b in b_list:
                    if b.id == bid:
                        b.status = "done"
                        b.last_commit = short_head
                        b.last_error = ""
                        b.consecutive_failures = 0
                        b.failure_history = []
                        b.review_reject_history = []
                        break
                save_batches(project, p_dir, b_list)
                pst = self.store.load_project_state(project)
                pst.last_head = short_head
                if all(b.status == "done" for b in b_list):
                    pst.status = "done"
                elif pst.status == "paused":
                    pst.status = "idle"
                self.store.save_project_state(pst)
            else:
                pst = self.store.load_project_state(project)
                pst.last_head = short_head
                if pst.status == "paused":
                    pst.status = "idle"
                self.store.save_project_state(pst)

            append_decision_tsv_row(
                self.store.project_dir(project_id),
                phase=bid or approval_id,
                decision=f"Human approved supervised branch {br}",
                why=target.get("shortstat") or "Manual sign-off",
                evidence=f"commit {short_head}",
                result="human_approved_merge",
            )
            self._emit_project_event(
                project_id,
                "approval_merged",
                f"人工批准合入成功 ({bid or br} @ {short_head})",
                summary=f"分支 {br} 已安全合入主干并清理临时分支。",
                severity="success",
                data={"approval_id": approval_id, "batch_id": bid, "head": short_head},
            )
            self._bump_overview_rev()
            return {"approved": True, "approval_id": approval_id, "batch_id": bid, "head": short_head}

    def reject_pending_merge(self, project_id: str, approval_id: str, *, steering: str = "") -> dict[str, Any]:
        """Reject a supervised worktree branch, clean it up, and re-queue the batch with human feedback."""
        with self._project_merge_lock(project_id):
            project = self._get_project(project_id)
            approvals = self.store.load_pending_approvals(project_id)
            target = next((a for a in approvals if a.get("id") == approval_id), None)
            if target is None:
                raise KeyError(f"Pending approval not found: {approval_id}")
            br = str(target.get("branch_name") or "").strip()
            discard_supervised_branch(project.repo_path, br)
            remaining = [a for a in approvals if a.get("id") != approval_id]
            self.store.save_pending_approvals(project_id, remaining)

            bid = str(target.get("batch_id") or "").strip()
            note = steering.strip() or "人工审批退回，请按最新要求修订后重新提交"
            if bid:
                p_dir = self.store.project_dir(project_id)
                b_list, _ = load_batches(project, p_dir)
                for b in b_list:
                    if b.id == bid:
                        b.status = "pending"
                        b.last_error = note
                        break
                save_batches(project, p_dir, b_list)
            pst = self.store.load_project_state(project)
            pst.manual_steering = note
            if pst.status == "paused":
                pst.status = "idle"
            self.store.save_project_state(pst)
            if bool(getattr(project, "brain_enabled", True)) and steering.strip():
                try:
                    append_brain_entry(
                        self.store.project_dir(project_id),
                        category="gotcha",
                        title=f"[人工审退] {bid or approval_id}",
                        body=steering.strip()[:500],
                        paths=list(target.get("files_changed") or [])[:8],
                        tags=["human-review", "supervised"],
                        source=f"reject_{approval_id}",
                    )
                except ValueError:
                    pass
            append_decision_tsv_row(
                self.store.project_dir(project_id),
                phase=bid or approval_id,
                decision=f"Human rejected supervised branch {br}",
                why=note[:160],
                evidence=approval_id,
                result="human_rejected_merge",
            )
            self._emit_project_event(
                project_id,
                "approval_rejected",
                f"人工审批已退回 ({bid or br})",
                summary=note[:220],
                severity="warn",
                data={"approval_id": approval_id, "batch_id": bid},
            )
            self._bump_overview_rev()
            return {"rejected": True, "approval_id": approval_id, "batch_id": bid}

    def synthesize_factory_blueprint(
        self,
        *,
        prompt: str,
        repo_path: str = "",
        project_id: str = "",
        decompose_batches: bool = True,
    ) -> dict[str, Any]:
        """0-Token deterministic natural-language Factory Blueprint + Codebase Survey + Auto-DAG Decomposer (v1.11.0)."""
        raw_prompt = str(prompt or "").strip()
        if not raw_prompt:
            raise ValueError("请输入一句话任务目标")

        repo_clean = str(repo_path or "").strip().strip('"').strip("'")
        repo_dir = Path(repo_clean).expanduser().resolve() if repo_clean else None
        repo_exists = bool(repo_dir and repo_dir.is_dir())

        # 1. Infer pstack playbook & merge_mode (`auto` vs `supervised`) from natural language prompt
        playbook = resolve_effective_playbook("auto", "auto", raw_prompt)
        merge_mode = "supervised" if any(
            k in raw_prompt.lower() for k in ("supervised", "人工审批", "先审后合", "审批合入", "手动批准", "review before merge")
        ) else "auto"

        # 2. Extract optional daily cutoff time (e.g. "07:30", "明早7:30", "明早 8点", "by morning")
        cutoff_time = ""
        m_hm = re.search(r"\b([01]?\d|2[0-3]):([0-5]\d)\b", raw_prompt)
        if m_hm:
            cutoff_time = f"{int(m_hm.group(1)):02d}:{m_hm.group(2)}"
        else:
            m_zh = re.search(r"(?:明早|早上|次日|凌晨|晚间|今晚)?\s*([01]?\d|2[0-3])\s*点(?:半|([0-5]?\d)分?)?", raw_prompt)
            if m_zh:
                hh = int(m_zh.group(1))
                mm = 30 if "半" in m_zh.group(0) else int(m_zh.group(2) or 0)
                cutoff_time = f"{hh:02d}:{mm:02d}"
            elif any(k in raw_prompt.lower() for k in ("by morning", "overnight", "明早", "通宵", "睡觉", "going to bed")):
                cutoff_time = "07:30"

        # 3. Extract desired parallelism (1~6)
        max_parallel = 3 if (repo_exists and (repo_dir / ".git").exists()) else 1
        m_par = re.search(r"([1-6])\s*(?:路|并发|lanes?|parallel|worktrees?)", raw_prompt, re.IGNORECASE)
        if m_par:
            max_parallel = max(1, min(6, int(m_par.group(1))))
        elif any(k in raw_prompt.lower() for k in ("串行", "单路", "serial", "1 lane")):
            max_parallel = 1

        # 4. Auto-detect repository preset, real hard gates, Codebase Survey & Work-Conserving DAG batches
        preset = "generic_git"
        gate_cmds_out: list[dict[str, Any]] = []
        survey: dict[str, Any] | None = None
        suggested_batches: list[dict[str, Any]] = []
        suggested_dag_diag: dict[str, Any] = {}
        if repo_exists and repo_dir is not None:
            has_py = any((repo_dir / f).exists() for f in ("pyproject.toml", "requirements.txt", "setup.py")) or (repo_dir / "backend").is_dir()
            has_node = (repo_dir / "package.json").is_file() or (repo_dir / "frontend" / "package.json").is_file()
            if has_py and has_node:
                preset = "fullstack_py_node"
            elif has_py:
                preset = "python"
            elif has_node:
                preset = "node_vite"
            g_objs, _ = self._preset_gates_and_rules(preset, repo_dir)
            pkg_file = (repo_dir / "package.json") if (repo_dir / "package.json").is_file() else (repo_dir / "frontend" / "package.json")
            if pkg_file.is_file():
                try:
                    import json as _json

                    pkg = _json.loads(pkg_file.read_text(encoding="utf-8", errors="replace"))
                    scripts = pkg.get("scripts") if isinstance(pkg, dict) and isinstance(pkg.get("scripts"), dict) else {}
                    npm_cmd = "npm.cmd" if os.name == "nt" else "npm"
                    fe_cwd = "." if pkg_file.parent == repo_dir else pkg_file.parent.relative_to(repo_dir).as_posix()
                    if "test" in scripts and not any("test" in g.name for g in g_objs):
                        g_objs.append(GateCommandConfig(name="unit_tests", command=[npm_cmd, "run", "test"], cwd=fe_cwd, timeout_seconds=180, required=True))
                except Exception:
                    pass
            gate_cmds_out = [
                {"name": gc.name, "command": list(gc.command), "cwd": gc.cwd, "timeout_seconds": gc.timeout_seconds, "required": gc.required}
                for gc in g_objs
            ]
            try:
                survey = generate_codebase_survey(repo_dir, write_to_brain=False)
            except Exception:
                survey = None

            if decompose_batches and survey and survey.get("modules"):
                code_mods = [
                    m for m in survey["modules"]
                    if m["path"].lower() not in ("tests", "test", "__tests__", "docs", "scripts")
                    and not m["path"].lower().startswith("tests/")
                ]
                picked_mods = code_mods[:4]
                dep_ids: list[str] = []
                for idx, mod in enumerate(picked_mods, 1):
                    bid = f"F-{idx:02d}"
                    dep_ids.append(bid)
                    m_role = "frontend" if mod.get("role") == "frontend" else "backend"
                    suggested_batches.append(
                        {
                            "id": bid,
                            "title": f"[{m_role}] 推进 {mod['path']} 模块实现与单测",
                            "module": mod["path"],
                            "role": m_role,
                            "goal": f"围绕工厂目标「{raw_prompt[:120]}」完成 `{mod['path']}/**` 下的改动与对应单测。",
                            "allowed_paths": [f"{mod['path']}/**", "tests/**", "PROGRESS.md"],
                            "depends_on": [],
                            "priority": "high" if idx <= 2 else "normal",
                            "playbook": playbook,
                            "merge_mode": "inherit",
                        }
                    )
                if suggested_batches:
                    final_id = f"F-{len(suggested_batches) + 1:02d}"
                    suggested_batches.append(
                        {
                            "id": final_id,
                            "title": "[收口·总回归] 全量门禁与集成验证",
                            "module": "integration-gate",
                            "role": "backend",
                            "goal": "核实全部前置子批目标闭环、零测试空跑拦截与全量单测构建通过，更新 PROGRESS.md。",
                            "allowed_paths": ["tests/**", "PROGRESS.md"],
                            "depends_on": dep_ids,
                            "priority": "normal",
                            "playbook": "tdd" if playbook == "bug-fix" else playbook,
                            "merge_mode": "inherit",
                        }
                    )
                    suggested_dag_diag = analyze_batch_dag([BatchItem.from_dict(x) for x in suggested_batches])
        else:
            gate_cmds_out = [
                {"name": "git_repo_ok", "command": ["git", "rev-parse", "--is-inside-work-tree"], "cwd": ".", "timeout_seconds": 30, "required": True}
            ]

        # 5. Select installed heterogeneous 5-role team
        inst = self._installed_map()
        avail = [h for h in ("dsh", "codex", "agy", "zcode") if inst.get(h)] or ["dsh", "agy", "codex"]
        bw = "dsh" if "dsh" in avail else avail[0]
        fw = "agy" if "agy" in avail else (avail[1] if len(avail) > 1 else avail[0])
        fb = "codex" if "codex" in avail else (next((h for h in avail if h != bw), bw))
        ba = next((h for h in ("agy", "codex", "dsh") if h in avail and h != bw), fb)
        fa = next((h for h in ("codex", "dsh", "agy") if h in avail and h != fw), bw)

        # 6. Derive project ID & friendly display name
        clean_pid = str(project_id or "").strip().lower()
        if not clean_pid:
            stem = repo_dir.name if repo_dir else re.sub(r"[^a-z0-9]+", "-", raw_prompt.lower())[:24]
            base_slug = re.sub(r"[^a-z0-9_-]+", "-", stem.lower()).strip("-_") or "factory"
            suffix_date = datetime.now().strftime("%m%d")
            clean_pid = f"{base_slug}-{suffix_date}" if base_slug in self.cfg.projects else base_slug
            if clean_pid in self.cfg.projects:
                clean_pid = f"{base_slug}-{datetime.now().strftime('%m%d%H%M')}"
        display_name = (repo_dir.name if repo_dir else "新建编排工厂") + f" · {playbook}"

        return {
            "prompt": raw_prompt,
            "goal": raw_prompt[:240],
            "project_id": clean_pid,
            "name": display_name,
            "repo_path": str(repo_dir) if repo_dir else repo_clean,
            "repo_exists": repo_exists,
            "preset": preset,
            "playbook": playbook,
            "merge_mode": merge_mode,
            "brain_enabled": True,
            "pstack_discipline": True,
            "cutoff_time": cutoff_time,
            "max_parallel_batches": max_parallel,
            "supervisor_agent": "antigravity",
            "supervisor_model": "flash",
            "use_pstack": True,
            "roles": {
                "backend_worker": bw,
                "frontend_worker": fw,
                "fallback_worker": fb,
                "backend_auditor": ba,
                "frontend_auditor": fa,
            },
            "workflow": [
                {"id": "pending", "label": "待办队列"},
                {"id": "building", "label": "Worktree 沙箱执行"},
                {"id": "proving", "label": "0-Token 门禁 & 异构裁判"},
                {"id": "needs_you", "label": "需你介入 / 审批合入" if merge_mode == "supervised" else "需你介入"},
                {"id": "merged", "label": "审批合入主干" if merge_mode == "supervised" else "自动合入主干"},
            ],
            "gate_commands": gate_cmds_out,
            "suggested_batches": suggested_batches,
            "suggested_dag": suggested_dag_diag,
            "survey_summary": {
                "stack": survey.get("stack", []) if survey else [],
                "total_source_files": survey.get("total_source_files", 0) if survey else 0,
                "modules_count": len(survey.get("modules", [])) if survey else 0,
                "entry_points": (survey.get("entry_points") or [])[:5] if survey else [],
            },
            "checks_summary": [
                f"0-Token 硬门禁：{len(gate_cmds_out)} 条确定性校验 + 零测试空跑阻断（{', '.join(g['name'] for g in gate_cmds_out[:3])}）",
                f"合入策略：{'🛡 Supervised 先审后合入（通过门禁与裁判后由人工批准）' if merge_mode == 'supervised' else '⚡ Auto 全自动事务合入'}",
                f"Project Brain：自动建档 `architecture.md` + 跨轮踩坑记忆精准召回",
                f"异构防自审：后端 {bw}→{ba} · 前端 {fw}→{fa} · 备用 {fb} · 并发 {max_parallel} 路" + (f" · {cutoff_time} 收口" if cutoff_time else ""),
            ],
            "pstack_info": detect_local_pstack(),
        }

    def read_latest_log(
        self,
        project_id: str,
        kind: str = "worker",
        tail: int = 200,
        batch_id: str = "",
    ) -> dict[str, Any]:
        project = self._get_project(project_id)
        st = self.store.load_project_state(project)
        want_bid = str(batch_id or "").strip().upper()
        lanes = sorted(
            [dict(v) for v in (self._active_lanes.get(project_id) or {}).values()],
            key=lambda x: int(x.get("round_num") or 0),
        )

        def _dsh_session_lines(repo_dir: str) -> list[str]:
            try:
                import json as _json
                from compression import zstd as _zstd

                sfile = self._latest_dsh_session_file(repo_dir) or self._latest_dsh_session_file(project.repo_path)
                if not sfile:
                    return []
                raw_text = _zstd.decompress(sfile.read_bytes()).decode("utf-8", errors="replace")
                step_lines: list[str] = []
                for ln in raw_text.splitlines():
                    if not ln.strip():
                        continue
                    try:
                        obj = _json.loads(ln)
                        if obj.get("type") == "tool/call":
                            d = obj.get("data") or {}
                            step = d.get("step", "?")
                            tname = d.get("name", "?")
                            args_s = str(d.get("arguments") or "")[:120]
                            step_lines.append(f"[Step {step}] {tname} {args_s}")
                    except Exception:
                        continue
                return step_lines
            except Exception:
                return []

        def _read_file_lines(p_str: str) -> list[str]:
            if p_str and Path(p_str).is_file():
                try:
                    return Path(p_str).read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    return []
            return []

        selected_batch = ""
        selected_harness = ""
        path_str = st.last_auditor_log if kind == "auditor" else st.last_worker_log
        lines: list[str] = []

        if lanes:
            key_name = "auditor_log" if kind == "auditor" else "worker_log"
            chosen_lane: dict[str, Any] | None = None
            if want_bid:
                for ln in lanes:
                    if str(ln.get("batch_id") or "").strip().upper() == want_bid:
                        chosen_lane = ln
                        break
            else:
                # Auto-pick the most informative active lane (prefer non-empty streaming log or live dsh session)
                for ln in reversed(lanes):
                    lp = str(ln.get(key_name) or "")
                    if lp and Path(lp).is_file() and Path(lp).stat().st_size > 0:
                        chosen_lane = ln
                        break
                if chosen_lane is None and kind == "worker":
                    for ln in reversed(lanes):
                        if ln.get("harness") == "dsh" and _dsh_session_lines(str(ln.get("worktree_dir") or project.repo_path)):
                            chosen_lane = ln
                            break
                if chosen_lane is None:
                    chosen_lane = lanes[-1]

            if chosen_lane is not None:
                selected_batch = str(chosen_lane.get("batch_id") or "")
                selected_harness = str(chosen_lane.get("harness") or chosen_lane.get("planned_harness") or "")
                lane_log = str(chosen_lane.get(key_name) or "")
                if lane_log:
                    path_str = lane_log
                lines = _read_file_lines(path_str)
                if kind == "worker" and chosen_lane.get("harness") == "dsh":
                    step_lines = _dsh_session_lines(str(chosen_lane.get("worktree_dir") or project.repo_path))
                    if step_lines:
                        lines = lines[-30:] + [f"--- 实时 DSH 会话步骤 ({selected_batch or 'worker'}) ---"] + step_lines[-min(tail, 60) :]
            else:
                lines = _read_file_lines(path_str)
        else:
            lines = _read_file_lines(path_str)
            if kind == "worker" and st.status == "running" and st.active_harness == "dsh":
                step_lines = _dsh_session_lines(self._primary_active_repo(project))
                if step_lines:
                    lines = lines[-30:] + ["--- 实时 DSH 会话步骤 ---"] + step_lines[-min(tail, 60) :]

        return {
            "path": path_str or "",
            "batch_id": selected_batch,
            "harness": selected_harness,
            "lines": lines[-tail:],
        }
