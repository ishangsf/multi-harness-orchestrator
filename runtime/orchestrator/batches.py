from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .models import BatchItem, ProjectConfig
from .state_store import atomic_write_text

_CUTOFF_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


def normalize_cutoff_time(raw: str) -> str:
    txt = (raw or "").strip()
    if not txt:
        return ""
    m = _CUTOFF_RE.match(txt)
    if not m:
        raise ValueError("截止时间格式须为 HH:MM（24小时制，如 07:30），留空表示不限")
    return f"{int(m.group(1)):02d}:{int(m.group(2)):02d}"


def is_cutoff_reached(cutoff_hhmm: str, now_dt: datetime | None = None, loop_started_dt: datetime | None = None) -> bool:
    """Return True if daily cutoff HH:MM has been reached since the loop started (supports overnight e.g. 23:30 -> 07:30)."""
    norm = (cutoff_hhmm or "").strip()
    if not norm or not _CUTOFF_RE.match(norm):
        return False
    now = now_dt or datetime.now()
    hh, mm = map(int, norm.split(":"))
    target_today = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if loop_started_dt is None:
        return now >= target_today
    # If loop started BEFORE today's cutoff, cutoff triggers when now >= target_today.
    # If loop started AFTER today's cutoff (e.g. started 23:00, cutoff 07:30), cutoff is tomorrow 07:30.
    if loop_started_dt < target_today:
        return now >= target_today
    # Otherwise, cutoff only fires once we cross midnight into a later calendar day AND reach HH:MM
    return now.date() > loop_started_dt.date() and now >= target_today


def _resolve_batches_path(project: ProjectConfig, state_project_dir: Path) -> Path:
    if project.batches_file:
        p = Path(project.batches_file)
        if not p.is_absolute():
            p = (Path(project.repo_path) / p).resolve()
        return p
    repo_yaml = Path(project.repo_path) / "batches.yaml"
    if repo_yaml.is_file():
        return repo_yaml
    return state_project_dir / "batches.json"


def load_batches(project: ProjectConfig, state_project_dir: Path) -> tuple[list[BatchItem], Path]:
    path = _resolve_batches_path(project, state_project_dir)
    if not path.is_file():
        return [], path
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
        if path.suffix.lower() in (".yaml", ".yml"):
            parsed = yaml.safe_load(raw_text)
        else:
            parsed = json.loads(raw_text)
    except Exception:
        return [], path

    raw_items = parsed.get("batches") if isinstance(parsed, dict) else parsed
    if not isinstance(raw_items, list):
        return [], path
    items: list[BatchItem] = []
    seen: set[str] = set()
    for idx, entry in enumerate(raw_items, 1):
        if not isinstance(entry, dict):
            continue
        item = BatchItem.from_dict(entry)
        if not item.id:
            item.id = f"B-{idx:02d}"
        if item.id in seen:
            continue
        seen.add(item.id)
        items.append(item)
    return items, path


def save_batches(project: ProjectConfig, state_project_dir: Path, items: list[BatchItem]) -> Path:
    path = _resolve_batches_path(project, state_project_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"batches": [b.to_dict() for b in items]}
    if path.suffix.lower() in (".yaml", ".yml"):
        atomic_write_text(path, yaml.safe_dump(payload, allow_unicode=True, sort_keys=False))
    else:
        atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2))
    return path


def pick_next_batch(items: list[BatchItem], resume_batch_id: str = "") -> BatchItem | None:
    """Select the next eligible pending/running batch respecting resume_batch_id and depends_on."""
    if not items:
        return None
    done_ids = {b.id for b in items if b.status == "done"}

    def _deps_ok(b: BatchItem) -> bool:
        return all(d in done_ids for d in b.depends_on)

    if resume_batch_id:
        for b in items:
            if b.id == resume_batch_id and b.status in ("pending", "running") and _deps_ok(b):
                return b

    # Prefer high priority pending batches first, then sequential order
    for prio in ("high", "normal"):
        for b in items:
            if b.status in ("pending", "running") and (b.priority or "normal") == prio and _deps_ok(b):
                return b
    for b in items:
        if b.status in ("pending", "running") and _deps_ok(b):
            return b
    return None


_SHARED_SOFT_PATHS = {"progress.md", "tests/**", "tests/"}


def _norm_glob_prefix(pat: str) -> tuple[str, bool]:
    """Normalize an allowed_paths entry into (prefix, is_wildcard)."""
    p = pat.strip().replace("\\", "/").lstrip("./")
    if p.endswith("/**"):
        return p[:-3].rstrip("/"), True
    if p.endswith("/"):
        return p.rstrip("/"), True
    if "*" in p or "?" in p:
        # Take directory prefix before first wildcard if any, keep wildcard flag
        head = p.split("*", 1)[0].split("?", 1)[0]
        return head, True
    return p, False


def _patterns_overlap(p1: str, p2: str) -> bool:
    """Conservative overlap check between two allowed_paths patterns."""
    import fnmatch as _fn

    a = p1.strip().replace("\\", "/").lstrip("./")
    b = p2.strip().replace("\\", "/").lstrip("./")
    if not a or not b:
        return True
    if a == b:
        return True
    pa, wa = _norm_glob_prefix(a)
    pb, wb = _norm_glob_prefix(b)
    if a.endswith("/**") or a.endswith("/"):
        if b == pa or b.startswith(pa + "/"):
            return True
    if b.endswith("/**") or b.endswith("/"):
        if a == pb or a.startswith(pb + "/"):
            return True
    if not wa and wb and _fn.fnmatch(a, b):
        return True
    if not wb and wa and _fn.fnmatch(b, a):
        return True
    if wa and wb:
        # Both are globs (e.g. src/engine/predictor*.ts vs src/engine/timeSeries.ts or src/engine/**)
        if not pa or not pb:
            return True
        if pa.startswith(pb) or pb.startswith(pa):
            return True
    return False


def _is_shared_soft_path(pat: str) -> bool:
    norm = pat.strip().replace("\\", "/").lstrip("./").lower()
    return norm in _SHARED_SOFT_PATHS or norm.endswith("_progress.md")


def batches_conflict_reasons(a: BatchItem, b: BatchItem) -> list[str]:
    """Return human-readable overlapping source path pairs between two batches (empty if disjoint)."""
    if a.id == b.id:
        return [a.id]
    if not a.allowed_paths or not b.allowed_paths:
        return ["未声明路径白名单(默认独占)"]

    src_a = [p for p in a.allowed_paths if not _is_shared_soft_path(p)]
    src_b = [p for p in b.allowed_paths if not _is_shared_soft_path(p)]
    if not src_a or not src_b:
        return ["无独立源码路径(默认独占)"]

    hits: list[str] = []
    for pa in src_a:
        for pb in src_b:
            if _patterns_overlap(pa, pb):
                pair = pa if pa == pb else f"{pa} ↔ {pb}"
                if pair not in hits:
                    hits.append(pair)
                if len(hits) >= 4:
                    return hits
    return hits


def batches_conflict(a: BatchItem, b: BatchItem) -> bool:
    """Return True if two batches may touch overlapping source files and should NOT run concurrently.

    Unbounded batches (empty allowed_paths) conservatively conflict with everything so they always run solo.
    Shared append-friendly paths (`PROGRESS.md`, `tests/**`) are ignored when both batches declare
    disjoint source code paths; any real merge conflict on those is safely caught by the serial Rebase/Merge Queue.
    """
    return bool(batches_conflict_reasons(a, b))


def pick_parallel_batches(
    items: list[BatchItem],
    max_slots: int,
    *,
    running_ids: set[str] | None = None,
    resume_batch_id: str = "",
) -> list[BatchItem]:
    """Select up to `max_slots` dependency-ready, source-disjoint pending batches for concurrent execution."""
    if not items or max_slots <= 0:
        return []
    done_ids = {b.id for b in items if b.status == "done"}
    active_ids = set(running_ids or set())
    active_batches = [b for b in items if b.id in active_ids or b.status == "running"]

    def _deps_ok(b: BatchItem) -> bool:
        return all(d in done_ids for d in b.depends_on)

    # Order candidates: resume_batch_id first, then high priority, then normal priority in queue order
    ordered: list[BatchItem] = []
    seen: set[str] = set()
    if resume_batch_id:
        for b in items:
            if b.id == resume_batch_id and b.status == "pending" and b.id not in active_ids and _deps_ok(b):
                ordered.append(b)
                seen.add(b.id)
    for prio in ("high", "normal"):
        for b in items:
            if b.id in seen or b.id in active_ids or b.status != "pending":
                continue
            if (b.priority or "normal") == prio and _deps_ok(b):
                ordered.append(b)
                seen.add(b.id)
    for b in items:
        if b.id not in seen and b.id not in active_ids and b.status == "pending" and _deps_ok(b):
            ordered.append(b)
            seen.add(b.id)

    selected: list[BatchItem] = []
    occupied = list(active_batches)
    for cand in ordered:
        if len(selected) >= max_slots:
            break
        if any(batches_conflict(cand, occ) for occ in occupied):
            continue
        selected.append(cand)
        occupied.append(cand)
    return selected


def analyze_batch_dag(items: list[BatchItem]) -> dict[str, Any]:
    """Compute 0-Token DAG critical-path length, theoretical peak concurrency, path hotspots, and disjoint barrier hints."""
    if not items:
        return {
            "critical_path_len": 0,
            "critical_path_ids": [],
            "max_theoretical_parallelism": 0,
            "hotspot_paths": [],
            "disjoint_dep_warnings": [],
        }

    # Analyze remaining pending/running/blocked batches when work remains; otherwise analyze full DAG
    active_scope = [b for b in items if b.status != "done"]
    target_items = active_scope if active_scope else list(items)
    by_id = {b.id: b for b in target_items if b.id}
    initial_done: set[str] = {b.id for b in items if b.status == "done"} if active_scope else set()

    def _compute_chain_and_waves(deps_map: dict[str, list[str]]) -> tuple[list[str], int, dict[str, int]]:
        memo_chain: dict[str, list[str]] = {}
        visiting: set[str] = set()

        def _longest_to(bid: str) -> list[str]:
            if bid in memo_chain:
                return memo_chain[bid]
            if bid in visiting or bid not in by_id:
                return [bid] if bid in by_id else []
            visiting.add(bid)
            best_prefix: list[str] = []
            for dep in deps_map.get(bid, []):
                if dep in by_id:
                    cand = _longest_to(dep)
                    if len(cand) > len(best_prefix):
                        best_prefix = cand
            visiting.discard(bid)
            res = [*best_prefix, bid]
            memo_chain[bid] = res
            return res

        crit: list[str] = []
        for b in target_items:
            c = _longest_to(b.id)
            if len(c) > len(crit):
                crit = c

        sim_done = set(initial_done)
        remaining = list(target_items)
        peak = 0
        wave_of: dict[str, int] = {}
        for w_idx in range(1, len(remaining) + 2):
            if not remaining:
                break
            ready = [b for b in remaining if all((d in sim_done or d not in by_id) for d in deps_map.get(b.id, []))]
            if not ready:
                peak = max(peak, 1)
                break
            wave: list[BatchItem] = []
            for cand in ready:
                if not any(batches_conflict(cand, occ) for occ in wave):
                    wave.append(cand)
            peak = max(peak, len(wave))
            for w in wave:
                sim_done.add(w.id)
                wave_of[w.id] = w_idx
            wave_ids = {w.id for w in wave}
            remaining = [b for b in remaining if b.id not in wave_ids]
        return crit, peak, wave_of

    base_deps = {b.id: list(b.depends_on or []) for b in target_items}
    crit_chain, peak_width, base_wave_of = _compute_chain_and_waves(base_deps)

    # Identify shared non-soft source paths or overly broad directory globs throttling parallelism
    path_owners: dict[str, list[str]] = {}
    for b in target_items:
        for raw_p in b.allowed_paths or []:
            norm_p = raw_p.strip().replace("\\", "/").lstrip("./")
            if not norm_p or _is_shared_soft_path(norm_p):
                continue
            owners = path_owners.setdefault(norm_p, [])
            if b.id not in owners:
                owners.append(b.id)

    hotspots: list[dict[str, Any]] = []
    for pat, owners in path_owners.items():
        is_broad = pat.endswith("/**") and pat.count("/") <= 2
        if len(owners) >= 2 or is_broad:
            hotspots.append(
                {
                    "path": pat,
                    "count": len(owners),
                    "batches": owners[:5],
                    "is_broad_glob": is_broad,
                }
            )
    hotspots.sort(key=lambda x: (-int(x["count"]), not bool(x["is_broad_glob"]), str(x["path"])))

    # Detect potentially artificial wave barriers: pending edge dep -> b with zero source path overlap
    # whose relaxation immediately improves wave scheduling, peak parallelism, or critical path length.
    disjoint_warnings: list[dict[str, Any]] = []
    for b in target_items:
        if b.status == "done":
            continue
        low_meta = f"{b.title} {b.module}".lower()
        is_final_gate = any(k in low_meta for k in ("final-gate", "总门禁", "总收口", "全量回归"))
        if is_final_gate:
            continue
        for dep_id in base_deps.get(b.id, []):
            dep = by_id.get(dep_id)
            if dep is None or dep.status == "done":
                continue
            if batches_conflict(b, dep):
                continue
            # Also skip direct backend->frontend UI pairing on the same module prefix (e.g. P2-predictor -> P2-predictor-ui)
            if dep.role == "backend" and b.role == "frontend":
                dm = dep.module.lower().replace("-engine", "").replace("-backend", "")
                bm = b.module.lower().replace("-ui", "").replace("-frontend", "")
                if dm and bm and (dm == bm or dm in bm or bm in dm):
                    continue
            relaxed_deps = {k: list(v) for k, v in base_deps.items()}
            relaxed_deps[b.id] = [d for d in relaxed_deps[b.id] if d != dep_id]
            new_crit, new_peak, new_wave_of = _compute_chain_and_waves(relaxed_deps)
            moves_earlier = new_wave_of.get(b.id, 999) < base_wave_of.get(b.id, 999)
            if new_peak > peak_width or len(new_crit) < len(crit_chain) or moves_earlier:
                disjoint_warnings.append(
                    {
                        "batch": b.id,
                        "depends_on": dep_id,
                        "hint": f"{b.id} 与 {dep_id} 源码白名单零冲突；若无直接 API/类型依赖，改用 priority 排序并移除此依赖可提前并发",
                    }
                )

    return {
        "critical_path_len": len(crit_chain),
        "critical_path_ids": crit_chain,
        "max_theoretical_parallelism": peak_width,
        "hotspot_paths": hotspots[:5],
        "disjoint_dep_warnings": disjoint_warnings[:6],
    }


def summarize_batches(items: list[BatchItem], project: ProjectConfig, *, compact: bool = False) -> dict[str, Any]:
    total = len(items)
    done = sum(1 for b in items if b.status == "done")
    blocked = sum(1 for b in items if b.status == "blocked")
    awaiting_approval = sum(1 for b in items if b.status == "awaiting_approval")
    running = sum(1 for b in items if b.status == "running")
    pending = sum(1 for b in items if b.status == "pending")
    pct = round((done / total) * 100.0, 1) if total > 0 else 0.0

    done_ids = {b.id for b in items if b.status == "done"}
    running_batches = [b for b in items if b.status == "running"]

    def _batch_conflict_meta(b: BatchItem) -> tuple[list[str], str]:
        if b.status != "pending" or not running_batches:
            return [], ""
        if any(d not in done_ids for d in (b.depends_on or [])):
            return [], ""
        c_ids: list[str] = []
        c_parts: list[str] = []
        for rb in running_batches:
            reasons = batches_conflict_reasons(b, rb)
            if reasons:
                c_ids.append(rb.id)
                c_parts.append(f"{rb.id}({', '.join(reasons[:2])})")
        return c_ids, "; ".join(c_parts)

    # Group by module for matrix cards
    mod_map: dict[str, dict[str, Any]] = {}
    enriched_items: list[dict[str, Any]] = []
    for b in items:
        m = b.module or "default"
        g = mod_map.setdefault(
            m,
            {
                "module": m,
                "total": 0,
                "done": 0,
                "blocked": 0,
                "running": 0,
                "priority": b.priority or "normal",
                "batches": [],
            },
        )
        g["total"] += 1
        if b.status == "done":
            g["done"] += 1
        elif b.status == "blocked":
            g["blocked"] += 1
        elif b.status == "running":
            g["running"] += 1
        if b.priority == "high":
            g["priority"] = "high"

        # Compute effective role route tag (e.g. "dsh → agy" or "codex → agy")
        rpol = project.routing
        if rpol.mode == "role_heterogeneous":
            if b.role == "frontend":
                w_h = rpol.frontend_worker.harness
                a_h = rpol.frontend_auditor.harness
            else:
                w_h = rpol.backend_worker.harness
                a_h = rpol.backend_auditor.harness
        else:
            w_h = rpol.primary_worker
            a_h = rpol.auditor_pool[0] if rpol.auditor_pool else "agy"

        c_ids, c_reason = _batch_conflict_meta(b)
        row = b.to_dict()
        if compact and isinstance(row.get("goal"), str) and len(row["goal"]) > 240:
            row["goal"] = row["goal"][:240] + "…"
            row["goal_truncated"] = True
        row["route_tag"] = f"{w_h}→{a_h}"
        row["conflict_with"] = c_ids
        row["conflict_reason"] = c_reason
        if compact:
            g.pop("batches", None)
            g.setdefault("batch_ids", []).append(b.id)
        else:
            g["batches"].append(row)
        enriched_items.append(row)

    next_b = pick_next_batch(items)
    return {
        "enabled": total > 0,
        "total": total,
        "done": done,
        "running": running,
        "pending": pending,
        "blocked": blocked,
        "awaiting_approval": awaiting_approval,
        "pct": pct,
        "next_batch_id": next_b.id if next_b else "",
        "dag_diagnostics": analyze_batch_dag(items),
        "modules": list(mod_map.values()),
        "items": enriched_items,
    }


_DECISION_TSV_HEADER = "ts\tphase\tdecision\twhy\tevidence\tresult\n"


def _sanitize_tsv_cell(val: str) -> str:
    s = re.sub(r"[\t\r\n]+", " ", str(val or "")).strip()
    if s and s[0] in ("=", "+", "-", "@"):
        s = "'" + s
    return s


def append_decision_tsv_row(
    state_project_dir: Path,
    *,
    phase: str,
    decision: str,
    why: str,
    evidence: str,
    result: str,
    ts: str = "",
) -> Path:
    """Append one canonical row to `state/<project>/decisions.tsv` (`pstack` show-me-your-work protocol)."""
    state_project_dir.mkdir(parents=True, exist_ok=True)
    tsv_path = state_project_dir / "decisions.tsv"
    stamp = ts or datetime.now().isoformat(timespec="seconds")
    cells = [
        _sanitize_tsv_cell(stamp),
        _sanitize_tsv_cell(phase),
        _sanitize_tsv_cell(decision)[:240],
        _sanitize_tsv_cell(why)[:280],
        _sanitize_tsv_cell(evidence)[:180],
        _sanitize_tsv_cell(result)[:140],
    ]
    row = "\t".join(cells) + "\n"
    if not tsv_path.is_file():
        tsv_path.write_text(_DECISION_TSV_HEADER + row, encoding="utf-8")
    else:
        with tsv_path.open("a", encoding="utf-8") as f:
            f.write(row)
    return tsv_path


def read_decisions_tsv(state_project_dir: Path, limit: int = 30) -> list[dict[str, str]]:
    tsv_path = state_project_dir / "decisions.tsv"
    if not tsv_path.is_file():
        return []
    try:
        raw_lines = [ln for ln in tsv_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    except OSError:
        return []
    if len(raw_lines) <= 1:
        return []
    cols = ("ts", "phase", "decision", "why", "evidence", "result")
    rows: list[dict[str, str]] = []
    for ln in raw_lines[1:]:
        parts = ln.split("\t")
        entry = {cols[i]: (parts[i].lstrip("'") if i < len(parts) else "") for i in range(len(cols))}
        rows.append(entry)
    return list(reversed(rows[-max(1, limit) :]))


def build_handoff_report(
    project: ProjectConfig,
    state_dict: dict[str, Any],
    metrics: dict[str, Any] | None,
    runs: list[dict[str, Any]],
    batches_summary: dict[str, Any],
    iq_latest: dict[str, Any] | None = None,
    state_project_dir: Path | None = None,
    interrogate_latest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a structured + Markdown shift handoff report with `pstack` Morning Attention & `decisions.tsv`."""
    m = metrics or {}
    git = m.get("git") or {}
    summ = m.get("summary") or {}
    last_v = state_dict.get("last_verdict") or {}

    total_runs = len(runs)
    merged_runs = [r for r in runs if r.get("worktree_merged") or (r.get("head_before") and r.get("head_after") and r.get("head_before") != r.get("head_after"))]
    rolled_back = [r for r in runs if r.get("worktree_used") and not r.get("worktree_merged")]
    total_tokens = 0
    cached_tokens = 0
    by_harness: dict[str, dict[str, int]] = {}
    batch_fail_counts: dict[str, int] = {}
    parked_followups: list[str] = []
    drift_rounds: list[int] = []

    for r in runs:
        bid = str(r.get("batch_id") or "").strip()
        if bid and r.get("worktree_used") and not r.get("worktree_merged"):
            batch_fail_counts[bid] = batch_fail_counts.get(bid, 0) + 1
        rv = r.get("verdict") or {}
        if rv.get("drift_detected") and r.get("round_id"):
            drift_rounds.append(int(r["round_id"]))
        for pf in rv.get("parked_followups") or []:
            pfs = str(pf).strip()
            if pfs and pfs not in parked_followups:
                parked_followups.append(pfs)
        for role_k, u_k in (("worker_harness", "worker_usage"), ("auditor_harness", "auditor_usage")):
            hn = str(r.get(role_k) or "").strip()
            u = r.get(u_k) or {}
            if not hn or not isinstance(u, dict):
                continue
            tot = int(u.get("total_tokens") or 0)
            cch = int(u.get("cached_input_tokens") or u.get("cached_tokens") or 0)
            if tot <= 0 and (u.get("input_tokens") or u.get("output_tokens") or cch):
                tot = int(u.get("input_tokens") or 0) + cch + int(u.get("output_tokens") or 0)
            total_tokens += tot
            cached_tokens += cch
            slot = by_harness.setdefault(hn, {"runs": 0, "tokens": 0, "cached": 0})
            slot["runs"] += 1
            slot["tokens"] += tot
            slot["cached"] += cch

    # Build pstack Morning Audit `Attention` scrutiny list (what deserves human eyes first)
    attention_items: list[str] = []
    if state_dict.get("blocking_reason"):
        attention_items.append(f"🚨 人工阻断待决策：{state_dict['blocking_reason']}")
    if interrogate_latest and interrogate_latest.get("verified_findings"):
        vf = interrogate_latest["verified_findings"]
        attention_items.append(f"🔬 Interrogate 实跑证伪挑刺命中 {len(vf)} 项：{vf[0].get('title', '')}")
    hard_won = [f"{bid}（历经 {cnt} 次回滚/赛马攻坚）" for bid, cnt in sorted(batch_fail_counts.items()) if cnt >= 2]
    if hard_won:
        attention_items.append(f"⚔️ 多轮攻坚/Arena 重点复核子批：{', '.join(hard_won[:6])}")
    if drift_rounds:
        attention_items.append(f"⚠ 历史偏航告警轮次：{', '.join(f'#{rid}' for rid in sorted(set(drift_rounds))[-6:])}")
    for pf in parked_followups[:6]:
        attention_items.append(f"📌 基线遗留/延后跟进（Parked Follow-up）：{pf}")

    decisions_recent = read_decisions_tsv(state_project_dir, limit=15) if state_project_dir else []
    decisions_path = str(state_project_dir / "decisions.tsv") if state_project_dir else ""

    rpol = project.routing
    mode_label = "角色分工 · 强制异构互审" if rpol.mode == "role_heterogeneous" else "经典动态 Ralph Loop"
    cutoff = state_dict.get("cutoff_time") or project.cutoff_time or "未设置"
    resume_id = state_dict.get("resume_batch_id") or batches_summary.get("next_batch_id") or "-"

    lines: list[str] = [
        f"# 班次交接报告 — {project.name} (`{project.id}`)",
        "",
        f"- **生成时间**：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **仓库路径**：`{project.repo_path}`",
        f"- **分支 / HEAD**：`{git.get('branch') or '-'}` @ `{git.get('short_head') or state_dict.get('last_head') or '-'}`（脏文件：{git.get('tracked_dirty_count', 0)}，未跟踪：{git.get('untracked_count', 0)}）",
        f"- **编排模式**：{mode_label}（严禁自审：{'开启' if rpol.strict_heterogeneous else '关闭'}）",
        f"- **当前状态**：`{state_dict.get('status')}` · 进度 **{last_v.get('progress_pct', 0)}%** · 累计轮次 **{state_dict.get('round_count', 0)}**",
        f"- **截止收口 / 恢复点**：`{cutoff}` / `{resume_id}`",
        "",
        "## 零、晨检重点复核（Attention · `pstack` 审计摘要）",
    ]
    if attention_items:
        for item in attention_items:
            lines.append(f"- {item}")
    else:
        lines.append("- ✅ 无高风险告警、无未决偏航或遗留挂起项（No flags）。")

    if rpol.mode == "role_heterogeneous":
        lines.extend(
            [
                "",
                "## 一、四岗位异构绑定",
                f"- **后端 Agent**：`{rpol.backend_worker.harness}`" + (f"（覆盖模型 `{rpol.backend_worker.model}`）" if rpol.backend_worker.model else "（复用全局模型）"),
                f"- **前端 Agent**：`{rpol.frontend_worker.harness}`" + (f"（覆盖模型 `{rpol.frontend_worker.model}`）" if rpol.frontend_worker.model else "（复用全局模型）"),
                f"- **备用接管 / 赛马 Agent**：`{rpol.fallback_worker.harness}`" + (f"（覆盖模型 `{rpol.fallback_worker.model}`）" if rpol.fallback_worker.model else "（复用全局模型）"),
                f"- **异构审后端**：`{rpol.backend_auditor.harness}`" + (f"（覆盖模型 `{rpol.backend_auditor.model}`）" if rpol.backend_auditor.model else "（复用全局模型）"),
                f"- **异构审前端**：`{rpol.frontend_auditor.harness}`" + (f"（覆盖模型 `{rpol.frontend_auditor.model}`）" if rpol.frontend_auditor.model else "（复用全局模型）"),
            ]
        )

    lines.extend(
        [
            "",
            "## 二、硬门禁与守护状态",
            f"- **0-Token 硬门禁**：{'✅ 全部通过' if m.get('hard_gates_passed') else '❌ 存在阻断'}（命令 `{summ.get('commands_passed', 0)}/{summ.get('commands_total', 0)}`，静态违规 `{summ.get('static_violations_total', 0)}`，受保护脏改 `{summ.get('protected_dirty_count', 0)}`，越区文件 `{summ.get('scope_violations_count', 0)}`）",
        ]
    )
    if summ.get("metric_value") is not None:
        lines.append(f"- **Hillclimb 科学爬山指标**：`{summ.get('metric_value')}`（达标：`{summ.get('metric_target_met')}`）")
    if project.guard_ports:
        gps = (m.get("details") or {}).get("guard_ports") or []
        gp_txt = ", ".join(f":{g['port']}({'在线' if g.get('alive') else '离线'})" for g in gps) or ", ".join(f":{p}" for p in project.guard_ports)
        lines.append(f"- **主服务端口守护**：{gp_txt}")
    if iq_latest:
        lines.append(f"- **Codex IQ 测智商**：`{iq_latest.get('status', '-')}`（{iq_latest.get('summary', '')}）")

    if batches_summary.get("enabled"):
        lines.extend(
            [
                "",
                f"## 三、子批队列进度（{batches_summary['done']}/{batches_summary['total']} · {batches_summary['pct']}%）",
                f"- 已完成 `{batches_summary['done']}` · 进行中 `{batches_summary['running']}` · 待执行 `{batches_summary['pending']}` · 阻塞 `{batches_summary['blocked']}`",
            ]
        )
        for mod in batches_summary.get("modules") or []:
            lines.append(f"- 模块 **{mod['module']}**：{mod['done']}/{mod['total']} 完成")

    lines.extend(
        [
            "",
            "## 四、本周期运行与消耗汇总",
            f"- 历史记录轮次：`{total_runs}` · 有效合并/推进：`{len(merged_runs)}` · Worktree 回滚：`{len(rolled_back)}`",
            f"- 累计 Token：`{total_tokens:,}` · 缓存命中：`{cached_tokens:,}`（{round(cached_tokens / total_tokens * 100, 1) if total_tokens else 0}%）",
        ]
    )
    for hn, info in by_harness.items():
        lines.append(f"  - `{hn}`：{info['runs']} 次调用，{info['tokens']:,} tokens")

    if decisions_recent:
        lines.extend(["", f"### 关键决策轨迹 (`decisions.tsv`，最近 {min(10, len(decisions_recent))} 条)"])
        for dr in decisions_recent[:10]:
            lines.append(
                f"- `{dr.get('ts', '')[-8:]}` **[{dr.get('phase')}]** {dr.get('decision')} — *{dr.get('why')}* (`{dr.get('evidence')}` → `{dr.get('result')}`)"
            )

    if runs:
        lines.extend(["", "### 最近 8 轮记录"])
        for r in runs[:8]:
            rv = r.get("verdict") or {}
            btag = f" [{r.get('batch_id')}]" if r.get("batch_id") else ""
            rtag = f" ({r.get('role')})" if r.get("role") else ""
            lines.append(
                f"- **R{r.get('round_id')}**{btag}{rtag} `{r.get('worker_harness')}→{r.get('auditor_harness') or '-'}` · "
                f"`{rv.get('verdict', '-')}` ({rv.get('progress_pct', 0)}%) · `{r.get('head_before', '')[:7]}→{r.get('head_after', '')[:7]}` · {r.get('duration_seconds', 0)}s"
            )

    lines.extend(["", "## 五、当前阻断与下一步交接建议"])
    if state_dict.get("blocking_reason"):
        lines.append(f"- **阻断原因**：{state_dict['blocking_reason']}")
    if last_v.get("reason"):
        lines.append(f"- **最新裁判结论**：{last_v['reason']}")
    if state_dict.get("next_slice"):
        lines.append(f"- **下一切片 / 待接续任务**：{state_dict['next_slice']}")
    elif state_dict.get("status") == "done":
        lines.append("- 🎉 项目已达到 100% `done` 结项状态。")

    md = "\n".join(lines).strip() + "\n"
    return {
        "project_id": project.id,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "status": state_dict.get("status"),
        "progress_pct": last_v.get("progress_pct", 0),
        "total_runs": total_runs,
        "merged_runs": len(merged_runs),
        "rolled_back_runs": len(rolled_back),
        "total_tokens": total_tokens,
        "cached_tokens": cached_tokens,
        "cutoff_time": cutoff,
        "resume_batch_id": resume_id,
        "attention_items": attention_items,
        "parked_followups": parked_followups,
        "decisions_recent": decisions_recent,
        "decisions_path": decisions_path,
        "markdown": md,
    }
