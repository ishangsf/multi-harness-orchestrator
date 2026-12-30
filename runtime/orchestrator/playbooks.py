from __future__ import annotations

"""Distilled headless execution playbooks & engineering discipline kernel adapted from `pstack` (MIT License).

Attribution: Inspired by and distilled from Lauren Tan's `cursor/plugins/pstack` (MIT License, Copyright (c) 2026 Lauren Tan).
See `THIRD_PARTY_LICENSES.md` for full license terms.
"""

from dataclasses import dataclass
import json
import re
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PlaybookSpec:
    id: str
    label: str
    badge: str
    summary: str
    principles: tuple[str, ...]
    worker_guidance: tuple[str, ...]
    auditor_guidance: tuple[str, ...]


PLAYBOOK_ORDER: tuple[str, ...] = (
    "auto",
    "feature",
    "bug-fix",
    "refactoring",
    "perf-issue",
    "visual-parity",
    "tdd",
)

VALID_PLAYBOOKS: frozenset[str] = frozenset(PLAYBOOK_ORDER)


PLAYBOOKS: dict[str, PlaybookSpec] = {
    "auto": PlaybookSpec(
        id="auto",
        label="自动识别 (Auto)",
        badge="auto",
        summary="按子批标题/目标自动匹配最合适的工程剧本，无明显特征时应用默认精简纪律。",
        principles=("Laziness Protocol", "Prove It Works", "Fix Root Causes"),
        worker_guidance=(),
        auditor_guidance=(),
    ),
    "feature": PlaybookSpec(
        id="feature",
        label="新功能交付 (Feature)",
        badge="feature",
        summary="先定数据结构与领域模型，做最小完备切片，并在真实运行面验证交付。",
        principles=("Model the Domain", "Foundational Thinking", "Sequence Verifiable Units", "Prove It Works"),
        worker_guidance=(
            "Name the data shape and organizing structure BEFORE writing branching logic (prefer typed models, state machines, or tables/registries over scattered boolean flags).",
            "Keep changes minimal and cohesive (Laziness Protocol): add zero speculative abstractions, unused config knobs, or throwaway compatibility shims.",
            "Port any shared-primitive improvement cleanly to in-scope consumers, commit in small verifiable units, and verify on the real matching surface (not just 'it compiles').",
        ),
        auditor_guidance=(
            "Verify the new feature models domain state cleanly without scattered boolean sprawl or speculative dead wrappers.",
            "Confirm observable behavior is verified by real tests/checks on the matching surface, not just typechecking.",
        ),
    ),
    "bug-fix": PlaybookSpec(
        id="bug-fix",
        label="根因修Bug (Bug Fix)",
        badge="bug-fix",
        summary="先复现定位根因，先落失败回归测试再修代码，严禁猜测性兜底补丁。",
        principles=("Fix Root Causes", "Prove It Works", "Test Behavior Not Implementation", "Attack the Premise"),
        worker_guidance=(
            "Reproduce the failure deterministically BEFORE editing production code; binary-search hypotheses with runtime evidence instead of guessing.",
            "Trace the defect to its first root cause — NEVER bolt on speculative belt-and-suspenders guards or swallow errors; revert any edit whose hypothesis was refuted.",
            "When a cheap local test path exists, write a focused regression test that fails before your fix and passes after it, then report failing->passing evidence verbatim.",
        ),
        auditor_guidance=(
            "Verify the diff fixes the root cause rather than adding symptom guards, error-swallowing fallbacks, or weakened test assertions.",
            "Check that a focused regression test or concrete failing->passing reproduction proves the bug is genuinely resolved.",
        ),
    ),
    "refactoring": PlaybookSpec(
        id="refactoring",
        label="保行为重构 (Refactoring)",
        badge="refactoring",
        summary="先锁定行为契约，先删减再新增，同一波次迁完调用方并降低读者心智负担。",
        principles=("Subtract Before You Add", "Minimize Reader Load", "Migrate Callers Then Delete Legacy APIs", "Laziness Protocol"),
        worker_guidance=(
            "Pin the existing observable behavior contract BEFORE moving code (add a characterization test or equivalence check if coverage is missing; typecheck alone is NOT a pin).",
            "Subtract Before You Add: delete dead code, collapse one-caller wrappers, and drop redundant paths first. Do NOT introduce new behavior in a refactoring slice.",
            "Migrate every in-scope caller and delete the legacy API in the same wave (no parallel old-and-new compatibility shims). Verify reader load actually decreased and behavior is unchanged.",
        ),
        auditor_guidance=(
            "Confirm behavior is preserved (pinned by tests/equivalence proof) and the refactor genuinely reduces complexity / reader load rather than adding indirection.",
            "Flag leftover legacy shims, half-migrated callers, or unrequested behavioral changes.",
        ),
    ),
    "perf-issue": PlaybookSpec(
        id="perf-issue",
        label="性能调优 (Perf Issue)",
        badge="perf-issue",
        summary="先测基线再优化，按最低成本性能阶梯推进，用前后量化对比收口。",
        principles=("Explain the Number", "Prove It Works", "Laziness Protocol"),
        worker_guidance=(
            "Capture a reproducible baseline measurement FIRST; do not guess bottlenecks from reading source alone.",
            "Apply performance mantras cheapest-first and stop as soon as the target is met: (1) Don't do unused work -> (2) Cache/avoid repeating -> (3) Do it less -> (4) Defer it -> (5) Move off hot path -> (6) Parallelize -> (7) Micro-optimize.",
            "Verify the post-fix number under identical conditions and report baseline, post-fix value, and exact delta (Explain the Number).",
        ),
        auditor_guidance=(
            "Verify the worker reports real before/after measurements (or deterministic benchmark checks) rather than unmeasured 'should be faster' claims.",
            "Confirm performance changes did not break correctness, determinism, or cache invalidation.",
        ),
    ),
    "visual-parity": PlaybookSpec(
        id="visual-parity",
        label="视觉对齐 (Visual Parity)",
        badge="visual-parity",
        summary="基线即规格，严禁篡改基线或测试夹具，逐状态精确验证视觉与交互一致性。",
        principles=("Prove It Works", "Experience First", "Boundary Discipline"),
        worker_guidance=(
            "Treat reference baselines / UI fixtures as immutable specs — NEVER tamper with baselines, relax tolerances, or restructure assertions to make a diff pass.",
            "Fix shared UI primitives/tokens first, then align component states (hover, focus, empty, loading, error, dark theme, responsive widths).",
            "Verify actual rendered output / DOM state / layout geometry cleanly without leaking unstyled native controls or overflow glitches.",
        ),
        auditor_guidance=(
            "Verify no visual baselines, snapshot expectations, or test tolerances were weakened to manufacture a pass.",
            "Check layout/state completeness and real visual or DOM verification evidence.",
        ),
    ),
    "tdd": PlaybookSpec(
        id="tdd",
        label="测试驱动 (TDD)",
        badge="tdd",
        summary="红灯先行：先写面向用户可观测行为的最小失败测试，再以最小改动转绿。",
        principles=("Test Behavior Not Implementation", "Sequence Verifiable Units", "Prove It Works"),
        worker_guidance=(
            "Write the narrowest focused behavioral test FIRST (assert what callers/users observe, NOT internal mock call counts or private helpers).",
            "Run the new test BEFORE editing production code to confirm it fails for the exact intended reason.",
            "Write the smallest production change that turns the test green; NEVER weaken existing assertions to match a broken implementation.",
        ),
        auditor_guidance=(
            "Verify tests assert observable behavior rather than brittle mocks or tautologies mirroring the implementation.",
            "Reject weakened existing assertions or skipped tests.",
        ),
    ),
}


def normalize_playbook(raw: str | None) -> str:
    val = str(raw or "auto").strip().lower().replace("_", "-")
    aliases = {
        "": "auto",
        "default": "auto",
        "bug": "bug-fix",
        "bugfix": "bug-fix",
        "fix": "bug-fix",
        "refactor": "refactoring",
        "perf": "perf-issue",
        "performance": "perf-issue",
        "visual": "visual-parity",
        "ui-parity": "visual-parity",
        "test": "tdd",
    }
    val = aliases.get(val, val)
    return val if val in VALID_PLAYBOOKS else "auto"


def resolve_effective_playbook(
    batch_playbook: str = "",
    project_default: str = "auto",
    slice_hint: str = "",
) -> str:
    """Resolve the active playbook: explicit batch playbook > project default > lightweight keyword inference."""
    bp = normalize_playbook(batch_playbook)
    if bp != "auto":
        return bp
    pd = normalize_playbook(project_default)
    if pd != "auto":
        return pd
    hint = str(slice_hint or "").lower()
    if not hint:
        return "auto"
    if any(k in hint for k in ("visual parity", "像素", "视觉对齐", "ui 复刻", "样式对齐", "界面复刻")):
        return "visual-parity"
    if any(k in hint for k in ("perf", "latency", "性能", "提速", "卡顿", "内存泄漏", "benchmark", "耗时优化")):
        return "perf-issue"
    if any(k in hint for k in ("refactor", "重构", "去重", "拆解", "清理死代码", "迁移调用方")):
        return "refactoring"
    if any(k in hint for k in ("tdd", "先写失败测试", "红灯先行", "回归测试先行")):
        return "tdd"
    if any(k in hint for k in ("fix", "bug", "修复", "错绑", "崩溃", "报错", "回归", "缺陷", "异常")):
        return "bug-fix"
    return "feature"


def render_worker_pstack_section(
    *,
    enabled: bool,
    playbook: str = "auto",
    project_default: str = "auto",
    slice_hint: str = "",
) -> str:
    """Render concise, high-density pstack worker charter + active scenario playbook (zero context bloat)."""
    if not enabled:
        return ""
    eff = resolve_effective_playbook(playbook, project_default, slice_hint)
    spec = PLAYBOOKS.get(eff) or PLAYBOOKS["feature"]
    lines: list[str] = [
        f"## 3.5 Engineering Playbook & Discipline (`pstack` Kernel · Active Playbook: `{spec.id}`)",
        "**Core Worker Charter (Distilled from `pstack` `worker.md` & Principles):**",
        "- **Kickoff bar is the whole bar (`Laziness Protocol`)**: Deliver the smallest clean change that genuinely satisfies the slice contract — zero unrequested scope expansion, zero speculative abstractions, zero one-caller wrappers.",
        "- **No AI slop / No narrating comments (`no-comments` / `unslop`)**: Do NOT add comments that merely restate what code does or mark edits (`// fixed bug`, `// updated`); keep comments ONLY for non-obvious external invariants (third-party quirks, math specs, protocol constraints).",
        "- **Test behavior, not implementation (`Prove It Works`)**: Assert observable outcomes against real code/artifacts, never brittle mock choreography or tautologies.",
        "- **Base defects do not derail your slice**: If you spot an unrelated pre-existing issue outside `allowed_paths`, mention it in one line in your summary without touching out-of-scope files.",
    ]
    if spec.worker_guidance:
        lines.append(f"**Active Playbook Rules — `{spec.label}` ({', '.join(spec.principles)}):**")
        for idx, g in enumerate(spec.worker_guidance, 1):
            lines.append(f"{idx}. {g}")
    return "\n" + "\n".join(lines) + "\n"


def render_auditor_pstack_section(
    *,
    enabled: bool,
    playbook: str = "auto",
    project_default: str = "auto",
    slice_hint: str = "",
) -> str:
    """Render concise pstack No-Slop / Laziness / Playbook verification lens for the read-only Judge."""
    if not enabled:
        return ""
    eff = resolve_effective_playbook(playbook, project_default, slice_hint)
    spec = PLAYBOOKS.get(eff) or PLAYBOOKS["feature"]
    lines: list[str] = [
        f"## pstack Quality & Playbook Audit Lens (Active Playbook: `{spec.id}`)",
        "- **Laziness & No-Slop check**: Inspect the diff for unnecessary abstraction layers, dead wrappers, narrating `// fixed ...` comments, or mock-only tautological tests. Flag minor slop as `warn` findings (without blocking a clean passing merge unless it hides a defect or shortcut).",
        "- **No-Comments & Root-Cause check**: Reject symptom-masking workarounds (`try/catch` swallowing real errors, weakened assertions, hardcoded fixture bypasses) with `verdict: \"correct\"`.",
    ]
    for g in spec.auditor_guidance:
        lines.append(f"- **Playbook (`{spec.id}`) check**: {g}")
    return "\n" + "\n".join(lines) + "\n"


def list_playbooks_metadata() -> list[dict[str, Any]]:
    return [
        {
            "id": PLAYBOOKS[k].id,
            "label": PLAYBOOKS[k].label,
            "badge": PLAYBOOKS[k].badge,
            "summary": PLAYBOOKS[k].summary,
            "principles": list(PLAYBOOKS[k].principles),
        }
        for k in PLAYBOOK_ORDER
    ]


def detect_local_pstack() -> dict[str, Any]:
    """Detect whether the companion `pstack` plugin is installed locally (without exposing user-specific absolute paths)."""
    home = Path.home()
    candidates = [
        (home / ".gemini" / "config" / "plugins" / "pstack", "~/.gemini/config/plugins/pstack"),
        (home / ".cursor" / "plugins" / "pstack", "~/.cursor/plugins/pstack"),
        (home / ".claude" / "plugins" / "pstack", "~/.claude/plugins/pstack"),
    ]
    for p, display_path in candidates:
        pj = p / "plugin.json"
        if not pj.is_file():
            continue
        version = ""
        try:
            meta = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict):
                version = str(meta.get("version") or "").strip()
        except Exception:
            pass
        skills_dir = p / "skills"
        skill_names: set[str] = set()
        if skills_dir.is_dir():
            try:
                skill_names = {d.name for d in skills_dir.iterdir() if d.is_dir()}
            except OSError:
                pass
        return {
            "installed": True,
            "location_hint": display_path,
            "version": version or "installed",
            "skills_count": len(skill_names),
            "has_poteto_mode": "poteto-mode" in skill_names,
            "has_architect": "architect" in skill_names,
            "has_blast_radius": "blast-radius" in skill_names,
            "has_correct": "correct" in skill_names,
            "has_no_comments": "no-comments" in skill_names,
        }
    return {
        "installed": False,
        "location_hint": "",
        "version": "",
        "skills_count": 0,
        "has_poteto_mode": False,
        "has_architect": False,
        "has_blast_radius": False,
        "has_correct": False,
        "has_no_comments": False,
    }
