from __future__ import annotations

import json
from typing import Any

from .codemap import build_allowed_paths_codemap
from .models import ProjectConfig, ProjectRuntimeState
from .playbooks import render_auditor_pstack_section, render_worker_pstack_section
from .review_convergence import build_review_convergence_section


def build_worker_prompt(
    project: ProjectConfig,
    state: ProjectRuntimeState,
    metrics: dict[str, Any],
    round_num: int,
    worker_timeout_minutes: int,
    worker_harness: str = "",
    allowed_paths: list[str] | None = None,
    arena_arm_label: str = "",
    playbook: str = "",
    auto_resumed_patch_info: dict[str, Any] | None = None,
    brain_section: str = "",
) -> str:
    git = metrics.get("git") or {}
    summary = metrics.get("summary") or {}
    blockers = metrics.get("hard_gate_blockers") or []
    refs = "\n".join(f"- {r} (read-only reference)" for r in project.reference_paths)

    correction_block = ""
    if arena_arm_label:
        correction_block += (
            f"\n### 🏟 Arena Dual-Engine Parallel Race ({arena_arm_label})\n"
            f"You are competing in parallel against another frontier model family in an isolated git worktree on the exact same task. "
            f"Prefer the cleanest, smallest, genuinely general implementation (Laziness Protocol: zero bloat, zero shortcuts) "
            f"that passes targeted unit tests + fast build cleanly.\n"
        )
    if state.manual_steering.strip():
        correction_block += f"\n### Human Steering Instruction (Highest Priority This Round)\n{state.manual_steering.strip()}\n"
    if len(state.failure_history) >= 2:
        hist_lines = "\n".join(f"  {idx}. {item}" for idx, item in enumerate(state.failure_history[-3:], 1))
        correction_block += (
            f"\n### ⚡ ATTACK-THE-PREMISE PROTOCOL ({len(state.failure_history)} Consecutive Failures On This Slice!)\n"
            f"Two or more prior attempts failed on this task:\n{hist_lines}\n"
            f"**MANDATORY BEFORE EDITING PRODUCTION CODE (`pstack` Attack-the-Premise rule):**\n"
            f"1. Suspect the shared hidden premise/assumption that previous attempts relied on — NOT just surface syntax.\n"
            f"2. Write down that 1-sentence premise and run a <60s falsification probe/check against the real code or reference data first.\n"
            f"3. State `[Premise Falsified -> Verified Fact]` in your commit/summary, then implement the root-cause fix.\n"
        )
    if state.pending_correction.strip():
        correction_block += f"\n### Independent Auditor Correction (From Previous Round)\n{state.pending_correction.strip()}\n"
    if auto_resumed_patch_info and auto_resumed_patch_info.get("applied"):
        rp_files = list(auto_resumed_patch_info.get("files") or [])
        rp_stat = str(auto_resumed_patch_info.get("shortstat") or "").strip()
        rp_name = str(auto_resumed_patch_info.get("patch_name") or auto_resumed_patch_info.get("patch_path") or "").strip()
        rp_mode = str(auto_resumed_patch_info.get("mode") or "applied_index")
        correction_block += (
            f"\n### ✅ Auto-Resumed Blocked Patch (`git apply --index` · {rp_mode})\n"
            f"The sanitized changes from the previous blocked/rolled-back attempt (`{rp_name}`"
            + (f", {rp_stat}" if rp_stat else "")
            + f") have ALREADY been cleanly applied and staged into this worktree's git index!\n"
            + (f"- Staged files ({len(rp_files)}): `{', '.join(rp_files[:15])}`\n" if rp_files else "")
            + "**Surgical continuation rule**: Run `git diff --cached --stat` first, keep all sound edits already staged, "
            "and surgically fix ONLY the remaining blocker / Auditor Correction items above — do NOT rewrite working code from scratch. "
            "Stage your fixes and commit cleanly before exiting.\n"
        )
    elif state.last_patch_file.strip():
        correction_block += (
            f"\n### Warm Relay — Previous Rolled-Back Patch (Read-Only Reference)\n"
            f"The previous attempt ran in an isolated git worktree and was rolled back so main stayed clean. "
            f"Its sanitized diff is archived at: `{state.last_patch_file.strip()}`.\n"
            f"**Use it to save 8–12 minutes**: read that patch first to reuse any sound root-cause discoveries, "
            f"and strictly strip out every mistake or shortcut rejected in the Auditor Correction above — do NOT re-investigate from scratch.\n"
        )

    slice_text = (
        state.next_slice.strip()
        or "Read the project guide / progress tracker, inspect current hard-gate blockers and git status, and complete the highest-priority single bounded slice."
    )

    codemap_txt = build_allowed_paths_codemap(
        project.repo_path,
        allowed_paths,
        slice_hint=slice_text,
    )
    codemap_section = (
        f"\n## 2.5 Zero-Token Symbol & Related Test Map (Jump Directly To Target Lines)\n"
        f"{codemap_txt}\n"
        if codemap_txt
        else ""
    )

    custom_rules = "\n".join(f"- {rule}" for rule in project.worker_rules) or (
        "- Work on strictly 1 bounded, well-tested slice per round.\n"
        "- Run all required tests/linters/builds before committing.\n"
        "- Leave the working tree clean with 1-3 focused local git commits."
    )

    protected_line = (
        f"- **Protected paths (NEVER modify)**: {', '.join(project.protected_paths)}\n"
        if project.protected_paths
        else ""
    )

    pstack_section = render_worker_pstack_section(
        enabled=bool(getattr(project, "pstack_discipline", True)),
        playbook=playbook,
        project_default=str(getattr(project, "default_playbook", "auto") or "auto"),
        slice_hint=slice_text,
    )

    return f"""# Round {round_num} Stateless Worker Brief (Timebox: {worker_timeout_minutes} min | Harness: {worker_harness or 'worker'})

You are a brand-new, stateless coding Worker session. The outer orchestrator automatically runs deterministic hard gates and an independent read-only Judge after you finish — **do NOT try to finish an entire massive project in one session**. Deliver one solid, verified slice and exit cleanly.

## 1. Workspace & Hard Boundaries
- Target repository: `{project.repo_path}` (branch `{git.get('branch', '?')}`, `HEAD={git.get('head', '?')}`)
- Project guide: `{project.guide_file or '(none configured)'}`
- Progress file: `{project.progress_file or '(none configured)'}`
- Read-only reference paths (do NOT modify):
{refs or '- None'}
{protected_line}- **Git safety**: Protect existing work; **NEVER** run `git push`, `git reset --hard`, `git rebase`, or `git commit --amend`.

## 2. Current Deterministic Hard-Gate Snapshot
- `hard_gates_passed`: `{metrics.get('hard_gates_passed')}`
- `hard_gate_blockers`: `{json.dumps(blockers, ensure_ascii=False)}`
- Summary metrics:
```json
{json.dumps(summary, ensure_ascii=False, indent=2)}
```
{codemap_section}{brain_section}{correction_block}
## 3. Bounded Slice For This Round
{slice_text}
{pstack_section}
## 4. Engineering Discipline & Exit Contract
{custom_rules}
- **Time-box & research budget**: Spend at most **5–8 minutes** (and at most 5–8 focused MCP/REA/read queries) on investigation before writing code. Never loop indefinitely reading obfuscated binaries or writing temporary dump files (`*.txt` / `*.json`) into the repository root.
- **Fast iteration & test layering**: Do **NOT** cold-start heavy test runners dozens of times as a print-debug REPL (batch diagnostics into 1–2 concise scripts). Before committing, run **targeted unit tests for modified/affected modules + fast typecheck/build**; the outer 0-Token G2 Hard Gate automatically executes the full repository regression test suite after you exit, so avoid running it repeatedly — however, if your changes modify shared core engines or alter any global baseline/regression counts, run the full test suite once before final commit so outdated baseline assertions are updated in the same round instead of failing G2.
- **Pre-commit whitelist self-check**: Right before exiting, run `git diff --name-only` (against base `HEAD`) and verify 100% of modified/added files are strictly within the declared `allowed_paths` whitelist (zero stray out-of-scope edits).
- **Anti-shortcut rule**: Never hardcode dataset fingerprints, return cached host values to bypass calculation, or write tautological assertions; implement the genuine general algorithm and verify it with real tests.
- Before finishing, make clean local git commit(s) with a clean working tree (zero leftover temporary files).
- **Never fabricate completion**: Global `done` status is decided solely by outer 0-token hard gates and the independent read-only Judge. Summarize your changes, commands run, and exit codes, then exit cleanly.
"""


def build_auditor_prompt(
    project: ProjectConfig,
    state: ProjectRuntimeState,
    metrics_before: dict[str, Any] | None,
    metrics_after: dict[str, Any],
    git_diff_summary: str,
    progress_made: bool,
    regressions: list[str],
    worker_harness: str,
    worker_outcome_summary: str,
    playbook: str = "",
    reject_history: list[dict[str, Any]] | None = None,
    convergence_mode: bool = True,
) -> str:
    before_sum = (metrics_before or {}).get("summary") or {}
    after_sum = metrics_after.get("summary") or {}
    after_git = metrics_after.get("git") or {}
    blockers = metrics_after.get("hard_gate_blockers") or []
    prev_pct = (state.last_verdict or {}).get("progress_pct")
    prev_pct_hint = f"{prev_pct}%" if isinstance(prev_pct, (int, float)) else "none"

    custom_auditor_rules = "\n".join(f"- {r}" for r in project.auditor_rules) or (
        "- Judge strictly by deterministic before/after hard-gate metrics and real git diff.\n"
        "- Reject placeholder code, skipped tests, or unverified claims."
    )
    pstack_auditor_section = render_auditor_pstack_section(
        enabled=bool(getattr(project, "pstack_discipline", True)),
        playbook=playbook,
        project_default=str(getattr(project, "default_playbook", "auto") or "auto"),
        slice_hint=state.next_slice,
    )
    convergence_section = build_review_convergence_section(
        reject_history if reject_history is not None else getattr(state, "review_reject_history", []),
        convergence_mode=convergence_mode,
    )

    return f"""You are an Independent Read-Only Judge (Auditor). Your sole job is to inspect deterministic before/after hard-gate metrics and real git changes produced by Worker `{worker_harness}`, detect drift or regressions, and assign the next bounded slice.

**Strict Read-Only & Fair-Bar Constraints (`pstack` Judge Discipline):**
- NEVER modify any files, run builds/tests, or execute shell mutations.
- Base your verdict primarily on the deterministic hard-gate metrics and git diff below (lightweight `read_file` spot-checks of changed files or `{project.progress_file or 'progress docs'}` are allowed).
- Never blindly trust Worker claims of completion; if `hard_gates_passed` is `false`, `verdict` MUST NEVER be `"done"`.
- **The kickoff bar is the whole bar**: Do NOT invent extra requirements, stylistic nitpicks, or speculative "future risk" rejections when `hard_gates_passed` is `true` and the slice goal is genuinely met.
- **Base-defect non-blocking rule**: Any pre-existing issue already present on `base_head` or outside this batch's `allowed_paths` that this patch did NOT introduce or copy MUST NOT block (`verdict` stays `"continue"` / `"done"`); record it in `parked_followups` instead.
- Output ONLY a single valid JSON object matching the required AuditorVerdict schema.

## Project Context
- Project: `{project.id}` ({project.name})
- Repository: `{project.repo_path}`
- Progress file: `{project.progress_file or '(none)'}`
- Consecutive no-progress rounds (before update): {state.consecutive_no_progress}
- Completed rounds so far: {state.round_count}
- Previous progress_pct anchor: {prev_pct_hint}

## Worker Execution Summary
{worker_outcome_summary}

## Deterministic Hard-Gate Results
- `hard_gates_passed`: `{metrics_after.get('hard_gates_passed')}`
- `hard_gate_blockers`: `{json.dumps(blockers, ensure_ascii=False)}`
- `disk_free_gb`: `{metrics_after.get('disk_free_gb')}` GB
- `progress_made`: `{progress_made}`
- `regressions`: `{json.dumps(regressions, ensure_ascii=False)}`
- Git state: `branch={after_git.get('branch')}`, `head={after_git.get('short_head')}`, `dirty={after_git.get('tracked_dirty_count')}`, `untracked={after_git.get('untracked_count')}`

### Metrics Comparison
- **Before**:
```json
{json.dumps(before_sum, ensure_ascii=False, indent=2)}
```
- **After**:
```json
{json.dumps(after_sum, ensure_ascii=False, indent=2)}
```

### Git Diff Summary (Core Source Prioritized)
```text
{git_diff_summary[:24000]}
```

## Project-Specific Audit Rules
{custom_auditor_rules}
{pstack_auditor_section}{convergence_section}
## Verdict Field Contract
- `verdict`:
  - `"continue"`: On track with verified progress; proceed to `next_slice`.
  - `"correct"`: Regressions, failed required gates, drift, or shortcut code detected; put concrete fix instructions in `correction_prompt`.
  - `"escalate_worker"`: Current primary Worker is stuck/looping; escalate next round to `{project.routing.escalation_worker}`.
  - `"done"`: Allowed ONLY when `hard_gates_passed` is `true` AND all project goals in the guide/progress tracker are verifiably complete.
  - `"human_blocked"`: External blocker or final human sign-off required; explain clearly in `blocking_reason`.
- `progress_pct`: Realistic 0-100 progress estimate anchored near `{prev_pct_hint}`.
- `progress_range`: Short human-readable range string (e.g. `"45%-55%"`).
- `drift_detected`: Boolean indicating whether Worker drifted or took shortcuts.
- `reason`: Concise evidence-backed justification citing commits and metric deltas (write in clear Simplified Chinese while keeping exact filenames, identifiers, and commit hashes).
- `next_slice`: Exact, concrete, single bounded task for the next stateless Worker round (write in clear Simplified Chinese while keeping exact filenames and identifiers).
- `correction_prompt`: Actionable correction instructions when `verdict` is `"correct"` or `"escalate_worker"`, else `""` (write in clear Simplified Chinese).
- `blocking_reason`: Explanation when `verdict == "human_blocked"`, else `""` (write in clear Simplified Chinese).
- `slice_difficulty`: `"routine"` for well-scoped incremental edits/tests/UI wiring, or `"hard"` when `next_slice` requires intricate mathematical/algorithmic parity, deep cross-stack contract refactoring, or resolving stubborn multi-file regressions.
- `recommended_worker`: Optional pre-routing hint (`"auto"` to use default `{project.routing.primary_worker}`, or `"{project.routing.escalation_worker}"` when `slice_difficulty == "hard"` so the orchestrator routes directly to the high-reasoning worker without wasting trial rounds).
- `findings`: Structured array of audit bullets `[{{"level": "pass"|"info"|"warn"|"error", "severity": "P0"|"P1"|"P2"|"info", "title": "<2-8 char label>", "detail": "<evidence in Simplified Chinese>"}}]`. Use `"severity": "info"` with `"level": "pass"`/`"info"` for verified green gates/tests or neutral boundaries; use `"severity": "P0"` (security/secret/out-of-scope/empty-test/broken-core/regression) or `"P1"` (clear spec/acceptance defect) ONLY for true blockers; use `"severity": "P2"` for minor style/refactor/edge-case suggestions (P2-only findings MUST NOT block merge — set `verdict="continue"` and list them in `parked_followups`).
- `parked_followups`: Array of concise Simplified Chinese strings noting pre-existing base-branch issues, P2 non-blocking polish ideas, or out-of-scope follow-up suggestions that do NOT block merging this slice (`[]` if none).
"""


def build_deadlock_arbitration_prompt(
    project: ProjectConfig,
    state: ProjectRuntimeState,
    metrics_after: dict[str, Any],
    git_diff_summary: str,
    *,
    worker_harness: str,
    rejecting_auditor: str,
    latest_rejection_verdict: dict[str, Any],
    reject_history: list[dict[str, Any]],
    trigger_reason: str,
) -> str:
    """R2 independent heterogeneous tie-breaker arbitration prompt for review deadlock / moving-goalpost oscillation."""
    after_sum = metrics_after.get("summary") or {}
    hist_json = json.dumps(reject_history[-4:], ensure_ascii=False, indent=2)
    latest_json = json.dumps(
        {
            "verdict": latest_rejection_verdict.get("verdict"),
            "reason": latest_rejection_verdict.get("reason"),
            "correction_prompt": latest_rejection_verdict.get("correction_prompt"),
            "findings": latest_rejection_verdict.get("findings"),
        },
        ensure_ascii=False,
        indent=2,
    )
    return f"""You are the **R2 Independent Heterogeneous Arbitrator (Final Tie-Breaker Judge)**.
Do NOT modify any files or run mutating commands. Output ONLY a single valid JSON object matching the required AuditorVerdict schema.

## Arbitration Trigger
- Project: `{project.id}` ({project.name})
- Slice / Goal: `{state.next_slice or '(see diff)'}`
- Worker: `{worker_harness}` | Rejecting R1 Auditor: `{rejecting_auditor}`
- Trigger Reason: **{trigger_reason}**

## Deterministic 0-Token Hard-Gate Evidence (Already Verified On This Diff)
- `hard_gates_passed`: `{metrics_after.get('hard_gates_passed')}`
- `hard_gate_blockers`: `{json.dumps(metrics_after.get('hard_gate_blockers') or [], ensure_ascii=False)}`
- Summary metrics (including verified non-zero test counts):
```json
{json.dumps(after_sum, ensure_ascii=False, indent=2)}
```

## R1 Auditor Rejection History (Across Rounds)
```json
{hist_json}
```

## Latest R1 Rejection Under Arbitration
```json
{latest_json}
```

## Actual Git Diff Under Arbitration
```text
{git_diff_summary[:22000]}
```

## R2 Arbitration Ruling Rules (Strict Anti-Oscillation Standard)
1. **Release & Merge (`verdict="continue"`)** if:
   - Deterministic 0-Token hard gates (including non-zero tests) passed cleanly, AND
   - Prior genuine defects were closed without P0 regressions, AND
   - The R1 auditor's latest objection is **moving the goalposts**, speculative out-of-spec red-teaming, or `P2` style/polish nitpicking.
   - In this case, put any residual minor observations into `parked_followups` (and `findings` with `severity="P2"`), set `drift_detected=false`, and write a clear Simplified Chinese `reason` explaining why R2 overrides and releases the patch.
2. **Uphold Rejection (`verdict="correct"`)** ONLY if:
   - You independently confirm a real **`P0`** (security/data-loss/broken core/fake test/regression) or **`P1`** (explicit slice acceptance-criteria failure) defect visible in the actual diff above.
   - In this case, put ONLY the frozen minimal P0/P1 checklist in `correction_prompt` and mark those exact findings as `severity="P0"` or `"P1"` so the next round converges in 1 step.
"""


def build_interrogate_prompt(
    project: ProjectConfig,
    scope_description: str,
    git_diff_summary: str,
) -> str:
    """Adversarial prove-by-run review brief modeled on pstack `interrogate/SKILL.md`.

    Runs inside a disposable cloned git worktree; only findings with an executable failing `repro_command`
    that the host independently re-verifies (non-zero exit code) survive!
    """
    return f"""# Adversarial Prove-By-Run Interrogation (`pstack` Interrogate Protocol)

You are operating inside an **ephemeral disposable git worktree** cloned from `{project.name}` (`{project.repo_path}`).
Your job is to **adversarially try to break the target change** by running real probes/tests against the code.

## Target Scope & Intent
{scope_description}

## Diff Under Interrogation
```text
{git_diff_summary[:20000]}
```

## Ironclad Rules (`A Finding Survives ONLY When A Run Proves It`)
1. Do NOT modify tracked production source files permanently; keep any scratch probe self-contained or run one-liner commands (`node -e ...`, `python -c ...`, `npx vitest run ...`).
2. Every finding you report MUST include an exact, non-interactive shell command (`repro_command`) runnable from the repository root `{project.repo_path}` that **exits with a non-zero exit code** demonstrating a genuine behavioral defect.
3. **Leave out anything you did not run and prove** (no style nitpicks, no naming opinions, no speculative "what if" prose). Zero findings is a completely valid result!
4. Output ONLY a single valid JSON object with this exact shape (no markdown fences or extra prose):
```json
{{
  "summary": "一句话总结挑刺结论（简体中文）",
  "findings": [
    {{
      "title": "缺陷简短标题",
      "repro_command": "python -c \\"...\\" 或 node -e \\"...\\"",
      "observed_output": "实际运行打印的错误输出摘要",
      "expected_behavior": "规格要求的正确行为"
    }}
  ]
}}
```
"""
