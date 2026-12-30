from __future__ import annotations

import time
from typing import Any

from .models import ALL_HARNESSES, HarnessCooldownState, ProjectConfig, ProjectRuntimeState, RoleSlotConfig


def _is_ready(
    name: str,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    now_ts: float,
    zcode_pool_has_ready: bool | None = None,
) -> bool:
    if not installed_map.get(name, False):
        return False
    if name == "zcode" and zcode_pool_has_ready is not None:
        return zcode_pool_has_ready
    st = harness_states.get(name)
    if st is None:
        return True
    if st.cooldown_until > 0 and now_ts < st.cooldown_until:
        return False
    return True


def _model_family(harness: str, model: str = "") -> str:
    """Rough model family tag to prevent subtle same-model self-auditing when strict_heterogeneous is enabled."""
    m = (model or "").lower()
    if "deepseek" in m:
        return "deepseek"
    if "gemini" in m:
        return "gemini"
    if "gpt" in m or "codex" in m or "o1" in m or "o3" in m:
        return "openai"
    if "glm" in m or "zhipu" in m:
        return "zhipu"
    if "claude" in m:
        return "anthropic"
    return harness.lower()


def validate_role_bindings(
    backend_worker: RoleSlotConfig,
    frontend_worker: RoleSlotConfig,
    backend_auditor: RoleSlotConfig,
    frontend_auditor: RoleSlotConfig,
    strict_heterogeneous: bool = True,
    fallback_worker: RoleSlotConfig | None = None,
) -> list[str]:
    """Validate flexible role slots (+ optional fallback takeover worker); returns conflict messages."""
    errors: list[str] = []
    check_slots: list[tuple[str, RoleSlotConfig]] = [
        ("后端 Agent", backend_worker),
        ("前端 Agent", frontend_worker),
        ("异构审后端", backend_auditor),
        ("异构审前端", frontend_auditor),
    ]
    if fallback_worker is not None:
        check_slots.append(("备用接管 Agent", fallback_worker))
    for label, slot in check_slots:
        if slot.harness not in ALL_HARNESSES:
            errors.append(f"{label} 绑定了无效引擎: {slot.harness}")
    if strict_heterogeneous:
        if backend_worker.harness == backend_auditor.harness:
            errors.append(
                f"后端违反异构互审：后端 Agent ({backend_worker.harness}) 与 异构审后端 ({backend_auditor.harness}) 不能相同（严禁自审）"
            )
        if frontend_worker.harness == frontend_auditor.harness:
            errors.append(
                f"前端违反异构互审：前端 Agent ({frontend_worker.harness}) 与 异构审前端 ({frontend_auditor.harness}) 不能相同（严禁自审）"
            )
    return errors


def infer_slice_role(text: str, explicit_role: str = "") -> str:
    """Infer 'backend' or 'frontend' role when running in role_heterogeneous mode without an explicit batch role."""
    r = (explicit_role or "").strip().lower()
    if r in ("backend", "frontend"):
        return r
    low = (text or "").lower()
    fe_hits = sum(
        1
        for kw in (
            "frontend",
            "前端",
            "vue",
            "react",
            "tsx",
            ".vue",
            "页面",
            "组件",
            "css",
            "样式",
            "ui",
            "vite",
            "echarts",
            "pinia",
            "stores/",
            "views/",
        )
        if kw in low
    )
    be_hits = sum(
        1
        for kw in (
            "backend",
            "后端",
            "api",
            "fastapi",
            "java",
            "ddd",
            "engine",
            "schema",
            "database",
            "sql",
            "service",
            "算法",
            "单测",
            "契约",
            "规格",
            "python",
        )
        if kw in low
    )
    if fe_hits > be_hits:
        return "frontend"
    return "backend"


def select_worker_slot(
    project: ProjectConfig,
    state: ProjectRuntimeState,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    *,
    role: str = "",
    force_escalate: bool = False,
    now_ts: float | None = None,
    zcode_pool_has_ready: bool | None = None,
) -> tuple[str | None, str, dict[str, Any]]:
    """Select Worker harness + optional per-role model/effort override.

    Returns (harness_name_or_None, human_reason, slot_meta).
    """
    ts = now_ts if now_ts is not None else time.time()
    rpol = project.routing

    if rpol.mode == "role_heterogeneous":
        resolved_role = infer_slice_role(
            f"{state.next_slice} {state.pending_correction} {state.manual_steering}",
            explicit_role=role,
        )
        slot = rpol.frontend_worker if resolved_role == "frontend" else rpol.backend_worker
        role_cn = "前端 Agent" if resolved_role == "frontend" else "后端 Agent"

        # Honor explicit escalation / failure takeover: prioritize dedicated `fallback_worker` (e.g. codex)
        # when a primary worker (e.g. dsh) fails/times out, while dynamically enforcing strict heterogeneous
        # auditing via select_auditor_slots().
        fb_slot = rpol.fallback_worker
        should_escalate = bool((force_escalate or state.pending_escalation) and rpol.auto_escalate)
        if should_escalate:
            rec = (state.recommended_worker or "").strip().lower()
            fb_h = (fb_slot.harness if fb_slot else "").strip().lower()
            esc_candidates: list[str] = []
            # If a specific non-primary recommendation was explicitly set (e.g. from auditor/batch escalate_to),
            # honor it first, followed by the configured fallback_worker (codex), then escalation_worker / remaining.
            for cand in (rec, fb_h, rpol.escalation_worker, "codex", "agy"):
                c = (cand or "").strip().lower()
                if c and c != slot.harness and c in ALL_HARNESSES and c not in esc_candidates:
                    esc_candidates.append(c)
            for cand in esc_candidates:
                if _is_ready(cand, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
                    # Ensure at least one heterogeneous auditor remains ready when strict_heterogeneous is on
                    if rpol.strict_heterogeneous:
                        other_auds = [
                            a for a in (rpol.auditor_pool or [])
                            if a != cand and _is_ready(a, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready)
                        ]
                        if not other_auds:
                            continue
                    use_fb_slot = bool(fb_slot and cand == fb_h)
                    return (
                        cand,
                        f"role_heterogeneous: {role_cn} ({slot.harness}) 失败/升级 -> 备用接管 {cand}",
                        {
                            "role": resolved_role,
                            "model_override": fb_slot.model if use_fb_slot else "",
                            "effort_override": fb_slot.effort if use_fb_slot else "",
                            "is_fallback": True,
                        },
                    )

        if _is_ready(slot.harness, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
            return (
                slot.harness,
                f"role_heterogeneous: {role_cn} -> {slot.harness}" + (f" ({slot.model})" if slot.model else ""),
                {"role": resolved_role, "model_override": slot.model, "effort_override": slot.effort, "is_fallback": False},
            )
        # Fallback to dedicated fallback_worker first, then escalation_worker when primary is in cooldown
        aud_slot = rpol.frontend_auditor if resolved_role == "frontend" else rpol.backend_auditor
        for cand_fb, is_ded_fb in (
            ((fb_slot.harness if fb_slot else ""), True),
            (rpol.escalation_worker, False),
        ):
            cand_clean = (cand_fb or "").strip().lower()
            if cand_clean and cand_clean != slot.harness and _is_ready(cand_clean, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
                if not rpol.strict_heterogeneous or cand_clean != aud_slot.harness or any(
                    a != cand_clean and _is_ready(a, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready)
                    for a in (rpol.auditor_pool or [])
                ):
                    return (
                        cand_clean,
                        f"{role_cn} ({slot.harness}) 冷却/不可用，由备用接管 Agent ({cand_clean}) 接手",
                        {
                            "role": resolved_role,
                            "model_override": fb_slot.model if (is_ded_fb and fb_slot) else "",
                            "effort_override": fb_slot.effort if (is_ded_fb and fb_slot) else "",
                            "is_fallback": True,
                        },
                    )
        return (
            None,
            f"{role_cn} 绑定的引擎 {slot.harness} 不可用或冷却中",
            {"role": resolved_role, "model_override": slot.model, "effort_override": slot.effort, "is_fallback": False},
        )

    # Classic routing mode (backward-compatible)
    w, reason = select_worker(
        project,
        state,
        harness_states,
        installed_map,
        force_escalate=force_escalate,
        now_ts=ts,
        zcode_pool_has_ready=zcode_pool_has_ready,
    )
    return w, reason, {"role": role or "", "model_override": "", "effort_override": ""}


def select_worker(
    project: ProjectConfig,
    state: ProjectRuntimeState,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    force_escalate: bool = False,
    now_ts: float | None = None,
    zcode_pool_has_ready: bool | None = None,
) -> tuple[str | None, str]:
    """Select the execution-layer Worker harness based on routing policy, cooldowns, and escalation state."""
    ts = now_ts if now_ts is not None else time.time()
    primary = project.routing.primary_worker
    escalation = project.routing.escalation_worker

    burst = bool(state.burst_mode or project.routing.burst_mode)
    escalate = bool((force_escalate or state.pending_escalation) and project.routing.auto_escalate)

    primary_ready = _is_ready(primary, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready)
    escalation_ready = _is_ready(escalation, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready)

    if burst:
        if escalation_ready:
            return escalation, "burst_mode enabled"
        if primary_ready:
            return primary, f"{escalation} in cooldown; fallback to {primary}"
        return None, f"both {escalation} and {primary} unavailable or in cooldown"

    if escalate:
        if escalation_ready:
            return escalation, "escalated due to stall/regression/auditor request"
        if primary_ready:
            return primary, f"escalation target {escalation} in cooldown; using {primary}"
        return None, f"both {escalation} and {primary} unavailable or in cooldown"

    # Proactive difficulty-aware pre-routing (quality-first: skip blind trial rounds on hard slices)
    rec_w = (state.recommended_worker or "").strip()
    if rec_w and rec_w in (primary, escalation) and _is_ready(
        rec_w, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready
    ):
        return rec_w, f"auditor pre-routed ({state.next_slice_difficulty or 'routine'} slice -> {rec_w})"

    if state.next_slice_difficulty == "hard" and project.routing.auto_escalate and escalation and escalation != primary:
        if escalation_ready:
            return escalation, f"hard slice proactively routed to {escalation}"

    if primary_ready:
        return primary, f"routine slice on primary worker ({primary})"
    if escalation and escalation != primary and escalation_ready:
        return escalation, f"primary worker {primary} unavailable or in cooldown; auto-fallback to {escalation}"
    return None, f"primary worker {primary} unavailable or in cooldown"


def select_auditor_slots(
    project: ProjectConfig,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    *,
    role: str = "",
    worker_harness: str = "",
    worker_model: str = "",
    now_ts: float | None = None,
    zcode_pool_has_ready: bool | None = None,
) -> list[dict[str, Any]]:
    """Return ordered list of ready independent read-only Judges (with optional model/effort overrides).

    When `routing.strict_heterogeneous` is True and `worker_harness` is provided, any candidate matching
    `worker_harness` (strict no self-audit) is excluded from the failover chain.
    """
    ts = now_ts if now_ts is not None else time.time()
    rpol = project.routing
    strict = bool(rpol.strict_heterogeneous)
    raw_slots: list[RoleSlotConfig] = []

    if rpol.mode == "role_heterogeneous":
        resolved_role = "frontend" if role == "frontend" else "backend"
        primary_aud = rpol.frontend_auditor if resolved_role == "frontend" else rpol.backend_auditor
        raw_slots.append(primary_aud)
        for cand in rpol.auditor_pool:
            if cand != primary_aud.harness:
                raw_slots.append(RoleSlotConfig(harness=cand))
    else:
        for cand in rpol.auditor_pool:
            raw_slots.append(RoleSlotConfig(harness=cand))

    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    w_h = (worker_harness or "").strip().lower()
    w_fam = _model_family(w_h, worker_model) if w_h else ""

    for slot in raw_slots:
        h = (slot.harness or "").strip().lower()
        if not h or h in seen:
            continue
        if strict and w_h and h == w_h:
            continue
        if strict and w_h and slot.model and worker_model and _model_family(h, slot.model) == w_fam:
            continue
        if _is_ready(h, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
            seen.add(h)
            out.append({"harness": h, "model_override": slot.model, "effort_override": slot.effort})
    return out


def select_auditor_candidates(
    project: ProjectConfig,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    now_ts: float | None = None,
    *,
    role: str = "",
    worker_harness: str = "",
    zcode_pool_has_ready: bool | None = None,
) -> list[str]:
    """Return ordered list of ready independent read-only Judge harness names for in-round failover."""
    slots = select_auditor_slots(
        project,
        harness_states,
        installed_map,
        role=role,
        worker_harness=worker_harness,
        now_ts=now_ts,
        zcode_pool_has_ready=zcode_pool_has_ready,
    )
    return [s["harness"] for s in slots]


def select_auditor(
    project: ProjectConfig,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    now_ts: float | None = None,
    *,
    role: str = "",
    worker_harness: str = "",
    zcode_pool_has_ready: bool | None = None,
) -> tuple[str | None, str]:
    """Select the highest-priority ready independent read-only Judge."""
    slots = select_auditor_slots(
        project,
        harness_states,
        installed_map,
        role=role,
        worker_harness=worker_harness,
        now_ts=now_ts,
        zcode_pool_has_ready=zcode_pool_has_ready,
    )
    if slots:
        top = slots[0]
        tag = f"{top['harness']} ({top['model_override']})" if top.get("model_override") else top["harness"]
        if project.routing.strict_heterogeneous and worker_harness:
            return top["harness"], f"异构裁判 {tag}（严禁自审 {worker_harness}）"
        return top["harness"], f"selected auditor {tag}"
    if project.routing.strict_heterogeneous and worker_harness:
        return None, f"无可用异构裁判（已强制排除同源 {worker_harness}）"
    return None, "no auditor harness available (all unavailable or in cooldown)"


def pick_idle_borrowed_worker(
    project: ProjectConfig,
    *,
    batch_role: str,
    primary_harness: str,
    active_harness_counts: dict[str, int],
    per_harness_caps: dict[str, int] | None,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    now_ts: float | None = None,
    zcode_pool_has_ready: bool | None = None,
) -> tuple[str, str, str]:
    """Borrow an idle heterogeneous role/fallback worker when the primary role worker is already busy.

    Guarantees `strict_heterogeneous` cross-auditing is NEVER violated (requires at least one distinct
    ready auditor harness before borrowing). Returns `(harness, model_override, effort_override)` or `("", "", "")`.
    """
    rpol = project.routing
    if rpol.mode != "role_heterogeneous" or not rpol.allow_idle_role_borrowing:
        return ("", "", "")
    if active_harness_counts.get(primary_harness, 0) < 1:
        return ("", "", "")

    ts = now_ts if now_ts is not None else time.time()
    caps = per_harness_caps or {}
    other_role_slot = rpol.frontend_worker if batch_role != "frontend" else rpol.backend_worker
    candidate_slots: list[RoleSlotConfig] = [other_role_slot]
    if rpol.fallback_worker:
        candidate_slots.append(rpol.fallback_worker)

    all_aud_names: list[str] = []
    for a in (rpol.backend_auditor.harness, rpol.frontend_auditor.harness, *(rpol.auditor_pool or [])):
        ac = (a or "").strip().lower()
        if ac and ac not in all_aud_names:
            all_aud_names.append(ac)

    seen: set[str] = set()
    for c_slot in candidate_slots:
        ch = (c_slot.harness or "").strip().lower()
        if not ch or ch == primary_harness or ch in seen or ch not in ALL_HARNESSES:
            continue
        seen.add(ch)
        if active_harness_counts.get(ch, 0) > 0:
            continue
        if int(caps.get(ch, 2) or 2) < 1:
            continue
        if not _is_ready(ch, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
            continue
        if rpol.strict_heterogeneous:
            has_distinct_auditor = any(
                aud != ch and _is_ready(aud, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready)
                for aud in all_aud_names
            )
            if not has_distinct_auditor:
                continue
        return (ch, c_slot.model, c_slot.effort)
    return ("", "", "")


_EFFORT_LADDER: tuple[str, ...] = ("low", "medium", "high", "xhigh")


def apply_reasoning_budget(base_effort: str, budget: str, *, default_effort: str = "high") -> str:
    """Shift a role's reasoning effort along `xhigh > high > medium > low` per pstack `setup-pstack` 3-tier budget.

    - `large`: keep target effort as configured (`high`/`xhigh`)
    - `medium`: shift down 1 step (`xhigh -> high`, `high -> medium`)
    - `small`: shift down 2 steps (`xhigh -> medium`, `high -> low`)
    """
    b = (budget or "large").strip().lower()
    raw = (base_effort or "").strip().lower()
    if b == "large":
        return base_effort
    eff = raw if raw in _EFFORT_LADDER else (default_effort if default_effort in _EFFORT_LADDER else "high")
    idx = _EFFORT_LADDER.index(eff)
    shift = 1 if b == "medium" else (2 if b == "small" else 0)
    new_idx = max(0, idx - shift)
    return _EFFORT_LADDER[new_idx]


def select_arena_arms(
    project: ProjectConfig,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    *,
    role: str = "backend",
    max_arms: int = 2,
    now_ts: float | None = None,
    zcode_pool_has_ready: bool | None = None,
) -> list[dict[str, str]]:
    """Pick 2 distinct ready Worker engines for Arena parallel horse-racing (`pstack` Arena / Swarm race).

    Prioritizes frontier takeover/role slots (`fallback_worker`, opposite/primary role workers) while
    guaranteeing each chosen arm leaves at least one distinct heterogeneous Auditor ready!
    """
    ts = now_ts if now_ts is not None else time.time()
    rpol = project.routing
    candidates: list[RoleSlotConfig] = []
    if rpol.mode == "role_heterogeneous":
        prim = rpol.frontend_worker if role == "frontend" else rpol.backend_worker
        alt = rpol.backend_worker if role == "frontend" else rpol.frontend_worker
        # On 2+ failures, lead with fallback_worker (e.g. codex) + heterogeneous alt/auditor engine (e.g. agy), then primary
        for sl in (rpol.fallback_worker, alt, prim, RoleSlotConfig(harness="codex"), RoleSlotConfig(harness="agy"), RoleSlotConfig(harness="dsh")):
            if sl and sl.harness:
                candidates.append(sl)
    else:
        for h in (rpol.escalation_worker, rpol.primary_worker, "codex", "agy", "dsh"):
            if h:
                candidates.append(RoleSlotConfig(harness=h))

    all_auds = list(dict.fromkeys([
        rpol.backend_auditor.harness,
        rpol.frontend_auditor.harness,
        *(rpol.auditor_pool or []),
    ]))

    arms: list[dict[str, str]] = []
    seen_h: set[str] = set()
    for sl in candidates:
        h = (sl.harness or "").strip().lower()
        if not h or h in seen_h or h not in ALL_HARNESSES:
            continue
        if not _is_ready(h, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
            continue
        if rpol.strict_heterogeneous:
            has_judge = any(
                a != h and _is_ready(a, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready)
                for a in all_auds
            )
            if not has_judge:
                continue
        seen_h.add(h)
        arms.append({"harness": h, "model_override": sl.model, "effort_override": sl.effort})
        if len(arms) >= max(2, max_arms):
            break
    return arms


def select_arbitrator_slot(
    project: ProjectConfig,
    harness_states: dict[str, HarnessCooldownState],
    installed_map: dict[str, bool],
    *,
    worker_harness: str = "",
    auditor_harness: str = "",
    now_ts: float | None = None,
    zcode_pool_has_ready: bool | None = None,
) -> dict[str, str] | None:
    """Select an independent heterogeneous R2 Arbitrator (tie-breaker) for review deadlock / moving-goalpost oscillation.

    - Strictly excludes `auditor_harness` (the rejecting judge cannot arbitrate its own deadlock).
    - Strongly prefers a 3rd model family distinct from BOTH `auditor_harness` and `worker_harness`.
    - Falls back to another installed ready harness distinct from `auditor_harness` if only 2 harnesses exist.
    """
    ts = now_ts if now_ts is not None else time.time()
    rpol = project.routing
    w_h = (worker_harness or "").strip().lower()
    a_h = (auditor_harness or "").strip().lower()

    pool_order: list[RoleSlotConfig] = []
    for sl in (
        rpol.backend_auditor,
        rpol.frontend_auditor,
        rpol.fallback_worker,
        *(RoleSlotConfig(harness=h) for h in (rpol.auditor_pool or [])),
        RoleSlotConfig(harness="codex"),
        RoleSlotConfig(harness="agy"),
        RoleSlotConfig(harness="dsh"),
        RoleSlotConfig(harness="zcode"),
    ):
        if sl and sl.harness:
            pool_order.append(sl)

    # Pass 1: strict 3rd party (distinct from BOTH auditor and worker)
    seen: set[str] = set()
    for sl in pool_order:
        h = (sl.harness or "").strip().lower()
        if not h or h in seen or h not in ALL_HARNESSES:
            continue
        seen.add(h)
        if h == a_h or (w_h and h == w_h):
            continue
        if _is_ready(h, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
            return {"harness": h, "model_override": sl.model, "effort_override": sl.effort}

    # Pass 2: if strict_heterogeneous is off (or only 2 harnesses installed and caller accepts distinct-from-auditor),
    # allow distinct-from-auditor fallback ONLY when strict_heterogeneous is False
    if not rpol.strict_heterogeneous:
        seen2: set[str] = set()
        for sl in pool_order:
            h = (sl.harness or "").strip().lower()
            if not h or h in seen2 or h not in ALL_HARNESSES or h == a_h:
                continue
            seen2.add(h)
            if _is_ready(h, harness_states, installed_map, ts, zcode_pool_has_ready=zcode_pool_has_ready):
                return {"harness": h, "model_override": sl.model, "effort_override": sl.effort}
    return None
