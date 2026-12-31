from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

VerdictType = Literal["continue", "correct", "escalate_worker", "done", "human_blocked", "cancelled"]
HarnessName = Literal["dsh", "zcode", "codex", "agy"]
ALL_HARNESSES: tuple[str, ...] = ("dsh", "zcode", "codex", "agy")


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8787


@dataclass
class GuardrailsConfig:
    min_free_disk_gb: float = 15.0
    max_consecutive_no_progress: int = 2
    worker_timeout_minutes: int = 30
    auditor_timeout_minutes: int = 6
    round_cooldown_seconds: int = 10
    zcode_max_429_before_rotate: int = 3
    codex_iq_check_every_n_rounds: int = 0
    worktree_isolation: bool = False
    max_concurrent_gates: int = 2
    skip_g1_on_verified_head: bool = True
    per_harness_max_concurrency: dict[str, int] = field(
        default_factory=lambda: {"dsh": 3, "codex": 2, "agy": 3, "zcode": 2}
    )
    worker_idle_timeout_seconds: int = 480
    zero_edit_stall_minutes: int = 25
    adaptive_auditor_effort: bool = True
    fast_related_test_pregate: bool = True
    reasoning_budget: str = "large"  # small | medium | large (pstack setup-pstack 3-tier ladder)
    arena_auto_after_failures: int = 2  # Auto-upgrade batch to dual-engine Arena parallel race after N consecutive failures (0=off)
    review_convergence_mode: bool = True  # P0/P1/P2 severity convergence gate (P2-only auto-parks into parked_followups)
    auto_arbitrate_on_review_deadlock: bool = True  # R2 heterogeneous deadlock arbitration on oscillation / repeated green-gate rejects
    resume_from_blocked_patch: bool = True  # Auto `git apply --index` sanitized blocked patch into fresh worktree on retry


@dataclass
class HarnessesConfig:
    # DeepSeek Harness CLI (`dsh --profile headless`)
    dsh_exe: str = ""
    dsh_profile: str = "headless"
    dsh_permission_mode: str = "workspace-write"
    dsh_approval_policy: str = "never"
    dsh_provider: str = "deepseek-official"
    dsh_model: str = "deepseek-chat"
    dsh_reasoning_effort: str = "high"
    dsh_base_url: str = ""
    dsh_api_key_env: str = "DEEPSEEK_API_KEY"
    dsh_use_local_credentials: bool = True
    dsh_disable_mcp_ids: list[str] = field(default_factory=list)
    dsh_cooldown_seconds: int = 300

    # ZCode CLI
    zcode_node_exe: str = ""
    zcode_cjs: str = ""
    zcode_chrome_exe: str = ""
    zcode_cooldown_seconds: int = 300

    # OpenAI Codex CLI
    codex_exe: str = ""
    codex_model: str = "gpt-5.3-codex"
    codex_effort: str = "high"
    codex_cooldown_seconds: int = 1800

    # Antigravity CLI (`agy`)
    agy_exe: str = ""
    agy_model: str = "gemini-4-neon-high"
    agy_effort: str = ""
    agy_cooldown_seconds: int = 1800


@dataclass
class GateCommandConfig:
    name: str
    command: list[str]
    cwd: str = "."
    timeout_seconds: int = 180
    required: bool = True
    env: dict[str, str] = field(default_factory=dict)
    zero_test_check: str = "auto"  # auto | off | maven | node | unittest | pytest | go | cargo


@dataclass
class StaticRuleConfig:
    name: str
    pattern: str
    glob: str = "**/*"
    max_allowed: int = 0
    fix_hint: str = ""  # Self-healing remediation hint naming the replacement pattern/API (pstack /correct)


@dataclass
class MetricGateConfig:
    """Quantitative scientific hillclimb gate (pstack hillclimb playbook: keep only commits moving metric past noise)."""

    enabled: bool = False
    name: str = "metric"
    command: list[str] = field(default_factory=list)
    cwd: str = "."
    pattern: str = r"METRIC=([-+]?\d*\.?\d+(?:[eE][-+]?\d+)?)"
    direction: str = "minimize"  # minimize | maximize
    min_delta: float = 0.0
    samples: int = 1
    target: float | None = None
    timeout_seconds: int = 120


@dataclass
class VerifyProfileConfig:
    """Optional real-browser Playwright smoke & evidence verification profile for UI/fullstack slices (v1.11.0)."""

    enabled: bool = False
    base_url: str = ""
    start_command: list[str] = field(default_factory=list)
    cwd: str = "."
    routes: list[str] = field(default_factory=lambda: ["/"])
    roles: list[str] = field(default_factory=lambda: ["frontend", "fullstack"])
    feature_map_file: str = ""
    fail_on_console_error: bool = True
    fail_on_page_error: bool = True
    fail_on_http_5xx: bool = True
    check_reload_roundtrip: bool = True
    keep_artifacts_on_pass: bool = False
    timeout_seconds: int = 60


@dataclass
class RoleSlotConfig:
    """Bind a logical role (backend/frontend worker or auditor) to any harness with optional model/effort override."""

    harness: str = "dsh"
    model: str = ""
    effort: str = ""


@dataclass
class BatchItem:
    """Deterministic sub-batch queue item with role routing & allowed_paths scope guard."""

    id: str
    title: str
    module: str = "default"
    role: str = "backend"  # backend | frontend | fullstack
    goal: str = ""
    allowed_paths: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    status: str = "pending"  # pending | running | awaiting_approval | done | blocked
    priority: str = "normal"  # high | normal
    last_commit: str = ""
    last_error: str = ""
    last_patch_file: str = ""
    last_patch_base_head: str = ""
    escalate_to: str = ""
    consecutive_failures: int = 0
    failure_history: list[str] = field(default_factory=list)
    review_reject_history: list[dict[str, Any]] = field(default_factory=list)
    strategy: str = "auto"  # auto | standard | arena_race | arena_best_of
    playbook: str = "auto"  # auto | feature | bug-fix | refactoring | perf-issue | visual-parity | tdd
    merge_mode: str = "inherit"  # inherit | auto | supervised

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BatchItem":
        from .playbooks import normalize_playbook

        role = str(data.get("role") or "backend").strip().lower()
        if role not in ("backend", "frontend", "fullstack"):
            role = "backend"
        status = str(data.get("status") or "pending").strip().lower()
        if status not in ("pending", "running", "awaiting_approval", "done", "blocked"):
            status = "pending"
        strat = str(data.get("strategy") or "auto").strip().lower()
        if strat not in ("auto", "standard", "arena_race", "arena_best_of"):
            strat = "auto"
        mmode = str(data.get("merge_mode") or "inherit").strip().lower()
        if mmode not in ("inherit", "auto", "supervised"):
            mmode = "inherit"
        raw_fh = data.get("failure_history") or []
        fh = [str(x).strip() for x in raw_fh if str(x).strip()][-4:] if isinstance(raw_fh, list) else []
        raw_rh = data.get("review_reject_history") or []
        rh = [dict(x) for x in raw_rh if isinstance(x, dict)][-4:] if isinstance(raw_rh, list) else []
        return cls(
            id=str(data.get("id") or "").strip(),
            title=str(data.get("title") or data.get("id") or "").strip(),
            module=str(data.get("module") or "default").strip(),
            role=role,
            goal=str(data.get("goal") or "").strip(),
            allowed_paths=[str(x).strip() for x in (data.get("allowed_paths") or []) if str(x).strip()],
            depends_on=[str(x).strip() for x in (data.get("depends_on") or []) if str(x).strip()],
            status=status,
            priority=str(data.get("priority") or "normal").strip().lower() or "normal",
            last_commit=str(data.get("last_commit") or "").strip(),
            last_error=str(data.get("last_error") or "").strip(),
            last_patch_file=str(data.get("last_patch_file") or "").strip(),
            last_patch_base_head=str(data.get("last_patch_base_head") or "").strip(),
            escalate_to=str(data.get("escalate_to") or "").strip().lower(),
            consecutive_failures=max(0, int(data.get("consecutive_failures") or 0)),
            failure_history=fh,
            review_reject_history=rh,
            strategy=strat,
            playbook=normalize_playbook(data.get("playbook")),
            merge_mode=mmode,
        )


@dataclass
class RoutingPolicy:
    # Mode: "classic" (primary/escalation + auditor_pool) | "role_heterogeneous" (4 flexible roles + strict cross-audit)
    mode: str = "classic"
    primary_worker: str = "dsh"
    escalation_worker: str = "agy"
    burst_mode: bool = False
    auto_escalate: bool = True
    strict_heterogeneous: bool = True
    allow_idle_role_borrowing: bool = True
    auditor_pool: list[str] = field(default_factory=lambda: ["agy", "codex", "dsh"])
    # Flexible 4-role bindings + dedicated fallback/escalation worker (any harness: dsh | zcode | codex | agy)
    backend_worker: RoleSlotConfig = field(default_factory=lambda: RoleSlotConfig(harness="dsh"))
    frontend_worker: RoleSlotConfig = field(default_factory=lambda: RoleSlotConfig(harness="agy"))
    fallback_worker: RoleSlotConfig = field(default_factory=lambda: RoleSlotConfig(harness="codex"))
    backend_auditor: RoleSlotConfig = field(default_factory=lambda: RoleSlotConfig(harness="agy"))
    frontend_auditor: RoleSlotConfig = field(default_factory=lambda: RoleSlotConfig(harness="codex"))


@dataclass
class ProjectConfig:
    id: str
    name: str
    repo_path: str
    gate_type: str = "command"
    secondary_repo_path: str = ""
    reference_paths: list[str] = field(default_factory=list)
    work_notes_dir: str = ""
    guide_file: str = ""
    progress_file: str = ""
    worker_rules: list[str] = field(default_factory=list)
    auditor_rules: list[str] = field(default_factory=list)
    gate_commands: list[GateCommandConfig] = field(default_factory=list)
    protected_paths: list[str] = field(default_factory=list)
    worktree_link_paths: list[str] = field(default_factory=list)
    forbidden_patterns: list[StaticRuleConfig] = field(default_factory=list)
    zcode_provider_id: str = ""
    enable_headless_browser: bool = False
    routing: RoutingPolicy = field(default_factory=RoutingPolicy)
    # Operational guardrails borrowed & generalized:
    guard_ports: list[int] = field(default_factory=list)  # Localhost dev ports that must remain alive
    cutoff_time: str = ""  # Daily HH:MM cutoff (e.g. "07:30") to stop taking new rounds gracefully
    batches_file: str = ""  # Optional YAML/JSON batch queue path (default: <repo>/batches.yaml or state/batches.json)
    max_parallel_batches: int = 1  # Safe multi-worktree concurrency (1=serial, 2-6=parallel DAG + serial merge queue)
    metric_gate: MetricGateConfig = field(default_factory=MetricGateConfig)
    pstack_discipline: bool = True  # Inject distilled pstack worker charter, playbooks & No-Slop auditor lens
    default_playbook: str = "auto"  # auto | feature | bug-fix | refactoring | perf-issue | visual-parity | tdd
    merge_mode: str = "auto"  # auto | supervised (Noodle-style human sign-off before ff-merge)
    brain_enabled: bool = True  # Persistent Obsidian-compatible Project Brain (`state/<project>/brain/`)
    verify_profile: VerifyProfileConfig = field(default_factory=VerifyProfileConfig)


@dataclass
class OrchestratorConfig:
    base_dir: str
    schema_path: str
    server: ServerConfig
    guardrails: GuardrailsConfig
    harnesses: HarnessesConfig
    projects: dict[str, ProjectConfig]
    milestones: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class HarnessCooldownState:
    name: str
    available: bool = True
    cooldown_until: float = 0.0
    last_error: str = ""
    last_used_at: str = ""
    total_runs: int = 0
    quota_hits: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HarnessCooldownState":
        return cls(
            name=str(data.get("name", "")),
            available=bool(data.get("available", True)),
            cooldown_until=float(data.get("cooldown_until", 0.0)),
            last_error=str(data.get("last_error", "")),
            last_used_at=str(data.get("last_used_at", "")),
            total_runs=int(data.get("total_runs", 0)),
            quota_hits=int(data.get("quota_hits", 0)),
        )


@dataclass
class AuditorVerdict:
    verdict: VerdictType
    progress_pct: float
    progress_range: str
    drift_detected: bool
    next_slice: str
    correction_prompt: str
    reason: str
    blocking_reason: str
    slice_difficulty: str = "routine"
    recommended_worker: str = ""
    findings: list[dict[str, str]] = field(default_factory=list)
    parked_followups: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditorVerdict":
        verdict = str(data.get("verdict", "continue"))
        if verdict not in ("continue", "correct", "escalate_worker", "done", "human_blocked"):
            verdict = "correct"
        diff = str(data.get("slice_difficulty", "routine") or "routine").strip().lower()
        if diff not in ("routine", "hard"):
            diff = "routine"
        rec_w = str(data.get("recommended_worker", "") or "").strip().lower()
        if rec_w == "auto" or rec_w not in ("", *ALL_HARNESSES):
            rec_w = ""
        norm_findings: list[dict[str, str]] = []
        raw_findings = data.get("findings")
        if isinstance(raw_findings, list):
            for item in raw_findings:
                if not isinstance(item, dict):
                    continue
                detail = str(item.get("detail") or "").strip()
                if not detail:
                    continue
                lvl = str(item.get("level") or "info").strip().lower()
                if lvl not in ("pass", "info", "warn", "error"):
                    lvl = "info"
                raw_sev = str(item.get("severity") or "").strip().upper()
                if raw_sev not in ("P0", "P1", "P2", "INFO"):
                    raw_sev = ""
                sev_norm = "info" if raw_sev == "INFO" else raw_sev
                entry: dict[str, str] = {"level": lvl, "detail": detail}
                title = str(item.get("title") or "").strip()
                if title:
                    entry["title"] = title
                if sev_norm:
                    entry["severity"] = sev_norm
                norm_findings.append(entry)
        raw_parked = data.get("parked_followups")
        norm_parked = [str(x).strip() for x in raw_parked if str(x).strip()] if isinstance(raw_parked, list) else []
        return cls(
            verdict=verdict,  # type: ignore[arg-type]
            progress_pct=float(data.get("progress_pct", 0.0)),
            progress_range=str(data.get("progress_range", "")),
            drift_detected=bool(data.get("drift_detected", False)),
            next_slice=str(data.get("next_slice", "")),
            correction_prompt=str(data.get("correction_prompt", "")),
            reason=str(data.get("reason", "")),
            blocking_reason=str(data.get("blocking_reason", "")),
            slice_difficulty=diff,
            recommended_worker=rec_w,
            findings=norm_findings,
            parked_followups=norm_parked,
        )


@dataclass
class RoundRecord:
    round_id: int
    project_id: str
    started_at: str
    finished_at: str
    worker_harness: str
    auditor_harness: str
    head_before: str
    head_after: str
    worker_exit_code: int
    worker_timed_out: bool
    quota_hit: bool
    progress_made: bool
    regressions: list[str]
    verdict: dict[str, Any]
    worker_log: str
    auditor_log: str
    duration_seconds: float
    worker_usage: dict[str, int] = field(default_factory=dict)
    auditor_usage: dict[str, int] = field(default_factory=dict)
    worktree_used: bool = False
    worktree_merged: bool = False
    slice_difficulty: str = "routine"
    role: str = ""  # backend | frontend | fullstack | ""
    batch_id: str = ""
    worker_model: str = ""
    auditor_model: str = ""
    arbitration: dict[str, Any] = field(default_factory=dict)
    salvage_patch_mode: str = ""  # applied_index | applied_3way | fallback_readonly | ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProjectRuntimeState:
    project_id: str
    status: str = "idle"  # idle | running | paused | human_blocked | done | error
    round_count: int = 0
    consecutive_no_progress: int = 0
    pending_escalation: bool = False
    burst_mode: bool = False
    next_slice: str = ""
    pending_correction: str = ""
    manual_steering: str = ""
    blocking_reason: str = ""
    last_worker: str = ""
    last_auditor: str = ""
    last_verdict: dict[str, Any] = field(default_factory=dict)
    last_head: str = ""
    last_run_at: str = ""
    last_error: str = ""
    active_phase: str = ""  # gate | iq_check | worker | auditor | sleeping | ""
    active_harness: str = ""
    active_role: str = ""  # backend | frontend | fullstack | ""
    active_batch_id: str = ""
    active_provider: str = ""
    active_started_at: str = ""
    active_pid: int | None = None
    last_worker_log: str = ""
    last_auditor_log: str = ""
    next_slice_difficulty: str = "routine"
    recommended_worker: str = ""
    last_patch_file: str = ""
    last_patch_base_head: str = ""
    cutoff_time: str = ""  # Runtime override HH:MM (falls back to ProjectConfig.cutoff_time)
    resume_batch_id: str = ""
    failure_history: list[str] = field(default_factory=list)
    review_reject_history: list[dict[str, Any]] = field(default_factory=list)
    supervisor_agent: str = ""  # antigravity | agy | codex | dsh | ""
    supervisor_model: str = ""
    supervisor_session_id: str = ""
    supervisor_started_at: str = ""
    supervisor_use_pstack: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any], project_id: str) -> "ProjectRuntimeState":
        return cls(
            project_id=str(data.get("project_id", project_id)),
            status=str(data.get("status", "idle")),
            round_count=int(data.get("round_count", 0)),
            consecutive_no_progress=int(data.get("consecutive_no_progress", 0)),
            pending_escalation=bool(data.get("pending_escalation", False)),
            burst_mode=bool(data.get("burst_mode", data.get("codex_burst_mode", False))),
            next_slice=str(data.get("next_slice", "")),
            pending_correction=str(data.get("pending_correction", "")),
            manual_steering=str(data.get("manual_steering", "")),
            blocking_reason=str(data.get("blocking_reason", "")),
            last_worker=str(data.get("last_worker", "")),
            last_auditor=str(data.get("last_auditor", "")),
            last_verdict=dict(data.get("last_verdict") or {}),
            last_head=str(data.get("last_head", "")),
            last_run_at=str(data.get("last_run_at", "")),
            last_error=str(data.get("last_error", "")),
            active_phase=str(data.get("active_phase", "")),
            active_harness=str(data.get("active_harness", "")),
            active_role=str(data.get("active_role", "") or ""),
            active_batch_id=str(data.get("active_batch_id", "") or ""),
            active_provider=str(data.get("active_provider", "")),
            active_started_at=str(data.get("active_started_at", "")),
            active_pid=data.get("active_pid"),
            last_worker_log=str(data.get("last_worker_log", "")),
            last_auditor_log=str(data.get("last_auditor_log", "")),
            next_slice_difficulty=str(data.get("next_slice_difficulty", "routine") or "routine"),
            recommended_worker=str(data.get("recommended_worker", "") or ""),
            last_patch_file=str(data.get("last_patch_file", "") or ""),
            last_patch_base_head=str(data.get("last_patch_base_head", "") or ""),
            cutoff_time=str(data.get("cutoff_time", "") or ""),
            resume_batch_id=str(data.get("resume_batch_id", "") or ""),
            failure_history=[str(x).strip() for x in (data.get("failure_history") or []) if str(x).strip()][-4:],
            review_reject_history=[dict(x) for x in (data.get("review_reject_history") or []) if isinstance(x, dict)][-4:],
            supervisor_agent=str(data.get("supervisor_agent", "") or ""),
            supervisor_model=str(data.get("supervisor_model", "") or ""),
            supervisor_session_id=str(data.get("supervisor_session_id", "") or ""),
            supervisor_started_at=str(data.get("supervisor_started_at", "") or ""),
            supervisor_use_pstack=bool(data.get("supervisor_use_pstack", True)),
        )
