from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .config_loader import load_config
from .engine import OrchestratorEngine
from .playbooks import detect_local_pstack, list_playbooks_metadata


class DryRunBody(BaseModel):
    live_auditor: bool = False


class BurstBody(BaseModel):
    enabled: bool


class SteeringBody(BaseModel):
    text: str


class IqCheckBody(BaseModel):
    confirm: bool = False


class HarnessConfigBody(BaseModel):
    provider: str | None = None
    model: str | None = None
    reasoning_effort: str | None = None
    effort: str | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    api_key_value: str | None = None


class ZCodePoolUpdateBody(BaseModel):
    base_url: str | None = None
    model_id: str | None = None
    add_provider: dict[str, Any] | None = None
    remove_provider_id: str | None = None


class RoutingUpdateBody(BaseModel):
    mode: str | None = None
    strict_heterogeneous: bool | None = None
    primary_worker: str | None = None
    escalation_worker: str | None = None
    auditor_pool: list[str] | None = None
    roles: dict[str, Any] | None = None
    guard_ports: list[int] | None = None
    cutoff_time: str | None = None
    max_parallel_batches: int | None = None


class BatchesSaveBody(BaseModel):
    batches: list[dict[str, Any]]
    resume_batch_id: str | None = None


class BatchUpdateBody(BaseModel):
    status: str | None = None
    role: str | None = None
    title: str | None = None
    goal: str | None = None
    module: str | None = None
    allowed_paths: list[str] | None = None
    depends_on: list[str] | None = None
    priority: str | None = None
    strategy: str | None = None
    playbook: str | None = None
    merge_mode: str | None = None
    set_resume: bool = False


class ReasoningBudgetBody(BaseModel):
    budget: str


class PromoteRuleBody(BaseModel):
    name: str
    pattern: str
    glob: str = "**/*"
    max_allowed: int = 0
    fix_hint: str = ""


class ArenaTriggerBody(BaseModel):
    batch_id: str
    strategy: str = "arena_race"


class InterrogateBody(BaseModel):
    scope_ref: str = ""
    mode: str = "adversarial"
    url: str = ""
    duration_seconds: int = 45
    spec_file: str = ""


class BrainEntryBody(BaseModel):
    category: str = "gotcha"
    title: str = ""
    body: str
    paths: list[str] | None = None
    tags: list[str] | None = None


class ApprovalRejectBody(BaseModel):
    steering: str = ""


class VerifyUiBody(BaseModel):
    force: bool = True
    keep_screenshots: bool = False
    role: str = "frontend"
    playbook: str = ""


class RunOnceBody(BaseModel):
    batch_id: str = ""


class StartLoopBody(BaseModel):
    run_preflight: bool = False
    supervisor_agent: str = ""
    supervisor_model: str = ""
    supervisor_session_id: str = ""
    extra_instructions: str = ""
    use_pstack: bool = True


class TestGateBody(BaseModel):
    name: str = "test_gate"
    command: list[str] | str
    cwd: str = "."
    timeout_seconds: int = 60
    env: dict[str, str] | None = None


class SupervisorBindBody(BaseModel):
    supervisor_agent: str = "antigravity"
    supervisor_model: str = ""
    supervisor_session_id: str = ""
    extra_instructions: str = ""
    use_pstack: bool = True


class ResolveNeedsYouBody(BaseModel):
    action: str = "retry"
    batch_id: str = ""
    steering: str = ""
    auto_start: bool = False


class FactoryBlueprintBody(BaseModel):
    prompt: str
    repo_path: str = ""
    project_id: str = ""
    decompose_batches: bool = True


class ProjectUpsertBody(BaseModel):
    id: str = ""
    name: str = ""
    repo_path: str = ""
    progress_file: str | None = None
    guide_file: str | None = None
    reference_paths: list[str] | None = None
    worktree_link_paths: list[str] | None = None
    protected_paths: list[str] | None = None
    preset: str = ""
    gate_commands: list[dict[str, Any]] | None = None
    forbidden_patterns: list[dict[str, Any]] | None = None
    mode: str | None = None
    strict_heterogeneous: bool | None = None
    primary_worker: str | None = None
    escalation_worker: str | None = None
    auditor_pool: list[str] | None = None
    guard_ports: list[int] | None = None
    cutoff_time: str | None = None
    batches_file: str | None = None
    max_parallel_batches: int | None = None
    pstack_discipline: bool | None = None
    default_playbook: str | None = None
    merge_mode: str | None = None
    brain_enabled: bool | None = None
    verify_profile: dict[str, Any] | None = None
    initial_goal: str = ""


def create_app(config_path: str | None = None) -> FastAPI:
    cfg = load_config(config_path)
    engine = OrchestratorEngine(cfg)
    web_index = Path(cfg.base_dir) / "web" / "index.html"
    if not web_index.is_file():
        web_index = Path(__file__).resolve().parent.parent / "web" / "index.html"

    app = FastAPI(title="Multi-Harness Orchestrator", version="1.11.0")
    app.state.engine = engine

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        if not web_index.is_file():
            raise HTTPException(status_code=404, detail="web/index.html not found")
        return HTMLResponse(web_index.read_text(encoding="utf-8"))

    @app.get("/api/overview")
    def overview(since_rev: int = 0, compact: bool = True) -> dict[str, Any]:
        return engine.get_overview(since_rev=since_rev, compact=compact)

    @app.get("/api/playbooks")
    def get_playbooks() -> dict[str, Any]:
        return {
            "playbooks": list_playbooks_metadata(),
            "pstack_info": detect_local_pstack(),
        }

    @app.get("/api/settings")
    def get_settings() -> dict[str, Any]:
        return engine.get_settings_info()

    @app.post("/api/projects")
    def upsert_project(body: ProjectUpsertBody) -> dict[str, Any]:
        try:
            return engine.upsert_project(body.model_dump(exclude_none=True))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.delete("/api/projects/{project_id}")
    def delete_project(project_id: str) -> dict[str, Any]:
        try:
            return engine.delete_project(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.post("/api/projects/{project_id}/gate")
    def run_gate(project_id: str) -> dict[str, Any]:
        try:
            return engine.run_gate_only(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/dry-run")
    def dry_run(project_id: str, body: DryRunBody) -> dict[str, Any]:
        try:
            return engine.run_dry_run(project_id, live_auditor=body.live_auditor)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/run-once")
    def run_once(project_id: str, body: RunOnceBody | None = None) -> dict[str, Any]:
        try:
            bid = body.batch_id if body is not None else ""
            return engine.run_single_round(project_id, batch_id=bid).to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.post("/api/projects/{project_id}/start")
    def start_loop(project_id: str, body: StartLoopBody | None = None) -> dict[str, Any]:
        try:
            b = body or StartLoopBody()
            started = engine.start_loop(
                project_id,
                run_preflight=b.run_preflight,
                supervisor_agent=b.supervisor_agent,
                supervisor_model=b.supervisor_model,
                supervisor_session_id=b.supervisor_session_id,
                extra_instructions=b.extra_instructions,
                use_pstack=b.use_pstack,
            )
            return {"started": started}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.post("/api/projects/{project_id}/preflight")
    def preflight_project(project_id: str) -> dict[str, Any]:
        try:
            return engine.run_preflight(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/test-gate")
    def test_gate(project_id: str, body: TestGateBody) -> dict[str, Any]:
        try:
            return engine.test_single_gate(project_id, body.model_dump(exclude_none=True))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.delete("/api/projects/{project_id}/rules/{rule_name}")
    def delete_project_rule(project_id: str, rule_name: str) -> dict[str, Any]:
        try:
            return engine.delete_static_rule(project_id, rule_name)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/projects/{project_id}/optimize-dag")
    def optimize_dag(project_id: str) -> dict[str, Any]:
        try:
            return engine.optimize_batch_dag(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.get("/api/projects/{project_id}/events")
    def get_project_events(project_id: str, after_seq: int = 0, limit: int = 50) -> dict[str, Any]:
        try:
            return engine.get_project_events(project_id, after_seq=after_seq, limit=limit)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.get("/api/projects/{project_id}/events/wait")
    def wait_project_events(project_id: str, after_seq: int = 0, timeout: float = 25.0, limit: int = 50) -> dict[str, Any]:
        try:
            return engine.wait_for_project_events(project_id, after_seq=after_seq, timeout=timeout, limit=limit)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/supervisor")
    def bind_supervisor(project_id: str, body: SupervisorBindBody) -> dict[str, Any]:
        try:
            return engine.bind_supervisor_session(
                project_id,
                supervisor_agent=body.supervisor_agent,
                supervisor_model=body.supervisor_model,
                supervisor_session_id=body.supervisor_session_id,
                extra_instructions=body.extra_instructions,
                use_pstack=body.use_pstack,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/projects/{project_id}/needs-you/resolve")
    def resolve_needs_you(project_id: str, body: ResolveNeedsYouBody) -> dict[str, Any]:
        try:
            return engine.resolve_needs_you(
                project_id,
                action=body.action,
                batch_id=body.batch_id,
                steering=body.steering,
                auto_start=body.auto_start,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/factory/blueprint")
    def synthesize_factory_blueprint(body: FactoryBlueprintBody) -> dict[str, Any]:
        try:
            return engine.synthesize_factory_blueprint(
                prompt=body.prompt,
                repo_path=body.repo_path,
                project_id=body.project_id,
                decompose_batches=body.decompose_batches,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/projects/{project_id}/brain")
    def get_project_brain(project_id: str) -> dict[str, Any]:
        try:
            return engine.get_project_brain(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/brain/entries")
    def add_project_brain_entry(project_id: str, body: BrainEntryBody) -> dict[str, Any]:
        try:
            return engine.add_project_brain_entry(
                project_id,
                category=body.category,
                title=body.title,
                body=body.body,
                paths=body.paths,
                tags=body.tags,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.delete("/api/projects/{project_id}/brain/entries/{entry_id}")
    def delete_project_brain_entry(project_id: str, entry_id: str) -> dict[str, Any]:
        try:
            return engine.delete_project_brain_entry(project_id, entry_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/brain/survey")
    def run_project_codebase_survey(project_id: str) -> dict[str, Any]:
        try:
            return engine.run_project_codebase_survey(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/verify-ui")
    def run_project_verify_ui(project_id: str, body: VerifyUiBody | None = None) -> dict[str, Any]:
        try:
            b = body or VerifyUiBody()
            return engine.run_project_verify_ui(
                project_id,
                force=b.force,
                keep_screenshots=b.keep_screenshots,
                role=b.role,
                playbook=b.playbook,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/approvals/{approval_id}/approve")
    def approve_pending_merge(project_id: str, approval_id: str) -> dict[str, Any]:
        try:
            return engine.approve_pending_merge(project_id, approval_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.post("/api/projects/{project_id}/approvals/{approval_id}/reject")
    def reject_pending_merge(project_id: str, approval_id: str, body: ApprovalRejectBody | None = None) -> dict[str, Any]:
        try:
            st = body.steering if body is not None else ""
            return engine.reject_pending_merge(project_id, approval_id, steering=st)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/projects/{project_id}/pause")
    def pause_loop(project_id: str) -> dict[str, Any]:
        try:
            engine.pause_loop(project_id)
            return {"paused": True}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/stop")
    def stop_worker(project_id: str) -> dict[str, Any]:
        try:
            engine.stop_current_worker(project_id)
            return {"stopped": True}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/burst")
    def toggle_burst(project_id: str, body: BurstBody) -> dict[str, Any]:
        try:
            return engine.toggle_burst(project_id, body.enabled).to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/steering")
    def inject_steering(project_id: str, body: SteeringBody) -> dict[str, Any]:
        try:
            return engine.inject_steering(project_id, body.text).to_dict()
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/harnesses/{name}/reset-cooldown")
    def reset_cooldown(name: str) -> dict[str, Any]:
        engine.store.clear_harness_cooldown(name)
        if name == "zcode":
            engine.zcode_pool.reset_all_cooldowns()
        engine._bump_overview_rev()
        return {"reset": name}

    @app.post("/api/harnesses/{name}/config")
    def update_harness_config(name: str, body: HarnessConfigBody) -> dict[str, Any]:
        try:
            return engine.update_harness_config(name, body.model_dump(exclude_none=True))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/zcode/pool")
    def get_zcode_pool() -> dict[str, Any]:
        return engine.zcode_pool.get_config_sanitized()

    @app.post("/api/zcode/pool")
    def update_zcode_pool(body: ZCodePoolUpdateBody) -> dict[str, Any]:
        try:
            res = engine.zcode_pool.save_pool_settings(
                base_url=body.base_url,
                model_id=body.model_id,
                add_provider=body.add_provider,
                remove_provider_id=body.remove_provider_id,
            )
            engine._bump_overview_rev()
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/projects/{project_id}/routing")
    def update_project_routing(project_id: str, body: RoutingUpdateBody) -> dict[str, Any]:
        try:
            return engine.update_project_routing(
                project_id,
                mode=body.mode,
                strict_heterogeneous=body.strict_heterogeneous,
                primary_worker=body.primary_worker,
                escalation_worker=body.escalation_worker,
                auditor_pool=body.auditor_pool,
                roles=body.roles,
                guard_ports=body.guard_ports,
                cutoff_time=body.cutoff_time,
                max_parallel_batches=body.max_parallel_batches,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/projects/{project_id}/batches")
    def get_project_batches(project_id: str) -> dict[str, Any]:
        try:
            return engine.get_project_batches(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/batches")
    def save_project_batches(project_id: str, body: BatchesSaveBody) -> dict[str, Any]:
        try:
            return engine.save_project_batches(project_id, body.batches, resume_batch_id=body.resume_batch_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/projects/{project_id}/batches/{batch_id}")
    def update_project_batch(project_id: str, batch_id: str, body: BatchUpdateBody) -> dict[str, Any]:
        try:
            return engine.update_project_batch(project_id, batch_id, body.model_dump(exclude_none=True))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/projects/{project_id}/handoff")
    def get_handoff_report(project_id: str) -> dict[str, Any]:
        try:
            return engine.generate_handoff_report(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/harnesses/codex/iq-check")
    def run_codex_iq_check(body: IqCheckBody | None = None) -> dict[str, Any]:
        confirm = bool(body.confirm) if body is not None else False
        return engine.run_codex_iq_check(confirm_on_suspect=confirm, trigger="manual_ui")

    @app.get("/api/projects/{project_id}/logs/latest")
    def latest_log(project_id: str, kind: str = "worker", tail: int = 200, batch_id: str = "") -> dict[str, Any]:
        try:
            return engine.read_latest_log(project_id, kind=kind, tail=tail, batch_id=batch_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.get("/api/projects/{project_id}/runs")
    def list_project_runs(project_id: str, limit: int = 0) -> dict[str, Any]:
        try:
            engine._get_project(project_id)
            runs = engine.store.list_runs(project_id, limit=limit)
            return {"project_id": project_id, "total": len(runs), "runs": runs}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/settings/budget")
    def set_reasoning_budget(body: ReasoningBudgetBody) -> dict[str, Any]:
        try:
            return engine.update_reasoning_budget(body.budget)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/projects/{project_id}/promote-rule")
    def promote_project_rule(project_id: str, body: PromoteRuleBody) -> dict[str, Any]:
        try:
            return engine.promote_static_rule(
                project_id,
                name=body.name,
                pattern=body.pattern,
                glob=body.glob,
                max_allowed=body.max_allowed,
                fix_hint=body.fix_hint,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/projects/{project_id}/cleanup-worktrees")
    def cleanup_worktrees(project_id: str) -> dict[str, Any]:
        try:
            return engine.cleanup_project_worktrees(project_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/arena-trigger")
    def arena_trigger(project_id: str, body: ArenaTriggerBody) -> dict[str, Any]:
        try:
            return engine.trigger_arena_batch(project_id, body.batch_id, strategy=body.strategy)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/api/projects/{project_id}/interrogate")
    def interrogate_project(project_id: str, body: InterrogateBody | None = None) -> dict[str, Any]:
        try:
            b = body or InterrogateBody()
            return engine.run_interrogate_audit(
                project_id,
                scope_ref=b.scope_ref,
                mode=b.mode,
                url=b.url,
                duration_seconds=b.duration_seconds,
                spec_file=b.spec_file,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    return app
