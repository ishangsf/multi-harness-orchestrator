from __future__ import annotations

import functools
import glob
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import yaml

_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0

from .models import (
    ALL_HARNESSES,
    GateCommandConfig,
    GuardrailsConfig,
    HarnessesConfig,
    MetricGateConfig,
    OrchestratorConfig,
    ProjectConfig,
    RoleSlotConfig,
    RoutingPolicy,
    ServerConfig,
    StaticRuleConfig,
    VerifyProfileConfig,
)


def _version_key(path_str: str) -> tuple[int, ...]:
    m = re.search(r"OpenAI\.Codex[^_]*_([0-9.]+)_", path_str)
    if not m:
        return (0,)
    parts: list[int] = []
    for tok in m.group(1).split("."):
        try:
            parts.append(int(tok))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def resolve_node_exe(configured: str = "") -> str | None:
    if configured and os.path.isfile(configured):
        return configured
    found = shutil.which("node")
    if found and os.path.isfile(found):
        return found
    if os.name == "nt":
        default_win = r"C:\Program Files\nodejs\node.exe"
        if os.path.isfile(default_win):
            return default_win
    return None


def resolve_zcode_cjs(configured: str = "") -> str | None:
    env_cand = os.environ.get("ZCODE_CJS", "")
    candidates = [
        configured,
        env_cand,
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "ZCode", "resources", "glm", "zcode.cjs"),
        r"D:\Environment\ZCode\resources\glm\zcode.cjs",
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def _is_deepseek_harness_cli(candidate: str) -> bool:
    """Distinguish real DeepSeek Harness CLI (`dsh.cmd` / `dsh`) from unrelated `dsh` binaries (e.g., Python SDK wrapper)."""
    if not candidate or not os.path.isfile(candidate):
        return False
    norm = candidate.replace("\\", "/").lower()
    # Direct bundle path check (fast, no subprocess needed)
    if "deepseekharness" in norm or "deepseek harness" in norm or norm.endswith("/runtime/cli/bin/dsh.cmd") or norm.endswith("/runtime/cli/bin/dsh"):
        return True
    # Avoid Python Scripts/dsh.exe SDK stub which requires explicit DSH_HOME and is not the desktop-host CLI
    if "/scripts/dsh.exe" in norm or "/scripts/dsh" in norm:
        return False
    try:
        res = subprocess.run(
            [candidate, "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=_NO_WINDOW_FLAGS,
        )
        blob = (res.stdout or "") + "\n" + (res.stderr or "")
        return "DeepSeek Harness" in blob or "--profile" in blob
    except Exception:
        return False


def _query_dsh_registry_dir() -> str | None:
    if os.name != "nt":
        return None
    try:
        import winreg  # type: ignore[import-not-found]

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\DeepSeekHarness\Command") as key:
            val, _ = winreg.QueryValueEx(key, "Directory")
            if isinstance(val, str) and val.strip():
                return val.strip()
    except Exception:
        pass
    return None


@functools.lru_cache(maxsize=4)
def _resolve_dsh_cmd_cached(configured: str = "") -> str | None:
    if configured and os.path.isfile(configured):
        return configured

    candidates: list[str] = []
    env_bin = os.environ.get("DSH_CLI_BIN", "")
    if env_bin:
        candidates.append(env_bin)

    reg_dir = _query_dsh_registry_dir()
    if reg_dir:
        candidates.append(os.path.join(reg_dir, "dsh.cmd" if os.name == "nt" else "dsh"))

    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidates.extend(
            [
                os.path.join(local_app, "Programs", "DeepSeek Harness", "resources", "runtime", "cli", "bin", "dsh.cmd"),
                os.path.join(local_app, "Programs", "DeepSeekHarness", "resources", "runtime", "cli", "bin", "dsh.cmd"),
                os.path.join(prog_files, "DeepSeek Harness", "resources", "runtime", "cli", "bin", "dsh.cmd"),
                r"D:\Environment\DeepSeekHarness\resources\runtime\cli\bin\dsh.cmd",
            ]
        )
        # Inspect all `dsh` entries on PATH without stopping at a shadowed Python Scripts/dsh.exe
        for p_dir in os.environ.get("PATH", "").split(os.pathsep):
            p_dir = p_dir.strip().strip('"')
            if not p_dir:
                continue
            for ext in (".cmd", ".bat", ".exe"):
                cand = os.path.join(p_dir, "dsh" + ext)
                if os.path.isfile(cand):
                    candidates.append(cand)
    else:
        found = shutil.which("dsh")
        if found:
            candidates.append(found)
        candidates.extend(
            [
                "/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh",
                os.path.expanduser("~/.local/bin/dsh"),
            ]
        )

    seen: set[str] = set()
    for cand in candidates:
        if not cand:
            continue
        key = os.path.normcase(os.path.abspath(cand))
        if key in seen:
            continue
        seen.add(key)
        if _is_deepseek_harness_cli(cand):
            return cand
    return None


def resolve_dsh_cmd(configured: str = "") -> str | None:
    """Resolve DeepSeek Harness CLI (`dsh.cmd` / `dsh`), safely avoiding shadowed non-DSH binaries."""
    cached = _resolve_dsh_cmd_cached(configured)
    if cached and os.path.isfile(cached):
        return cached
    _resolve_dsh_cmd_cached.cache_clear()
    return _resolve_dsh_cmd_cached(configured)


def resolve_agy_exe(configured: str = "") -> str | None:
    if configured and os.path.isfile(configured):
        return configured
    found = shutil.which("agy") or shutil.which("agy.exe")
    if found and os.path.isfile(found):
        return found
    if os.name == "nt":
        default_agy = os.path.join(os.path.expanduser("~"), "AppData", "Local", "agy", "bin", "agy.exe")
        if os.path.isfile(default_agy):
            return default_agy
    else:
        for cand in (os.path.expanduser("~/.local/bin/agy"), "/usr/local/bin/agy"):
            if os.path.isfile(cand):
                return cand
    return None


@functools.lru_cache(maxsize=4)
def _resolve_codex_exe_cached(configured: str = "") -> str | None:
    if configured and os.path.isfile(configured):
        return configured
    found = shutil.which("codex") or shutil.which("codex.exe")
    if found and os.path.isfile(found):
        return found
    if os.name == "nt":
        pattern = r"C:\Program Files\WindowsApps\OpenAI.Codex_*\app\resources\codex.exe"
        matches = [p for p in glob.glob(pattern) if os.path.isfile(p)]
        if not matches:
            try:
                res = subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-Command",
                        'Get-AppxPackage -Name "*Codex*" | ForEach-Object { Join-Path $_.InstallLocation "app\\resources\\codex.exe" }',
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    creationflags=_NO_WINDOW_FLAGS,
                )
                for line in res.stdout.splitlines():
                    cand = line.strip()
                    if cand and os.path.isfile(cand):
                        matches.append(cand)
            except Exception:
                pass
        if matches:
            matches.sort(key=lambda p: ("OpenAI.Codex_" in p, _version_key(p)), reverse=True)
            return matches[0]
    return None


def resolve_codex_exe(configured: str = "") -> str | None:
    """Resolve codex.exe and auto-invalidate cache if Microsoft Store updates the package."""
    cached = _resolve_codex_exe_cached(configured)
    if cached and os.path.isfile(cached):
        return cached
    _resolve_codex_exe_cached.cache_clear()
    return _resolve_codex_exe_cached(configured)


def resolve_git_exe() -> str | None:
    found = shutil.which("git") or shutil.which("git.exe")
    if found and os.path.isfile(found):
        return found
    if os.name == "nt":
        default_git = r"C:\Program Files\Git\cmd\git.exe"
        if os.path.isfile(default_git):
            return default_git
    return None


def _resolve_path(raw_path: str, base_dir: Path) -> str:
    if not raw_path:
        return ""
    expanded = os.path.expandvars(os.path.expanduser(raw_path))
    p = Path(expanded)
    if not p.is_absolute():
        p = (base_dir / p).resolve()
    return str(p)


def load_config(config_path: str | Path | None = None) -> OrchestratorConfig:
    if config_path is None:
        base_dir = Path(__file__).resolve().parent.parent
        cfg_file = base_dir / "config.yaml"
        if not cfg_file.is_file():
            cfg_file = base_dir / "config.example.yaml"
    else:
        cfg_file = Path(config_path).resolve()
        base_dir = cfg_file.parent

    raw: dict[str, Any] = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}

    srv_raw = raw.get("server") or {}
    server = ServerConfig(
        host=str(srv_raw.get("host", "127.0.0.1")),
        port=int(srv_raw.get("port", 8787)),
    )

    gr_raw = raw.get("guardrails") or {}
    raw_per_h = gr_raw.get("per_harness_max_concurrency") or {}
    per_harness_caps = {"dsh": 3, "codex": 2, "agy": 3, "zcode": 2}
    if isinstance(raw_per_h, dict):
        for hk, hv in raw_per_h.items():
            try:
                per_harness_caps[str(hk).strip().lower()] = max(1, min(6, int(hv)))
            except (TypeError, ValueError):
                pass
    guardrails = GuardrailsConfig(
        min_free_disk_gb=float(gr_raw.get("min_free_disk_gb", 15.0)),
        max_consecutive_no_progress=int(gr_raw.get("max_consecutive_no_progress", 2)),
        worker_timeout_minutes=int(gr_raw.get("worker_timeout_minutes", 30)),
        auditor_timeout_minutes=int(gr_raw.get("auditor_timeout_minutes", 6)),
        round_cooldown_seconds=int(gr_raw.get("round_cooldown_seconds", 10)),
        zcode_max_429_before_rotate=int(gr_raw.get("zcode_max_429_before_rotate", 3)),
        codex_iq_check_every_n_rounds=int(gr_raw.get("codex_iq_check_every_n_rounds", 0)),
        worktree_isolation=bool(gr_raw.get("worktree_isolation", False)),
        max_concurrent_gates=max(1, min(6, int(gr_raw.get("max_concurrent_gates", 2) or 2))),
        skip_g1_on_verified_head=bool(gr_raw.get("skip_g1_on_verified_head", True)),
        per_harness_max_concurrency=per_harness_caps,
        worker_idle_timeout_seconds=max(0, int(gr_raw.get("worker_idle_timeout_seconds", 480))),
        zero_edit_stall_minutes=max(0, int(gr_raw.get("zero_edit_stall_minutes", 25))),
        adaptive_auditor_effort=bool(gr_raw.get("adaptive_auditor_effort", True)),
        fast_related_test_pregate=bool(gr_raw.get("fast_related_test_pregate", True)),
        reasoning_budget=(
            str(gr_raw.get("reasoning_budget", "large") or "large").strip().lower()
            if str(gr_raw.get("reasoning_budget", "large") or "large").strip().lower() in ("small", "medium", "large")
            else "large"
        ),
        arena_auto_after_failures=max(0, int(gr_raw.get("arena_auto_after_failures", 2))),
        review_convergence_mode=bool(gr_raw.get("review_convergence_mode", True)),
        auto_arbitrate_on_review_deadlock=bool(gr_raw.get("auto_arbitrate_on_review_deadlock", True)),
        resume_from_blocked_patch=bool(gr_raw.get("resume_from_blocked_patch", True)),
    )

    hr_raw = raw.get("harnesses") or {}
    d_raw = hr_raw.get("dsh") or {}
    z_raw = hr_raw.get("zcode") or {}
    c_raw = hr_raw.get("codex") or {}
    a_raw = hr_raw.get("agy") or {}
    harnesses = HarnessesConfig(
        dsh_exe=str(d_raw.get("dsh_exe", "")),
        dsh_profile=str(d_raw.get("profile", "headless")),
        dsh_permission_mode=str(d_raw.get("permission_mode", "workspace-write")),
        dsh_approval_policy=str(d_raw.get("approval_policy", "never")),
        dsh_provider=str(d_raw.get("provider", "deepseek-official")),
        dsh_model=str(d_raw.get("model", "deepseek-chat")),
        dsh_reasoning_effort=str(d_raw.get("reasoning_effort", "high")),
        dsh_base_url=str(d_raw.get("base_url", "")),
        dsh_api_key_env=str(d_raw.get("api_key_env", "DEEPSEEK_API_KEY")),
        dsh_use_local_credentials=bool(d_raw.get("use_local_credentials", True)),
        dsh_disable_mcp_ids=[str(x) for x in (d_raw.get("disable_mcp_ids") or [])],
        dsh_cooldown_seconds=int(d_raw.get("cooldown_seconds", 300)),
        zcode_node_exe=str(z_raw.get("node_exe", "")),
        zcode_cjs=str(z_raw.get("zcode_cjs", "")),
        zcode_chrome_exe=str(z_raw.get("chrome_exe", "")),
        zcode_cooldown_seconds=int(z_raw.get("cooldown_seconds", 300)),
        codex_exe=str(c_raw.get("codex_exe", "")),
        codex_model=str(c_raw.get("model", "gpt-5.3-codex")),
        codex_effort=str(c_raw.get("effort", "high")),
        codex_cooldown_seconds=int(c_raw.get("cooldown_seconds", 1800)),
        agy_exe=str(a_raw.get("agy_exe", "")),
        agy_model=str(a_raw.get("model", "gemini-4-neon-high")),
        agy_effort=str(a_raw.get("effort", "")),
        agy_cooldown_seconds=int(a_raw.get("cooldown_seconds", 1800)),
    )

    def _parse_role_slot(raw_slot: Any, default_harness: str) -> RoleSlotConfig:
        if isinstance(raw_slot, str) and raw_slot.strip() in ALL_HARNESSES:
            return RoleSlotConfig(harness=raw_slot.strip())
        if isinstance(raw_slot, dict):
            h = str(raw_slot.get("harness") or default_harness).strip().lower()
            if h not in ALL_HARNESSES:
                h = default_harness
            return RoleSlotConfig(
                harness=h,
                model=str(raw_slot.get("model") or "").strip(),
                effort=str(raw_slot.get("effort") or "").strip(),
            )
        return RoleSlotConfig(harness=default_harness)

    projects: dict[str, ProjectConfig] = {}
    for pid, praw in (raw.get("projects") or {}).items():
        r_raw = praw.get("routing") or {}
        mode_raw = str(r_raw.get("mode", "classic") or "classic").strip().lower()
        if mode_raw not in ("classic", "role_heterogeneous"):
            mode_raw = "classic"
        routing = RoutingPolicy(
            mode=mode_raw,
            primary_worker=str(r_raw.get("primary_worker", "dsh")),
            escalation_worker=str(r_raw.get("escalation_worker", "agy")),
            burst_mode=bool(r_raw.get("burst_mode", r_raw.get("codex_burst_mode", False))),
            auto_escalate=bool(r_raw.get("auto_escalate", r_raw.get("auto_escalate_to_codex", True))),
            strict_heterogeneous=bool(r_raw.get("strict_heterogeneous", True)),
            allow_idle_role_borrowing=bool(r_raw.get("allow_idle_role_borrowing", True)),
            auditor_pool=list(r_raw.get("auditor_pool") or ["agy", "codex", "dsh"]),
            backend_worker=_parse_role_slot(r_raw.get("backend_worker"), str(r_raw.get("primary_worker", "dsh"))),
            frontend_worker=_parse_role_slot(r_raw.get("frontend_worker"), "agy"),
            fallback_worker=_parse_role_slot(r_raw.get("fallback_worker"), "codex"),
            backend_auditor=_parse_role_slot(r_raw.get("backend_auditor"), "agy"),
            frontend_auditor=_parse_role_slot(r_raw.get("frontend_auditor"), "codex"),
        )
        gate_cmds: list[GateCommandConfig] = []
        for gc in praw.get("gate_commands") or []:
            if not isinstance(gc, dict) or not gc.get("command"):
                continue
            cmd_val = gc["command"]
            cmd_list = [str(x) for x in cmd_val] if isinstance(cmd_val, list) else str(cmd_val).split()
            gate_cmds.append(
                GateCommandConfig(
                    name=str(gc.get("name", f"gate_{len(gate_cmds) + 1}")),
                    command=cmd_list,
                    cwd=str(gc.get("cwd", ".")),
                    timeout_seconds=int(gc.get("timeout_seconds", 180)),
                    required=bool(gc.get("required", True)),
                    env={str(k): str(v) for k, v in (gc.get("env") or {}).items()},
                    zero_test_check=str(gc.get("zero_test_check", "auto") or "auto").strip().lower(),
                )
            )
        static_rules: list[StaticRuleConfig] = []
        for sr in praw.get("forbidden_patterns") or []:
            if not isinstance(sr, dict) or not sr.get("pattern"):
                continue
            static_rules.append(
                StaticRuleConfig(
                    name=str(sr.get("name", f"rule_{len(static_rules) + 1}")),
                    pattern=str(sr["pattern"]),
                    glob=str(sr.get("glob", "**/*")),
                    max_allowed=int(sr.get("max_allowed", 0)),
                    fix_hint=str(sr.get("fix_hint", "") or "").strip(),
                )
            )

        mg_raw = praw.get("metric_gate") or {}
        mg_cmd_val = mg_raw.get("command") or []
        mg_cmd_list = [str(x) for x in mg_cmd_val] if isinstance(mg_cmd_val, list) else str(mg_cmd_val).split()
        mg_dir = str(mg_raw.get("direction", "minimize") or "minimize").strip().lower()
        if mg_dir not in ("minimize", "maximize"):
            mg_dir = "minimize"
        mg_target = float(mg_raw["target"]) if mg_raw.get("target") is not None else None
        metric_gate = MetricGateConfig(
            enabled=bool(mg_raw.get("enabled", False) and mg_cmd_list),
            name=str(mg_raw.get("name", "metric") or "metric"),
            command=mg_cmd_list,
            cwd=str(mg_raw.get("cwd", ".") or "."),
            pattern=str(mg_raw.get("pattern", r"METRIC=([-+]?\d*\.?\d+(?:[eE][-+]?\d+)?)")),
            direction=mg_dir,
            min_delta=float(mg_raw.get("min_delta", 0.0) or 0.0),
            samples=max(1, min(9, int(mg_raw.get("samples", 1) or 1))),
            target=mg_target,
            timeout_seconds=max(10, int(mg_raw.get("timeout_seconds", 120) or 120)),
        )

        repo_path = _resolve_path(str(praw["repo_path"]), base_dir)
        secondary_repo = _resolve_path(str(praw.get("secondary_repo_path", "")), base_dir) if praw.get("secondary_repo_path") else ""
        ref_paths = [_resolve_path(str(rp), base_dir) for rp in (praw.get("reference_paths") or []) if rp]

        guard_ports: list[int] = []
        for gp in praw.get("guard_ports") or []:
            try:
                pnum = int(gp)
                if 1 <= pnum <= 65535 and pnum not in guard_ports:
                    guard_ports.append(pnum)
            except (TypeError, ValueError):
                pass

        try:
            max_par = int(praw.get("max_parallel_batches", 1) or 1)
        except (TypeError, ValueError):
            max_par = 1
        max_par = max(1, min(6, max_par))

        vp_raw = praw.get("verify_profile") or {}
        vp_cmd_raw = vp_raw.get("start_command") or []
        vp_cmd = [str(x) for x in vp_cmd_raw] if isinstance(vp_cmd_raw, list) else str(vp_cmd_raw).split()
        vp_routes = [str(r).strip() for r in (vp_raw.get("routes") or ["/"]) if str(r).strip()] or ["/"]
        vp_roles = [str(r).strip().lower() for r in (vp_raw.get("roles") or ["frontend", "fullstack"]) if str(r).strip()] or ["frontend", "fullstack"]
        verify_profile = VerifyProfileConfig(
            enabled=bool(vp_raw.get("enabled", False)),
            base_url=str(vp_raw.get("base_url", "") or "").strip(),
            start_command=vp_cmd,
            cwd=str(vp_raw.get("cwd", ".") or "."),
            routes=vp_routes,
            roles=vp_roles,
            feature_map_file=str(vp_raw.get("feature_map_file", "") or "").strip(),
            fail_on_console_error=bool(vp_raw.get("fail_on_console_error", True)),
            fail_on_page_error=bool(vp_raw.get("fail_on_page_error", True)),
            fail_on_http_5xx=bool(vp_raw.get("fail_on_http_5xx", True)),
            check_reload_roundtrip=bool(vp_raw.get("check_reload_roundtrip", True)),
            keep_artifacts_on_pass=bool(vp_raw.get("keep_artifacts_on_pass", False)),
            timeout_seconds=max(15, int(vp_raw.get("timeout_seconds", 60) or 60)),
        )
        mmode_raw = str(praw.get("merge_mode", "auto") or "auto").strip().lower()
        if mmode_raw not in ("auto", "supervised"):
            mmode_raw = "auto"

        projects[pid] = ProjectConfig(
            id=pid,
            name=str(praw.get("name", pid)),
            repo_path=repo_path,
            gate_type=str(praw.get("gate_type", "command")),
            secondary_repo_path=secondary_repo,
            reference_paths=ref_paths,
            work_notes_dir=_resolve_path(str(praw.get("work_notes_dir", "")), base_dir) if praw.get("work_notes_dir") else "",
            guide_file=_resolve_path(str(praw.get("guide_file", "")), base_dir) if praw.get("guide_file") else "",
            progress_file=str(praw.get("progress_file", "")),
            worker_rules=[str(x) for x in (praw.get("worker_rules") or [])],
            auditor_rules=[str(x) for x in (praw.get("auditor_rules") or [])],
            gate_commands=gate_cmds,
            protected_paths=[str(x) for x in (praw.get("protected_paths") or [])],
            worktree_link_paths=[str(x).strip() for x in (praw.get("worktree_link_paths") or []) if str(x).strip()],
            forbidden_patterns=static_rules,
            zcode_provider_id=str(praw.get("zcode_provider_id", "")),
            enable_headless_browser=bool(praw.get("enable_headless_browser", False)),
            routing=routing,
            guard_ports=guard_ports,
            cutoff_time=str(praw.get("cutoff_time", "") or "").strip(),
            batches_file=str(praw.get("batches_file", "") or "").strip(),
            max_parallel_batches=max_par,
            metric_gate=metric_gate,
            pstack_discipline=bool(praw.get("pstack_discipline", True)),
            default_playbook=str(praw.get("default_playbook", "auto") or "auto").strip().lower(),
            merge_mode=mmode_raw,
            brain_enabled=bool(praw.get("brain_enabled", True)),
            verify_profile=verify_profile,
        )

    schema_path = str((base_dir / "schemas" / "auditor_verdict.schema.json").resolve())
    if not os.path.isfile(schema_path):
        schema_path = str((Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json").resolve())

    return OrchestratorConfig(
        base_dir=str(base_dir),
        schema_path=schema_path,
        server=server,
        guardrails=guardrails,
        harnesses=harnesses,
        projects=projects,
        milestones=list(raw.get("milestones") or []),
    )
