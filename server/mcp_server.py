from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:
    from mcp.server.fastmcp import FastMCP as _MCPServer
from mcp.types import CallToolResult, TextContent

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
BUNDLED_RUNTIME = PLUGIN_ROOT / "runtime"
USER_HOME_DIR = Path.home() / ".multi-harness-orchestrator"
SETTINGS_FILE = USER_HOME_DIR / "settings.json"
DEFAULT_WORKSPACE_DIR = USER_HOME_DIR / "workspace"
APP_HTML_PATH = Path(os.environ.get("MHO_APP_HTML", str(PLUGIN_ROOT / "assets" / "app.html")))
APP_URI = "ui://multi-harness-orchestrator/app.html"

_SAFE_API_PATH_RE = re.compile(r"^/api/[A-Za-z0-9_./?&=%-]+$")
_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_AUTOSTART_LOCK = threading.Lock()
_LAST_AUTOSTART_ATTEMPT = 0.0

mcp = _MCPServer("multi-harness-orchestrator")


def _load_user_settings() -> dict[str, Any]:
    if SETTINGS_FILE.is_file():
        try:
            data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _save_user_settings(data: dict[str, Any]) -> dict[str, Any]:
    USER_HOME_DIR.mkdir(parents=True, exist_ok=True)
    tmp = SETTINGS_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(SETTINGS_FILE)
    return data


def _ensure_bundled_workspace_config() -> Path:
    """Initialize ~/.multi-harness-orchestrator/workspace/config.yaml with zero projects on first run."""
    DEFAULT_WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
    cfg_path = DEFAULT_WORKSPACE_DIR / "config.yaml"
    if not cfg_path.is_file():
        starter = """server:
  host: "127.0.0.1"
  port: 8787

guardrails:
  min_free_disk_gb: 2.0
  max_consecutive_no_progress: 2
  worker_timeout_minutes: 30
  auditor_timeout_minutes: 6
  round_cooldown_seconds: 10
  zcode_max_429_before_rotate: 3
  codex_iq_check_every_n_rounds: 0
  worktree_isolation: true
  worker_idle_timeout_seconds: 600
  zero_edit_stall_minutes: 15
  max_concurrent_gates: 2
  reasoning_budget: "large"
  arena_auto_after_failures: 2

harnesses:
  dsh:
    profile: "headless"
    permission_mode: "workspace-write"
    approval_policy: "never"
    provider: "deepseek-official"
    model: "deepseek-chat"
    reasoning_effort: "high"
    api_key_env: "DEEPSEEK_API_KEY"
    use_local_credentials: true
    disable_mcp_ids: []
    cooldown_seconds: 300
  zcode:
    cooldown_seconds: 300
  codex:
    model: "gpt-6.3-astra"
    effort: "high"
    cooldown_seconds: 1800
  agy:
    model: "gemini-4-neon-high"
    effort: ""
    cooldown_seconds: 1800

projects: {}
"""
        cfg_path.write_text(starter, encoding="utf-8")
    return cfg_path


def _resolve_runtime_context() -> dict[str, Any]:
    """Resolve active orchestrator runtime dir, config path, and base_url with zero hardcoded user paths."""
    saved = _load_user_settings()
    base_url = str(saved.get("base_url") or os.environ.get("MHO_BASE_URL") or "http://127.0.0.1:8787").strip().rstrip("/")
    env_root = str(os.environ.get("MHO_ROOT") or "").strip()
    saved_root = str(saved.get("mho_root") or "").strip()
    use_bundled = bool(saved.get("use_bundled"))

    chosen_ext = "" if use_bundled else (saved_root or env_root)
    if chosen_ext:
        ext_path = Path(chosen_ext).expanduser().resolve()
        if (ext_path / "orchestrator" / "cli.py").is_file():
            cfg_p = Path(saved.get("config_path") or (ext_path / "config.yaml")).expanduser().resolve()
            if not cfg_p.is_file() and (ext_path / "config.example.yaml").is_file():
                cfg_p = ext_path / "config.example.yaml"
            return {
                "mode": "external",
                "is_plugin": True,
                "runtime_dir": str(ext_path),
                "mho_root": str(ext_path),
                "config_path": str(cfg_p),
                "base_url": base_url,
                "settings_file": str(SETTINGS_FILE),
                "bundled_available": (BUNDLED_RUNTIME / "orchestrator" / "cli.py").is_file(),
            }

    if (BUNDLED_RUNTIME / "orchestrator" / "cli.py").is_file():
        cfg_p = _ensure_bundled_workspace_config()
        return {
            "mode": "bundled",
            "is_plugin": True,
            "runtime_dir": str(BUNDLED_RUNTIME),
            "mho_root": str(DEFAULT_WORKSPACE_DIR),
            "config_path": str(cfg_p),
            "base_url": base_url,
            "settings_file": str(SETTINGS_FILE),
            "bundled_available": True,
        }

    return {
        "mode": "unconfigured",
        "is_plugin": True,
        "runtime_dir": "",
        "mho_root": chosen_ext,
        "config_path": "",
        "base_url": base_url,
        "settings_file": str(SETTINGS_FILE),
        "bundled_available": False,
    }


def _http_json(method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 15.0) -> Any:
    ctx = _resolve_runtime_context()
    url = f"{ctx['base_url']}{path if path.startswith('/') else '/' + path}"
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    # Bypass system HTTP/HTTPS proxy (e.g. Clash/v2ray) for local loopback URLs so health checks never misroute
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    opener = _DIRECT_OPENER if host in ("127.0.0.1", "localhost", "::1") else urllib.request.build_opener()
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def _ensure_dashboard_running() -> bool:
    global _LAST_AUTOSTART_ATTEMPT
    try:
        _http_json("GET", "/api/overview", timeout=2.5)
        return True
    except Exception:
        pass

    with _AUTOSTART_LOCK:
        # Re-check inside lock so concurrent 3s polls never spawn multiple servers
        try:
            _http_json("GET", "/api/overview", timeout=2.5)
            return True
        except Exception:
            pass
        now = time.monotonic()
        if now - _LAST_AUTOSTART_ATTEMPT < 15.0:
            return False
        _LAST_AUTOSTART_ATTEMPT = now

        ctx = _resolve_runtime_context()
        runtime_dir = Path(ctx["runtime_dir"]) if ctx["runtime_dir"] else None
        if not runtime_dir or not (runtime_dir / "orchestrator" / "cli.py").is_file():
            return False

        parsed = urllib.parse.urlparse(ctx["base_url"])
        host = parsed.hostname or "127.0.0.1"
        port = str(parsed.port or 8787)
        cfg_path = ctx.get("config_path") or ""

        env = os.environ.copy()
        if os.name == "nt":
            try:
                import winreg  # type: ignore[import-not-found]

                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                    for i in range(256):
                        try:
                            k, v, _ = winreg.EnumValue(key, i)
                            if isinstance(k, str) and isinstance(v, str) and k not in env:
                                env[k] = v
                        except OSError:
                            break
            except Exception:
                pass

        # Use CREATE_NO_WINDOW (0x08000000) | CREATE_NEW_PROCESS_GROUP (0x00000200) on Windows
        # so the background server NEVER flashes a console/cmd window (never DETACHED_PROCESS!).
        creationflags = (0x08000000 | 0x00000200) if os.name == "nt" else 0
        cmd = [sys.executable, "-m", "orchestrator.cli"]
        if cfg_path:
            cmd.extend(["--config", cfg_path])
        cmd.extend(["web", "--host", host, "--port", port])
        subprocess.Popen(
            cmd,
            cwd=str(runtime_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        for _ in range(25):
            time.sleep(0.4)
            try:
                _http_json("GET", "/api/overview", timeout=2.0)
                return True
            except Exception:
                continue
        return False


def _call_backend(method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 20.0) -> Any:
    if not _ensure_dashboard_running():
        ctx = _resolve_runtime_context()
        raise RuntimeError(
            f"Orchestrator server at {ctx['base_url']} is unreachable and could not be auto-started "
            f"(mode={ctx['mode']}, runtime={ctx['runtime_dir'] or 'none'})."
        )
    try:
        return _http_json(method, path, body=body, timeout=timeout)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(detail)
            msg = parsed.get("detail") or detail
        except Exception:
            msg = detail or str(exc)
        raise RuntimeError(f"HTTP {exc.code}: {msg}") from exc


def _update_plugin_settings(payload: dict[str, Any]) -> dict[str, Any]:
    saved = _load_user_settings()
    use_bundled = bool(payload.get("use_bundled"))
    mho_root_raw = str(payload.get("mho_root") or "").strip().strip('"').strip("'")
    base_url_raw = str(payload.get("base_url") or "").strip().rstrip("/")
    config_path_raw = str(payload.get("config_path") or "").strip().strip('"').strip("'")

    if use_bundled:
        saved["use_bundled"] = True
        saved["mho_root"] = ""
        saved["config_path"] = ""
    elif "mho_root" in payload:
        if mho_root_raw:
            p = Path(mho_root_raw).expanduser().resolve()
            if not (p / "orchestrator" / "cli.py").is_file():
                raise ValueError(f"指定目录中未找到 orchestrator/cli.py: {p}")
            saved["mho_root"] = str(p)
            saved["use_bundled"] = False
        else:
            saved["mho_root"] = ""
            saved["use_bundled"] = True

    if config_path_raw:
        cp = Path(config_path_raw).expanduser().resolve()
        if not cp.is_file():
            raise ValueError(f"配置文件不存在: {cp}")
        saved["config_path"] = str(cp)

    if base_url_raw:
        if not base_url_raw.startswith(("http://", "https://")):
            raise ValueError("base_url 必须以 http:// 或 https:// 开头")
        saved["base_url"] = base_url_raw

    _save_user_settings(saved)
    return _resolve_runtime_context()


def _create_antigravity_conversation(
    *,
    title: str,
    prompt_text: str,
    model: str = "flash",
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Spawn a fresh local Antigravity conversation via ConversationService/CreateConversation when env tokens exist."""
    ls_addr = str(os.environ.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
    csrf = str(os.environ.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
    if not ls_addr or not csrf:
        return {
            "spawned": False,
            "reason": "ANTIGRAVITY_LS_ADDRESS / ANTIGRAVITY_CSRF_TOKEN 未注入当前进程环境",
        }
    url = f"http://{ls_addr}/product.v1.ConversationService/CreateConversation"
    payload: dict[str, Any] = {
        "title": title,
        "model": str(model or "flash").strip() or "flash",
        "tags": list(tags or ["mho-supervisor"]),
        "prompt": [{"text": prompt_text}],
    }
    proj_id = str(os.environ.get("ANTIGRAVITY_PROJECT_ID") or "").strip()
    if proj_id:
        payload["projectId"] = proj_id
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
        method="POST",
    )
    try:
        with _DIRECT_OPENER.open(req, timeout=15.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw) if raw.strip() else {}
            conv = data.get("conversation") if isinstance(data, dict) else {}
            conv_id = str((conv or {}).get("id") or (conv or {}).get("conversationId") or data.get("id") or "").strip()
            return {
                "spawned": True,
                "conversation_id": conv_id,
                "conversation": conv if isinstance(conv, dict) else {},
            }
    except Exception as exc:
        return {"spawned": False, "reason": str(exc)}


def _launch_supervisor_flow(
    *,
    project_id: str,
    supervisor_agent: str = "antigravity",
    model: str = "flash",
    start_orchestrator: bool = True,
    run_preflight: bool = True,
    extra_instructions: str = "",
    use_pstack: bool = True,
) -> dict[str, Any]:
    """Bind a dedicated Master Supervisor Agent, spawn a fresh tracking conversation when supported, and optionally start the orchestrator loop."""
    pid = project_id.strip()
    if not pid:
        raise ValueError("project_id 不能为空")
    agent_clean = str(supervisor_agent or "antigravity").strip().lower()
    if agent_clean not in ("antigravity", "agy", "codex", "dsh", "none"):
        raise ValueError("supervisor_agent 须为 antigravity / agy / codex / dsh / none")

    # 1. Optional Preflight gate BEFORE spawning a supervisor session
    preflight_res: dict[str, Any] | None = None
    if run_preflight and start_orchestrator:
        preflight_res = _call_backend("POST", f"/api/projects/{pid}/preflight", timeout=20.0)
        if not preflight_res.get("ok"):
            return {
                "project_id": pid,
                "started": False,
                "preflight": preflight_res,
                "spawned": False,
                "spawn_mode": "blocked_by_preflight",
                "error": preflight_res.get("summary") or "开机前检查未通过",
            }

    # 2. Generate canonical supervisor brief & bind initial metadata
    bind_res = _call_backend(
        "POST",
        f"/api/projects/{pid}/supervisor",
        {
            "supervisor_agent": agent_clean,
            "supervisor_model": model.strip(),
            "supervisor_session_id": "",
            "extra_instructions": extra_instructions.strip(),
            "use_pstack": bool(use_pstack),
        },
        timeout=15.0,
    )
    prompt_text = str(bind_res.get("prompt") or "")
    conv_id = ""
    spawned = False
    spawn_mode = "background_only" if agent_clean == "none" else "prompt_handoff"
    spawn_note = ""

    if agent_clean == "antigravity":
        created = _create_antigravity_conversation(
            title=f"🎯 MHO 主控跟踪 · {pid}",
            prompt_text=prompt_text,
            model=model.strip() or "flash",
            tags=["mho-supervisor", f"project:{pid}"],
        )
        if created.get("spawned"):
            spawned = True
            conv_id = str(created.get("conversation_id") or "")
            spawn_mode = "antigravity_conversation"
            spawn_note = f"已通过 Antigravity ConversationService 自动拉起专属跟踪会话: {conv_id}"
            bind_res = _call_backend(
                "POST",
                f"/api/projects/{pid}/supervisor",
                {
                    "supervisor_agent": agent_clean,
                    "supervisor_model": model.strip() or "flash",
                    "supervisor_session_id": conv_id,
                    "extra_instructions": extra_instructions.strip(),
                    "use_pstack": bool(use_pstack),
                },
                timeout=15.0,
            )
        else:
            spawn_note = f"未检测到 Antigravity 本地会话服务环境变量（{created.get('reason', '')}），已生成专属跟踪提示词供一键新开会话"
    elif agent_clean != "none":
        spawn_note = f"已绑定 {agent_clean} 为主控跟踪 Agent 并生成专属事件监听提示词（支持 mho_watch_events 或 /api/projects/{pid}/events/wait）"

    # 3. Start orchestrator execution loop
    started = False
    if start_orchestrator:
        start_res = _call_backend(
            "POST",
            f"/api/projects/{pid}/start",
            {
                "run_preflight": False,
                "supervisor_agent": agent_clean,
                "supervisor_model": model.strip(),
                "supervisor_session_id": conv_id,
                "extra_instructions": extra_instructions.strip(),
                "use_pstack": bool(use_pstack),
            },
            timeout=20.0,
        )
        started = bool(start_res.get("started"))

    return {
        "project_id": pid,
        "started": started,
        "preflight": preflight_res,
        "supervisor_agent": agent_clean,
        "supervisor_model": model.strip(),
        "supervisor_session_id": conv_id,
        "spawned": spawned,
        "spawn_mode": spawn_mode,
        "spawn_note": spawn_note,
        "dashboard_url": bind_res.get("dashboard_url") or f"http://127.0.0.1:8787/?project={pid}",
        "prompt": prompt_text,
    }


PANE_META = {
    "ui": {"resourceUri": APP_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "Multi-Harness 编排台", "hideFloatingComposer": True},
            {"type": "global", "title": "Multi-Harness 编排台"},
        ]
    },
}

APP_ONLY_META = {"ui": {"visibility": ["app"]}}


@mcp.resource(
    APP_URI,
    name="Multi-Harness Orchestrator Dashboard",
    mime_type="text/html;profile=mcp-app",
    meta={"ui": {"prefersBorder": False}},
)
def dashboard_html() -> str:
    if APP_HTML_PATH.is_file():
        return APP_HTML_PATH.read_text(encoding="utf-8")
    return "<html><body style='background:#060a13;color:#eef3fb;font-family:sans-serif;padding:24px;'><h3>app.html not built yet</h3></body></html>"


@mcp.tool(
    name="open_dashboard",
    title="打开 Multi-Harness 编排台",
    meta=PANE_META,
)
def open_dashboard() -> CallToolResult:
    """Open the interactive Multi-Harness Orchestrator particle topology dashboard."""
    try:
        overview = _call_backend("GET", "/api/overview", timeout=10.0)
        ctx = _resolve_runtime_context()
        projs = overview.get("projects") or []
        summary_lines = []
        compact_projects = []
        for p in projs:
            cfg = p.get("config") or {}
            st = p.get("state") or {}
            v = st.get("last_verdict") or {}
            la = p.get("live_activity") or {}
            summary_lines.append(
                f"{cfg.get('id')}: status={st.get('status')}, phase={st.get('active_phase') or '-'}, "
                f"harness={st.get('active_harness') or '-'}, rounds={p.get('total_runs_count', 0)}, "
                f"progress={v.get('progress_pct', 0)}%, checklist={la.get('checklist_done', 0)}/{la.get('checklist_total', 0)}"
            )
            compact_projects.append(
                {
                    "id": cfg.get("id"),
                    "status": st.get("status"),
                    "phase": st.get("active_phase"),
                    "rounds": p.get("total_runs_count", 0),
                    "progress_pct": v.get("progress_pct", 0),
                }
            )
        text = (
            f"Multi-Harness Orchestrator 控制台已就绪（模式: {ctx['mode']}）。\n"
            + ("\n".join(summary_lines) or "当前尚未配置目标 Git 项目，可在控制台点击「⚙ 目录与项目」手动添加。")
        )
        return CallToolResult(
            content=[TextContent(type="text", text=text)],
            structuredContent={"ready": True, "mode": ctx["mode"], "projects": compact_projects},
        )
    except Exception as exc:
        return CallToolResult(
            content=[TextContent(type="text", text=f"打开控制台失败: {exc}")],
            structuredContent={"error": str(exc)},
            isError=True,
        )


@mcp.tool(name="mho_proxy", meta=APP_ONLY_META)
def mho_proxy(method: str = "GET", path: str = "/api/overview", body: dict[str, Any] | None = None) -> CallToolResult:
    """App-only proxy allowing the sandboxed MCP App UI to call local orchestrator REST endpoints & plugin settings."""
    m = method.strip().upper()
    if m not in ("GET", "POST", "DELETE"):
        return CallToolResult(
            content=[TextContent(type="text", text=f"Forbidden method: {method}")],
            structuredContent={"error": f"Forbidden method: {method}"},
            isError=True,
        )
    if (
        not path.startswith("/api/")
        or ".." in path
        or "//" in path
        or not _SAFE_API_PATH_RE.match(path)
    ):
        return CallToolResult(
            content=[TextContent(type="text", text="Forbidden path")],
            structuredContent={"error": "Forbidden path"},
            isError=True,
        )
    try:
        # Handle plugin-level directory/runtime settings locally without touching plugin files
        if path == "/api/plugin/settings":
            data = _resolve_runtime_context() if m == "GET" else _update_plugin_settings(body or {})
            return CallToolResult(content=[TextContent(type="text", text="ok")], structuredContent={"data": data})

        if path == "/api/plugin/launch-supervisor" and m == "POST":
            b = body or {}
            data = _launch_supervisor_flow(
                project_id=str(b.get("project_id") or ""),
                supervisor_agent=str(b.get("supervisor_agent") or "antigravity"),
                model=str(b.get("model") or "flash"),
                start_orchestrator=bool(b.get("start_orchestrator", True)),
                run_preflight=bool(b.get("run_preflight", True)),
                extra_instructions=str(b.get("extra_instructions") or ""),
                use_pstack=bool(b.get("use_pstack", True)),
            )
            return CallToolResult(content=[TextContent(type="text", text="ok")], structuredContent={"data": data})

        if "/events/wait" in path:
            timeout = 40.0
        elif "/test-gate" in path:
            timeout = 190.0
        elif any(
            k in path
            for k in (
                "/gate",
                "/dry-run",
                "/run-once",
                "/interrogate",
                "/iq-check",
                "/cleanup-worktrees",
                "/arena-trigger",
                "/verify-ui",
                "/brain/survey",
                "/approvals/",
            )
        ):
            timeout = 900.0
        else:
            timeout = 20.0
        data = _call_backend(m, path, body=body, timeout=timeout)
        return CallToolResult(
            content=[TextContent(type="text", text="ok")],
            structuredContent={"data": data},
        )
    except Exception as exc:
        return CallToolResult(
            content=[TextContent(type="text", text=str(exc))],
            structuredContent={"error": str(exc)},
            isError=True,
        )


@mcp.tool(name="mho_configure", title="配置编排器目录与端口")
def orchestrator_configure(
    mho_root: str = "",
    base_url: str = "",
    config_path: str = "",
    use_bundled: bool = False,
) -> str:
    """View or update user-level orchestrator directory settings (~/.multi-harness-orchestrator/settings.json). Leave all args empty to inspect current configuration."""
    if not any([mho_root.strip(), base_url.strip(), config_path.strip(), use_bundled]):
        return json.dumps(_resolve_runtime_context(), ensure_ascii=False, indent=2)
    payload: dict[str, Any] = {}
    if use_bundled:
        payload["use_bundled"] = True
    elif mho_root.strip():
        payload["mho_root"] = mho_root.strip()
    if base_url.strip():
        payload["base_url"] = base_url.strip()
    if config_path.strip():
        payload["config_path"] = config_path.strip()
    res = _update_plugin_settings(payload)
    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool(name="mho_manage_project", title="增删改目标 Git 项目目录")
def orchestrator_manage_project(
    action: str = "add",
    project_id: str = "",
    name: str = "",
    repo_path: str = "",
    preset: str = "",
    progress_file: str = "",
    protected_paths: str = "",
    reference_paths: str = "",
    worktree_link_paths: str = "",
    initial_goal: str = "",
    gate_commands_json: str = "",
    max_parallel_batches: int = 0,
    pstack_discipline: bool | None = None,
    default_playbook: str = "",
    merge_mode: str = "",
    brain_enabled: bool | None = None,
) -> str:
    """Add, update, list, or remove target Git project repositories in the orchestrator (action: list | add | update | remove). For action='update', omitted/empty fields preserve existing configuration."""
    act = action.strip().lower()
    if act == "list":
        return json.dumps(_call_backend("GET", "/api/settings"), ensure_ascii=False, indent=2)
    if act == "remove":
        if not project_id.strip():
            raise ValueError("project_id is required for action='remove'")
        return json.dumps(_call_backend("DELETE", f"/api/projects/{project_id.strip()}"), ensure_ascii=False, indent=2)
    if act in ("add", "update"):
        parsed_gates: list[dict[str, Any]] | None = None
        if gate_commands_json.strip():
            raw_gates = json.loads(gate_commands_json)
            if not isinstance(raw_gates, list):
                raise ValueError("gate_commands_json must be a JSON array of gate command objects")
            parsed_gates = raw_gates

        if act == "add":
            if not repo_path.strip():
                raise ValueError("repo_path is required for action='add'")
            payload: dict[str, Any] = {
                "id": project_id.strip(),
                "name": name.strip(),
                "repo_path": repo_path.strip(),
                "progress_file": progress_file.strip() or "PROGRESS.md",
                "protected_paths": [x.strip() for x in protected_paths.split(",") if x.strip()],
                "reference_paths": [x.strip() for x in reference_paths.split(",") if x.strip()],
                "worktree_link_paths": [x.strip() for x in worktree_link_paths.split(",") if x.strip()],
                "initial_goal": initial_goal.strip(),
            }
            if parsed_gates is not None:
                payload["gate_commands"] = parsed_gates
            else:
                payload["preset"] = preset.strip() or "generic_git"
            if max_parallel_batches > 0:
                payload["max_parallel_batches"] = max(1, min(6, int(max_parallel_batches)))
            if pstack_discipline is not None:
                payload["pstack_discipline"] = bool(pstack_discipline)
            if default_playbook.strip():
                payload["default_playbook"] = default_playbook.strip()
            if merge_mode.strip():
                payload["merge_mode"] = merge_mode.strip().lower()
            if brain_enabled is not None:
                payload["brain_enabled"] = bool(brain_enabled)
        else:
            if not project_id.strip() and not repo_path.strip():
                raise ValueError("project_id (or repo_path) is required for action='update'")
            payload = {}
            if project_id.strip():
                payload["id"] = project_id.strip()
            if name.strip():
                payload["name"] = name.strip()
            if repo_path.strip():
                payload["repo_path"] = repo_path.strip()
            if preset.strip():
                payload["preset"] = preset.strip()
            if progress_file.strip():
                payload["progress_file"] = progress_file.strip()
            if protected_paths.strip():
                payload["protected_paths"] = [x.strip() for x in protected_paths.split(",") if x.strip()]
            if reference_paths.strip():
                payload["reference_paths"] = [x.strip() for x in reference_paths.split(",") if x.strip()]
            if worktree_link_paths.strip():
                payload["worktree_link_paths"] = [x.strip() for x in worktree_link_paths.split(",") if x.strip()]
            if initial_goal.strip():
                payload["initial_goal"] = initial_goal.strip()
            if parsed_gates is not None:
                payload["gate_commands"] = parsed_gates
            if max_parallel_batches > 0:
                payload["max_parallel_batches"] = max(1, min(6, int(max_parallel_batches)))
            if pstack_discipline is not None:
                payload["pstack_discipline"] = bool(pstack_discipline)
            if default_playbook.strip():
                payload["default_playbook"] = default_playbook.strip()
            if merge_mode.strip():
                payload["merge_mode"] = merge_mode.strip().lower()
            if brain_enabled is not None:
                payload["brain_enabled"] = bool(brain_enabled)
        return json.dumps(_call_backend("POST", "/api/projects", payload), ensure_ascii=False, indent=2)
    raise ValueError(f"Unsupported action: {action}")


@mcp.tool(name="mho_overview", title="查询编排器实时状态")
def orchestrator_overview() -> str:
    """Fetch live overview of all harnesses, ZCode key pool, projects, progress, live step telemetry, and recent runs."""
    data = _call_backend("GET", "/api/overview", timeout=10.0)
    return json.dumps(data, ensure_ascii=False, indent=2)


@mcp.tool(name="orchestrator_action", title="执行项目编排操作")
def orchestrator_action(
    project_id: str,
    action: str,
    text: str = "",
    enabled: bool = False,
    live_auditor: bool = False,
    harness: str = "",
    batch_id: str = "",
) -> str:
    """Run an orchestrator action: preflight | optimize-dag | gate | dry-run | run-once | start | pause | stop | burst | steering | reset-cooldown | codex-iq | interrogate | bombadil-fuzz | brain-survey | verify-ui | approve-merge | reject-merge | cleanup-worktrees | arena-race | arena-best-of | budget | retry-blocked | arena-blocked | retry-all-blocked."""
    act = action.strip().lower()
    if act == "preflight":
        res = _call_backend("POST", f"/api/projects/{project_id}/preflight", timeout=20.0)
    elif act == "optimize-dag":
        res = _call_backend("POST", f"/api/projects/{project_id}/optimize-dag", timeout=20.0)
    elif act == "gate":
        res = _call_backend("POST", f"/api/projects/{project_id}/gate", timeout=300.0)
    elif act == "dry-run":
        res = _call_backend("POST", f"/api/projects/{project_id}/dry-run", {"live_auditor": live_auditor}, timeout=300.0)
    elif act == "run-once":
        body = {"batch_id": batch_id.strip()} if batch_id.strip() else None
        res = _call_backend("POST", f"/api/projects/{project_id}/run-once", body, timeout=1800.0)
    elif act == "start":
        res = _call_backend("POST", f"/api/projects/{project_id}/start")
    elif act == "pause":
        res = _call_backend("POST", f"/api/projects/{project_id}/pause")
    elif act == "stop":
        res = _call_backend("POST", f"/api/projects/{project_id}/stop")
    elif act == "burst":
        res = _call_backend("POST", f"/api/projects/{project_id}/burst", {"enabled": enabled})
    elif act == "steering":
        res = _call_backend("POST", f"/api/projects/{project_id}/steering", {"text": text})
    elif act == "reset-cooldown":
        target = harness.strip() or project_id.strip()
        res = _call_backend("POST", f"/api/harnesses/{target}/reset-cooldown")
    elif act == "codex-iq":
        res = _call_backend("POST", "/api/harnesses/codex/iq-check", timeout=180.0)
    elif act == "interrogate":
        res = _call_backend("POST", f"/api/projects/{project_id}/interrogate", {"scope_ref": text.strip(), "mode": "adversarial"}, timeout=900.0)
    elif act == "bombadil-fuzz":
        res = _call_backend(
            "POST",
            f"/api/projects/{project_id}/interrogate",
            {"mode": "bombadil_fuzz", "url": text.strip(), "duration_seconds": 45},
            timeout=900.0,
        )
    elif act == "brain-survey":
        res = _call_backend("POST", f"/api/projects/{project_id}/brain/survey", timeout=120.0)
    elif act == "verify-ui":
        res = _call_backend("POST", f"/api/projects/{project_id}/verify-ui", {"force": True, "keep_screenshots": bool(enabled)}, timeout=300.0)
    elif act == "approve-merge":
        aid = batch_id.strip() or text.strip()
        if not aid:
            raise ValueError("approval_id (pass via batch_id or text) is required for approve-merge")
        res = _call_backend("POST", f"/api/projects/{project_id}/approvals/{aid}/approve", timeout=120.0)
    elif act == "reject-merge":
        aid = batch_id.strip()
        if not aid:
            raise ValueError("approval_id (pass via batch_id) is required for reject-merge")
        res = _call_backend("POST", f"/api/projects/{project_id}/approvals/{aid}/reject", {"steering": text.strip()}, timeout=60.0)
    elif act == "cleanup-worktrees":
        res = _call_backend("POST", f"/api/projects/{project_id}/cleanup-worktrees", timeout=120.0)
    elif act in ("arena-race", "arena-best-of"):
        if not batch_id.strip():
            raise ValueError("batch_id is required for arena-race / arena-best-of")
        strat = "arena_best_of" if act == "arena-best-of" else "arena_race"
        res = _call_backend(
            "POST",
            f"/api/projects/{project_id}/arena-trigger",
            {"batch_id": batch_id.strip(), "strategy": strat},
            timeout=60.0,
        )
    elif act == "budget":
        res = _call_backend("POST", "/api/settings/budget", {"budget": text.strip() or "large"})
    elif act in ("retry-blocked", "arena-blocked", "retry-all-blocked"):
        sub_act = "arena" if act == "arena-blocked" else ("retry_all" if act == "retry-all-blocked" else "retry")
        res = _call_backend(
            "POST",
            f"/api/projects/{project_id}/needs-you/resolve",
            {"action": sub_act, "batch_id": batch_id.strip(), "steering": text.strip(), "auto_start": bool(enabled)},
            timeout=30.0,
        )
    else:
        raise ValueError(f"Unsupported action: {action}")
    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool(name="mho_launch_supervisor", title="选定主 Agent 新起跟踪会话并启动任务")
def mho_launch_supervisor(
    project_id: str,
    supervisor_agent: str = "antigravity",
    model: str = "flash",
    start_orchestrator: bool = True,
    run_preflight: bool = True,
    extra_instructions: str = "",
    use_pstack: bool = True,
) -> str:
    """Select a Master Supervisor Agent (antigravity | agy | codex | dsh | none), spawn a fresh tracking conversation (via Antigravity ConversationService when available), optionally inject pstack synergy guidance, and run preflight + start the orchestrator loop. No hard token/USD caps and no third-party notifications."""
    res = _launch_supervisor_flow(
        project_id=project_id,
        supervisor_agent=supervisor_agent,
        model=model,
        start_orchestrator=start_orchestrator,
        run_preflight=run_preflight,
        extra_instructions=extra_instructions,
        use_pstack=use_pstack,
    )
    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool(name="mho_watch_events", title="监听项目原生事件流（主会话跟踪）")
def mho_watch_events(
    project_id: str,
    after_seq: int = 0,
    wait_seconds: int = 25,
    limit: int = 50,
) -> str:
    """Long-poll native lifecycle events (task_started, round_merged, round_reverted, arena_triggered, human_blocked, paused, done) for Master Supervisor Agent tracking sessions without third-party webhooks."""
    ws = max(0, min(30, int(wait_seconds)))
    lim = max(1, min(100, int(limit)))
    res = _call_backend(
        "GET",
        f"/api/projects/{project_id.strip()}/events/wait?after_seq={max(0, int(after_seq))}&timeout={ws}&limit={lim}",
        timeout=float(ws + 15),
    )
    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool(name="mho_set_roles", title="配置五岗位异构、并发与护栏")
def mho_set_roles(
    project_id: str,
    mode: str = "role_heterogeneous",
    strict_heterogeneous: bool = True,
    backend_worker: str = "",
    backend_worker_model: str = "",
    frontend_worker: str = "",
    frontend_worker_model: str = "",
    fallback_worker: str = "",
    fallback_worker_model: str = "",
    backend_auditor: str = "",
    backend_auditor_model: str = "",
    frontend_auditor: str = "",
    frontend_auditor_model: str = "",
    max_parallel_batches: int = 0,
    guard_ports: str = "",
    cutoff_time: str = "",
) -> str:
    """Flexibly bind any harness (dsh/zcode/codex/agy) + optional model override to the 5 logical role slots (including fallback_worker), plus max_parallel_batches (1-6), guard_ports (comma-separated), and daily cutoff_time (HH:MM)."""
    payload: dict[str, Any] = {
        "mode": mode.strip() or "role_heterogeneous",
        "strict_heterogeneous": strict_heterogeneous,
    }
    roles: dict[str, dict[str, str]] = {}
    for key, h_val, m_val in (
        ("backend_worker", backend_worker, backend_worker_model),
        ("frontend_worker", frontend_worker, frontend_worker_model),
        ("fallback_worker", fallback_worker, fallback_worker_model),
        ("backend_auditor", backend_auditor, backend_auditor_model),
        ("frontend_auditor", frontend_auditor, frontend_auditor_model),
    ):
        if h_val.strip() or m_val.strip():
            slot: dict[str, str] = {}
            if h_val.strip():
                slot["harness"] = h_val.strip().lower()
            if m_val.strip():
                slot["model"] = m_val.strip()
            roles[key] = slot
    if roles:
        payload["roles"] = roles
    if max_parallel_batches > 0:
        payload["max_parallel_batches"] = max(1, min(6, int(max_parallel_batches)))
    if guard_ports.strip():
        ports = [int(x.strip()) for x in guard_ports.split(",") if x.strip().isdigit()]
        payload["guard_ports"] = ports
    if cutoff_time.strip() or cutoff_time == "":
        if cutoff_time.strip():
            payload["cutoff_time"] = cutoff_time.strip()
    res = _call_backend("POST", f"/api/projects/{project_id}/routing", payload)
    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool(name="mho_batches", title="管理有序子批队列与白名单")
def mho_batches(
    project_id: str,
    action: str = "list",
    batches_json: str = "",
    batch_id: str = "",
    status: str = "",
    playbook: str = "",
    resume_batch_id: str = "",
) -> str:
    """List, save, or update ordered sub-batches with allowed_paths scope guard and pstack playbook (action: list | save | update)."""
    act = action.strip().lower()
    if act == "list":
        res = _call_backend("GET", f"/api/projects/{project_id}/batches")
        return json.dumps(res, ensure_ascii=False, indent=2)
    if act == "save":
        parsed = json.loads(batches_json) if batches_json.strip() else []
        if isinstance(parsed, dict) and "batches" in parsed:
            parsed = parsed["batches"]
        if not isinstance(parsed, list):
            raise ValueError("batches_json must be a JSON array of batch objects")
        payload: dict[str, Any] = {"batches": parsed}
        if resume_batch_id.strip():
            payload["resume_batch_id"] = resume_batch_id.strip()
        res = _call_backend("POST", f"/api/projects/{project_id}/batches", payload)
        return json.dumps(res, ensure_ascii=False, indent=2)
    if act == "update":
        if not batch_id.strip():
            raise ValueError("batch_id is required for action='update'")
        payload = {}
        if status.strip():
            payload["status"] = status.strip()
        if playbook.strip():
            payload["playbook"] = playbook.strip()
        res = _call_backend("POST", f"/api/projects/{project_id}/batches/{batch_id.strip()}", payload)
        return json.dumps(res, ensure_ascii=False, indent=2)
    raise ValueError(f"Unsupported action: {action}")


@mcp.tool(name="mho_handoff", title="生成班次交接报告")
def mho_handoff(project_id: str) -> str:
    """Generate a Markdown + structured shift handoff report (HEAD, merges/rollbacks, token ledger, sub-batches, next slice, cutoff)."""
    res = _call_backend("GET", f"/api/projects/{project_id}/handoff", timeout=20.0)
    return str(res.get("markdown") or json.dumps(res, ensure_ascii=False, indent=2))


@mcp.tool(name="mho_switch_primary", title="切换主力执行 Worker")
def orchestrator_switch_primary(project_id: str, primary_worker: str) -> str:
    """Switch primary_worker for a project (e.g. 'dsh' <-> 'zcode') and persist to config.yaml."""
    res = _call_backend("POST", f"/api/projects/{project_id}/routing", {"primary_worker": primary_worker})
    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool(name="mho_update_model", title="快捷更新节点模型")
def orchestrator_update_model(
    harness: str,
    model: str,
    effort: str = "",
    provider: str = "",
    base_url: str = "",
    api_key_env: str = "",
) -> str:
    """Update model/provider/effort for 'dsh', 'codex', or 'agy' live and persist to config.yaml. Leave unused fields empty."""
    payload: dict[str, Any] = {"model": model}
    if harness == "dsh":
        if effort:
            payload["reasoning_effort"] = effort
        if provider:
            payload["provider"] = provider
        if base_url:
            payload["base_url"] = base_url
        if api_key_env:
            payload["api_key_env"] = api_key_env
    else:
        if effort:
            payload["effort"] = effort
    res = _call_backend("POST", f"/api/harnesses/{harness}/config", payload)
    return json.dumps(res, ensure_ascii=False, indent=2)


@mcp.tool(name="orchestrator_logs", title="查看实时日志与进度文档")
def orchestrator_logs(project_id: str, kind: str = "worker", tail: int = 120) -> str:
    """Read latest worker/auditor log lines (including live dsh step trace) or project PROGRESS.md when kind='progress'."""
    k = kind.strip().lower()
    if k == "progress":
        ov = _call_backend("GET", "/api/overview", timeout=10.0)
        for p in ov.get("projects") or []:
            cfg = p.get("config") or {}
            if cfg.get("id") == project_id:
                pf_name = str(cfg.get("progress_file") or "PROGRESS.md").strip() or "PROGRESS.md"
                pf = Path(cfg.get("repo_path", "")) / pf_name
                if pf.is_file():
                    lines = pf.read_text(encoding="utf-8", errors="replace").splitlines()
                    return "\n".join(lines[-max(20, min(tail, 400)) :])
                return f"{pf_name} not found."
        raise ValueError(f"Unknown project: {project_id}")
    res = _call_backend("GET", f"/api/projects/{project_id}/logs/latest?kind={k}&tail={max(10, min(tail, 400))}")
    return "\n".join(res.get("lines") or []) or "(暂无日志)"


@mcp.tool(name="orchestrator_doctor", title="检查 Harness 环境与探活")
def orchestrator_doctor(live_probe: bool = False, harness: str = "all") -> str:
    """Run orchestrator CLI doctor check (and optional isolated read-only PONG live probe)."""
    ctx = _resolve_runtime_context()
    runtime_dir = Path(ctx["runtime_dir"]) if ctx["runtime_dir"] else None
    if not runtime_dir or not (runtime_dir / "orchestrator" / "cli.py").is_file():
        raise RuntimeError(f"Orchestrator runtime not found (mode={ctx['mode']}). Use orchestrator_configure to set mho_root or use_bundled=True.")
    cmd = [sys.executable, "-m", "orchestrator.cli"]
    if ctx.get("config_path"):
        cmd.extend(["--config", ctx["config_path"]])
    cmd.append("doctor")
    if live_probe:
        cmd.extend(["--live-probe", "--harness", harness.strip() or "all"])
    res = subprocess.run(
        cmd,
        cwd=str(runtime_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180 if live_probe else 30,
        creationflags=_NO_WINDOW_FLAGS,
    )
    if res.returncode != 0:
        raise RuntimeError((res.stderr or res.stdout or "doctor failed")[-800:])
    return res.stdout.strip()


if __name__ == "__main__":
    mcp.run(transport="stdio")
