from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import uvicorn

from .config_loader import load_config, resolve_git_exe, resolve_node_exe
from .engine import OrchestratorEngine
from .models import ALL_HARNESSES
from .web import create_app


def _ensure_tool_paths() -> None:
    """Ensure full Windows system/user PATH plus node/git/powershell are present even when launched from stripped MCP hosts."""
    if os.name != "nt":
        return
    cur = os.environ.get("PATH", "")
    parts = [p for p in cur.split(os.pathsep) if p]
    seen = {os.path.normcase(os.path.abspath(p)) for p in parts if os.path.isdir(p)}
    candidates: list[str] = []
    # Guaranteed core Windows & toolchain directories
    win_dir = os.environ.get("SystemRoot") or r"C:\Windows"
    candidates.extend([
        os.path.join(win_dir, "System32", "WindowsPowerShell", "v1.0"),
        os.path.join(win_dir, "System32"),
        win_dir,
        os.path.join(win_dir, "System32", "Wbem"),
        r"C:\Program Files\nodejs",
        r"C:\Program Files\Git\cmd",
        str(Path.home() / "AppData" / "Roaming" / "npm"),
    ])
    for exe in (resolve_node_exe(), resolve_git_exe()):
        if exe and os.path.isfile(exe):
            candidates.append(str(Path(exe).resolve().parent))
    # Also merge Machine & User PATH from Windows Registry so stripped MCP environments never lose standard CLIs
    try:
        import winreg

        for root, subkey in (
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            (winreg.HKEY_CURRENT_USER, r"Environment"),
        ):
            try:
                with winreg.OpenKey(root, subkey) as k:
                    val, _ = winreg.QueryValueEx(k, "Path")
                    if isinstance(val, str):
                        for entry in val.split(os.pathsep):
                            expanded = os.path.expandvars(entry.strip().strip('"'))
                            if expanded:
                                candidates.append(expanded)
            except OSError:
                pass
    except Exception:
        pass
    added: list[str] = []
    for d in candidates:
        if d and os.path.isdir(d):
            norm = os.path.normcase(os.path.abspath(d))
            if norm not in seen:
                seen.add(norm)
                added.append(d)
    if added:
        os.environ["PATH"] = os.pathsep.join(parts + added)


def _print_json(data: object) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    _ensure_tool_paths()
    parser = argparse.ArgumentParser(prog="multi-harness-orchestrator")
    parser.add_argument("--config", default=None, help="Path to config.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check installed CLIs, repos, and optional live probes")
    p_doc.add_argument("--live-probe", action="store_true", help="Run read-only temp-dir probes for installed harnesses")
    p_doc.add_argument("--harness", default="all", help="Specific harness to probe (dsh|agy|zcode|codex|all)")

    p_gate = sub.add_parser("gate", help="Run read-only 0-token hard gates")
    p_gate.add_argument("--project", default="all", help="Project ID or 'all'")

    p_dry = sub.add_parser("dry-run", help="Run read-only dry-run (gates + prompts + optional live auditor)")
    p_dry.add_argument("--project", required=True)
    p_dry.add_argument("--live-auditor", action="store_true")

    p_once = sub.add_parser("run-once", help="Run one bounded Worker + Hard Gate + Independent Judge round")
    p_once.add_argument("--project", required=True)

    p_loop = sub.add_parser("loop", help="Run continuous stateless Ralph Loop until done or human_blocked")
    p_loop.add_argument("--project", required=True)

    p_web = sub.add_parser("web", help="Start FastAPI Web Dashboard")
    p_web.add_argument("--host", default=None)
    p_web.add_argument("--port", type=int, default=None)

    p_iq = sub.add_parser("iq-check", help="Run dynamic Codex closed-book reasoning probe")
    p_iq.add_argument("--confirm", action="store_true", help="Auto re-probe once on suspect score")

    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    engine = OrchestratorEngine(cfg)

    if args.command == "doctor":
        bins = engine.harnesses.binary_info()
        repos = {
            pid: {
                "exists": Path(pcfg.repo_path).is_dir(),
                "repo_path": pcfg.repo_path,
                "gate_commands": len(pcfg.gate_commands),
            }
            for pid, pcfg in cfg.projects.items()
        }
        report: dict[str, object] = {
            "git": resolve_git_exe() or "",
            "node": resolve_node_exe(cfg.harnesses.zcode_node_exe) or "",
            "harnesses": bins,
            "projects": repos,
        }
        if args.live_probe:
            targets = list(ALL_HARNESSES) if args.harness == "all" else [args.harness]
            probes: dict[str, object] = {}
            with tempfile.TemporaryDirectory(prefix="orch-probe-", ignore_cleanup_errors=True) as td:
                td_path = Path(td)
                for h in targets:
                    if bins.get(h, {}).get("installed"):
                        probes[h] = engine.harnesses.probe_harness(h, td_path / h)
                    else:
                        probes[h] = {"ok": False, "skipped": True, "detail": "not installed"}
            report["live_probes"] = probes
        _print_json(report)
        return 0

    if args.command == "gate":
        targets = list(cfg.projects.keys()) if args.project == "all" else [args.project]
        _print_json({pid: engine.run_gate_only(pid) for pid in targets})
        return 0

    if args.command == "dry-run":
        _print_json(engine.run_dry_run(args.project, live_auditor=args.live_auditor))
        return 0

    if args.command == "run-once":
        _print_json(engine.run_single_round(args.project).to_dict())
        return 0

    if args.command == "loop":
        engine.start_loop(args.project)
        t = engine._threads.get(args.project)
        if t:
            t.join()
        return 0

    if args.command == "iq-check":
        res = engine.run_codex_iq_check(confirm_on_suspect=bool(args.confirm), trigger="manual_cli")
        _print_json(res)
        return 0 if res.get("status") == "pass" else 1

    if args.command == "web":
        app = create_app(args.config)
        uvicorn.run(app, host=args.host or cfg.server.host, port=args.port or cfg.server.port, log_level="info")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
