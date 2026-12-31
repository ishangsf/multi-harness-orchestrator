from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .state_store import atomic_write_text, now_iso

_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0

_DEFAULT_BOMBADIL_SPEC = """// Auto-generated universal UI safety properties for Multi-Harness Orchestrator Interrogate Fuzzing
import { always, now } from "@antithesishq/bombadil";

export const noUncaughtPageErrors = always(() => {
  const errs = (window as any).__mhoPageErrors || [];
  return errs.length === 0;
});

export const rootNotBlank = always(() => {
  const body = document.body;
  return Boolean(body && body.innerText && body.innerText.trim().length > 0);
});
"""


def detect_bombadil_cli(configured: str = "") -> dict[str, Any]:
    """Dynamically probe for Antithesis Bombadil CLI without hardcoded local paths."""
    cands: list[str] = []
    if configured and Path(configured).is_file():
        cands.append(configured)
    for name in ("bombadil", "bombadil.exe", "bombadil.cmd"):
        found = shutil.which(name)
        if found:
            cands.append(found)
    if cands:
        exe = cands[0]
        ver = ""
        try:
            r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=6, creationflags=_NO_WINDOW_FLAGS)
            if r.returncode == 0:
                ver = (r.stdout or r.stderr or "").strip().splitlines()[0][:80]
        except Exception:
            pass
        return {"installed": True, "exe": exe, "version": ver}
    return {
        "installed": False,
        "exe": "",
        "version": "",
        "install_hint": "安装 Antithesis Bombadil（https://github.com/antithesishq/bombadil）后即可在 Interrogate 弹窗一键启动自主 UI Fuzzing 挑刺。",
    }


def parse_bombadil_output(raw_output: str, trace_path: Path | None = None) -> dict[str, Any]:
    """Parse Bombadil property violations & shrunk minimal counterexample action sequences."""
    text = str(raw_output or "")
    violations: list[dict[str, Any]] = []

    # 1. Prefer structured JSON trace file when produced by Bombadil
    if trace_path is not None and trace_path.is_file():
        try:
            raw_json = json.loads(trace_path.read_text(encoding="utf-8", errors="replace"))
            items = raw_json.get("violations") if isinstance(raw_json, dict) else (raw_json if isinstance(raw_json, list) else [])
            for v in (items or []):
                if not isinstance(v, dict):
                    continue
                prop = str(v.get("property") or v.get("name") or "invariant_violation").strip()
                steps = [str(s).strip() for s in (v.get("steps") or v.get("trace") or v.get("minimal_steps") or []) if str(s).strip()]
                violations.append(
                    {
                        "title": f"Bombadil 属性违例: {prop}",
                        "property": prop,
                        "minimal_steps": steps[:20],
                        "step_count": len(steps),
                        "observed_output": str(v.get("error") or v.get("summary") or f"violated in {len(steps)} shrunk steps")[:320],
                        "adversary": "bombadil",
                    }
                )
        except Exception:
            pass

    # 2. Text output fallback parser (Violation / Property failed + Shrunk / Minimal trace steps)
    if not violations and text.strip():
        prop_matches = re.findall(
            r"(?im)(?:property|invariant)\s+[`'\"']?([A-Za-z0-9_.-]+)[`'\"']?\s+(?:violated|failed)|violation\s*:\s*([^\n]+)",
            text,
        )
        step_lines = [
            m.group(1).strip()
            for m in re.finditer(r"(?m)^\s*(?:\d+[\.\)]\s+|step\s+\d+\s*:\s*|->\s*)(.+)$", text)
            if m.group(1).strip()
        ]
        for pm in prop_matches:
            prop = (pm[0] or pm[1] or "ui_property").strip()[:120]
            violations.append(
                {
                    "title": f"Bombadil 属性违例: {prop}",
                    "property": prop,
                    "minimal_steps": step_lines[:15],
                    "step_count": len(step_lines[:15]),
                    "observed_output": f"Bombadil 在自主状态探索中捕获违例 `{prop}`"
                    + (f"（最小复现 {len(step_lines[:15])} 步）" if step_lines else ""),
                    "adversary": "bombadil",
                }
            )

    return {
        "violations": violations,
        "violations_count": len(violations),
        "raw_tail": text[-1200:],
    }


def run_bombadil_ui_fuzz(
    *,
    url: str,
    repo_path: str | Path,
    state_project_dir: str | Path,
    duration_seconds: int = 45,
    spec_file: str = "",
) -> dict[str, Any]:
    """Run Antithesis Bombadil autonomous UI property fuzzing in Interrogate mode with shrunk trace extraction."""
    target_url = str(url or "").strip()
    if not target_url:
        raise ValueError("Bombadil UI Fuzzing 需要指定目标页面 URL（或在项目 verify_profile 中配置 base_url）")

    info = detect_bombadil_cli()
    if not info["installed"]:
        return {
            "mode": "bombadil_fuzz",
            "installed": False,
            "url": target_url,
            "verified_findings": [],
            "dropped_total": 0,
            "adversaries": ["bombadil"],
            "install_hint": info["install_hint"],
            "summary": "本机未检测到 Bombadil CLI：" + info["install_hint"],
        }

    dur = max(15, min(180, int(duration_seconds or 45)))
    sdir = Path(state_project_dir).resolve() / "bombadil"
    sdir.mkdir(parents=True, exist_ok=True)
    trace_file = sdir / f"trace_{int(__import__('time').time())}.json"

    spec_p: Path | None = None
    if spec_file.strip():
        cand = Path(spec_file.strip())
        spec_p = cand if cand.is_absolute() else (Path(repo_path).resolve() / cand)
        if not spec_p.is_file():
            raise ValueError(f"指定的 Bombadil spec 文件不存在: {spec_p}")
    else:
        spec_p = sdir / "default_safety_spec.ts"
        atomic_write_text(spec_p, _DEFAULT_BOMBADIL_SPEC)

    cmd = [
        info["exe"],
        "test",
        target_url,
        "--spec",
        str(spec_p),
        "--duration",
        f"{dur}s",
        "--output",
        str(trace_file),
    ]
    try:
        res = subprocess.run(
            cmd,
            cwd=str(Path(repo_path).resolve()),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=dur + 45,
            creationflags=_NO_WINDOW_FLAGS,
        )
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        parsed = parse_bombadil_output(combined, trace_path=trace_file)
        findings = []
        for v in parsed["violations"]:
            steps_txt = "\n".join(f"  {i + 1}. {st}" for i, st in enumerate(v.get("minimal_steps") or []))
            findings.append(
                {
                    "title": v["title"],
                    "adversary": "bombadil",
                    "exit_code": res.returncode or 1,
                    "repro_command": f"bombadil replay {trace_file.name}" if trace_file.is_file() else f"bombadil test {target_url}",
                    "verified_output": (v.get("observed_output") or "") + (f"\n最小复现路径:\n{steps_txt}" if steps_txt else ""),
                    "minimal_steps": v.get("minimal_steps") or [],
                }
            )
        return {
            "mode": "bombadil_fuzz",
            "installed": True,
            "version": info.get("version", ""),
            "url": target_url,
            "duration_seconds": dur,
            "collected_at": now_iso(),
            "exit_code": res.returncode,
            "scope": f"UI Fuzzing ({target_url} · {dur}s)",
            "adversaries": ["bombadil"],
            "verified_findings": findings,
            "dropped_total": 0,
            "trace_path": str(trace_file) if trace_file.is_file() else "",
            "summary": (
                f"✓ Bombadil 自主探索 {dur}s 零属性违例"
                if not findings and res.returncode == 0
                else f"🚨 Bombadil 捕获 {len(findings)} 项 UI 属性违例（已压缩最小复现序列）"
            ),
        }
    except subprocess.TimeoutExpired:
        return {
            "mode": "bombadil_fuzz",
            "installed": True,
            "url": target_url,
            "duration_seconds": dur,
            "scope": f"UI Fuzzing ({target_url} · {dur}s)",
            "adversaries": ["bombadil"],
            "verified_findings": [],
            "dropped_total": 0,
            "summary": f"Bombadil 执行超过 {dur + 45}s 超时中止",
        }
