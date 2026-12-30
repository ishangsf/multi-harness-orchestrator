from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
RUNTIME_DIR = PLUGIN_ROOT / "runtime"

# Files/dirs copied from orchestrator source repo into plugin's bundled runtime/
SYNC_DIRS = ("orchestrator", "schemas", "web", "tests")
SYNC_FILES = ("config.example.yaml", "requirements.txt", "THIRD_PARTY_LICENSES.md")
EXCLUDE_NAMES = {"__pycache__", ".pytest_cache", ".git", "state", "config.yaml", ".DS_Store"}
# Generic secret & personal home-path regexes (zero hardcoded personal usernames or key prefixes!)
SECRET_LEAK_REGEXES = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
)


def _ignore_patterns(_dir: str, names: list[str]) -> set[str]:
    out = set()
    for n in names:
        if n in EXCLUDE_NAMES or n.endswith(".pyc") or n.endswith(".pyo"):
            out.add(n)
    return out


def sync_runtime(src_repo: Path) -> None:
    if not (src_repo / "orchestrator" / "cli.py").is_file():
        raise RuntimeError(f"Invalid orchestrator source repo: {src_repo}")
    if RUNTIME_DIR.exists():
        shutil.rmtree(RUNTIME_DIR)
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    for d in SYNC_DIRS:
        s = src_repo / d
        if s.is_dir():
            shutil.copytree(s, RUNTIME_DIR / d, ignore=_ignore_patterns)
    for f in SYNC_FILES:
        s = src_repo / f
        if s.is_file():
            shutil.copy2(s, RUNTIME_DIR / f)
    print(f"OK: synced clean runtime into {RUNTIME_DIR}")


def audit_no_leaks(extra_forbidden: list[str] | None = None) -> list[str]:
    hits: list[str] = []
    text_exts = {".py", ".json", ".md", ".yaml", ".yml", ".ts", ".js", ".html", ".svg", ".txt"}
    home_str = str(Path.home())
    dynamic_forbidden = [
        home_str,
        home_str.replace("\\", "/"),
        *(extra_forbidden or []),
    ]
    dynamic_forbidden = [s for s in dynamic_forbidden if len(s) >= 6]
    for p in PLUGIN_ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(part in EXCLUDE_NAMES for part in p.parts):
            continue
        if p.suffix.lower() not in text_exts:
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        low = content.lower()
        for bad in dynamic_forbidden:
            if bad.lower() in low:
                hits.append(f"{p.relative_to(PLUGIN_ROOT)} contains local path '{bad}'")
        for pat in SECRET_LEAK_REGEXES:
            m = pat.search(content)
            if m:
                hits.append(f"{p.relative_to(PLUGIN_ROOT)} matches secret pattern {pat.pattern}")
    return hits


def export_zip(out_zip: Path) -> Path:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    if out_zip.exists():
        out_zip.unlink()
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(PLUGIN_ROOT.rglob("*")):
            if not p.is_file():
                continue
            if any(part in EXCLUDE_NAMES for part in p.parts):
                continue
            if p.suffix.lower() in (".pyc", ".pyo"):
                continue
            arcname = Path("multi-harness-orchestrator") / p.relative_to(PLUGIN_ROOT)
            zf.write(p, arcname.as_posix())
    return out_zip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bundle self-contained runtime, rebuild app.html, audit leaks, and export shareable plugin zip.")
    parser.add_argument("--src", required=True, help="Source orchestrator repository directory")
    parser.add_argument("--out", required=True, help="Output shareable zip path")
    args = parser.parse_args(argv)

    src_repo = Path(args.src).expanduser().resolve()
    out_zip = Path(args.out).expanduser().resolve()

    sync_runtime(src_repo)
    env = os.environ.copy()
    env.pop("MHO_ROOT", None)  # Force build_app.py to build from bundled runtime/web/index.html
    subprocess.run([sys.executable, str(PLUGIN_ROOT / "scripts" / "build_app.py")], check=True, env=env)

    leaks = audit_no_leaks(extra_forbidden=[str(src_repo), str(src_repo).replace("\\", "/")])
    if leaks:
        print("ERROR: Personal path or secret leaks detected:", file=sys.stderr)
        for item in leaks:
            print("  -", item, file=sys.stderr)
        return 1

    zip_path = export_zip(out_zip)
    print(f"OK: verified 0 leaks and exported shareable plugin archive: {zip_path} ({zip_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
