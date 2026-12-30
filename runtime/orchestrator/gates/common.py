from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..config_loader import resolve_git_exe

_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0


def check_disk_free_gb(path: str | Path) -> float:
    p = Path(path)
    target = p if p.exists() else p.anchor or Path.cwd()
    usage = shutil.disk_usage(str(target))
    return round(usage.free / (1024**3), 2)


def _run_git(repo_path: str, args: list[str], timeout: int = 20) -> str:
    git_exe = resolve_git_exe() or "git"
    try:
        res = subprocess.run(
            [git_exe, "-C", repo_path, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW_FLAGS,
        )
    except Exception:
        return ""
    if res.returncode != 0:
        return ""
    return res.stdout.strip()


def collect_git_snapshot(repo_path: str) -> dict[str, Any]:
    branch = _run_git(repo_path, ["rev-parse", "--abbrev-ref", "HEAD"])
    head = _run_git(repo_path, ["rev-parse", "HEAD"])
    short_head = _run_git(repo_path, ["rev-parse", "--short=10", "HEAD"])
    log_raw = _run_git(repo_path, ["log", "-n", "10", "--format=%h|%ci|%s"])
    commits: list[dict[str, str]] = []
    for line in log_raw.splitlines():
        parts = line.split("|", 2)
        if len(parts) == 3:
            commits.append({"hash": parts[0], "time": parts[1], "subject": parts[2]})

    porcelain = _run_git(repo_path, ["status", "--porcelain"])
    tracked_dirty = 0
    untracked = 0
    for line in porcelain.splitlines():
        if not line:
            continue
        if line.startswith("??"):
            untracked += 1
        else:
            tracked_dirty += 1

    return {
        "branch": branch,
        "head": head,
        "short_head": short_head,
        "tracked_dirty_count": tracked_dirty,
        "untracked_count": untracked,
        "recent_commits": commits,
    }


def collect_git_diff_between(
    repo_path: str,
    head_before: str,
    head_after: str,
    max_patch_chars: int = 9000,
) -> str:
    """Collect commit log, full diff stat, and prioritized source/test patch hunks for independent audit."""
    sections: list[str] = []
    if head_before and head_after and head_before != head_after:
        commits = _run_git(repo_path, ["log", "--oneline", f"{head_before}..{head_after}"])
        stat = _run_git(repo_path, ["diff", "--stat", f"{head_before}..{head_after}"])
        sections.append(f"Commits:\n{commits}\n\nDiff stat:\n{stat}".strip())
        # Include concise unified diff excluding lockfiles & minified bundles so auditor inspects real code changes
        patch = _run_git(
            repo_path,
            [
                "diff",
                "--unified=2",
                f"{head_before}..{head_after}",
                "--",
                ".",
                ":(exclude)*package-lock.json",
                ":(exclude)*yarn.lock",
                ":(exclude)*pnpm-lock.yaml",
                ":(exclude)*/dist/*",
                ":(exclude)*.min.js",
                ":(exclude)*.min.css",
            ],
            timeout=25,
        )
        if patch:
            if len(patch) > max_patch_chars:
                patch = patch[:max_patch_chars] + f"\n... (diff truncated at {max_patch_chars} chars; use read_file for full files)"
            sections.append(f"Key Diff Hunks:\n{patch}")

    # Also capture uncommitted working-tree diff when present so aborted/dirty rounds are auditable
    dirty_stat = _run_git(repo_path, ["diff", "--stat", "HEAD"])
    if dirty_stat:
        dirty_patch = _run_git(repo_path, ["diff", "--unified=2", "HEAD"], timeout=20)
        if len(dirty_patch) > 3500:
            dirty_patch = dirty_patch[:3500] + "\n... (uncommitted diff truncated)"
        sections.append(f"Uncommitted Working-Tree Diff Stat:\n{dirty_stat}\n\nUncommitted Hunks:\n{dirty_patch}")

    return "\n\n".join(sections).strip() if sections else "(no new commits or working-tree changes)"
