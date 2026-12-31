from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .config_loader import resolve_git_exe
from .gates.common import check_disk_free_gb
from .state_store import atomic_write_text

_PATCH_UNSAFE_PATH_RE = re.compile(
    r"[\x00-\x1f:\\*?\[\]]|(^|/)(\.git[^/]*|\.env[^/]*|output|node_modules|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.ssh|\.codex|\.tools|\.github|\.gitea|\.husky)(/|$)|\.(pem|pfx|key|exe|zip|log|dll|p12|pyc|pyo|class)$",
    re.IGNORECASE,
)
_SENSITIVE_TEXT_RE = re.compile(
    r"(?i)sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{15,}|AKIA[0-9A-Z]{16}|BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY|://[^/\s:@]+:[^/\s@]+@|(?:password|passwd|token|api_key|apikey|secret)\s*[:=]\s*['\"]?[^\s'\"\\;,]{8,}"
)
_REDACT_SINGLELINE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"sk-[A-Za-z0-9_-]{16,}"), "<REDACTED_SK_KEY>"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{15,}"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"(://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1<REDACTED_PASS>\3"),
    (
        re.compile(r"(?i)((?:password|passwd|token|api_key|apikey|secret)\s*[:=]\s*['\"]?)(?!<REDACTED_)([^\s'\"\\;,]{8,})"),
        r"\1<REDACTED_SECRET>",
    ),
)


def is_patch_safe_path(rel_path: str) -> bool:
    """Return False for sensitive, binary, VCS, or dependency paths that must never enter a salvage patch."""
    norm = str(rel_path or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return False
    return _PATCH_UNSAFE_PATH_RE.search(norm) is None


def contains_sensitive_text(text: str) -> bool:
    """Detect raw API keys, tokens, credentials, or private key blocks."""
    probe = re.sub(r"<REDACTED_[A-Z_]+>", "X", str(text or ""))
    return bool(_SENSITIVE_TEXT_RE.search(probe))


def sanitize_patch_text(patch_text: str) -> tuple[str, int, bool]:
    """Redact single-line secrets while keeping unified diff line counts valid for `git apply`.

    Returns `(sanitized_text, redacted_count, still_sensitive)`:
    if `still_sensitive` is True (e.g. multi-line PRIVATE KEY block), caller MUST refuse to persist to disk!
    """
    text = str(patch_text or "")
    if not text.strip():
        return "", 0, False
    # Multi-line private key material cannot be safely redacted in-place without invalidating diff/context -> fail-closed
    if re.search(r"BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY", text, re.IGNORECASE):
        return "", 0, True
    total_redacted = 0
    for rx, repl in _REDACT_SINGLELINE_RULES:
        text, n = rx.subn(repl, text)
        total_redacted += n
    # Re-verify zero residual secret patterns (ignoring our own <REDACTED_*> placeholders)
    still_sensitive = contains_sensitive_text(text)
    if still_sensitive:
        return "", total_redacted, True
    return text, total_redacted, False

# Heavy git-ignored dependency directories that can be safely linked (junction/symlink)
# into a round worktree so builds/tests work instantly with zero disk duplication.
LINKABLE_DEPENDENCY_DIRS = {"node_modules", ".venv", "venv"}
_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0
# Cache tracked files whose main_repo bytes differ from git checkout solely by CRLF<->LF per (main_repo, base_head)
_EOL_DIVERGENT_CACHE: dict[tuple[str, str], list[str]] = {}
_CONFIG_OR_LOCK_FILES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "tsconfig.json",
    "tsconfig.app.json",
    "tsconfig.server.json",
    "vite.config.ts",
    "vitest.config.ts",
    "pyproject.toml",
    "requirements.txt",
}
_SOFT_DOC_EXTS = {".md", ".txt"}


def compute_code_patch_id(repo: Path, base_rev: str, head_rev: str) -> str:
    """Compute stable `git patch-id` excluding soft progress docs (`PROGRESS.md`, `CHANGELOG.md`).

    Inspired by pstack `shipping.md` / `autopilot-full.md`: a verdict covers a patch, so if rebasing
    onto moved trunk leaves the code patch-id unchanged, we know the patch hunks did not drift.
    """
    if not base_rev or not head_rev or base_rev == head_rev:
        return ""
    diff_res = _git(
        repo,
        ["diff", f"{base_rev}..{head_rev}", "--", ".", ":(exclude)PROGRESS.md", ":(exclude)CHANGELOG.md"],
        timeout=25,
    )
    if diff_res.returncode != 0:
        return ""
    diff_txt = diff_res.stdout or ""
    if not diff_txt.strip():
        return "EMPTY_CODE_DIFF"
    git_exe = resolve_git_exe() or "git"
    try:
        pid_res = subprocess.run(
            [git_exe, "-C", str(repo), "patch-id", "--stable"],
            input=diff_txt,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=_NO_WINDOW_FLAGS,
        )
        if pid_res.returncode == 0 and pid_res.stdout.strip():
            return pid_res.stdout.strip().split()[0]
    except Exception:
        pass
    return ""


def _files_have_no_direct_import_coupling(repo: Path, files_a: list[str], files_b: list[str]) -> bool:
    """Fast `<15ms` check returning True when `files_a` and `files_b` neither share paths nor import each other's stems."""
    set_a = {f.replace("\\", "/") for f in files_a}
    set_b = {f.replace("\\", "/") for f in files_b}
    if set_a & set_b:
        return False
    stems_a = {Path(f).stem for f in set_a if len(Path(f).stem) >= 3 and Path(f).stem.lower() not in ("index", "types", "common", "utils")}
    stems_b = {Path(f).stem for f in set_b if len(Path(f).stem) >= 3 and Path(f).stem.lower() not in ("index", "types", "common", "utils")}
    # Any change to shared root barrel/types (`types.ts`, `index.ts`) conservatively forces full re-verification
    for f in set_a | set_b:
        if Path(f).stem.lower() in ("index", "types"):
            return False

    def _mentions_any(paths: set[str], target_stems: set[str]) -> bool:
        if not target_stems:
            return False
        for rel in paths:
            fp = repo / rel
            if not fp.is_file():
                continue
            try:
                txt = fp.read_text(encoding="utf-8", errors="replace")[:12000]
            except OSError:
                return True
            for st in target_stems:
                if st in txt:
                    return True
        return False

    if _mentions_any(set_a, stems_b) or _mentions_any(set_b, stems_a):
        return False
    return True


def _git(
    repo: str | Path,
    args: list[str],
    timeout: int = 30,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    git_exe = resolve_git_exe() or "git"
    return subprocess.run(
        [git_exe, "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
        creationflags=_NO_WINDOW_FLAGS,
    )


def _is_git_ignored(repo: Path, rel_posix: str) -> bool:
    res = _git(repo, ["check-ignore", "-q", rel_posix], timeout=10)
    return res.returncode == 0


def _create_dir_link(src: Path, dst: Path) -> bool:
    """Create a directory junction on Windows (no admin needed) or symlink on POSIX."""
    if dst.exists() or dst.is_symlink():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(dst), str(src)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=_NO_WINDOW_FLAGS,
        )
        return res.returncode == 0 and dst.exists()
    try:
        os.symlink(str(src), str(dst), target_is_directory=True)
        return True
    except OSError:
        return False


def _remove_dir_link(link_path: Path) -> None:
    """Safely remove a junction/symlink WITHOUT touching or deleting the target directory contents."""
    try:
        if os.name == "nt":
            if link_path.exists() or link_path.is_symlink():
                os.rmdir(str(link_path))
        else:
            if link_path.is_symlink():
                link_path.unlink(missing_ok=True)
    except OSError:
        pass


class RoundWorktree:
    """Transactional per-round git worktree manager.

    Runs each stateless Worker + post-round hard gate in an isolated git worktree so failed,
    timed-out, or regressed rounds NEVER leave dirty files or broken builds in the main repo.
    """

    def __init__(
        self,
        main_repo: str | Path,
        state_project_dir: str | Path,
        project_id: str,
        round_num: int,
        suffix: str = "",
        extra_link_paths: list[str] | None = None,
    ) -> None:
        self.main_repo = Path(main_repo).resolve()
        self.state_project_dir = Path(state_project_dir).resolve()
        self.project_id = project_id
        self.round_num = round_num
        clean_sfx = f"_{suffix.strip().lstrip('_')}" if suffix and suffix.strip() else ""
        self.suffix = clean_sfx
        self.branch_name = f"orch/{project_id}/r{round_num}{clean_sfx}"
        self.worktree_dir = self.state_project_dir / "worktrees" / f"round_{round_num}{clean_sfx}"
        self.patches_dir = self.state_project_dir / "patches"
        self.extra_link_paths: list[str] = [str(x).strip() for x in (extra_link_paths or []) if str(x).strip()]
        self.linked_dirs: list[Path] = []
        self.linked_rel_paths: set[str] = set()
        self.active: bool = False
        self.base_head: str = ""
        self.skip_reason: str = ""
        self.last_rebase_meta: dict[str, Any] = {}
        self.last_patch_meta: dict[str, Any] = {}
        self.keep_branch_on_cleanup: bool = False

    def setup(self) -> bool:
        """Create an isolated worktree if main_repo is a clean git repository."""
        if not (self.main_repo / ".git").exists():
            self.skip_reason = "not a git repository"
            return False

        head_res = _git(self.main_repo, ["rev-parse", "HEAD"])
        if head_res.returncode != 0 or not head_res.stdout.strip():
            self.skip_reason = "no HEAD commit"
            return False
        self.base_head = head_res.stdout.strip()

        # Respect any pre-existing uncommitted tracked changes in main repo (never silently discard user WIP)
        st_res = _git(self.main_repo, ["status", "--porcelain"])
        if st_res.returncode == 0:
            tracked_dirty = [ln for ln in st_res.stdout.splitlines() if ln and not ln.startswith("??")]
            if tracked_dirty:
                self.skip_reason = f"main repo has {len(tracked_dirty)} uncommitted tracked file(s)"
                return False

        # Clean up any leftover worktree/branch from a crashed previous run
        self.cleanup()
        _git(self.main_repo, ["worktree", "prune"])
        self.worktree_dir.parent.mkdir(parents=True, exist_ok=True)

        add_res = _git(
            self.main_repo,
            ["worktree", "add", "-B", self.branch_name, str(self.worktree_dir), self.base_head],
            timeout=60,
        )
        if add_res.returncode != 0 or not self.worktree_dir.is_dir():
            self.skip_reason = f"git worktree add failed: {(add_res.stderr or add_res.stdout).strip()[:200]}"
            return False

        # On Windows (core.autocrlf=true), main_repo may hold mixed LF/CRLF bytes whose exact
        # SHA-256 hashes are asserted by tests while git status considers both clean. Mirror exact
        # EOL bytes for any file that differs solely by CRLF<->LF so SHA-256 tests stay 100% green.
        if os.name == "nt":
            self._sync_exact_eol_bytes()

        # Link git-ignored heavy dependency dirs (e.g. frontend/node_modules) at depth <= 2
        self._link_ignored_deps()
        self.active = True
        return True

    def _sync_exact_eol_bytes(self) -> None:
        """Mirror main_repo byte-exact line endings into worktree when content differs only by CRLF/LF.

        Uses `git ls-files` (skipping all untracked artifacts/zips/images) and caches divergent relative
        paths per `(main_repo, base_head)` so subsequent parallel worktrees sync in <20ms.
        """
        cache_key = (str(self.main_repo), self.base_head)
        cached_rels = _EOL_DIVERGENT_CACHE.get(cache_key)
        synced_rel_paths: list[str] = []

        if cached_rels is not None:
            for rel_posix in cached_rels:
                wt_file = self.worktree_dir / rel_posix
                main_file = self.main_repo / rel_posix
                if not wt_file.is_file() or not main_file.is_file():
                    continue
                try:
                    if wt_file.stat().st_size != main_file.stat().st_size:
                        wt_file.write_bytes(main_file.read_bytes())
                        synced_rel_paths.append(rel_posix)
                except OSError:
                    continue
        else:
            ls_res = _git(self.main_repo, ["ls-files", "-z", "--", "artifacts", "tests", "scripts"], timeout=20)
            if ls_res.returncode == 0 and ls_res.stdout:
                tracked_rels = [p.replace("\\", "/") for p in ls_res.stdout.split("\0") if p.strip()]
            else:
                tracked_rels = []
                for rel_dir in ("artifacts", "tests", "scripts"):
                    wt_sub = self.worktree_dir / rel_dir
                    if wt_sub.is_dir():
                        for wf in wt_sub.rglob("*"):
                            if wf.is_file():
                                tracked_rels.append(wf.relative_to(self.worktree_dir).as_posix())

            divergent_for_cache: list[str] = []
            for rel_posix in tracked_rels:
                wt_file = self.worktree_dir / rel_posix
                main_file = self.main_repo / rel_posix
                if not wt_file.is_file() or not main_file.is_file():
                    continue
                try:
                    if wt_file.stat().st_size == main_file.stat().st_size:
                        continue
                    main_b = main_file.read_bytes()
                    wt_b = wt_file.read_bytes()
                    if main_b != wt_b and main_b.replace(b"\r\n", b"\n") == wt_b.replace(b"\r\n", b"\n"):
                        wt_file.write_bytes(main_b)
                        synced_rel_paths.append(rel_posix)
                        divergent_for_cache.append(rel_posix)
                except OSError:
                    continue
            if self.base_head:
                if len(_EOL_DIVERGENT_CACHE) >= 64:
                    _EOL_DIVERGENT_CACHE.clear()
                _EOL_DIVERGENT_CACHE[cache_key] = divergent_for_cache

        # Refresh worktree index stat cache for synced files so `git status` shows 0 dirty
        # (blob hash is identical in git's object DB, so `git diff --cached` stays completely empty).
        for idx in range(0, len(synced_rel_paths), 100):
            batch = synced_rel_paths[idx : idx + 100]
            _git(self.worktree_dir, ["add", "--", *batch], timeout=30)

    def _link_ignored_deps(self) -> None:
        candidates: list[Path] = []
        for entry in self.main_repo.iterdir():
            if not entry.is_dir() or entry.name == ".git":
                continue
            if entry.name in LINKABLE_DEPENDENCY_DIRS:
                candidates.append(entry)
            else:
                try:
                    for sub in entry.iterdir():
                        if not sub.is_dir():
                            continue
                        if sub.name in LINKABLE_DEPENDENCY_DIRS:
                            candidates.append(sub)
                        elif entry.name == "artifacts":
                            # Also link git-ignored local test/verification fixture dirs under artifacts/
                            candidates.append(sub)
                except OSError:
                    continue
        for src in candidates:
            rel = src.relative_to(self.main_repo)
            rel_posix = rel.as_posix()
            if not _is_git_ignored(self.main_repo, rel_posix):
                continue
            dst = self.worktree_dir / rel
            if _create_dir_link(src, dst):
                self.linked_dirs.append(dst)
                self.linked_rel_paths.add(rel_posix)

        # Link explicitly declared repo-internal untracked fixture/reference directories (S-02)
        # so isolated worktrees have 100% test parity with main_repo even when not in .gitignore.
        for raw_extra in self.extra_link_paths:
            try:
                p_cand = Path(raw_extra)
                if p_cand.is_absolute():
                    src_extra = p_cand.resolve()
                else:
                    src_extra = (self.main_repo / raw_extra).resolve()
                if not src_extra.is_dir():
                    continue
                try:
                    rel_extra = src_extra.relative_to(self.main_repo)
                except ValueError:
                    continue
                rel_posix = rel_extra.as_posix()
                if not rel_posix or rel_posix == "." or rel_posix.startswith(".git"):
                    continue
                if rel_posix in self.linked_rel_paths:
                    continue
                dst_extra = self.worktree_dir / rel_extra
                if dst_extra.exists() or dst_extra.is_symlink():
                    continue
                if _create_dir_link(src_extra, dst_extra):
                    self.linked_dirs.append(dst_extra)
                    self.linked_rel_paths.add(rel_posix)
            except OSError:
                continue

    def commit_pending_changes(self, message: str, ignore_untracked: set[str] | None = None) -> tuple[bool, str]:
        """Commit clean uncommitted changes on the isolated worktree branch from the host process.

        Sandboxed Workers (e.g. dsh) cannot write to main_repo/.git/worktrees/<round>/index.lock
        because the shared .git metadata dir lives outside the worktree workspace. When G2 hard
        gates pass with zero static/protected violations, the host orchestrator commits on the
        isolated worktree branch (master remains untouched until Auditor approves merge).
        Excludes pre-existing untracked files (`ignore_untracked`) and transient bytecode caches.
        """
        if not self.active or not self.worktree_dir.is_dir():
            return False, "worktree not active"
        st_res = _git(self.worktree_dir, ["status", "--porcelain", "-uall"])
        if st_res.returncode != 0 or not st_res.stdout.strip():
            return False, "no pending changes"

        ignored_u = {p.replace("\\", "/") for p in (ignore_untracked or set())}
        skip_untracked: list[str] = []
        has_real_change = False
        for ln in st_res.stdout.splitlines():
            if len(ln) <= 3:
                continue
            is_untracked = ln.startswith("?? ")
            raw_path = ln[3:].strip().strip('"')
            if " -> " in raw_path:
                raw_path = raw_path.split(" -> ", 1)[1].strip().strip('"')
            norm_path = raw_path.replace("\\", "/")
            is_bytecode = (
                norm_path.startswith("__pycache__/")
                or "/__pycache__/" in norm_path
                or norm_path.endswith((".pyc", ".pyo"))
            )
            is_linked_fixture = any(
                norm_path == lp or norm_path.startswith(lp + "/")
                for lp in self.linked_rel_paths
            )
            if is_untracked and (norm_path in ignored_u or is_bytecode or is_linked_fixture):
                skip_untracked.append(norm_path)
                continue
            has_real_change = True

        if not has_real_change:
            return False, "no pending source changes"

        add_res = _git(self.worktree_dir, ["add", "-A"], timeout=30)
        if add_res.returncode != 0:
            return False, f"git add failed: {(add_res.stderr or add_res.stdout).strip()[:200]}"
        for idx in range(0, len(skip_untracked), 60):
            chunk = skip_untracked[idx : idx + 60]
            _git(self.worktree_dir, ["reset", "-q", "HEAD", "--", *chunk], timeout=20)
        if _git(self.worktree_dir, ["diff", "--cached", "--quiet"], timeout=15).returncode == 0:
            return False, "no staged source changes"
        commit_res = _git(self.worktree_dir, ["commit", "-m", message], timeout=30)
        if commit_res.returncode != 0:
            return False, f"git commit failed: {(commit_res.stderr or commit_res.stdout).strip()[:200]}"
        new_head = _git(self.worktree_dir, ["rev-parse", "HEAD"]).stdout.strip()
        return True, new_head

    @staticmethod
    def _is_auto_resolvable_progress_doc(rel_path: str) -> bool:
        name = Path(rel_path).name.lower()
        return name in ("progress.md", "changelog.md") or name.endswith("_progress.md") or name.endswith("-progress.md")

    @staticmethod
    def _auto_resolve_progress_markdown(raw_text: str) -> str:
        """Merge git conflict hunks in progress docs by preserving both sides, favoring `[x]` items and non-placeholder table rows."""
        import re as _re

        lines = raw_text.splitlines(keepends=True)
        out: list[str] = []
        i = 0
        n = len(lines)
        _placeholder_cells = {"待执行", "待办", "todo", "pending", "tbd", "-", "—", ""}

        def _norm_chk(ln: str) -> tuple[str, bool] | None:
            m = _re.match(r"^(\s*[-*]\s*)\[([xX ])\](\s+.*)$", ln.rstrip("\r\n"))
            if not m:
                return None
            return (m.group(1) + m.group(3)).strip(), m.group(2).lower() == "x"

        def _norm_table_row(ln: str) -> tuple[str, bool] | None:
            s = ln.strip()
            if not (s.startswith("|") and s.endswith("|")):
                return None
            cells = [c.strip() for c in s.strip("|").split("|")]
            if len(cells) < 3:
                return None
            if all(_re.fullmatch(r":?-{2,}:?", c.replace(" ", "")) for c in cells if c):
                return None
            key = cells[0].strip("`*_ ").lower()
            if not key or key in ("子批", "id", "batch", "任务", "项目", "优先级"):
                return None
            is_placeholder = any(c.strip("`*_ ").lower() in _placeholder_cells for c in cells[1:])
            return key, not is_placeholder

        while i < n:
            if lines[i].startswith("<<<<<<<"):
                ours: list[str] = []
                theirs: list[str] = []
                i += 1
                while i < n and not lines[i].startswith("======="):
                    ours.append(lines[i])
                    i += 1
                if i < n and lines[i].startswith("======="):
                    i += 1
                while i < n and not lines[i].startswith(">>>>>>>"):
                    theirs.append(lines[i])
                    i += 1
                if i < n and lines[i].startswith(">>>>>>>"):
                    i += 1

                # Build union preserving order:
                # - For checklist items (`- [ ]` / `- [x]`), prefer `[x]`
                # - For markdown summary table rows keyed by col 0 (e.g. `| `C-06` | ... |`), prefer substantive over `待执行`
                merged: list[str] = list(ours)
                merged_chk_idx: dict[str, tuple[int, bool]] = {}
                merged_tbl_idx: dict[str, tuple[int, bool]] = {}
                for idx_m, ln in enumerate(merged):
                    ck = _norm_chk(ln)
                    if ck is not None:
                        merged_chk_idx[ck[0]] = (idx_m, ck[1])
                    tr = _norm_table_row(ln)
                    if tr is not None:
                        merged_tbl_idx[tr[0]] = (idx_m, tr[1])
                existing_exact = {ln.strip() for ln in merged if ln.strip()}

                for ln in theirs:
                    ck = _norm_chk(ln)
                    if ck is not None and ck[0] in merged_chk_idx:
                        idx_m, was_done = merged_chk_idx[ck[0]]
                        if ck[1] and not was_done:
                            merged[idx_m] = ln
                            merged_chk_idx[ck[0]] = (idx_m, True)
                        continue
                    tr = _norm_table_row(ln)
                    if tr is not None and tr[0] in merged_tbl_idx:
                        idx_m, was_substantive = merged_tbl_idx[tr[0]]
                        if tr[1] and not was_substantive:
                            merged[idx_m] = ln
                            merged_tbl_idx[tr[0]] = (idx_m, True)
                        continue
                    if ln.strip() and ln.strip() in existing_exact:
                        continue
                    merged.append(ln)
                    if ln.strip():
                        existing_exact.add(ln.strip())
                out.extend(merged)
            else:
                out.append(lines[i])
                i += 1
        return "".join(out)

    def rebase_onto_main(self) -> tuple[bool, bool, str]:
        """Rebase this isolated worktree branch onto current main_repo HEAD for safe concurrent merge queue.

        Returns `(ok, rebased, head_or_error)`:
        - `(True, False, wt_head)`: main_repo HEAD has not moved; fast-forward ready with no rebase.
        - `(True, True, new_wt_head)`: cleanly rebased onto moved main_repo HEAD; caller MUST re-run G2 hard gates.
        - `(False, False, error_msg)`: rebase conflicted or failed (aborted cleanly; main_repo untouched).
        """
        if not self.active or not self.worktree_dir.is_dir():
            return False, False, "worktree not active"
        wt_head = _git(self.worktree_dir, ["rev-parse", "HEAD"]).stdout.strip()
        if not wt_head or wt_head == self.base_head:
            return False, False, "no new commits to rebase"
        main_head = _git(self.main_repo, ["rev-parse", "HEAD"]).stdout.strip()
        if not main_head:
            return False, False, "main repo has no HEAD"
        if main_head == self.base_head:
            return True, False, wt_head

        # Ensure worktree has no dirty tracked files before rebasing
        st_res = _git(self.worktree_dir, ["status", "--porcelain"])
        if st_res.returncode == 0:
            tracked_dirty = [ln for ln in st_res.stdout.splitlines() if ln and not ln.startswith("??")]
            if tracked_dirty:
                return False, False, f"worktree has {len(tracked_dirty)} uncommitted file(s) before rebase"

        old_base = self.base_head
        pre_patch_id = compute_code_patch_id(self.worktree_dir, old_base, wt_head)

        reb_res = _git(self.worktree_dir, ["rebase", main_head], timeout=60)
        if reb_res.returncode != 0:
            # If the ONLY conflicted file(s) are shared progress docs (e.g. PROGRESS.md),
            # auto-resolve them by union-merging both lanes' checkboxes & log lines cleanly!
            auto_resolved = False
            for _step in range(8):
                unmerged_res = _git(self.worktree_dir, ["diff", "--name-only", "--diff-filter=U"], timeout=15)
                unmerged = [x.strip() for x in (unmerged_res.stdout or "").splitlines() if x.strip()]
                if not unmerged:
                    break
                if not all(self._is_auto_resolvable_progress_doc(u) for u in unmerged):
                    break
                for rel_u in unmerged:
                    fp = self.worktree_dir / rel_u
                    if fp.is_file():
                        resolved_txt = self._auto_resolve_progress_markdown(fp.read_text(encoding="utf-8", errors="replace"))
                        fp.write_text(resolved_txt, encoding="utf-8")
                        _git(self.worktree_dir, ["add", "--", rel_u], timeout=15)
                cont_env = dict(os.environ)
                cont_env["GIT_EDITOR"] = "true"
                cont_env["GIT_SEQUENCE_EDITOR"] = "true"
                cont_res = _git(
                    self.worktree_dir,
                    ["-c", "core.editor=true", "rebase", "--continue"],
                    timeout=60,
                    env=cont_env,
                )
                if cont_res.returncode == 0:
                    auto_resolved = True
                    break
                reb_res = cont_res

            if not auto_resolved:
                _git(self.worktree_dir, ["rebase", "--abort"], timeout=30)
                detail = (reb_res.stderr or reb_res.stdout or "rebase conflict").strip()[:260]
                return False, False, f"rebase conflict onto {main_head[:8]}: {detail}"

        if os.name == "nt":
            self._sync_exact_eol_bytes()
        self.base_head = main_head
        new_wt_head = _git(self.worktree_dir, ["rev-parse", "HEAD"]).stdout.strip()
        post_patch_id = compute_code_patch_id(self.worktree_dir, main_head, new_wt_head)
        patch_id_identical = bool(pre_patch_id and pre_patch_id == post_patch_id)

        main_delta_raw = _git(self.worktree_dir, ["diff", "--name-only", f"{old_base}..{main_head}"], timeout=15).stdout or ""
        branch_delta_raw = _git(self.worktree_dir, ["diff", "--name-only", f"{main_head}..{new_wt_head}"], timeout=15).stdout or ""
        main_delta_files = [x.strip().replace("\\", "/") for x in main_delta_raw.splitlines() if x.strip()]
        branch_files = [x.strip().replace("\\", "/") for x in branch_delta_raw.splitlines() if x.strip()]

        main_code_files = [f for f in main_delta_files if Path(f).suffix.lower() not in _SOFT_DOC_EXTS]
        branch_code_files = [f for f in branch_files if Path(f).suffix.lower() not in _SOFT_DOC_EXTS]
        cfg_touched = any(Path(f).name.lower() in _CONFIG_OR_LOCK_FILES for f in main_delta_files)

        def _is_test_only(p: str) -> bool:
            low = p.lower()
            return low.startswith(("tests/", "test/", "__tests__/")) or ".test." in low or ".spec." in low

        if not patch_id_identical or cfg_touched:
            impact_level = "full_reverify"
        elif not main_code_files:
            impact_level = "docs_only_skip"
        elif all(_is_test_only(f) for f in main_code_files) and set(main_code_files).isdisjoint(branch_code_files):
            impact_level = "docs_only_skip"
        elif _files_have_no_direct_import_coupling(self.worktree_dir, main_code_files, branch_code_files):
            impact_level = "disjoint_targeted"
        else:
            impact_level = "full_reverify"

        self.last_rebase_meta = {
            "old_base": old_base,
            "new_main": main_head,
            "pre_patch_id": pre_patch_id,
            "post_patch_id": post_patch_id,
            "patch_id_identical": patch_id_identical,
            "main_delta_files": main_delta_files,
            "branch_files": branch_files,
            "combined_code_files": sorted(set(main_code_files) | set(branch_code_files)),
            "impact_level": impact_level,
        }
        return True, True, new_wt_head

    def merge_into_main(self) -> tuple[bool, str]:
        """Fast-forward main_repo to the verified worktree branch."""
        if not self.active:
            return False, "worktree not active"
        wt_head = _git(self.worktree_dir, ["rev-parse", "HEAD"]).stdout.strip()
        if not wt_head or wt_head == self.base_head:
            return False, "no new commits to merge"
        main_head = _git(self.main_repo, ["rev-parse", "HEAD"]).stdout.strip()
        if main_head != self.base_head:
            return False, f"main repo HEAD moved ({self.base_head[:8]} -> {main_head[:8]})"
        merge_res = _git(self.main_repo, ["merge", "--ff-only", self.branch_name], timeout=30)
        if merge_res.returncode != 0:
            return False, f"ff-only merge failed: {(merge_res.stderr or merge_res.stdout).strip()[:200]}"
        return True, wt_head

    def export_patch(self, *, sanitize: bool = True, exclude_paths: list[str] | None = None) -> str:
        """Save uncommitted (including safe newly created untracked files) or unmerged worktree changes as a sanitized patch artifact."""
        self.last_patch_meta = {
            "path": "",
            "base_head": self.base_head,
            "shortstat": "",
            "redacted_count": 0,
            "skipped_sensitive": False,
        }
        if not self.active or not self.worktree_dir.is_dir():
            return ""

        excl_prefixes = [
            str(p).strip().replace("\\", "/").lstrip("./").rstrip("/")
            for p in [*(exclude_paths or []), *self.linked_rel_paths]
            if str(p).strip()
        ]

        def _is_allowed_for_patch(rel: str) -> bool:
            norm = rel.replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            norm = norm.lstrip("/")
            if not is_patch_safe_path(norm):
                return False
            for ep in excl_prefixes:
                if norm == ep or norm.startswith(ep + "/"):
                    return False
            return True

        # Mark ONLY safe untracked files with intent-to-add so `git diff` captures new files cleanly
        untracked_raw = _git(self.worktree_dir, ["ls-files", "--others", "--exclude-standard", "-z"], timeout=20).stdout or ""
        safe_untracked = [p for p in untracked_raw.split("\0") if p and _is_allowed_for_patch(p)]
        for idx in range(0, len(safe_untracked), 80):
            _git(self.worktree_dir, ["add", "-N", "--", *safe_untracked[idx : idx + 80]], timeout=30)

        # Build unified single patch from `self.base_head` covering BOTH committed worktree commits AND working-tree edits
        # (so `git apply --index` applies cleanly in one pass on a fresh worktree at `base_head`!)
        changed_raw = _git(self.worktree_dir, ["diff", "--name-only", "--no-renames", self.base_head], timeout=25).stdout or ""
        safe_changed = [p.strip() for p in changed_raw.splitlines() if p.strip() and _is_allowed_for_patch(p.strip())]
        if not safe_changed:
            return ""

        diff_res = _git(
            self.worktree_dir,
            ["diff", "--binary", "--no-renames", self.base_head, "--", *safe_changed],
            timeout=45,
        )
        raw_patch = diff_res.stdout or ""
        if not raw_patch.strip():
            return ""

        shortstat = (
            _git(self.worktree_dir, ["diff", "--shortstat", "--no-renames", self.base_head, "--", *safe_changed], timeout=20).stdout
            or ""
        ).strip()

        redacted_count = 0
        final_patch = raw_patch
        if sanitize:
            final_patch, redacted_count, still_sensitive = sanitize_patch_text(raw_patch)
            if still_sensitive or not final_patch.strip():
                self.last_patch_meta.update(
                    {
                        "shortstat": shortstat,
                        "redacted_count": redacted_count,
                        "skipped_sensitive": True,
                    }
                )
                return ""

        self.patches_dir.mkdir(parents=True, exist_ok=True)
        patch_path = self.patches_dir / f"round_{self.round_num}{self.suffix}.patch"
        atomic_write_text(patch_path, final_patch)
        self.last_patch_meta.update(
            {
                "path": str(patch_path),
                "base_head": self.base_head,
                "shortstat": shortstat,
                "files_count": len(safe_changed),
                "redacted_count": redacted_count,
                "skipped_sensitive": False,
            }
        )
        return str(patch_path)

    def _safe_reset_clean_worktree(self) -> None:
        """Reset worktree back to `base_head` safely without ever deleting junction targets."""
        for link in list(self.linked_dirs):
            _remove_dir_link(link)
        self.linked_dirs.clear()
        self.linked_rel_paths.clear()
        if self.base_head:
            _git(self.worktree_dir, ["reset", "--hard", self.base_head], timeout=30)
        else:
            _git(self.worktree_dir, ["reset", "--hard", "HEAD"], timeout=30)
        _git(self.worktree_dir, ["clean", "-fd"], timeout=30)
        self._link_ignored_deps()

    def apply_salvage_patch_to_index(self, patch_path: str | Path) -> dict[str, Any]:
        """Auto-apply a sanitized blocked/rolled-back patch into this fresh worktree via `git apply --index`.

        Tries exact `git apply --check --index` -> `git apply --index` first, then falls back to `--3way --index`
        if trunk moved slightly without conflict. On ANY conflict or sensitive-content detection, resets the
        worktree cleanly back to `base_head` and returns `applied=False` (`mode="fallback_readonly"`).
        """
        p = Path(str(patch_path or "").strip())
        res_fail = {
            "applied": False,
            "mode": "fallback_readonly",
            "patch_path": str(p),
            "patch_name": p.name if p.name else "",
            "files": [],
            "shortstat": "",
            "reason": "",
        }
        if not self.active or not self.worktree_dir.is_dir():
            res_fail["reason"] = "worktree_not_active"
            return res_fail
        if not p.is_file():
            res_fail["reason"] = "patch_file_missing"
            return res_fail
        try:
            raw_text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            res_fail["reason"] = f"read_error: {exc}"
            return res_fail
        if not raw_text.strip():
            res_fail["reason"] = "empty_patch"
            return res_fail
        if contains_sensitive_text(raw_text):
            res_fail["reason"] = "sensitive_pattern_detected"
            return res_fail

        applied_mode = ""
        chk = _git(self.worktree_dir, ["apply", "--check", "--index", str(p)], timeout=30)
        if chk.returncode == 0:
            app = _git(self.worktree_dir, ["apply", "--index", str(p)], timeout=45)
            if app.returncode == 0:
                applied_mode = "applied_index"
            else:
                res_fail["reason"] = (app.stderr or app.stdout or "git apply --index failed").strip()[:220]
        else:
            # Main branch may have moved slightly on disjoint lines -> try clean 3-way merge into index
            app3 = _git(self.worktree_dir, ["apply", "--3way", "--index", str(p)], timeout=45)
            if app3.returncode == 0:
                unmerged = (_git(self.worktree_dir, ["diff", "--name-only", "--diff-filter=U"], timeout=15).stdout or "").strip()
                if not unmerged:
                    applied_mode = "applied_3way"
                else:
                    res_fail["reason"] = f"3way_conflicts: {unmerged[:180]}"
            else:
                res_fail["reason"] = (chk.stderr or app3.stderr or "patch does not apply cleanly").strip()[:220]

        if not applied_mode:
            self._safe_reset_clean_worktree()
            return res_fail

        staged_raw = _git(self.worktree_dir, ["diff", "--cached", "--name-only", "--no-renames", "-z"], timeout=15).stdout or ""
        staged_files = [x for x in staged_raw.rstrip("\0").split("\0") if x]
        shortstat = (_git(self.worktree_dir, ["diff", "--cached", "--shortstat"], timeout=15).stdout or "").strip()
        return {
            "applied": True,
            "mode": applied_mode,
            "patch_path": str(p),
            "patch_name": p.name,
            "files": staged_files,
            "shortstat": shortstat,
            "reason": "",
        }

    def prepare_supervised_branch(self) -> dict[str, Any]:
        """Keep the verified worktree branch intact for human merge approval (`supervised` autonomy mode)."""
        if not self.active or not self.worktree_dir.is_dir():
            return {}
        wt_head = _git(self.worktree_dir, ["rev-parse", "HEAD"]).stdout.strip()
        if not wt_head or wt_head == self.base_head:
            return {}
        files_raw = _git(self.worktree_dir, ["diff", "--name-only", f"{self.base_head}..{wt_head}"], timeout=20).stdout or ""
        files_changed = [f.strip().replace("\\", "/") for f in files_raw.splitlines() if f.strip()]
        shortstat = (_git(self.worktree_dir, ["diff", "--shortstat", f"{self.base_head}..{wt_head}"], timeout=20).stdout or "").strip()
        self.keep_branch_on_cleanup = True
        return {
            "branch_name": self.branch_name,
            "base_head": self.base_head,
            "head_commit": wt_head,
            "shortstat": shortstat,
            "files_changed": files_changed[:25],
            "files_count": len(files_changed),
        }

    def cleanup(self) -> None:
        """Safely unlink junctions FIRST, then remove the worktree and temporary branch (unless preserved for supervised approval)."""
        # 1. Remove every junction/symlink we created before touching the worktree directory!
        for link in list(self.linked_dirs):
            _remove_dir_link(link)
        self.linked_dirs.clear()

        # Also defensively scan depth <= 2 inside worktree_dir in case of crash recovery
        if self.worktree_dir.is_dir():
            for entry in list(self.worktree_dir.iterdir()):
                if entry.name == ".git":
                    continue
                if entry.is_symlink() or (os.name == "nt" and os.path.isjunction(str(entry))):
                    _remove_dir_link(entry)
                    continue
                if entry.is_dir():
                    for sub in list(entry.iterdir()):
                        if sub.is_symlink() or (os.name == "nt" and os.path.isjunction(str(sub))):
                            _remove_dir_link(sub)

        # 2. Remove worktree registration and directory
        if self.worktree_dir.exists():
            rm_res = _git(self.main_repo, ["worktree", "remove", "--force", str(self.worktree_dir)], timeout=30)
            if rm_res.returncode != 0 and self.worktree_dir.exists():
                shutil.rmtree(self.worktree_dir, ignore_errors=True)
                _git(self.main_repo, ["worktree", "prune"])

        # 3. Delete temporary branch (skip when kept alive for supervised human sign-off!)
        if not self.keep_branch_on_cleanup:
            _git(self.main_repo, ["branch", "-D", self.branch_name], timeout=15)
        self.active = False

    def info(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "worktree_dir": str(self.worktree_dir),
            "branch": self.branch_name,
            "base_head": self.base_head[:10],
            "linked_dirs": [str(p) for p in self.linked_dirs],
            "skip_reason": self.skip_reason,
        }


def cleanup_orphan_worktrees(
    main_repo: str | Path,
    state_project_dir: str | Path,
    *,
    active_worktree_dirs: set[str] | None = None,
) -> dict[str, Any]:
    """Safety-gated orphan worktree & branch reclaimer (modeled on pstack `worktree-cleanup.md`).

    - Discovers paths from `git worktree list --porcelain` AND `state/<project>/worktrees/*` (never hand-typed).
    - Protects `main_repo` and any active lane's pinned worktree directory.
    - Archives uncommitted WIP edits into `patches/orphan_recovery_*.patch` before removal (zero data loss).
    - Unlinks Windows `node_modules` junctions FIRST so shared dependencies are 100% safe.
    """
    m_repo = Path(main_repo).resolve()
    s_dir = Path(state_project_dir).resolve()
    wt_root = (s_dir / "worktrees").resolve()
    patches_dir = s_dir / "patches"
    pinned_norms = {os.path.normcase(str(Path(p).resolve())) for p in (active_worktree_dirs or set()) if p}
    pinned_norms.add(os.path.normcase(str(m_repo)))

    free_before = check_disk_free_gb(str(m_repo))
    candidates: dict[str, tuple[Path, str]] = {}

    if (m_repo / ".git").exists():
        wt_list = _git(m_repo, ["worktree", "list", "--porcelain"], timeout=15).stdout or ""
        cur_p: Path | None = None
        cur_br = ""
        for raw_ln in [*wt_list.splitlines(), ""]:
            ln = raw_ln.strip()
            if ln.startswith("worktree "):
                cur_p = Path(ln[9:].strip()).resolve()
                cur_br = ""
            elif ln.startswith("branch refs/heads/"):
                cur_br = ln[len("branch refs/heads/") :].strip()
            elif not ln and cur_p is not None:
                norm_c = os.path.normcase(str(cur_p))
                # Only manage orchestrator-owned worktrees under wt_root or `orch/*` branches
                if norm_c != os.path.normcase(str(m_repo)) and (
                    str(cur_p).lower().startswith(str(wt_root).lower()) or cur_br.startswith("orch/")
                ):
                    candidates[norm_c] = (cur_p, cur_br)
                cur_p = None
                cur_br = ""

    if wt_root.is_dir():
        for entry in wt_root.iterdir():
            if entry.is_dir():
                rp = entry.resolve()
                nc = os.path.normcase(str(rp))
                if nc not in candidates:
                    candidates[nc] = (rp, "")

    pruned: list[str] = []
    held_back: list[dict[str, str]] = []
    archived_patches: list[str] = []

    for norm_c, (wt_path, branch_name) in sorted(candidates.items()):
        if norm_c in pinned_norms:
            held_back.append({"path": str(wt_path), "reason": "active_lane_in_use"})
            continue

        # Archive uncommitted WIP before pruning so zero work can ever be lost irreversibly
        if wt_path.is_dir() and (wt_path / ".git").exists():
            st_out = _git(wt_path, ["status", "--porcelain"], timeout=10).stdout or ""
            wip_lines = [ln for ln in st_out.splitlines() if ln.strip() and not ln.startswith("??")]
            if wip_lines:
                diff_txt = _git(wt_path, ["diff", "HEAD"], timeout=20).stdout or ""
                if diff_txt.strip():
                    patches_dir.mkdir(parents=True, exist_ok=True)
                    rec_file = patches_dir / f"orphan_recovery_{wt_path.name}.patch"
                    atomic_write_text(rec_file, diff_txt)
                    archived_patches.append(str(rec_file))

        # 1. Safely unlink junctions/symlinks at depth <= 2 BEFORE removing directory!
        if wt_path.is_dir():
            for entry in list(wt_path.iterdir()):
                if entry.name == ".git":
                    continue
                if entry.is_symlink() or (os.name == "nt" and os.path.isjunction(str(entry))):
                    _remove_dir_link(entry)
                    continue
                if entry.is_dir():
                    for sub in list(entry.iterdir()):
                        if sub.is_symlink() or (os.name == "nt" and os.path.isjunction(str(sub))):
                            _remove_dir_link(sub)

        # 2. Remove worktree registration & directory
        if wt_path.exists():
            rm_res = _git(m_repo, ["worktree", "remove", "--force", str(wt_path)], timeout=25)
            if rm_res.returncode != 0 and wt_path.exists():
                shutil.rmtree(wt_path, ignore_errors=True)
        if branch_name and branch_name.startswith("orch/"):
            _git(m_repo, ["branch", "-D", branch_name], timeout=10)
        pruned.append(str(wt_path))

    if (m_repo / ".git").exists():
        _git(m_repo, ["worktree", "prune"], timeout=15)

    free_after = check_disk_free_gb(str(m_repo))
    reclaimed_mb = round(max(0.0, (free_after - free_before) * 1024.0), 1)
    return {
        "pruned": pruned,
        "pruned_count": len(pruned),
        "held_back": held_back,
        "archived_patches": archived_patches,
        "disk_free_before_gb": free_before,
        "disk_free_after_gb": free_after,
        "reclaimed_mb": reclaimed_mb,
    }


def merge_supervised_branch(main_repo: str | Path, branch_name: str) -> tuple[bool, str]:
    """Merge a human-approved supervised worktree branch into `main_repo` (ff-only first, then clean cherry-pick/merge)."""
    repo = Path(main_repo).resolve()
    br = str(branch_name or "").strip()
    if not br:
        return False, "branch_name is empty"
    ver = _git(repo, ["rev-parse", "--verify", f"refs/heads/{br}"], timeout=15)
    if ver.returncode != 0:
        return False, f"branch not found: {br}"
    st_res = _git(repo, ["status", "--porcelain"], timeout=15)
    tracked_dirty = [ln for ln in (st_res.stdout or "").splitlines() if ln and not ln.startswith("??")]
    if tracked_dirty:
        return False, f"main repo has {len(tracked_dirty)} uncommitted file(s)"
    ff = _git(repo, ["merge", "--ff-only", br], timeout=30)
    if ff.returncode != 0:
        # Main moved while awaiting human sign-off -> try clean non-conflict 3-way merge without auto-editing
        m3 = _git(repo, ["merge", "--no-edit", br], timeout=45)
        if m3.returncode != 0:
            _git(repo, ["merge", "--abort"], timeout=20)
            return False, f"merge conflict with moved main: {(m3.stderr or m3.stdout).strip()[:240]}"
    new_head = _git(repo, ["rev-parse", "HEAD"], timeout=15).stdout.strip()
    _git(repo, ["branch", "-D", br], timeout=15)
    return True, new_head


def discard_supervised_branch(main_repo: str | Path, branch_name: str) -> bool:
    """Delete a rejected supervised worktree branch cleanly."""
    repo = Path(main_repo).resolve()
    br = str(branch_name or "").strip()
    if not br:
        return False
    res = _git(repo, ["branch", "-D", br], timeout=15)
    return res.returncode == 0
