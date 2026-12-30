from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from pathlib import Path

from .config_loader import resolve_git_exe

_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0
_CODE_EXTS = {".ts", ".tsx", ".mts", ".js", ".jsx", ".mjs", ".py", ".vue", ".go", ".rs", ".java"}
_TEST_FILE_PAT = re.compile(r"(?:^|/)(?:tests?|__tests__)/|\.(?:test|spec)\.[a-z0-9]+$|(?:^|/)test_[^/]+\.py$", re.IGNORECASE)

# Fast language-agnostic top-level symbol patterns (TS/JS/Python/Go/Rust)
_TS_SYM_RE = re.compile(
    r"^(?P<indent>[ \t]{0,2})(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?P<kind>class|function|interface|type|enum|const)\s+"
    r"(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
)
_PY_SYM_RE = re.compile(
    r"^(?P<indent>[ \t]{0,4})(?:async\s+)?(?P<kind>class|def)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)


def _git_output(repo: Path, args: list[str], timeout: int = 12) -> str:
    git_exe = resolve_git_exe() or "git"
    try:
        res = subprocess.run(
            [git_exe, "-C", str(repo), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW_FLAGS,
        )
        return res.stdout if res.returncode == 0 else ""
    except Exception:
        return ""


def _list_tracked_files(repo: Path) -> list[str]:
    out = _git_output(repo, ["ls-files"])
    if out.strip():
        return [ln.strip().replace("\\", "/") for ln in out.splitlines() if ln.strip()]
    results: list[str] = []
    if not repo.is_dir():
        return results
    ignore = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
    for p in repo.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo).parts
        if any(part in ignore for part in rel_parts):
            continue
        results.append(p.relative_to(repo).as_posix())
    return sorted(results)


def _matches_any_pattern(rel_path: str, patterns: list[str]) -> bool:
    for raw in patterns:
        pat = raw.strip().replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if rel_path == prefix or rel_path.startswith(prefix + "/"):
                return True
        elif pat.endswith("/"):
            if rel_path.startswith(pat):
                return True
        elif rel_path == pat or fnmatch.fnmatch(rel_path, pat):
            return True
    return False


def _extract_file_symbols(file_path: Path, max_symbols: int = 24) -> tuple[int, list[str]]:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0, []
    lines = text.splitlines()
    total_lines = len(lines)
    ext = file_path.suffix.lower()
    is_py = ext == ".py"
    sym_re = _PY_SYM_RE if is_py else _TS_SYM_RE

    exported: list[str] = []
    internal: list[str] = []
    for idx, line in enumerate(lines, 1):
        m = sym_re.match(line)
        if not m:
            continue
        kind = m.group("kind")
        name = m.group("name")
        # Skip noisy private local constants unless exported
        if kind == "const" and "=>" not in line and "function" not in line and not line.lstrip().startswith("export "):
            continue
        tag = f"{name} (L{idx})"
        if line.lstrip().startswith("export ") or (is_py and not m.group("indent") and not name.startswith("_")):
            exported.append(tag)
        else:
            internal.append(tag)

    chosen = exported[:max_symbols]
    if len(chosen) < max_symbols:
        chosen.extend(internal[: max_symbols - len(chosen)])
    return total_lines, chosen


def build_allowed_paths_codemap(
    repo_path: str | Path,
    allowed_paths: list[str] | None = None,
    *,
    slice_hint: str = "",
    max_files: int = 10,
    max_chars: int = 4600,
) -> str:
    """Build a 0-Token structural symbol index + related test map so stateless Workers skip blind exploration."""
    repo = Path(repo_path)
    if not repo.is_dir():
        return ""
    all_files = _list_tracked_files(repo)
    if not all_files:
        return ""

    patterns = [p.strip() for p in (allowed_paths or []) if p and p.strip()]
    candidate_src: list[str] = []
    all_tests: list[str] = []

    for rel in all_files:
        ext = Path(rel).suffix.lower()
        if rel.endswith(".d.ts") or ext not in _CODE_EXTS:
            continue
        if _TEST_FILE_PAT.search(rel):
            all_tests.append(rel)
            continue
        if patterns:
            if _matches_any_pattern(rel, patterns):
                candidate_src.append(rel)
        elif slice_hint and Path(rel).name in slice_hint:
            candidate_src.append(rel)

    if not candidate_src:
        return ""

    # Prioritize files explicitly named in allowed_paths or slice_hint, then larger/core files
    explicit_exact = {p.strip().replace("\\", "/").lstrip("./") for p in patterns if "*" not in p}

    def _rank_src(rel: str) -> tuple[int, int, str]:
        in_explicit = 0 if rel in explicit_exact else 1
        in_hint = 0 if (slice_hint and Path(rel).stem in slice_hint) else 1
        return (in_explicit, in_hint, rel)

    candidate_src.sort(key=_rank_src)
    selected_src = candidate_src[:max_files]

    out_lines: list[str] = []
    stems: set[str] = set()
    used_chars = 0
    for rel in selected_src:
        fp = repo / rel
        if not fp.is_file():
            continue
        stems.add(Path(rel).stem.lower())
        n_lines, syms = _extract_file_symbols(fp)
        sym_str = ", ".join(syms) if syms else "(no top-level symbols matched)"
        entry = f"- `{rel}` ({n_lines} lines): {sym_str}"
        if used_chars + len(entry) > max_chars - 500:
            break
        out_lines.append(entry)
        used_chars += len(entry) + 1

    if len(candidate_src) > len(out_lines):
        out_lines.append(f"- *(+{len(candidate_src) - len(out_lines)} additional files inside allowed_paths)*")

    # Map related unit test files by filename stem or direct import mention
    related_tests: list[str] = []
    if stems and all_tests:
        # 1. Fast filename stem match
        for tf in all_tests:
            tlow = Path(tf).name.lower()
            if any(st in tlow for st in stems if len(st) >= 4):
                related_tests.append(tf)
        # 2. Fast import scan across remaining tests if fewer than 6 matched
        if len(related_tests) < 6 and len(all_tests) <= 500:
            needle_re = re.compile("|".join(re.escape(s) for s in sorted(stems) if len(s) >= 4), re.IGNORECASE)
            if needle_re.pattern:
                for tf in all_tests:
                    if tf in related_tests:
                        continue
                    try:
                        head_chunk = (repo / tf).read_text(encoding="utf-8", errors="replace")[:3500]
                    except OSError:
                        continue
                    if needle_re.search(head_chunk):
                        related_tests.append(tf)
                        if len(related_tests) >= 8:
                            break

    if related_tests:
        out_lines.append(
            "- **Related targeted unit tests (run these first)**: "
            + ", ".join(f"`{t}`" for t in related_tests[:8])
        )

    return "\n".join(out_lines)


def build_prioritized_git_diff(
    repo_path: str | Path,
    head_before: str,
    head_after: str,
    *,
    max_chars: int = 24000,
) -> str:
    """Assemble git diff for the read-only Auditor with core source files prioritized ahead of docs & tests.

    Prevents large test fixtures or PROGRESS.md edits from crowding out `src/**` business logic diffs.
    """
    repo = Path(repo_path)
    if not repo.is_dir():
        return "(repository not found)"

    rev_spec: list[str] = []
    if head_before and head_after and head_before != head_after:
        rev_spec = [f"{head_before}..{head_after}"]

    stat_txt = _git_output(repo, ["diff", "--stat", *rev_spec]).strip()
    names_txt = _git_output(repo, ["diff", "--name-only", *rev_spec]).strip()
    if not names_txt and not rev_spec:
        # Uncommitted working tree changes
        stat_txt = _git_output(repo, ["diff", "--stat", "HEAD"]).strip()
        names_txt = _git_output(repo, ["diff", "--name-only", "HEAD"]).strip()
        if names_txt:
            rev_spec = ["HEAD"]

    changed_files = [ln.strip().replace("\\", "/") for ln in names_txt.splitlines() if ln.strip()]
    if not changed_files:
        status_short = _git_output(repo, ["status", "--short"]).strip()
        return status_short or "(no git changes)"

    src_bucket: list[str] = []
    doc_bucket: list[str] = []
    test_bucket: list[str] = []
    for rel in changed_files:
        low = rel.lower()
        if _TEST_FILE_PAT.search(rel):
            test_bucket.append(rel)
        elif low.endswith((".md", ".txt", ".json", ".lock", ".yaml", ".yml")):
            doc_bucket.append(rel)
        else:
            src_bucket.append(rel)

    sections: list[str] = []
    if stat_txt:
        sections.append(f"### Changed Files Overview (`git diff --stat`)\n{stat_txt}")

    budget = max(4000, max_chars - sum(len(s) for s in sections) - 200)

    def _append_bucket(label: str, paths: list[str], context_lines: int = 3) -> None:
        nonlocal budget
        if not paths or budget <= 300:
            return
        diff_chunk = _git_output(repo, ["diff", f"-U{context_lines}", *rev_spec, "--", *paths], timeout=20).strip()
        if not diff_chunk:
            return
        header = f"\n### {label} ({len(paths)} file(s))\n"
        if len(diff_chunk) + len(header) <= budget:
            sections.append(header + diff_chunk)
            budget -= len(diff_chunk) + len(header)
        else:
            keep = max(200, budget - len(header) - 120)
            sections.append(
                header
                + diff_chunk[:keep]
                + f"\n... [truncated {len(diff_chunk) - keep} chars in {label}; use read_file if full inspection needed]"
            )
            budget = 0

    _append_bucket("Core Implementation Diff (Priority 1)", src_bucket, context_lines=4)
    _append_bucket("Progress & Config Diff (Priority 2)", doc_bucket, context_lines=1)
    _append_bucket("Automated Tests Diff (Priority 3)", test_bucket, context_lines=2)

    return "\n".join(sections)
