from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .state_store import atomic_write_text, now_iso

_IGNORE_SURVEY_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    ".idea",
    ".vscode",
}

_SOURCE_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".java", ".kt", ".go", ".rs", ".cs", ".cpp", ".c", ".h", ".rb", ".php",
}

_MAX_GOTCHAS = 40
_MAX_INVARIANTS = 25


@dataclass
class BrainEntry:
    id: str
    category: str  # gotcha | invariant | architecture
    title: str
    body: str
    paths: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    source: str = ""
    created_at: str = ""
    hits: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BrainEntry":
        cat = str(data.get("category") or "gotcha").strip().lower()
        if cat not in ("gotcha", "invariant", "architecture"):
            cat = "gotcha"
        return cls(
            id=str(data.get("id") or "").strip() or _entry_id(str(data.get("title") or ""), cat),
            category=cat,
            title=str(data.get("title") or "").strip()[:140],
            body=str(data.get("body") or "").strip()[:800],
            paths=[str(p).strip().replace("\\", "/") for p in (data.get("paths") or []) if str(p).strip()][:12],
            tags=[str(t).strip().lower() for t in (data.get("tags") or []) if str(t).strip()][:10],
            source=str(data.get("source") or "").strip()[:80],
            created_at=str(data.get("created_at") or now_iso()),
            hits=max(1, int(data.get("hits") or 1)),
        )


def _entry_id(title: str, category: str) -> str:
    h = hashlib.sha1(f"{category}:{title.strip().lower()}".encode("utf-8", errors="ignore")).hexdigest()[:10]
    return f"{category[:3]}-{h}"


def brain_dir_for(project_dir: Path) -> Path:
    return project_dir / "brain"


def _brain_index_path(project_dir: Path) -> Path:
    return brain_dir_for(project_dir) / "index.json"


def _render_category_markdown(title: str, entries: list[BrainEntry]) -> str:
    lines = [
        f"# {title}",
        "",
        "> Auto-managed by Multi-Harness Orchestrator Project Brain (Obsidian-compatible Markdown).",
        "",
    ]
    if not entries:
        lines.append("_暂无记录。发生回滚/硬门禁拦截或人工沉淀后将自动记录于此。_")
        lines.append("")
        return "\n".join(lines)
    for e in entries:
        paths_s = ", ".join(f"`{p}`" for p in e.paths) if e.paths else "`*`"
        tags_s = " ".join(f"#{t}" for t in e.tags) if e.tags else ""
        lines.append(f"## [{e.id}] {e.title}")
        lines.append(f"- **Paths**: {paths_s} | **Hits**: {e.hits} | **Source**: `{e.source or 'manual'}` | **Updated**: {e.created_at}")
        if tags_s:
            lines.append(f"- **Tags**: {tags_s}")
        lines.append("")
        lines.append(e.body)
        lines.append("")
    return "\n".join(lines)


def _sync_markdown_vault(project_dir: Path, entries: list[BrainEntry]) -> None:
    bdir = brain_dir_for(project_dir)
    bdir.mkdir(parents=True, exist_ok=True)
    gotchas = [e for e in entries if e.category == "gotcha"]
    invariants = [e for e in entries if e.category == "invariant"]
    atomic_write_text(bdir / "gotchas.md", _render_category_markdown("Project Gotchas & Lessons Learned", gotchas))
    atomic_write_text(bdir / "invariants.md", _render_category_markdown("Project Invariants & Guardrails", invariants))
    atomic_write_text(_brain_index_path(project_dir), json.dumps([e.to_dict() for e in entries], ensure_ascii=False, indent=2))


def load_brain_entries(project_dir: Path) -> list[BrainEntry]:
    idx_p = _brain_index_path(project_dir)
    if not idx_p.is_file():
        return []
    try:
        raw = json.loads(idx_p.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [BrainEntry.from_dict(x) for x in raw if isinstance(x, dict) and str(x.get("title") or "").strip()]
    except Exception:
        return []
    return []


def load_brain_snapshot(project_dir: Path) -> dict[str, Any]:
    bdir = brain_dir_for(project_dir)
    entries = load_brain_entries(project_dir)
    arch_p = bdir / "architecture.md"
    arch_md = arch_p.read_text(encoding="utf-8", errors="replace") if arch_p.is_file() else ""
    invariants = [e.to_dict() for e in entries if e.category == "invariant"]
    gotchas = [e.to_dict() for e in entries if e.category == "gotcha"]
    return {
        "brain_dir": str(bdir),
        "entries": [e.to_dict() for e in entries],
        "invariants": invariants,
        "gotchas": gotchas,
        "gotchas_count": len(gotchas),
        "invariants_count": len(invariants),
        "has_architecture": bool(arch_md.strip()),
        "architecture_md": arch_md[:12000],
    }


def _tokenize_simple(text: str) -> set[str]:
    low = str(text or "").lower()
    toks = set(re.findall(r"[a-z_][a-z0-9_-]{2,}", low))
    for seg in re.findall(r"[\u4e00-\u9fff]{2,}", low):
        for i in range(len(seg) - 1):
            toks.add(seg[i : i + 2])
    return toks


def append_brain_entry(
    project_dir: Path,
    *,
    category: str = "gotcha",
    title: str,
    body: str,
    paths: list[str] | None = None,
    tags: list[str] | None = None,
    source: str = "manual",
) -> BrainEntry:
    """Persist a verified gotcha/invariant into Project Brain with deduplication & bounded pruning."""
    clean_title = str(title or "").strip()[:140]
    clean_body = str(body or "").strip()[:800]
    if not clean_title or not clean_body:
        raise ValueError("Brain 条目的 title 和 body 均不能为空")
    cat = str(category or "gotcha").strip().lower()
    if cat not in ("gotcha", "invariant"):
        cat = "gotcha"
    norm_paths = [str(p).strip().replace("\\", "/") for p in (paths or []) if str(p).strip()][:12]
    norm_tags = [str(t).strip().lower() for t in (tags or []) if str(t).strip()][:10]

    entries = load_brain_entries(project_dir)
    new_toks = _tokenize_simple(f"{clean_title} {clean_body}")

    # Deduplicate against existing same-category entries (exact id or >=0.62 token Jaccard)
    for ex in entries:
        if ex.category != cat:
            continue
        ex_toks = _tokenize_simple(f"{ex.title} {ex.body}")
        sim = (len(new_toks & ex_toks) / len(new_toks | ex_toks)) if (new_toks and ex_toks) else 0.0
        if ex.title.lower() == clean_title.lower() or sim >= 0.62:
            ex.hits = int(ex.hits or 1) + 1
            ex.created_at = now_iso()
            if len(clean_body) > len(ex.body):
                ex.body = clean_body
            for p in norm_paths:
                if p not in ex.paths and len(ex.paths) < 12:
                    ex.paths.append(p)
            for t in norm_tags:
                if t not in ex.tags and len(ex.tags) < 10:
                    ex.tags.append(t)
            _sync_markdown_vault(project_dir, entries)
            return ex

    entry = BrainEntry(
        id=_entry_id(clean_title, cat),
        category=cat,
        title=clean_title,
        body=clean_body,
        paths=norm_paths,
        tags=norm_tags,
        source=str(source or "manual").strip()[:80],
        created_at=now_iso(),
        hits=1,
    )
    entries.append(entry)

    # Bounded pruning: keep most-hit & freshest entries so Brain never rots into an unbounded diary
    gotchas = [e for e in entries if e.category == "gotcha"]
    invariants = [e for e in entries if e.category == "invariant"]
    if len(gotchas) > _MAX_GOTCHAS:
        gotchas.sort(key=lambda e: (e.hits, e.created_at), reverse=True)
        gotchas = gotchas[:_MAX_GOTCHAS]
    if len(invariants) > _MAX_INVARIANTS:
        invariants.sort(key=lambda e: (e.hits, e.created_at), reverse=True)
        invariants = invariants[:_MAX_INVARIANTS]

    _sync_markdown_vault(project_dir, [*invariants, *gotchas])
    return entry


def delete_brain_entry(project_dir: Path, entry_id: str) -> bool:
    entries = load_brain_entries(project_dir)
    kept = [e for e in entries if e.id != str(entry_id or "").strip()]
    if len(kept) == len(entries):
        return False
    _sync_markdown_vault(project_dir, kept)
    return True


def auto_record_round_gotcha(
    project_dir: Path,
    *,
    round_id: int,
    batch_id: str = "",
    allowed_paths: list[str] | None = None,
    blockers: list[str] | None = None,
    regressions: list[str] | None = None,
    correction_prompt: str = "",
    reason: str = "",
) -> BrainEntry | None:
    """Distill a single concise lesson from a failed/reverted round (never logs noise or empty errors)."""
    signal_parts = [
        *[str(x).strip() for x in (blockers or []) if str(x).strip()],
        *[str(x).strip() for x in (regressions or []) if str(x).strip()],
    ]
    if correction_prompt.strip():
        signal_parts.append(correction_prompt.strip())
    elif reason.strip():
        signal_parts.append(reason.strip())
    if not signal_parts:
        return None
    primary = signal_parts[0]
    # Skip transient infra/rate-limit noise
    low = primary.lower()
    if any(k in low for k in ("429", "quota", "503", "cancelled by operator", "worktree not active")):
        return None
    title = (f"[{batch_id}] " if batch_id else "") + primary[:96]
    body = " | ".join(signal_parts[:3])[:520]
    tags = ["auto-lesson"]
    if blockers:
        tags.append("hard-gate")
    if regressions:
        tags.append("regression")
    if batch_id:
        tags.append(batch_id.lower())
    try:
        return append_brain_entry(
            project_dir,
            category="gotcha",
            title=title,
            body=body,
            paths=list(allowed_paths or []),
            tags=tags,
            source=f"round_{round_id}",
        )
    except ValueError:
        return None


def _path_matches_scope(entry_path: str, scope_paths: list[str]) -> bool:
    ep = entry_path.strip().replace("\\", "/").rstrip("/*")
    if not ep or ep == "*":
        return True
    for sp in scope_paths:
        s = sp.strip().replace("\\", "/").rstrip("/*")
        if not s:
            continue
        if ep == s or ep.startswith(s + "/") or s.startswith(ep + "/"):
            return True
    return False


def query_relevant_brain(
    project_dir: Path,
    *,
    allowed_paths: list[str] | None = None,
    slice_hint: str = "",
    max_entries: int = 5,
) -> list[BrainEntry]:
    """0-Token deterministic retrieval of top-K relevant invariants & gotchas for a bounded worker slice."""
    entries = load_brain_entries(project_dir)
    if not entries:
        return []
    scope = [str(p).strip().replace("\\", "/") for p in (allowed_paths or []) if str(p).strip()]
    hint_toks = _tokenize_simple(slice_hint)

    scored: list[tuple[float, BrainEntry]] = []
    for e in entries:
        score = 0.0
        if e.category == "invariant":
            score += 4.0
        if scope and e.paths:
            if any(_path_matches_scope(ep, scope) for ep in e.paths):
                score += 5.0
        elif not e.paths:
            score += 1.2
        if hint_toks:
            etoks = _tokenize_simple(f"{e.title} {e.body} {' '.join(e.tags)}")
            overlap = len(hint_toks & etoks)
            if overlap > 0:
                score += min(4.0, overlap * 1.1)
        score += min(2.0, (int(e.hits or 1) - 1) * 0.4)
        if score > 0.0:
            scored.append((score, e))

    scored.sort(key=lambda item: (item[0], item[1].created_at), reverse=True)
    return [e for _, e in scored[: max(1, max_entries)]]


def render_brain_prompt_section(
    project_dir: Path,
    *,
    allowed_paths: list[str] | None = None,
    slice_hint: str = "",
    max_entries: int = 5,
    max_chars: int = 1500,
) -> str:
    """Render a compact, strictly budgeted Project Brain memory block for the Worker prompt."""
    top = query_relevant_brain(project_dir, allowed_paths=allowed_paths, slice_hint=slice_hint, max_entries=max_entries)
    arch_p = brain_dir_for(project_dir) / "architecture.md"
    arch_excerpt = ""
    if arch_p.is_file():
        try:
            raw_arch = arch_p.read_text(encoding="utf-8", errors="replace").strip()
            arch_lines = [ln for ln in raw_arch.splitlines() if ln.strip() and not ln.startswith(">")]
            arch_excerpt = "\n".join(arch_lines[:10])[:450]
        except OSError:
            arch_excerpt = ""
    if not top and not arch_excerpt:
        return ""

    parts = ["\n## 2.6 Project Brain (Persistent Invariants & Prior Gotchas — Do Not Repeat)"]
    if top:
        for e in top:
            tag = "INVARIANT" if e.category == "invariant" else f"GOTCHA×{e.hits}"
            line = f"- **[{tag}] {e.title}**: {e.body}"
            parts.append(line[:280])
    if arch_excerpt:
        parts.append("\n### Codebase Survey Snapshot (`brain/architecture.md`)")
        parts.append(arch_excerpt)
    rendered = "\n".join(parts)
    if len(rendered) > max_chars:
        rendered = rendered[: max_chars - 24].rstrip() + "\n…(truncated)"
    return rendered + "\n"


def generate_codebase_survey(
    repo_path: str | Path,
    project_dir: Path | None = None,
    *,
    write_to_brain: bool = True,
) -> dict[str, Any]:
    """0-Token `poteto/how`-inspired architectural onboarding survey for unfamiliar repositories.

    Maps tech stack, top-level & second-level module boundaries, entry points, test suites,
    and large hotspot files, writing a concise `brain/architecture.md` ready for workers & DAG planning.
    """
    repo = Path(repo_path).expanduser().resolve()
    if not repo.is_dir():
        raise ValueError(f"目标仓库目录不存在: {repo}")

    stack: list[str] = []
    entry_points: list[str] = []
    test_dirs: list[str] = []
    module_counts: dict[str, dict[str, Any]] = {}
    large_files: list[tuple[int, str]] = []
    total_source_files = 0
    package_scripts: dict[str, str] = {}

    if (repo / "package.json").is_file() or (repo / "frontend" / "package.json").is_file():
        pkg_p = (repo / "package.json") if (repo / "package.json").is_file() else (repo / "frontend" / "package.json")
        try:
            pkg = json.loads(pkg_p.read_text(encoding="utf-8", errors="replace"))
            deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            if isinstance(pkg.get("scripts"), dict):
                package_scripts = {str(k): str(v) for k, v in pkg["scripts"].items()}
            for fw_key, fw_lbl in (
                ("react", "React"), ("vue", "Vue"), ("vite", "Vite"), ("next", "Next.js"),
                ("vitest", "Vitest"), ("jest", "Jest"), ("playwright", "Playwright"), ("@playwright/test", "Playwright"),
                ("typescript", "TypeScript"), ("express", "Express"), ("tailwindcss", "TailwindCSS"),
            ):
                if fw_key in deps and fw_lbl not in stack:
                    stack.append(fw_lbl)
        except Exception:
            pass
    if any((repo / f).exists() for f in ("pyproject.toml", "requirements.txt", "setup.py")):
        stack.append("Python")
    if (repo / "pom.xml").is_file():
        stack.append("Java/Maven")
    if (repo / "build.gradle").is_file() or (repo / "build.gradle.kts").is_file():
        stack.append("Java/Gradle")
    if (repo / "go.mod").is_file():
        stack.append("Go")
    if (repo / "Cargo.toml").is_file():
        stack.append("Rust")

    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORE_SURVEY_DIRS and not d.startswith("."))
        rel_dir = Path(dirpath).relative_to(repo)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        if depth > 4:
            dirnames[:] = []
            continue

        rel_posix = "." if str(rel_dir) == "." else rel_dir.as_posix()
        if rel_posix != "." and rel_dir.parts[-1].lower() in ("test", "tests", "__tests__", "e2e", "spec"):
            test_dirs.append(rel_posix)

        for fname in filenames:
            fp = Path(dirpath) / fname
            rel_f = fp.relative_to(repo).as_posix()
            ext = fp.suffix.lower()
            low_f = fname.lower()
            if low_f in ("main.py", "app.py", "server.py", "cli.py", "main.ts", "main.tsx", "app.tsx", "app.vue", "index.ts", "index.tsx", "main.go", "main.rs"):
                if len(entry_points) < 12:
                    entry_points.append(rel_f)
            if ext not in _SOURCE_EXTS:
                continue
            total_source_files += 1
            parts = Path(rel_f).parts
            mod_key = parts[0] if len(parts) == 1 else ("/".join(parts[:2]) if parts[0] in ("src", "app", "packages", "frontend", "backend", "orchestrator") and len(parts) >= 3 else parts[0])
            role_guess = "frontend" if (
                ext in (".tsx", ".jsx", ".vue", ".svelte")
                or any(k in mod_key.lower() for k in ("frontend", "web", "ui", "components", "views", "pages", "stores", "styles"))
            ) else "backend"
            slot = module_counts.setdefault(mod_key, {"path": mod_key, "files": 0, "role": role_guess, "exts": set()})
            slot["files"] += 1
            slot["exts"].add(ext)
            if role_guess == "frontend":
                slot["role"] = "frontend"
            try:
                sz = fp.stat().st_size
                if sz >= 8000:
                    large_files.append((sz, rel_f))
            except OSError:
                pass

    large_files.sort(reverse=True)
    hotspots = [{"path": p, "kb": round(sz / 1024.0, 1)} for sz, p in large_files[:8]]
    modules = sorted(
        [
            {"path": v["path"], "files": v["files"], "role": v["role"], "exts": sorted(v["exts"])}
            for v in module_counts.values()
        ],
        key=lambda x: x["files"],
        reverse=True,
    )[:14]

    md_lines = [
        f"# Codebase Architecture Survey · {repo.name}",
        "",
        f"- **Generated**: {now_iso()} (0-Token Structural Survey)",
        f"- **Tech Stack**: {', '.join(stack) if stack else 'Generic Repository'}",
        f"- **Source Files**: {total_source_files} | **Test Directories**: {', '.join(f'`{t}`' for t in test_dirs[:6]) or '(none detected)'}",
        f"- **Key Entry Points**: {', '.join(f'`{ep}`' for ep in entry_points[:8]) or '(none detected)'}",
        "",
        "## Module Boundaries (Suggested `allowed_paths` Scopes)",
    ]
    for m in modules[:10]:
        md_lines.append(f"- `{m['path']}/**` — **{m['role']}** ({m['files']} files, {', '.join(m['exts'][:4])})")
    if hotspots:
        md_lines.append("")
        md_lines.append("## Large Hotspot Files (Watch For Merge Contention)")
        for hs in hotspots[:6]:
            md_lines.append(f"- `{hs['path']}` ({hs['kb']} KB)")
    if package_scripts:
        md_lines.append("")
        md_lines.append("## Detected Scripts (`package.json`)")
        for sk, sv in list(package_scripts.items())[:8]:
            md_lines.append(f"- `{sk}`: `{sv[:100]}`")
    md_lines.append("")
    markdown = "\n".join(md_lines)

    arch_path = ""
    if write_to_brain and project_dir is not None:
        bdir = brain_dir_for(project_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        ap = bdir / "architecture.md"
        atomic_write_text(ap, markdown)
        arch_path = str(ap)

    return {
        "repo_path": str(repo),
        "stack": stack,
        "total_source_files": total_source_files,
        "entry_points": entry_points,
        "test_dirs": test_dirs,
        "modules": modules,
        "hotspots": hotspots,
        "package_scripts": package_scripts,
        "architecture_path": arch_path,
        "markdown": markdown,
    }
