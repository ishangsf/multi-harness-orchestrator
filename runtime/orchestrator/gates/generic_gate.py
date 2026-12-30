from __future__ import annotations

import fnmatch
import os
import re
import socket
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any

from ..config_loader import resolve_git_exe
from ..models import GateCommandConfig, MetricGateConfig, ProjectConfig, StaticRuleConfig
from ..state_store import now_iso
from .common import _run_git, check_disk_free_gb, collect_git_snapshot

IGNORE_DIR_PARTS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target"}
_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_MAVEN_SUREFIRE_RE = re.compile(
    r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+),\s*Skipped:\s*(\d+)",
    re.IGNORECASE,
)
_NODE_TESTS_RE = re.compile(r"^\s*(?:[#ℹ]\s*)?tests\s+(\d+)\s*$", re.IGNORECASE | re.MULTILINE)
_NODE_PASS_RE = re.compile(r"^\s*(?:[#ℹ]\s*)?pass\s+(\d+)\s*$", re.IGNORECASE | re.MULTILINE)
_VITEST_PASS_RE = re.compile(r"Tests\s+(?:.*?\b)?(\d+)\s+passed\b", re.IGNORECASE)
_JEST_PASS_RE = re.compile(r"Tests:\s*(?:.*?\b)?(\d+)\s+passed\b", re.IGNORECASE)
_MOCHA_PASS_RE = re.compile(r"\b(\d+)\s+passing\b", re.IGNORECASE)
_TAP_OK_RE = re.compile(r"^\s*ok\s+\d+\b", re.MULTILINE)
_UNITTEST_RAN_RE = re.compile(r"Ran\s+(\d+)\s+test", re.IGNORECASE)
_UNITTEST_SKIP_RE = re.compile(r"skipped=(\d+)", re.IGNORECASE)
_UNITTEST_XFAIL_RE = re.compile(r"expected failures=(\d+)", re.IGNORECASE)
_PYTEST_PASS_RE = re.compile(r"\b(\d+)\s+passed\b", re.IGNORECASE)
_PYTEST_ZERO_RE = re.compile(r"no tests ran|collected\s+0\s+items", re.IGNORECASE)
_GO_PASS_RE = re.compile(r"(?:^---\s+PASS:\s+|^ok\s+\S+)", re.MULTILINE)
_GO_ZERO_RE = re.compile(r"\[no test files\]|testing:\s*warning:\s*no tests to run", re.IGNORECASE)
_CARGO_PASS_RE = re.compile(r"test result:\s*ok\.\s*(\d+)\s+passed;", re.IGNORECASE)


def infer_zero_test_check_kind(name: str, command: list[str], configured: str = "auto") -> str:
    """Resolve zero-test guard parser kind (`maven` | `node` | `unittest` | `pytest` | `go` | `cargo` | ``)."""
    cfg = str(configured or "auto").strip().lower()
    if cfg in ("", "off", "false", "none", "0"):
        return ""
    if cfg in ("maven", "node", "unittest", "pytest", "go", "cargo"):
        return cfg

    cmd_toks = [str(x).strip() for x in (command or []) if str(x).strip()]
    if not cmd_toks:
        return ""
    low_toks = [t.lower() for t in cmd_toks]
    joined = " ".join(low_toks)
    exe0 = os.path.basename(low_toks[0])

    # Internal fast pre-gate with --passWithNoTests is explicitly allowed to match 0 related tests
    if "--passwithnotests" in low_toks or name.endswith("__related_pregate"):
        return ""

    # Never misfire on pure build/lint/typecheck/git/one-liner checks
    if exe0 in ("git", "git.exe", "tsc", "tsc.cmd", "eslint", "eslint.cmd", "ruff", "mypy", "flake8"):
        return ""
    if "compileall" in low_toks:
        return ""

    # Maven Surefire / Failsafe
    if exe0 in ("mvn", "mvn.cmd", "mvnw", "mvnw.cmd") and any(t in ("test", "verify", "surefire:test", "failsafe:integration-test") for t in low_toks):
        if any(t in ("-dskiptests", "-dmaven.test.skip=true") for t in low_toks):
            return ""
        return "maven"

    # Python unittest / pytest
    if "unittest" in low_toks:
        return "unittest"
    if exe0 in ("pytest", "pytest.exe") or "pytest" in low_toks:
        return "pytest"

    # Node / Vitest / Jest / Mocha
    if any(os.path.basename(t) in ("vitest", "vitest.cmd", "vitest.mjs", "jest", "jest.cmd", "mocha", "mocha.cmd") for t in low_toks):
        return "node"
    if exe0 in ("node", "node.exe") and "--test" in low_toks:
        return "node"
    if exe0 in ("npm", "npm.cmd", "pnpm", "pnpm.cmd", "yarn", "yarn.cmd") and (
        "test" in low_toks or any(t.startswith("test:") for t in low_toks)
    ):
        # Avoid false positives on `npm run build` / `npm run lint`
        if not any(t in ("build", "typecheck", "lint", "format") for t in low_toks):
            return "node"

    # Go / Rust
    if exe0 in ("go", "go.exe") and len(low_toks) >= 2 and low_toks[1] == "test":
        return "go"
    if exe0 in ("cargo", "cargo.exe") and len(low_toks) >= 2 and low_toks[1] == "test":
        return "cargo"

    return ""


def verify_nonzero_tests_output(kind: str, output: str) -> tuple[bool, str]:
    """Detect silent zero-test or all-skipped test runs even when exit code is 0 (v1.10.0)."""
    if not kind:
        return True, ""
    text = _ANSI_ESCAPE_RE.sub("", output or "")

    if kind == "maven":
        matches = list(_MAVEN_SUREFIRE_RE.finditer(text))
        if not matches:
            return False, "Maven 输出中未发现 Surefire 测试汇总（零测试阻断）"
        max_executed = 0
        for m in matches:
            run_n = int(m.group(1))
            skipped_n = int(m.group(4))
            executed = max(0, run_n - skipped_n)
            if executed > max_executed:
                max_executed = executed
        if max_executed <= 0:
            return False, "Maven Surefire 实际执行非跳过测试数为 0（零测试阻断）"
        return True, f"maven executed>={max_executed}"

    if kind == "node":
        pass_matches = [int(m.group(1)) for m in _NODE_PASS_RE.finditer(text)]
        test_matches = [int(m.group(1)) for m in _NODE_TESTS_RE.finditer(text)]
        if pass_matches or test_matches:
            passed = sum(pass_matches)
            total = sum(test_matches)
            if total <= 0 or passed <= 0:
                return False, f"Node 测试汇总通过数为 0 (tests={total}, pass={passed})"
            return True, f"node pass={passed}"
        vitest_pass = sum(int(m.group(1)) for m in _VITEST_PASS_RE.finditer(text))
        if vitest_pass > 0:
            return True, f"vitest pass={vitest_pass}"
        jest_pass = sum(int(m.group(1)) for m in _JEST_PASS_RE.finditer(text))
        if jest_pass > 0:
            return True, f"jest pass={jest_pass}"
        mocha_pass = sum(int(m.group(1)) for m in _MOCHA_PASS_RE.finditer(text))
        if mocha_pass > 0:
            return True, f"mocha pass={mocha_pass}"
        tap_ok = len(_TAP_OK_RE.findall(text))
        if tap_ok > 0:
            return True, f"tap ok={tap_ok}"
        return False, "Node/前端测试输出未检测到任何实际通过用例（零测试阻断）"

    if kind == "unittest":
        ran_matches = [int(m.group(1)) for m in _UNITTEST_RAN_RE.finditer(text)]
        if not ran_matches:
            return False, "Python unittest 输出中未检测到 Ran N tests（零测试阻断）"
        ran = sum(ran_matches)
        skipped = sum(int(m.group(1)) for m in _UNITTEST_SKIP_RE.finditer(text))
        xfailed = sum(int(m.group(1)) for m in _UNITTEST_XFAIL_RE.finditer(text))
        if ran <= 0 or ran <= skipped + xfailed:
            return False, f"Python unittest 未实际通过任何测试 (ran={ran}, skipped={skipped})"
        return True, f"unittest passed={ran - skipped - xfailed}"

    if kind == "pytest":
        passed = sum(int(m.group(1)) for m in _PYTEST_PASS_RE.finditer(text))
        if passed > 0:
            return True, f"pytest passed={passed}"
        if _PYTEST_ZERO_RE.search(text):
            return False, "pytest 未收集或未执行任何用例（零测试阻断）"
        return False, "pytest 输出未检测到 passed 用例数（零测试阻断）"

    if kind == "go":
        pass_hits = len(_GO_PASS_RE.findall(text))
        if pass_hits > 0:
            return True, f"go test pass_hits={pass_hits}"
        if _GO_ZERO_RE.search(text):
            return False, "go test 未发现可执行测试文件（零测试阻断）"
        return False, "go test 输出未检测到通过记录（零测试阻断）"

    if kind == "cargo":
        passed = sum(int(m.group(1)) for m in _CARGO_PASS_RE.finditer(text))
        if passed > 0:
            return True, f"cargo test passed={passed}"
        return False, "cargo test 实际通过用例数为 0（零测试阻断）"

    return True, ""


def _run_gate_command(cmd_cfg: GateCommandConfig, repo: Path) -> dict[str, Any]:
    run_cwd = (repo / cmd_cfg.cwd).resolve() if cmd_cfg.cwd else repo
    zt_kind = infer_zero_test_check_kind(cmd_cfg.name, cmd_cfg.command, getattr(cmd_cfg, "zero_test_check", "auto"))
    if not run_cwd.is_dir():
        return {
            "name": cmd_cfg.name,
            "required": cmd_cfg.required,
            "ran": False,
            "status": "error_cwd_missing",
            "exit_code": -1,
            "zero_tests": False,
            "zero_test_check": zt_kind,
            "test_evidence": "",
            "summary": f"cwd not found: {run_cwd}",
        }
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["NO_COLOR"] = "1"
    if os.name == "nt":
        cur_path = env.get("PATH") or env.get("Path") or ""
        extra_dirs = [
            r"C:\Program Files\nodejs",
            str(Path.home() / "AppData" / "Roaming" / "npm"),
        ]
        add = [d for d in extra_dirs if Path(d).is_dir() and d.lower() not in cur_path.lower()]
        if add:
            env["PATH"] = ";".join(add) + (";" + cur_path if cur_path else "")
    env.update(cmd_cfg.env)
    try:
        res = subprocess.run(
            cmd_cfg.command,
            cwd=str(run_cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(10, cmd_cfg.timeout_seconds),
            env=env,
            creationflags=_NO_WINDOW_FLAGS,
        )
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        out_lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        err_lines = [ln.strip() for ln in (res.stderr or "").splitlines() if ln.strip()]
        all_lines = out_lines + err_lines
        if res.returncode != 0:
            focus_lines = [
                ln
                for ln in all_lines
                if any(k in ln for k in ("[ERROR]", "FAILURE", "AssertionError", "Tests run:", "FAIL ", "Traceback", "error TS"))
            ]
            chosen = focus_lines[-10:] if focus_lines else (out_lines[-10:] or err_lines[-10:])
            tail = " | ".join(chosen) if chosen else "(no output)"
        else:
            tail = " | ".join(all_lines[-8:]) if all_lines else "(no output)"

        zero_tests = False
        test_evidence = ""
        status = "passed" if res.returncode == 0 else "failed"
        if res.returncode == 0 and zt_kind:
            nz_ok, nz_msg = verify_nonzero_tests_output(zt_kind, combined)
            test_evidence = nz_msg
            if not nz_ok:
                zero_tests = True
                status = "failed_zero_tests"
                tail = f"{nz_msg} | {tail}"

        return {
            "name": cmd_cfg.name,
            "required": cmd_cfg.required,
            "ran": True,
            "status": status,
            "exit_code": res.returncode,
            "zero_tests": zero_tests,
            "zero_test_check": zt_kind,
            "test_evidence": test_evidence,
            "summary": tail[:600],
        }
    except subprocess.TimeoutExpired:
        return {
            "name": cmd_cfg.name,
            "required": cmd_cfg.required,
            "ran": True,
            "status": "timeout",
            "exit_code": -2,
            "zero_tests": False,
            "zero_test_check": zt_kind,
            "test_evidence": "",
            "summary": f"timeout after {cmd_cfg.timeout_seconds}s",
        }
    except Exception as exc:
        return {
            "name": cmd_cfg.name,
            "required": cmd_cfg.required,
            "ran": False,
            "status": "error_spawn",
            "exit_code": -3,
            "zero_tests": False,
            "zero_test_check": zt_kind,
            "test_evidence": "",
            "summary": str(exc)[:300],
        }


def _check_protected_paths(repo: Path, protected_paths: list[str]) -> list[str]:
    if not protected_paths:
        return []
    git_exe = resolve_git_exe() or "git"
    dirty_hits: list[str] = []
    for rel_path in protected_paths:
        try:
            res = subprocess.run(
                [git_exe, "-C", str(repo), "status", "--porcelain", "--", rel_path],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                creationflags=_NO_WINDOW_FLAGS,
            )
            if res.returncode == 0:
                for ln in res.stdout.splitlines():
                    if ln.strip():
                        dirty_hits.append(ln.strip())
        except Exception:
            continue
    return sorted(set(dirty_hits))


def _collect_changed_paths(
    repo: Path,
    head_before: str = "",
    ignore_untracked: set[str] | None = None,
) -> set[str]:
    """Collect normalized relative paths changed since `head_before` plus dirty/untracked files."""
    ignored_u = ignore_untracked or set()
    changed: set[str] = set()
    if head_before:
        diff_out = _run_git(str(repo), ["diff", "--name-only", f"{head_before}..HEAD"])
        for ln in diff_out.splitlines():
            if ln.strip():
                changed.add(ln.strip().replace("\\", "/"))
    git_exe = resolve_git_exe() or "git"
    try:
        res = subprocess.run(
            [git_exe, "-C", str(repo), "status", "--porcelain", "-uall"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=_NO_WINDOW_FLAGS,
        )
        porcelain_lines = res.stdout.splitlines() if res.returncode == 0 else []
    except Exception:
        porcelain_lines = []
    for ln in porcelain_lines:
        if len(ln) > 3:
            is_untracked = ln.startswith("?? ")
            path_part = ln[3:].strip().strip('"')
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1].strip().strip('"')
            norm_path = path_part.replace("\\", "/")
            if is_untracked and norm_path in ignored_u:
                continue
            if norm_path:
                changed.add(norm_path)
    return changed


def _glob_to_regex(glob_pat: str) -> re.Pattern[str]:
    """Convert a pathlib-style glob (where `**/` matches 0 or more directories) into an exact regex."""
    g = (glob_pat or "**/*").strip().replace("\\", "/").lstrip("./")
    if not g or g == "**/*":
        return re.compile(r"^.*$")
    parts: list[str] = ["^"]
    i = 0
    n = len(g)
    while i < n:
        if g[i : i + 3] == "**/":
            parts.append("(?:.+/)?")
            i += 3
        elif g[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif g[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif g[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(g[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _rule_glob_matches(rel_posix: str, glob_pat: str) -> bool:
    return bool(_glob_to_regex(glob_pat).match(rel_posix))


def _scan_static_rules(
    repo: Path,
    rules: list[StaticRuleConfig],
    *,
    incremental_files: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Single-pass static rule scanner using `git ls-files` (or incremental diff set on verified clean bases)."""
    if not rules:
        return {}
    compiled = [(rule, re.compile(rule.pattern)) for rule in rules]
    hits_by_name: dict[str, list[str]] = {rule.name: [] for rule in rules}

    can_use_incremental = incremental_files is not None and all(r.max_allowed == 0 for r in rules)
    candidate_rels: list[str] = []
    if repo.is_dir():
        if can_use_incremental:
            candidate_rels = sorted(incremental_files or set())
        elif (repo / ".git").exists():
            git_exe = resolve_git_exe() or "git"
            try:
                res = subprocess.run(
                    [git_exe, "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                    creationflags=_NO_WINDOW_FLAGS,
                )
                if res.returncode == 0:
                    candidate_rels = sorted({p.replace("\\", "/") for p in res.stdout.split("\0") if p.strip()})
            except Exception:
                candidate_rels = []
        if not candidate_rels and not can_use_incremental:
            for p in sorted(repo.rglob("*")):
                if p.is_file() and not any(part in IGNORE_DIR_PARTS for part in p.relative_to(repo).parts):
                    candidate_rels.append(p.relative_to(repo).as_posix())

    for rel in candidate_rels:
        parts = Path(rel).parts
        if any(part in IGNORE_DIR_PARTS for part in parts):
            continue
        matching_rules = [(r, rx) for (r, rx) in compiled if _rule_glob_matches(rel, r.glob)]
        if not matching_rules:
            continue
        fp = repo / rel
        if not fp.is_file():
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            for r, rx in matching_rules:
                if rx.search(line):
                    hits_by_name[r.name].append(f"{rel}:L{idx}")

    results: dict[str, dict[str, Any]] = {}
    for rule in rules:
        hits = hits_by_name[rule.name]
        results[rule.name] = {
            "count": len(hits),
            "max_allowed": rule.max_allowed,
            "passed": len(hits) <= rule.max_allowed,
            "samples": hits[:12],
            "fix_hint": rule.fix_hint,
        }
    return results


def check_guard_ports(ports: list[int], host: str = "127.0.0.1", timeout: float = 0.6) -> list[dict[str, Any]]:
    """Verify localhost development/service ports configured in `guard_ports` are alive."""
    out: list[dict[str, Any]] = []
    for p in ports:
        try:
            pnum = int(p)
        except (TypeError, ValueError):
            continue
        alive = False
        try:
            with socket.create_connection((host, pnum), timeout=timeout):
                alive = True
        except OSError:
            alive = False
        out.append({"port": pnum, "host": host, "alive": alive})
    return out


def snapshot_untracked_files(repo: Path) -> set[str]:
    """Capture normalized relative paths of currently untracked files so pre-existing local artifacts are not blamed on a round."""
    git_exe = resolve_git_exe() or "git"
    out: set[str] = set()
    try:
        res = subprocess.run(
            [git_exe, "-C", str(repo), "status", "--porcelain", "-uall"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=_NO_WINDOW_FLAGS,
        )
        lines = res.stdout.splitlines() if res.returncode == 0 else []
    except Exception:
        lines = []
    for ln in lines:
        if ln.startswith("?? "):
            path_part = ln[3:].strip().strip('"').replace("\\", "/")
            if path_part:
                out.add(path_part)
    return out


def check_scope_violations(
    repo: Path,
    allowed_paths: list[str],
    head_before: str = "",
    ignore_untracked: set[str] | None = None,
) -> list[str]:
    """Check whether changed files since `head_before` (plus uncommitted changes) stay inside `allowed_paths`."""
    if not allowed_paths:
        return []
    ignored_u = ignore_untracked or set()
    changed: set[str] = set()
    if head_before:
        diff_out = _run_git(str(repo), ["diff", "--name-only", f"{head_before}..HEAD"])
        for ln in diff_out.splitlines():
            if ln.strip():
                changed.add(ln.strip().replace("\\", "/"))
    git_exe = resolve_git_exe() or "git"
    try:
        res = subprocess.run(
            [git_exe, "-C", str(repo), "status", "--porcelain", "-uall"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=_NO_WINDOW_FLAGS,
        )
        porcelain_lines = res.stdout.splitlines() if res.returncode == 0 else []
    except Exception:
        porcelain_lines = []
    for ln in porcelain_lines:
        if len(ln) > 3:
            is_untracked = ln.startswith("?? ")
            path_part = ln[3:].strip().strip('"')
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1].strip().strip('"')
            norm_path = path_part.replace("\\", "/")
            if is_untracked and norm_path in ignored_u:
                continue
            if norm_path:
                changed.add(norm_path)

    patterns = [p.strip().replace("\\", "/").lstrip("./") for p in allowed_paths if p.strip()]
    violations: list[str] = []
    for rel in sorted(changed):
        matched = False
        for pat in patterns:
            if pat.endswith("/**"):
                prefix = pat[:-3].rstrip("/")
                if rel == prefix or rel.startswith(prefix + "/"):
                    matched = True
                    break
            elif pat.endswith("/"):
                if rel.startswith(pat):
                    matched = True
                    break
            elif fnmatch.fnmatch(rel, pat) or rel == pat:
                matched = True
                break
        if not matched:
            violations.append(rel)
    return violations


def _build_vitest_related_pregate(cmd_cfg: GateCommandConfig, changed_paths: set[str]) -> GateCommandConfig | None:
    """Detect full-suite Vitest commands and synthesize a fast 15s `vitest related <changed>` pre-screen.

    If `vitest related` fails, G2 catches the regression 10x faster; if it passes, the full 100% Vitest
    suite still runs immediately afterward so zero cross-module regressions can slip through.
    """
    cmd = list(cmd_cfg.command or [])
    if not cmd:
        return None
    vitest_idx = -1
    for idx, tok in enumerate(cmd):
        low = os.path.basename(tok).lower()
        if low in ("vitest", "vitest.cmd", "vitest.mjs", "vitest.js"):
            vitest_idx = idx
            break
    if vitest_idx < 0:
        return None
    tail = cmd[vitest_idx + 1 :]
    # Only attach pre-screen to full-suite `vitest run` commands (skip if specific test files or `related` already passed)
    if "related" in tail or any(".test." in t or ".spec." in t for t in tail):
        return None
    js_ts_changed = sorted(
        p for p in changed_paths
        if Path(p).suffix.lower() in {".ts", ".tsx", ".mts", ".js", ".jsx", ".mjs", ".vue"}
    )
    if not (1 <= len(js_ts_changed) <= 16):
        return None
    pre_cmd = [*cmd[: vitest_idx + 1], "related", *js_ts_changed, "--run", "--reporter=dot", "--passWithNoTests", "--pool=threads"]
    return GateCommandConfig(
        name=f"{cmd_cfg.name}__related_pregate",
        command=pre_cmd,
        cwd=cmd_cfg.cwd,
        timeout_seconds=min(90, max(30, cmd_cfg.timeout_seconds // 2)),
        required=cmd_cfg.required,
        env=dict(cmd_cfg.env),
    )


def _run_metric_gate(mg: MetricGateConfig, repo: Path) -> dict[str, Any]:
    """Execute quantitative scientific hillclimb benchmark N times and take the median (pstack `hillclimb.md`)."""
    if not mg.enabled or not mg.command:
        return {"enabled": False, "ran": False, "value": None}
    cmd_cfg = GateCommandConfig(
        name=mg.name or "metric",
        command=list(mg.command),
        cwd=mg.cwd,
        timeout_seconds=mg.timeout_seconds,
        required=True,
    )
    rx = re.compile(mg.pattern)
    values: list[float] = []
    summaries: list[str] = []
    for _ in range(max(1, min(9, int(mg.samples or 1)))):
        res = _run_gate_command(cmd_cfg, repo)
        summaries.append(res.get("summary", ""))
        if not res["ran"] or res["exit_code"] != 0:
            return {
                "enabled": True,
                "ran": True,
                "ok": False,
                "value": None,
                "direction": mg.direction,
                "min_delta": mg.min_delta,
                "target": mg.target,
                "error": f"metric command exited {res['exit_code']}: {res.get('summary', '')}",
            }
        m = rx.search(res.get("summary", ""))
        if not m:
            return {
                "enabled": True,
                "ran": True,
                "ok": False,
                "value": None,
                "direction": mg.direction,
                "min_delta": mg.min_delta,
                "target": mg.target,
                "error": f"metric regex '{mg.pattern}' not found in output: {res.get('summary', '')[:200]}",
            }
        try:
            values.append(float(m.group(1)))
        except (IndexError, ValueError):
            return {
                "enabled": True,
                "ran": True,
                "ok": False,
                "value": None,
                "direction": mg.direction,
                "min_delta": mg.min_delta,
                "target": mg.target,
                "error": f"failed parsing float from match '{m.group(0)}'",
            }
    med_val = float(statistics.median(values))
    target_met = False
    if mg.target is not None:
        target_met = (med_val <= mg.target) if mg.direction == "minimize" else (med_val >= mg.target)
    return {
        "enabled": True,
        "ran": True,
        "ok": True,
        "name": mg.name or "metric",
        "value": med_val,
        "samples": values,
        "direction": mg.direction,
        "min_delta": mg.min_delta,
        "target": mg.target,
        "target_met": target_met,
        "summary": summaries[-1][:300] if summaries else "",
    }


def run_command_gate(
    project: ProjectConfig,
    run_scripts: bool = True,
    *,
    allowed_paths: list[str] | None = None,
    head_before: str = "",
    ignore_untracked: set[str] | None = None,
    verified_clean_base: bool = False,
    enable_related_pregate: bool = True,
    targeted_related_only_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Generic 0-Token deterministic hard gate driven by `config.yaml` commands + static rules + scope/port guards."""
    repo = Path(project.repo_path)
    free_gb = check_disk_free_gb(str(repo))
    guard_port_results = check_guard_ports(project.guard_ports)
    dead_guard_ports = [gp["port"] for gp in guard_port_results if not gp["alive"]]

    pre_changed = _collect_changed_paths(repo, head_before=head_before, ignore_untracked=ignore_untracked) if head_before else set()
    targeted_set = set(targeted_related_only_paths or [])

    command_results: dict[str, dict[str, Any]] = {}
    prior_required_failed = ""
    for cmd_cfg in project.gate_commands:
        if not run_scripts:
            command_results[cmd_cfg.name] = {
                "name": cmd_cfg.name,
                "required": cmd_cfg.required,
                "ran": False,
                "exit_code": 0,
                "summary": "skipped",
            }
        elif prior_required_failed:
            # Fast-fail short-circuit: don't burn minutes running heavy full test suites after typecheck/build already failed
            command_results[cmd_cfg.name] = {
                "name": cmd_cfg.name,
                "required": cmd_cfg.required,
                "ran": False,
                "exit_code": -4,
                "short_circuited": True,
                "summary": f"short-circuited after required gate '{prior_required_failed}' failed",
            }
        elif targeted_set:
            # Disjoint post-rebase smart mode: replace full-suite Vitest with `vitest related <union>` while keeping full typecheck/build
            rel_only_cfg = _build_vitest_related_pregate(cmd_cfg, targeted_set)
            if rel_only_cfg is not None:
                res_rel = _run_gate_command(rel_only_cfg, repo)
                res_rel["name"] = cmd_cfg.name
                res_rel["targeted_post_rebase"] = True
                command_results[cmd_cfg.name] = res_rel
                if cmd_cfg.required and (res_rel["exit_code"] != 0 or res_rel.get("zero_tests") or not res_rel.get("ran")):
                    prior_required_failed = cmd_cfg.name
            else:
                res = _run_gate_command(cmd_cfg, repo)
                command_results[cmd_cfg.name] = res
                if cmd_cfg.required and (res["exit_code"] != 0 or res.get("zero_tests") or not res.get("ran")):
                    prior_required_failed = cmd_cfg.name
        else:
            # Tier-1 fast pre-screen (`vitest related <changed>`) before full 360-file Vitest suite
            pre_failed_res: dict[str, Any] | None = None
            if enable_related_pregate and pre_changed:
                pre_cfg = _build_vitest_related_pregate(cmd_cfg, pre_changed)
                if pre_cfg is not None:
                    t_pre = time.monotonic()
                    cand_pre = _run_gate_command(pre_cfg, repo)
                    if cand_pre["ran"] and cand_pre["exit_code"] not in (0, -1, -3):
                        # Guard against older Vitest versions that don't support `related` / `--passWithNoTests`
                        if "unknown option" not in cand_pre["summary"].lower():
                            pre_dur = round(time.monotonic() - t_pre, 1)
                            pre_failed_res = {
                                "name": cmd_cfg.name,
                                "required": cmd_cfg.required,
                                "ran": True,
                                "exit_code": cand_pre["exit_code"],
                                "fast_pregate_failed": True,
                                "summary": f"[fast-pregate vitest related failed in {pre_dur}s] {cand_pre['summary']}"[:500],
                            }
            if pre_failed_res is not None:
                res = pre_failed_res
            else:
                res = _run_gate_command(cmd_cfg, repo)
            command_results[cmd_cfg.name] = res
            if cmd_cfg.required and (res["exit_code"] != 0 or res.get("zero_tests") or not res.get("ran")):
                prior_required_failed = cmd_cfg.name

    # Collect git snapshot, protected path checks, static rules, and scope guard AFTER gate commands
    # so any deterministic test side-effect cleanup performed inside gate commands is reflected accurately.
    git_snap = collect_git_snapshot(str(repo))
    protected_hits = _check_protected_paths(repo, project.protected_paths)
    post_changed = _collect_changed_paths(repo, head_before=head_before, ignore_untracked=ignore_untracked) if head_before else None
    static_results = _scan_static_rules(
        repo,
        project.forbidden_patterns,
        incremental_files=post_changed if (verified_clean_base and head_before) else None,
    )
    scope_violations = check_scope_violations(
        repo, allowed_paths or [], head_before=head_before, ignore_untracked=ignore_untracked
    )

    blockers: list[str] = []
    if protected_hits:
        blockers.append(f"Protected paths modified: {len(protected_hits)} file(s)")
    if scope_violations:
        sample = ", ".join(scope_violations[:5])
        blockers.append(f"Scope guard violation ({len(scope_violations)} file(s) outside allowed_paths): {sample}")
    if dead_guard_ports:
        blockers.append(f"Guard port(s) down: {', '.join(f':{p}' for p in dead_guard_ports)}")

    static_violations_total = 0
    for rname, rinfo in static_results.items():
        static_violations_total += int(rinfo["count"])
        if not rinfo["passed"]:
            sample_loc = f" at {', '.join(rinfo.get('samples', [])[:3])}" if rinfo.get("samples") else ""
            hint_sfx = f" -> Fix Hint: {rinfo['fix_hint']}" if rinfo.get("fix_hint") else ""
            blockers.append(
                f"Static rule '{rname}' exceeded limit ({rinfo['count']} > {rinfo['max_allowed']}){sample_loc}{hint_sfx}"
            )

    passed_cmds = 0
    failed_required_cmds = 0
    zero_tests_failed_cmds = 0
    for cname, cinfo in command_results.items():
        zero_tests = bool(cinfo.get("zero_tests"))
        if cinfo["ran"] and cinfo["exit_code"] == 0 and not zero_tests:
            passed_cmds += 1
        elif cinfo["required"]:
            if cinfo.get("short_circuited"):
                continue
            if not run_scripts and not cinfo["ran"]:
                continue
            failed_required_cmds += 1
            if zero_tests:
                zero_tests_failed_cmds += 1
                blockers.append(
                    f"Command gate '{cname}' exited 0 but ran 0 non-skipped tests (zero-test guard): {cinfo.get('test_evidence') or cinfo.get('summary', '')}"
                )
            elif not cinfo["ran"]:
                blockers.append(
                    f"Command gate '{cname}' did not run (status={cinfo.get('status', 'not_run')}): {cinfo.get('summary', '')}"
                )
            else:
                blockers.append(f"Command gate '{cname}' failed (exit={cinfo['exit_code']})")

    metric_info: dict[str, Any] = {"enabled": False, "ran": False, "value": None}
    if project.metric_gate and project.metric_gate.enabled:
        if run_scripts and failed_required_cmds == 0 and len(blockers) == 0:
            metric_info = _run_metric_gate(project.metric_gate, repo)
            if not metric_info.get("ok"):
                blockers.append(f"Hillclimb metric gate '{project.metric_gate.name}' failed: {metric_info.get('error')}")
        else:
            metric_info = {"enabled": True, "ran": False, "value": None, "direction": project.metric_gate.direction}

    hard_gates_passed = len(blockers) == 0

    summary: dict[str, Any] = {
        "commands_total": len(command_results),
        "commands_passed": passed_cmds,
        "commands_failed_required": failed_required_cmds,
        "zero_tests_failed_count": zero_tests_failed_cmds,
        "protected_dirty_count": len(protected_hits),
        "scope_violations_count": len(scope_violations),
        "guard_ports_total": len(guard_port_results),
        "guard_ports_down": len(dead_guard_ports),
        "static_violations_total": static_violations_total,
        "command_exits": {k: (-5 if v.get("zero_tests") else v["exit_code"]) for k, v in command_results.items()},
        "command_test_evidence": {k: v.get("test_evidence", "") for k, v in command_results.items() if v.get("test_evidence")},
        "static_counts": {k: v["count"] for k, v in static_results.items()},
    }
    if metric_info.get("enabled"):
        summary["metric_value"] = metric_info.get("value")
        summary["metric_target_met"] = bool(metric_info.get("target_met"))

    return {
        "gate_type": project.gate_type or "command",
        "collected_at": now_iso(),
        "repo_path": str(repo),
        "disk_free_gb": free_gb,
        "git": git_snap,
        "hard_gates_passed": hard_gates_passed,
        "hard_gate_blockers": blockers,
        "summary": summary,
        "details": {
            "commands": command_results,
            "static_rules": static_results,
            "protected_hits": protected_hits,
            "scope_violations": scope_violations,
            "guard_ports": guard_port_results,
            "metric_gate": metric_info,
        },
    }


def compute_command_progress(
    prev: dict[str, Any] | None,
    curr: dict[str, Any],
    metric_gate: MetricGateConfig | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Deterministically compute (progress_made, regressions, delta) between two gate snapshots."""
    if not prev:
        return False, [], {}

    ps = prev.get("summary") or {}
    cs = curr.get("summary") or {}
    pg = prev.get("git") or {}
    cg = curr.get("git") or {}

    regressions: list[str] = []
    delta: dict[str, Any] = {}

    if int(cs.get("protected_dirty_count", 0)) > int(ps.get("protected_dirty_count", 0)):
        regressions.append(f"Protected path modified ({cs.get('protected_dirty_count')})")

    prev_exits = ps.get("command_exits") or {}
    curr_exits = cs.get("command_exits") or {}
    for cname, ccode in curr_exits.items():
        pcode = prev_exits.get(cname, 0)
        if pcode == 0 and ccode != 0:
            regressions.append(f"Command gate '{cname}' regressed (0 -> {ccode})")

    prev_static = ps.get("static_counts") or {}
    curr_static = cs.get("static_counts") or {}
    for rname, ccnt in curr_static.items():
        pcnt = int(prev_static.get(rname, 0))
        if int(ccnt) > pcnt:
            regressions.append(f"Static rule '{rname}' increased ({pcnt} -> {ccnt})")

    head_changed = bool(cg.get("head") and pg.get("head") and cg.get("head") != pg.get("head"))
    failed_reduced = int(cs.get("commands_failed_required", 0)) < int(ps.get("commands_failed_required", 0))
    static_reduced = int(cs.get("static_violations_total", 0)) < int(ps.get("static_violations_total", 0))
    dirty_increased = int(cg.get("tracked_dirty_count", 0)) > int(pg.get("tracked_dirty_count", 0))

    delta["head_changed"] = head_changed
    delta["commands_failed_delta"] = int(cs.get("commands_failed_required", 0)) - int(ps.get("commands_failed_required", 0))
    delta["static_violations_delta"] = int(cs.get("static_violations_total", 0)) - int(ps.get("static_violations_total", 0))

    # Hillclimb quantitative metric discipline (`one change, one measurement, keep or revert`)
    if metric_gate and metric_gate.enabled:
        p_val = ps.get("metric_value")
        c_val = cs.get("metric_value")
        if isinstance(p_val, (int, float)) and isinstance(c_val, (int, float)):
            delta["metric_before"] = float(p_val)
            delta["metric_after"] = float(c_val)
            delta["metric_delta"] = round(float(c_val) - float(p_val), 6)
            min_d = float(metric_gate.min_delta or 0.0)
            improved = (float(c_val) <= float(p_val) - min_d) if metric_gate.direction == "minimize" else (float(c_val) >= float(p_val) + min_d)
            if not improved:
                regressions.append(
                    f"Hillclimb metric '{metric_gate.name}' did not improve past min_delta={min_d} "
                    f"({p_val} -> {c_val}, direction={metric_gate.direction})"
                )

    progress_made = (head_changed or failed_reduced or static_reduced or dirty_increased) and not regressions
    return progress_made, regressions, delta
