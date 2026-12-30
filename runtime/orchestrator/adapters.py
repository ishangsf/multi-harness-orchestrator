from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import psutil
import yaml

from .config_loader import (
    resolve_agy_exe,
    resolve_codex_exe,
    resolve_dsh_cmd,
    resolve_node_exe,
    resolve_zcode_cjs,
)
from .models import HarnessesConfig
from .state_store import atomic_write_text

QUOTA_PATTERNS = re.compile(
    r"(?i)(HTTP/?\d?\.?\d?\s*(?:429|402)\b|status(?:Code)?\s*[:=]\s*(?:429|402)\b|"
    r"rate[ _-]?limit(?:_error|_exceeded|_reached|\s+exceeded|\s+reached)?|usage[ _-]?limit|"
    r"too many requests|insufficient_quota|insufficient[ _-]?balance|"
    r"out of credits|no credits|insufficient[ _-]?credits|quota[ _-]?(?:exceeded|exhausted|reached)|"
    r"credits?[ _-]?(?:exhausted|depleted)|"
    r"额度不足|配额不足|达到上限|频率限制|余额不足)"
)

RATE_LIMIT_LINE_PAT = re.compile(
    r"(?i)(responseStatus:\s*429|plan_rpm_limit_exceeded|statusCode:\s*429|HTTP/?\d?\.?\d?\s*429|rate_limit_error|usage_limit_reached|\"code\":\"RATE_LIMIT\"|\"code\":\"QUOTA\")"
)

TRANSIENT_UPSTREAM_PATTERNS = re.compile(
    r"(?i)(SERVER:\s*(?:502|503|504)\b|HTTP/?\d?\.?\d?\s*(?:502|503|504)\b|status(?:Code)?\s*[:=]\s*(?:502|503|504)\b|"
    r"\"type\"\s*:\s*\"(?:server_error|overloaded_error)\"|service unavailable|bad gateway|gateway timeout|"
    r"the service could not complete the request|try again later|token_revoked|upstream connect error)"
)


@dataclass
class RunOutcome:
    harness: str
    exit_code: int
    timed_out: bool
    cancelled: bool
    quota_hit: bool
    log_path: str
    output_text: str
    structured_json: dict[str, Any] | None = None
    error_message: str = ""
    usage: dict[str, int] | None = None
    stall_reason: str = ""


def extract_codex_usage(raw_output: str) -> dict[str, int]:
    usage = {
        "input_tokens": 0,
        "cached_input_tokens": 0,
        "output_tokens": 0,
        "reasoning_output_tokens": 0,
    }
    for line in raw_output.splitlines():
        s = line.strip()
        if not s or not s.startswith("{") or '"turn.completed"' not in s:
            continue
        try:
            evt = json.loads(s)
        except Exception:
            continue
        u = evt.get("usage") if isinstance(evt, dict) else None
        if isinstance(u, dict):
            for k in usage:
                v = u.get(k)
                if isinstance(v, (int, float)):
                    usage[k] += int(v)
    return usage


def extract_agy_usage(raw_output: str) -> dict[str, int]:
    """Extract token usage from `agy --output-format json` or `agy --output-format stream-json` output."""
    usage = {
        "input_tokens": 0,
        "cached_input_tokens": 0,
        "output_tokens": 0,
        "thinking_tokens": 0,
        "total_tokens": 0,
    }

    def _apply_usage_dict(u: dict[str, Any], *, accumulate: bool = False) -> bool:
        hit = False
        pairs = (
            ("input_tokens", "input_tokens"),
            ("cache_read_tokens", "cached_input_tokens"),
            ("cached_input_tokens", "cached_input_tokens"),
            ("output_tokens", "output_tokens"),
            ("thinking_tokens", "thinking_tokens"),
            ("total_tokens", "total_tokens"),
        )
        for src_k, dst_k in pairs:
            v = u.get(src_k)
            if isinstance(v, (int, float)) and v > 0:
                usage[dst_k] = (usage[dst_k] + int(v)) if accumulate else int(v)
                hit = True
        return hit

    # 1. Prefer final `result` event from `--output-format stream-json`
    stream_step_usages: list[dict[str, Any]] = []
    for raw_ln in raw_output.splitlines():
        s = raw_ln.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            evt = json.loads(s)
        except Exception:
            continue
        if not isinstance(evt, dict):
            continue
        if evt.get("event") == "result" and isinstance(evt.get("result"), dict):
            ru = evt["result"].get("usage")
            if isinstance(ru, dict) and _apply_usage_dict(ru, accumulate=False):
                return usage
        if evt.get("event") == "step_update" and isinstance(evt.get("step_update"), dict):
            su = evt["step_update"]
            if su.get("state") == "DONE" and isinstance(su.get("usage"), dict):
                stream_step_usages.append(su["usage"])

    if stream_step_usages:
        for su in stream_step_usages:
            _apply_usage_dict(su, accumulate=True)
        if usage["total_tokens"] == 0:
            usage["total_tokens"] = usage["input_tokens"] + usage["output_tokens"]
        return usage

    # 2. Fallback to single-object `--output-format json`
    parsed = _try_parse_json_candidate(raw_output)
    u = parsed.get("usage") if isinstance(parsed, dict) else None
    if isinstance(u, dict):
        _apply_usage_dict(u, accumulate=False)
    return usage


def extract_dsh_session_usage(repo_path: str, started_epoch: float) -> dict[str, int]:
    """Fallback token ledger for standalone npm `dsh` sessions persisted to `~/.dsh/sessions/.../session.jsonl.zstd`."""
    usage = {
        "input_tokens": 0,
        "cached_input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "steps": 0,
    }
    try:
        from compression import zstd as _zstd  # Python 3.14+ stdlib
    except Exception:
        return usage

    slug = "--" + repo_path.replace(":\\", "-").replace(":/", "-").replace("\\", "-").replace("/", "-") + "--"
    sdir = Path.home() / ".dsh" / "sessions" / slug
    if not sdir.is_dir():
        return usage
    candidates = [
        f
        for f in sdir.rglob("session.jsonl.zstd")
        if f.stat().st_mtime >= started_epoch - 3.0
    ]
    if not candidates:
        return usage
    latest = max(candidates, key=lambda f: f.stat().st_mtime)
    try:
        raw_text = _zstd.decompress(latest.read_bytes()).decode("utf-8", errors="replace")
    except Exception:
        return usage
    max_step = 0
    for ln in raw_text.splitlines():
        if not ln.strip():
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        d = obj.get("data") or {}
        if isinstance(d.get("step"), int) and d["step"] > max_step:
            max_step = d["step"]
        if obj.get("type") == "assistant/chunk":
            ch = d.get("chunk") or {}
            if ch.get("type") == "usage":
                u = ch.get("usage") or {}
                if isinstance(u.get("inputTokens"), (int, float)):
                    usage["input_tokens"] += int(u["inputTokens"])
                if isinstance(u.get("cacheReadTokens"), (int, float)):
                    usage["cached_input_tokens"] += int(u["cacheReadTokens"])
                if isinstance(u.get("outputTokens"), (int, float)):
                    usage["output_tokens"] += int(u["outputTokens"])
    usage["total_tokens"] = usage["input_tokens"] + usage["cached_input_tokens"] + usage["output_tokens"]
    usage["steps"] = max_step
    return usage


def extract_dsh_telemetry(raw_output: str) -> dict[str, Any]:
    """Parse newline-delimited JSON events from `dsh --profile headless --json`."""
    usage = {
        "input_tokens": 0,
        "cached_input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
    }
    session_id = ""
    tool_calls = 0
    final_text = ""
    reason_kind = ""
    error_code = ""
    error_status = 0
    error_message = ""

    for line in raw_output.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            evt = json.loads(s)
        except Exception:
            continue
        if not isinstance(evt, dict):
            continue
        etype = evt.get("type")
        if etype == "session" and isinstance(evt.get("sessionId"), str):
            session_id = evt["sessionId"]
        elif etype == "tool_call":
            tool_calls += 1
        elif etype == "status" and evt.get("phase") == "step_end":
            u = evt.get("usage")
            if isinstance(u, dict):
                if isinstance(u.get("inputTokens"), (int, float)):
                    usage["input_tokens"] += int(u["inputTokens"])
                if isinstance(u.get("cacheReadTokens"), (int, float)):
                    usage["cached_input_tokens"] += int(u["cacheReadTokens"])
                if isinstance(u.get("outputTokens"), (int, float)):
                    usage["output_tokens"] += int(u["outputTokens"])
                if isinstance(u.get("totalTokens"), (int, float)):
                    usage["total_tokens"] += int(u["totalTokens"])
        elif etype == "text" and isinstance(evt.get("text"), str):
            final_text = evt["text"]
        elif etype == "final":
            if isinstance(evt.get("text"), str) and evt["text"]:
                final_text = evt["text"]
            reason = evt.get("reason")
            if isinstance(reason, dict):
                reason_kind = str(reason.get("kind", ""))
                err = reason.get("error")
                if isinstance(err, dict):
                    error_code = str(err.get("code", ""))
                    st = err.get("status")
                    error_status = int(st) if isinstance(st, (int, float)) else 0
                    error_message = str(err.get("message", ""))

    return {
        "session_id": session_id,
        "tool_calls": tool_calls,
        "usage": usage,
        "final_text": final_text,
        "reason_kind": reason_kind,
        "error_code": error_code,
        "error_status": error_status,
        "error_message": error_message,
    }


@functools.lru_cache(maxsize=8)
def _dsh_supports_headless_flags(dsh_exe: str, profile: str = "headless") -> bool:
    """Detect whether `dsh --profile <profile>` supports `--json` / `--permission-mode` CLI flags.

    Desktop-bundled `dsh` supports `--json`, `--permission-mode`, `--approval-policy`, and stdin `-`.
    Standalone npm `dsh` (e.g. 0.1.1-rc.2) configures sandbox/approval via `--patch` overlays and takes
    the task as a positional argument instead.
    """
    try:
        res = subprocess.run(
            [dsh_exe, "--profile", profile or "headless", "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=0x08000000 if os.name == "nt" else 0,
        )
        blob = (res.stdout or "") + "\n" + (res.stderr or "")
        return "--json" in blob and "--permission-mode" in blob
    except Exception:
        return True


def build_dsh_overlay_patch(
    cfg: HarnessesConfig,
    dest_path: Path,
    *,
    permission_mode: str | None = None,
    approval_policy: str | None = None,
    disable_settings: bool = False,
    disable_compaction: bool = True,
    model_override: str = "",
    effort_override: str = "",
    extra_disable_mcp_ids: list[str] | None = None,
) -> Path | None:
    """Build a UTF-8 (no BOM) `--patch` overlay YAML for `dsh --profile headless`.

    This allows configuring credentials, third-party OpenAI-compatible providers, model/effort,
    sandbox/approval presets, and disabling slow global MCP servers per run without mutating
    the user's global `~/.dsh/`.
    """
    patches: list[dict[str, Any]] = []

    if disable_settings:
        patches.append({"id": "settings", "disabled": True})

    if disable_compaction:
        # Stateless single-slice Ralph Loop sessions should not enter in-round compaction loops.
        patches.append({"id": "compaction-basic", "disabled": True})
        patches.append({"id": "command-compact", "disabled": True})

    if cfg.dsh_use_local_credentials:
        patches.append({"id": "credentials", "disabled": False})

    disabled_seen: set[str] = set()
    for mcp_id in [*cfg.dsh_disable_mcp_ids, *(extra_disable_mcp_ids or [])]:
        mid = str(mcp_id).strip()
        if mid and mid not in disabled_seen:
            disabled_seen.add(mid)
            patches.append({"id": mid, "disabled": True})

    if permission_mode:
        ap = approval_policy or "never"
        patches.append({"id": "sandbox-policy", "config": {"mode": permission_mode}})
        patches.append({"id": "approval", "config": {"policy": ap}})
        patches.append(
            {
                "id": "permission",
                "config": {
                    "defaultPreset": permission_mode,
                    "presets": {
                        permission_mode: {
                            "sandbox": permission_mode,
                            "approval": ap,
                        }
                    },
                },
            }
        )

    provider = (cfg.dsh_provider or "").strip()
    model = (model_override or cfg.dsh_model or "").strip()
    effort = (effort_override or cfg.dsh_reasoning_effort or "").strip()
    base_url = (cfg.dsh_base_url or "").strip()
    api_key_env = (cfg.dsh_api_key_env or "").strip()

    if provider and provider != "deepseek-official" and base_url and model:
        model_entry: dict[str, Any] = {
            "id": model,
            "name": model,
            "input": ["text", "image"],
            "contextWindow": 524288,
            "maxTokens": 32768,
        }
        if effort:
            model_entry["reasoningEfforts"] = {
                "off": "none",
                "low": "low",
                "high": "high",
                "max": "max",
            }
        provider_block: dict[str, Any] = {
            "displayName": provider,
            "api": "openai-completions",
            "baseURL": base_url,
            "defaultContextWindow": 524288,
            "defaultMaxTokens": 32768,
            "models": [model_entry],
        }
        if api_key_env:
            provider_block["apiKeyEnv"] = api_key_env
        if effort:
            provider_block["reasoning"] = effort
        patches.append(
            {
                "id": "llm-pi-ai",
                "name": "@deepseek-ai/dsh-llm-pi-ai",
                "config": {"providers": {provider: provider_block}},
            }
        )

    if provider or model:
        dm_cfg: dict[str, Any] = {}
        if provider:
            dm_cfg["provider"] = provider
        if model:
            dm_cfg["model"] = model
        if effort:
            dm_cfg["reasoningEffort"] = effort
        patches.append({"id": "agent-default-model", "config": dm_cfg})

    if not patches:
        return None

    yaml_text = yaml.safe_dump(patches, allow_unicode=True, sort_keys=False)
    atomic_write_text(dest_path, yaml_text)
    return dest_path


def kill_process_tree(pid: int) -> None:
    try:
        parent = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return
    children = parent.children(recursive=True)
    for child in children:
        try:
            child.terminate()
        except psutil.NoSuchProcess:
            pass
    try:
        parent.terminate()
    except psutil.NoSuchProcess:
        pass
    _, alive = psutil.wait_procs([*children, parent], timeout=3)
    for proc in alive:
        try:
            proc.kill()
        except psutil.NoSuchProcess:
            pass


def detect_quota_hit(text: str, exit_code: int, *, timed_out: bool = False, codex_jsonl: bool = False) -> bool:
    if exit_code == 0 or timed_out:
        return False
    if codex_jsonl:
        # For Codex `--json` JSONL streams, NEVER inspect `command_execution` tool stdout
        # (project source/test logs often contain words like "429", "capacity", "credit").
        # Only inspect top-level error/turn.failed events and plain non-JSON stderr lines.
        err_chunks: list[str] = []
        for raw_ln in text.splitlines():
            s = raw_ln.strip()
            if not s:
                continue
            if s.startswith("{"):
                try:
                    ev = json.loads(s)
                    if isinstance(ev, dict) and ev.get("type") in ("error", "turn.failed"):
                        err_chunks.append(s)
                except Exception:
                    err_chunks.append(s)
            else:
                err_chunks.append(s)
        return bool(QUOTA_PATTERNS.search("\n".join(err_chunks)[-6000:]))
    return bool(QUOTA_PATTERNS.search(text[-6000:]))


def detect_transient_upstream_error(
    text: str,
    exit_code: int,
    *,
    timed_out: bool = False,
    codex_jsonl: bool = False,
) -> bool:
    """Detect upstream 502/503/504 / transient service outage errors on failed CLI invocations."""
    if exit_code == 0 or timed_out:
        return False
    if codex_jsonl:
        err_chunks: list[str] = []
        for raw_ln in text.splitlines():
            s = raw_ln.strip()
            if not s:
                continue
            if s.startswith("{"):
                try:
                    ev = json.loads(s)
                    if isinstance(ev, dict) and ev.get("type") in ("error", "turn.failed"):
                        err_chunks.append(s)
                except Exception:
                    err_chunks.append(s)
            else:
                err_chunks.append(s)
        return bool(TRANSIENT_UPSTREAM_PATTERNS.search("\n".join(err_chunks)[-6000:]))
    return bool(TRANSIENT_UPSTREAM_PATTERNS.search(text[-6000:]))


def _try_parse_json_candidate(raw: str) -> dict[str, Any] | None:
    raw = raw.strip()
    if not raw:
        return None
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, flags=re.S)
    if fenced:
        raw = fenced.group(1).strip()
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    last_brace = raw.rfind("}")
    if last_brace != -1:
        for start in [m.start() for m in re.finditer(r"\{", raw[:last_brace])]:
            snippet = raw[start : last_brace + 1]
            try:
                obj = json.loads(snippet)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                continue
    return None


def extract_structured_json(raw_output: str, required_key: str = "verdict") -> dict[str, Any] | None:
    """Extract a JSON object containing `required_key` directly, from markdown fences, or from CLI JSON / NDJSON envelopes."""
    parsed = _try_parse_json_candidate(raw_output)
    if parsed is not None:
        if required_key in parsed:
            return parsed
        for key in ("structured_output", "result", "response", "content", "text", "output", "message", "data"):
            val = parsed.get(key)
            if isinstance(val, dict):
                if required_key in val:
                    return val
                nested = extract_structured_json(json.dumps(val, ensure_ascii=False), required_key=required_key)
                if nested and required_key in nested:
                    return nested
            elif isinstance(val, str):
                nested = _try_parse_json_candidate(val)
                if nested and required_key in nested:
                    return nested
    for line in reversed(raw_output.splitlines()):
        obj = _try_parse_json_candidate(line)
        if not obj:
            continue
        if required_key in obj:
            return obj
        for key in ("msg", "item", "payload", "content", "text", "result"):
            val = obj.get(key)
            if isinstance(val, dict):
                if required_key in val:
                    return val
                inner_txt = val.get("text")
                if isinstance(inner_txt, str):
                    nested = _try_parse_json_candidate(inner_txt)
                    if nested and required_key in nested:
                        return nested
            elif isinstance(val, str):
                nested = _try_parse_json_candidate(val)
                if nested and required_key in nested:
                    return nested
    return None


def extract_verdict_json(raw_output: str) -> dict[str, Any] | None:
    """Extract AuditorVerdict JSON directly or from an outer CLI JSON / NDJSON envelope."""
    return extract_structured_json(raw_output, required_key="verdict")


def build_scoped_zcode_provider_config(
    provider_id: str,
    dest_path: Path,
    source_path: Path | None = None,
) -> str | None:
    """Create a per-project filtered copy of ZCode provider_config.json without mutating global config."""
    if not provider_id:
        return None
    src = source_path or (Path.home() / ".zcode" / "v2" / "provider_config.json")
    if not src.is_file():
        return None
    raw = json.loads(src.read_text(encoding="utf-8"))
    cfg = raw.get("config") or {}
    rules_root = cfg.get("providerConfigRules") or {}
    all_rules = list(rules_root.get("providerRules") or [])
    matched_rules = [r for r in all_rules if isinstance(r, dict) and r.get("providerId") == provider_id]
    if not matched_rules:
        return None

    model_root = cfg.get("modelConfigRules") or {}
    all_model_rules = list(model_root.get("providerModelRules") or [])
    matched_model_rules = [r for r in all_model_rules if isinstance(r, dict) and r.get("providerId") == provider_id]

    scoped = {
        "schemaVersion": raw.get("schemaVersion", 1),
        "config": {
            "providerOrder": [provider_id],
            "providerConfigRules": {"providerRules": matched_rules},
            "modelConfigRules": {
                "providerModelRules": matched_model_rules,
                "manualProviderModelRules": list(model_root.get("manualProviderModelRules") or []),
            },
        },
    }
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest_path.with_suffix(dest_path.suffix + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(scoped, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, dest_path)
    return str(dest_path)


def _zcode_env(zcode_cjs: str, personal_provider_config: str | None = None) -> dict[str, str]:
    env: dict[str, str] = {}
    cfg_file = Path(zcode_cjs).resolve().parent.parent / "config" / "provider" / "zcode-builtin.json"
    if cfg_file.is_file():
        env["ZCODE_BUILTIN_PROVIDER_CONFIG_FILE"] = str(cfg_file)
        env["ZCODE_BUILTIN_PROVIDER_BUNDLED_CONFIG_FILE"] = str(cfg_file)
    if personal_provider_config and os.path.isfile(personal_provider_config):
        env["ZCODE_PERSONAL_PROVIDER_CONFIG_FILE"] = personal_provider_config
    return env


def _dedup_existing_dirs(extra_dirs: list[str] | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for d in extra_dirs or []:
        if not d:
            continue
        target = d if os.path.isdir(d) else (str(Path(d).parent) if os.path.isfile(d) else "")
        if target and os.path.isdir(target):
            norm = os.path.normcase(os.path.abspath(target))
            if norm not in seen:
                seen.add(norm)
                out.append(target)
    return out


def _process_tree_cpu_percent(pid: int, sample_seconds: float = 0.2) -> float:
    """Measure aggregate CPU% across a root process and all active descendants so active builds/tests are never killed."""
    try:
        root = psutil.Process(pid)
        procs = [root, *root.children(recursive=True)]
    except psutil.Error:
        return 0.0
    alive: list[psutil.Process] = []
    for p in procs:
        try:
            p.cpu_percent(interval=None)
            alive.append(p)
        except psutil.Error:
            continue
    if not alive:
        return 0.0
    time.sleep(max(0.05, sample_seconds))
    total = 0.0
    for p in alive:
        try:
            total += float(p.cpu_percent(interval=None) or 0.0)
        except psutil.Error:
            continue
    return total


def _worktree_has_any_edit(repo_path: str, base_head: str = "") -> bool:
    """Return True if repo_path has either a new commit beyond base_head or any modified/untracked file."""
    if not repo_path or not os.path.isdir(repo_path):
        return True
    flags = 0x08000000 if os.name == "nt" else 0
    try:
        if base_head:
            hr = subprocess.run(
                ["git", "-C", repo_path, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=flags,
            )
            if hr.returncode == 0 and hr.stdout.strip() and hr.stdout.strip() != base_head:
                return True
        sr = subprocess.run(
            ["git", "-C", repo_path, "status", "--porcelain"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=flags,
        )
        if sr.returncode == 0 and sr.stdout.strip():
            return True
        return False
    except Exception:
        return True


def _latest_dsh_session_mtime_size(repo_path: str) -> tuple[int, int]:
    if not repo_path:
        return (0, 0)
    slug = "--" + repo_path.replace(":\\", "-").replace(":/", "-").replace("\\", "-").replace("/", "-") + "--"
    sdir = Path.home() / ".dsh" / "sessions" / slug
    if not sdir.is_dir():
        return (0, 0)
    best = (0, 0)
    for f in sdir.rglob("session.jsonl.zstd"):
        try:
            st = f.stat()
            cand = (st.st_mtime_ns, st.st_size)
            if cand > best:
                best = cand
        except OSError:
            continue
    return best


def _run_subprocess_streaming(
    cmd: list[str],
    cwd: str,
    log_path: Path,
    timeout_seconds: int,
    stdin_text: str | None = None,
    cancel_event: threading.Event | None = None,
    on_pid: Callable[[int | None], None] | None = None,
    extra_env: dict[str, str] | None = None,
    abort_on_rate_limit_hits: int = 0,
    idle_timeout_seconds: int = 0,
    zero_edit_timeout_seconds: int = 0,
    watch_repo: str = "",
    base_head: str = "",
    track_dsh_session: bool = False,
) -> tuple[int, bool, bool, bool, str, str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["NO_COLOR"] = "1"
    if extra_env:
        env.update(extra_env)

    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        bufsize=1,
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    if on_pid:
        on_pid(proc.pid)

    captured_chunks: list[str] = []
    reader_done = threading.Event()
    rate_limit_abort = threading.Event()
    start_mono = time.monotonic()
    activity_box = [start_mono]

    def _reader() -> None:
        rl_hits = 0
        try:
            with log_path.open("w", encoding="utf-8", errors="replace") as lf:
                assert proc.stdout is not None
                for line in proc.stdout:
                    activity_box[0] = time.monotonic()
                    lf.write(line)
                    lf.flush()
                    captured_chunks.append(line)
                    if abort_on_rate_limit_hits > 0 and RATE_LIMIT_LINE_PAT.search(line):
                        rl_hits += 1
                        if rl_hits >= abort_on_rate_limit_hits:
                            rate_limit_abort.set()
        finally:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass
            reader_done.set()

    t = threading.Thread(target=_reader, daemon=True)
    t.start()

    if stdin_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_text)
            proc.stdin.close()
        except Exception:
            pass

    timed_out = False
    cancelled = False
    rl_aborted = False
    stall_reason = ""
    deadline = start_mono + max(10, timeout_seconds)
    last_dsh_sig = _latest_dsh_session_mtime_size(watch_repo or cwd) if track_dsh_session else (0, 0)
    last_watchdog_check = start_mono
    last_zero_edit_check = start_mono
    confirmed_has_edit = False

    while proc.poll() is None:
        if cancel_event and cancel_event.is_set():
            cancelled = True
            kill_process_tree(proc.pid)
            break
        if rate_limit_abort.is_set():
            rl_aborted = True
            kill_process_tree(proc.pid)
            break
        now_m = time.monotonic()
        if now_m >= deadline:
            timed_out = True
            stall_reason = f"hard_timeout({timeout_seconds}s)"
            kill_process_tree(proc.pid)
            break

        # Periodic stream stall & zero-edit spin watchdog (10s interval in production; faster when small idle_timeout tested)
        watch_iv = min(10.0, max(0.5, float(idle_timeout_seconds) * 0.5)) if idle_timeout_seconds > 0 else 10.0
        if (idle_timeout_seconds > 0 or zero_edit_timeout_seconds > 0) and (now_m - last_watchdog_check >= watch_iv):
            last_watchdog_check = now_m
            if track_dsh_session:
                cur_sig = _latest_dsh_session_mtime_size(watch_repo or cwd)
                if cur_sig > last_dsh_sig:
                    last_dsh_sig = cur_sig
                    activity_box[0] = now_m
            if idle_timeout_seconds > 0 and (now_m - activity_box[0] >= idle_timeout_seconds):
                cpu_pct = _process_tree_cpu_percent(proc.pid)
                if cpu_pct < 1.0:
                    timed_out = True
                    stall_reason = f"idle_hang({int(now_m - activity_box[0])}s_0_output_cpu={cpu_pct:.1f}%)"
                    kill_process_tree(proc.pid)
                    break
                else:
                    # Active child compiler/test runner is working quietly -> extend activity window
                    activity_box[0] = now_m
            if (
                zero_edit_timeout_seconds > 0
                and not confirmed_has_edit
                and watch_repo
                and (now_m - start_mono >= zero_edit_timeout_seconds)
                and (now_m - last_zero_edit_check >= 45.0)
            ):
                last_zero_edit_check = now_m
                if _worktree_has_any_edit(watch_repo, base_head):
                    confirmed_has_edit = True
                else:
                    timed_out = True
                    stall_reason = f"zero_edit_spin({int((now_m - start_mono) // 60)}m_with_0_workspace_changes)"
                    kill_process_tree(proc.pid)
                    break

        time.sleep(0.4)

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        kill_process_tree(proc.pid)
    reader_done.wait(timeout=5)

    if on_pid:
        on_pid(None)

    exit_code = proc.returncode if proc.returncode is not None else -1
    return exit_code, timed_out, cancelled, rl_aborted, "".join(captured_chunks), stall_reason


class HarnessManager:
    def __init__(self, cfg: HarnessesConfig) -> None:
        self.cfg = cfg

    def binary_info(self) -> dict[str, dict[str, Any]]:
        dsh_exe = resolve_dsh_cmd(self.cfg.dsh_exe)
        node_exe = resolve_node_exe(self.cfg.zcode_node_exe)
        zcode_cjs = resolve_zcode_cjs(self.cfg.zcode_cjs)
        codex_exe = resolve_codex_exe(self.cfg.codex_exe)
        agy_exe = resolve_agy_exe(self.cfg.agy_exe)
        dsh_model_label = (
            f"{self.cfg.dsh_provider}/{self.cfg.dsh_model}"
            if self.cfg.dsh_provider
            else self.cfg.dsh_model
        )
        return {
            "dsh": {
                "installed": bool(dsh_exe),
                "entry": dsh_exe or "",
                "model": dsh_model_label,
                "permission_mode": self.cfg.dsh_permission_mode,
            },
            "zcode": {
                "installed": bool(node_exe and zcode_cjs),
                "node_exe": node_exe or "",
                "entry": zcode_cjs or "",
                "model": "multi-key pool",
            },
            "codex": {
                "installed": bool(codex_exe),
                "entry": codex_exe or "",
                "model": f"{self.cfg.codex_model} ({self.cfg.codex_effort})" if self.cfg.codex_effort else self.cfg.codex_model,
            },
            "agy": {
                "installed": bool(agy_exe),
                "entry": agy_exe or "",
                "model": self.cfg.agy_model,
            },
        }

    def run_worker(
        self,
        harness: str,
        repo_path: str,
        prompt_file: Path,
        prompt_text: str,
        log_path: Path,
        timeout_seconds: int,
        enable_headless_browser: bool = False,
        zcode_provider_id: str = "",
        personal_provider_config_override: str | None = None,
        abort_on_rate_limit_hits: int = 0,
        cancel_event: threading.Event | None = None,
        on_pid: Callable[[int | None], None] | None = None,
        extra_dirs: list[str] | None = None,
        model_override: str = "",
        effort_override: str = "",
        idle_timeout_seconds: int = 0,
        zero_edit_timeout_seconds: int = 0,
        base_head: str = "",
        role: str = "",
    ) -> RunOutcome:
        if harness == "dsh":
            dsh_exe = resolve_dsh_cmd(self.cfg.dsh_exe)
            if not dsh_exe:
                return RunOutcome("dsh", -1, False, False, False, str(log_path), "", error_message="DeepSeek Harness CLI (dsh) not found")
            profile = self.cfg.dsh_profile or "headless"
            perm_mode = self.cfg.dsh_permission_mode or "workspace-write"
            approval_pol = self.cfg.dsh_approval_policy or "never"
            has_flags = _dsh_supports_headless_flags(dsh_exe, profile)
            # Per-call isolated overlay file prevents concurrent parallel DSH workers & auditors from clobbering permissions!
            extra_mcp_off = ["multi-harness-orchestrator", "mho"]
            if role == "frontend":
                extra_mcp_off.append("rea")
            overlay = build_dsh_overlay_patch(
                self.cfg,
                log_path.with_suffix(".dsh_overlay.yml"),
                permission_mode=None if has_flags else perm_mode,
                approval_policy=None if has_flags else approval_pol,
                disable_settings=not has_flags,
                model_override=model_override,
                effort_override=effort_override,
                extra_disable_mcp_ids=extra_mcp_off,
            )
            cmd = [dsh_exe, "--profile", profile]
            if overlay:
                cmd.extend(["--patch", str(overlay)])
            if has_flags:
                cmd.extend(
                    [
                        "--json",
                        "--permission-mode",
                        perm_mode,
                        "--approval-policy",
                        approval_pol,
                    ]
                )
                if perm_mode == "workspace-write":
                    for d in _dedup_existing_dirs(extra_dirs):
                        cmd.extend(["--add-dir", d])
                cmd.append("-")
                stdin_payload: str | None = prompt_text
            else:
                short_task = (
                    f"Read {prompt_file} completely and execute the bounded slice in {repo_path} "
                    "following every guardrail, then output a concise summary and exit."
                )
                cmd.append(short_task)
                stdin_payload = None

            started_epoch = time.time()
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd,
                repo_path,
                log_path,
                timeout_seconds,
                stdin_text=stdin_payload,
                cancel_event=cancel_event,
                on_pid=on_pid,
                abort_on_rate_limit_hits=abort_on_rate_limit_hits,
                idle_timeout_seconds=idle_timeout_seconds,
                zero_edit_timeout_seconds=zero_edit_timeout_seconds,
                watch_repo=repo_path,
                base_head=base_head,
                track_dsh_session=True,
            )
            tel = extract_dsh_telemetry(out)
            usage = dict(tel["usage"])
            if not has_flags and usage.get("total_tokens", 0) == 0:
                sess_usage = extract_dsh_session_usage(repo_path, started_epoch)
                if sess_usage.get("total_tokens", 0) > 0:
                    usage = sess_usage
            q_hit = (
                rl_aborted
                or tel["error_code"] in ("QUOTA", "RATE_LIMIT")
                or tel["error_status"] in (402, 429)
                or detect_quota_hit(out, code)
            )
            return RunOutcome(
                harness="dsh",
                exit_code=code,
                timed_out=to,
                cancelled=canc,
                quota_hit=q_hit,
                log_path=str(log_path),
                output_text=tel["final_text"] or out,
                error_message=tel["error_message"] or stall_reason,
                usage=usage,
                stall_reason=stall_reason,
            )

        if harness == "zcode":
            node_exe = resolve_node_exe(self.cfg.zcode_node_exe)
            zcode_cjs = resolve_zcode_cjs(self.cfg.zcode_cjs)
            if not node_exe or not zcode_cjs:
                return RunOutcome("zcode", -1, False, False, False, str(log_path), "", error_message="ZCode CLI or Node not found")
            short_prompt = (
                f"Read {prompt_file} completely and execute the bounded slice in {repo_path} following every guardrail, "
                "then output a concise summary and exit."
            )
            cmd = [node_exe, zcode_cjs, "-p", short_prompt, "--cwd", repo_path, "--mode", "yolo", "--no-color"]
            if enable_headless_browser:
                cmd.extend(["--browser-use", "headless"])
                if self.cfg.zcode_chrome_exe and os.path.isfile(self.cfg.zcode_chrome_exe):
                    cmd.extend(["--browser-executable", self.cfg.zcode_chrome_exe])
            scoped_cfg_path = personal_provider_config_override or build_scoped_zcode_provider_config(
                zcode_provider_id,
                log_path.with_suffix(".zcode_provider.json"),
            )
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd,
                repo_path,
                log_path,
                timeout_seconds,
                stdin_text=None,
                cancel_event=cancel_event,
                on_pid=on_pid,
                extra_env=_zcode_env(zcode_cjs, personal_provider_config=scoped_cfg_path),
                abort_on_rate_limit_hits=abort_on_rate_limit_hits,
                idle_timeout_seconds=idle_timeout_seconds,
                zero_edit_timeout_seconds=zero_edit_timeout_seconds,
                watch_repo=repo_path,
                base_head=base_head,
            )
            return RunOutcome(
                "zcode",
                code,
                to,
                canc,
                rl_aborted or detect_quota_hit(out, code),
                str(log_path),
                out,
                error_message=stall_reason,
                stall_reason=stall_reason,
            )

        if harness == "codex":
            codex_exe = resolve_codex_exe(self.cfg.codex_exe)
            if not codex_exe:
                return RunOutcome("codex", -1, False, False, False, str(log_path), "", error_message="codex executable not found")
            last_msg = log_path.with_suffix(".last.txt")
            # Run Codex inside our externally isolated git Worktree with danger-full-access + approval_policy=never
            # so Windows Vitest/esbuild child processes never hit workspace-write `spawn EPERM` blocks.
            cmd = [codex_exe, "exec", "-C", repo_path, "-s", "danger-full-access", "--trust", "-c", 'approval_policy="never"']
            for d in _dedup_existing_dirs(extra_dirs):
                cmd.extend(["--add-dir", d])
            eff_model = (model_override or self.cfg.codex_model or "").strip()
            eff_effort = (effort_override or self.cfg.codex_effort or "").strip()
            if eff_model:
                cmd.extend(["-m", eff_model])
            if eff_effort:
                cmd.extend(["-c", f'model_reasoning_effort="{eff_effort}"'])
            cmd.extend(["--json", "-o", str(last_msg), "-"])
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd,
                repo_path,
                log_path,
                timeout_seconds,
                stdin_text=prompt_text,
                cancel_event=cancel_event,
                on_pid=on_pid,
                idle_timeout_seconds=idle_timeout_seconds,
                zero_edit_timeout_seconds=zero_edit_timeout_seconds,
                watch_repo=repo_path,
                base_head=base_head,
            )
            return RunOutcome(
                "codex",
                code,
                to,
                canc,
                rl_aborted or detect_quota_hit(out, code, timed_out=to, codex_jsonl=True),
                str(log_path),
                out,
                error_message=stall_reason,
                usage=extract_codex_usage(out),
                stall_reason=stall_reason,
            )

        if harness == "agy":
            agy_exe = resolve_agy_exe(self.cfg.agy_exe)
            if not agy_exe:
                return RunOutcome("agy", -1, False, False, False, str(log_path), "", error_message="agy executable not found")
            short_prompt = (
                f"Read {prompt_file} completely and execute the bounded task in {repo_path} following every guardrail."
            )
            cmd = [
                agy_exe,
                "-p",
                short_prompt,
                "--mode",
                "auto",
                "--output-format",
                "stream-json",
                "--dangerously-skip-permissions",
                "--print-timeout",
                f"{max(60, timeout_seconds)}s",
                "--disable-slash-commands",
                "--add-dir",
                repo_path,
                "--add-dir",
                str(prompt_file.parent),
            ]
            for d in _dedup_existing_dirs(extra_dirs):
                cmd.extend(["--add-dir", d])
            eff_model = (model_override or self.cfg.agy_model or "").strip()
            eff_effort = (effort_override or self.cfg.agy_effort or "").strip()
            if eff_model:
                cmd.extend(["--model", eff_model])
            if eff_effort:
                cmd.extend(["--effort", eff_effort])
            # Note: `agy -p` buffers stdout until completion, so disable stdout-idle kill for agy
            # while keeping zero-edit spin watchdog active!
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd,
                repo_path,
                log_path,
                timeout_seconds,
                stdin_text=None,
                cancel_event=cancel_event,
                on_pid=on_pid,
                idle_timeout_seconds=0,
                zero_edit_timeout_seconds=zero_edit_timeout_seconds,
                watch_repo=repo_path,
                base_head=base_head,
            )
            return RunOutcome(
                "agy",
                code,
                to,
                canc,
                rl_aborted or detect_quota_hit(out, code, timed_out=to),
                str(log_path),
                out,
                error_message=stall_reason,
                usage=extract_agy_usage(out),
                stall_reason=stall_reason,
            )

        return RunOutcome(harness, -1, False, False, False, str(log_path), "", error_message=f"Unknown worker harness: {harness}")

    def run_auditor(
        self,
        harness: str,
        repo_path: str,
        prompt_file: Path,
        prompt_text: str,
        schema_path: Path,
        log_path: Path,
        timeout_seconds: int,
        cancel_event: threading.Event | None = None,
        on_pid: Callable[[int | None], None] | None = None,
        extra_dirs: list[str] | None = None,
        model_override: str = "",
        effort_override: str = "",
    ) -> RunOutcome:
        if harness == "agy":
            agy_exe = resolve_agy_exe(self.cfg.agy_exe)
            if not agy_exe:
                return RunOutcome("agy", -1, False, False, False, str(log_path), "", error_message="agy executable not found")
            short_prompt = (
                f"Read the audit brief at {prompt_file} using read_file ONLY. "
                "DO NOT invoke any shell/Bash/run_command tools (shell execution is disabled in read-only audit mode). "
                "Inspect only via read_file if needed, and output ONLY the final JSON object matching the required schema."
            )
            cmd = [
                agy_exe,
                "-p",
                short_prompt,
                "--mode",
                "plan",
                "--output-format",
                "json",
                "--json-schema",
                str(schema_path),
                "--settings",
                json.dumps({"permissions": {"allow": ["read_file(*)"]}}),
                "--print-timeout",
                f"{max(60, timeout_seconds)}s",
                "--add-dir",
                repo_path,
                "--add-dir",
                str(prompt_file.parent),
                "--add-dir",
                str(prompt_file.parent.parent),
            ]
            for d in _dedup_existing_dirs(extra_dirs):
                cmd.extend(["--add-dir", d])
            eff_model = (model_override or self.cfg.agy_model or "").strip()
            eff_effort = (effort_override or self.cfg.agy_effort or "").strip()
            if eff_model:
                cmd.extend(["--model", eff_model])
            if eff_effort:
                cmd.extend(["--effort", eff_effort])
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd, str(prompt_file.parent), log_path, timeout_seconds, stdin_text=None, cancel_event=cancel_event, on_pid=on_pid
            )
            return RunOutcome(
                "agy",
                code,
                to,
                canc,
                rl_aborted or detect_quota_hit(out, code),
                str(log_path),
                out,
                structured_json=extract_verdict_json(out),
                usage=extract_agy_usage(out),
                stall_reason=stall_reason,
            )

        if harness == "codex":
            codex_exe = resolve_codex_exe(self.cfg.codex_exe)
            if not codex_exe:
                return RunOutcome("codex", -1, False, False, False, str(log_path), "", error_message="codex executable not found")
            last_msg = log_path.with_suffix(".last.json")
            cmd = [codex_exe, "exec", "-C", repo_path, "-s", "read-only"]
            for d in _dedup_existing_dirs(extra_dirs):
                cmd.extend(["--add-dir", d])
            eff_model = (model_override or self.cfg.codex_model or "").strip()
            eff_effort = (effort_override or self.cfg.codex_effort or "").strip()
            if eff_model:
                cmd.extend(["-m", eff_model])
            if eff_effort:
                cmd.extend(["-c", f'model_reasoning_effort="{eff_effort}"'])
            cmd.extend(["--json", "--output-schema", str(schema_path), "-o", str(last_msg), "-"])
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd, repo_path, log_path, timeout_seconds, stdin_text=prompt_text, cancel_event=cancel_event, on_pid=on_pid
            )
            candidate = last_msg.read_text(encoding="utf-8", errors="replace") if last_msg.is_file() else out
            verdict_json = extract_verdict_json(candidate) or extract_verdict_json(out)
            return RunOutcome(
                "codex",
                code,
                to,
                canc,
                rl_aborted or detect_quota_hit(out, code, timed_out=to, codex_jsonl=True),
                str(log_path),
                out,
                structured_json=verdict_json,
                usage=extract_codex_usage(out),
                stall_reason=stall_reason,
            )

        if harness == "dsh":
            dsh_exe = resolve_dsh_cmd(self.cfg.dsh_exe)
            if not dsh_exe:
                return RunOutcome("dsh", -1, False, False, False, str(log_path), "", error_message="DeepSeek Harness CLI (dsh) not found")
            profile = self.cfg.dsh_profile or "headless"
            has_flags = _dsh_supports_headless_flags(dsh_exe, profile)
            overlay = build_dsh_overlay_patch(
                self.cfg,
                log_path.with_suffix(".dsh_overlay.yml"),
                permission_mode=None if has_flags else "read-only",
                approval_policy=None if has_flags else "never",
                disable_settings=not has_flags,
                model_override=model_override,
                effort_override=effort_override,
                extra_disable_mcp_ids=["multi-harness-orchestrator", "mho", "rea"],
            )
            cmd = [dsh_exe, "--profile", profile]
            if overlay:
                cmd.extend(["--patch", str(overlay)])
            schema_txt = schema_path.read_text(encoding="utf-8") if schema_path.is_file() else "{}"
            strict_prompt = (
                f"{prompt_text}\n\n"
                "## Required Output JSON Schema\n"
                f"```json\n{schema_txt}\n```\n"
                "Output ONLY the raw JSON object matching this schema with no extra prose."
            )
            if has_flags:
                cmd.extend(["--json", "--permission-mode", "read-only", "--approval-policy", "never", "-"])
                stdin_payload = strict_prompt
            else:
                strict_file = prompt_file.with_suffix(".dsh_strict.md")
                atomic_write_text(strict_file, strict_prompt)
                cmd.append(
                    f"Read {strict_file} completely using read-only tools only and output ONLY the raw JSON object matching the required schema."
                )
                stdin_payload = None
            started_epoch = time.time()
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd, repo_path, log_path, timeout_seconds, stdin_text=stdin_payload, cancel_event=cancel_event, on_pid=on_pid
            )
            tel = extract_dsh_telemetry(out)
            usage = dict(tel["usage"])
            if not has_flags and usage.get("total_tokens", 0) == 0:
                sess_usage = extract_dsh_session_usage(repo_path, started_epoch)
                if sess_usage.get("total_tokens", 0) > 0:
                    usage = sess_usage
            verdict_json = extract_verdict_json(tel["final_text"]) or extract_verdict_json(out)
            q_hit = (
                rl_aborted
                or tel["error_code"] in ("QUOTA", "RATE_LIMIT")
                or tel["error_status"] in (402, 429)
                or detect_quota_hit(out, code)
            )
            return RunOutcome(
                "dsh",
                code,
                to,
                canc,
                q_hit,
                str(log_path),
                out,
                structured_json=verdict_json,
                error_message=tel["error_message"] or stall_reason,
                usage=usage,
                stall_reason=stall_reason,
            )

        if harness == "zcode":
            node_exe = resolve_node_exe(self.cfg.zcode_node_exe)
            zcode_cjs = resolve_zcode_cjs(self.cfg.zcode_cjs)
            if not node_exe or not zcode_cjs:
                return RunOutcome("zcode", -1, False, False, False, str(log_path), "", error_message="ZCode CLI or Node not found")
            schema_txt = schema_path.read_text(encoding="utf-8") if schema_path.is_file() else "{}"
            strict_prompt = (
                f"{prompt_text}\n\n"
                "## Required Output JSON Schema\n"
                f"```json\n{schema_txt}\n```\n"
                "Read-only audit ONLY. Do NOT edit files. Output ONLY the raw JSON object matching this schema."
            )
            strict_file = prompt_file.with_suffix(".zcode_strict.md")
            atomic_write_text(strict_file, strict_prompt)
            short_prompt = (
                f"Read {strict_file} completely using read-only tools only and output ONLY the raw JSON object matching the required schema."
            )
            cmd = [node_exe, zcode_cjs, "-p", short_prompt, "--cwd", repo_path, "--mode", "plan", "--no-color"]
            code, to, canc, rl_aborted, out, stall_reason = _run_subprocess_streaming(
                cmd, repo_path, log_path, timeout_seconds, stdin_text=None, cancel_event=cancel_event, on_pid=on_pid, extra_env=_zcode_env(zcode_cjs)
            )
            return RunOutcome(
                "zcode",
                code,
                to,
                canc,
                rl_aborted or detect_quota_hit(out, code),
                str(log_path),
                out,
                structured_json=extract_verdict_json(out),
                stall_reason=stall_reason,
            )

        return RunOutcome(harness, -1, False, False, False, str(log_path), "", error_message=f"Unsupported auditor harness: {harness}")

    def probe_harness(self, harness: str, probe_dir: Path) -> dict[str, Any]:
        """Run a lightweight read-only smoke probe in an isolated temp directory."""
        probe_dir.mkdir(parents=True, exist_ok=True)
        log_path = probe_dir / f"probe_{harness}.log"

        if harness == "dsh":
            dsh_exe = resolve_dsh_cmd(self.cfg.dsh_exe)
            if not dsh_exe:
                return {"ok": False, "detail": "dsh CLI not found"}
            profile = self.cfg.dsh_profile or "headless"
            has_flags = _dsh_supports_headless_flags(dsh_exe, profile)
            overlay = build_dsh_overlay_patch(
                self.cfg,
                probe_dir / "dsh_probe.patch.yml",
                permission_mode=None if has_flags else "read-only",
                approval_policy=None if has_flags else "never",
                disable_settings=not has_flags,
            )
            cmd = [dsh_exe, "--profile", profile]
            if overlay:
                cmd.extend(["--patch", str(overlay)])
            if has_flags:
                cmd.extend(
                    [
                        "--json",
                        "--permission-mode",
                        "read-only",
                        "--approval-policy",
                        "never",
                        "Reply with exactly: PONG. Do not call any tools.",
                    ]
                )
            else:
                cmd.append("Reply with exactly: PONG. Do not call any tools.")
            code, to, _, _, out, _ = _run_subprocess_streaming(cmd, str(probe_dir), log_path, 90)
            tel = extract_dsh_telemetry(out)
            return {
                "ok": code == 0 and not to and "PONG" in (tel["final_text"] or out).upper(),
                "exit_code": code,
                "timed_out": to,
                "error_code": tel["error_code"],
                "usage": tel["usage"],
                "sample": (tel["final_text"] or tel["error_message"] or out)[-400:],
            }

        if harness == "agy":
            agy_exe = resolve_agy_exe(self.cfg.agy_exe)
            if not agy_exe:
                return {"ok": False, "detail": "agy executable not found"}
            cmd = [
                agy_exe,
                "-p",
                "Reply with exactly: PONG",
                "--mode",
                "plan",
                "--output-format",
                "json",
                "--print-timeout",
                "90s",
            ]
            eff_model = (self.cfg.agy_model or "").strip()
            eff_effort = (self.cfg.agy_effort or "").strip()
            if eff_model:
                cmd.extend(["--model", eff_model])
            if eff_effort:
                cmd.extend(["--effort", eff_effort])
            code, to, _, _, out, _ = _run_subprocess_streaming(cmd, str(probe_dir), log_path, 100)
            return {"ok": code == 0 and not to and "PONG" in out.upper(), "exit_code": code, "timed_out": to, "sample": out[-400:]}

        if harness == "zcode":
            node_exe = resolve_node_exe(self.cfg.zcode_node_exe)
            zcode_cjs = resolve_zcode_cjs(self.cfg.zcode_cjs)
            if not node_exe or not zcode_cjs:
                return {"ok": False, "detail": "zcode.cjs or node not found"}
            cmd = [
                node_exe,
                zcode_cjs,
                "-p",
                "Reply with exactly: PONG (do not inspect files or run tools)",
                "--cwd",
                str(probe_dir),
                "--mode",
                "plan",
                "--no-color",
            ]
            code, to, _, _, out, _ = _run_subprocess_streaming(
                cmd, str(probe_dir), log_path, 90, extra_env=_zcode_env(zcode_cjs)
            )
            return {"ok": code == 0 and not to and "PONG" in out.upper(), "exit_code": code, "timed_out": to, "sample": out[-400:]}

        if harness == "codex":
            codex_exe = resolve_codex_exe(self.cfg.codex_exe)
            if not codex_exe:
                return {"ok": False, "detail": "codex executable not found"}
            res = subprocess.run(
                [codex_exe, "--version"],
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=0x08000000 if os.name == "nt" else 0,
            )
            auth_file = Path.home() / ".codex" / "auth.json"
            return {
                "ok": res.returncode == 0,
                "exit_code": res.returncode,
                "version": res.stdout.strip(),
                "auth_present": auth_file.is_file(),
                "note": "Checked version & auth without burning Codex token quota",
            }

        return {"ok": False, "detail": f"unknown harness {harness}"}
