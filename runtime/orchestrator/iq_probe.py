from __future__ import annotations

import itertools
import json
import math
import random
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .adapters import _run_subprocess_streaming, _try_parse_json_candidate, detect_quota_hit
from .config_loader import resolve_codex_exe
from .models import HarnessesConfig
from .state_store import now_iso


IQ_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["vm_final", "logic_order", "svg_tangent", "code_answer"],
    "properties": {
        "vm_final": {
            "type": "array",
            "items": {"type": "integer"},
            "minItems": 3,
            "maxItems": 3,
        },
        "logic_order": {
            "type": "array",
            "items": {"type": "string"},
            "minItems": 5,
            "maxItems": 5,
        },
        "svg_tangent": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tx1", "ty1"],
            "properties": {
                "tx1": {"type": "number"},
                "ty1": {"type": "number"},
            },
        },
        "code_answer": {"type": "string"},
    },
}


def _gen_vm_trace(rng: random.Random) -> tuple[str, list[int]]:
    r0, r1, r2 = rng.randint(11, 47), rng.randint(13, 53), rng.randint(7, 41)
    k1, k2, k3, k4, k5 = rng.randint(2, 5), rng.randint(3, 9), rng.randint(5, 19), rng.randint(3, 17), rng.randint(7, 23)
    m1, m2, m3 = 97, 89, 83

    prompt = (
        "### Task 1 (vm_final): Exact 6-step Register VM Trace\n"
        "Mentally trace the following Python code without executing any tools:\n"
        "```python\n"
        f"r0, r1, r2 = {r0}, {r1}, {r2}\n"
        "for i in range(6):\n"
        f"    r0 = (r0 + r1 * {k1} + i * {k2}) % {m1}\n"
        "    if ((r0 ^ r2) & 1) == 0:\n"
        f"        r1 = (r1 ^ (r0 + {k3})) % {m2}\n"
        f"        r2 = (r2 + r1 + {k4}) % {m3}\n"
        "    else:\n"
        f"        r2 = (r2 ^ (r0 + {k5})) % {m3}\n"
        f"        r0, r1 = r1, (r0 + r2) % {m1}\n"
        "```\n"
        "Return `vm_final` as `[r0, r1, r2]` after the loop finishes."
    )

    a, b, c = r0, r1, r2
    for i in range(6):
        a = (a + b * k1 + i * k2) % m1
        if ((a ^ c) & 1) == 0:
            b = (b ^ (a + k3)) % m2
            c = (c + b + k4) % m3
        else:
            c = (c ^ (a + k5)) % m3
            a, b = b, (a + c) % m1
    return prompt, [a, b, c]


def _gen_logic_csp(rng: random.Random) -> tuple[str, list[str]]:
    names = ["Alpha", "Beta", "Gamma", "Delta", "Epsilon"]
    target = list(names)
    rng.shuffle(target)
    pos = {name: idx + 1 for idx, name in enumerate(target)}

    candidates: list[tuple[str, Callable[[tuple[str, ...]], bool]]] = []
    for i in range(4):
        a, b = target[i], target[i + 1]
        candidates.append((f"{a} is immediately to the left of {b}.", lambda p, a=a, b=b: p.index(a) + 1 == p.index(b)))
    for i in range(3):
        a, b = target[i], target[i + 2]
        candidates.append((f"There is exactly 1 slot between {a} and {b} (either order).", lambda p, a=a, b=b: abs(p.index(a) - p.index(b)) == 2))
    for i in range(5):
        for j in range(i + 2, 5):
            a, b = target[i], target[j]
            candidates.append((f"{a} is somewhere to the left of {b}.", lambda p, a=a, b=b: p.index(a) < p.index(b)))
    for name in names:
        k = pos[name]
        if k in (2, 3, 4):
            candidates.append((f"{name} is neither in slot 1 nor in slot 5.", lambda p, name=name: p.index(name) not in (0, 4)))
        if k % 2 == 0:
            candidates.append((f"{name} is in an even-numbered slot (2 or 4).", lambda p, name=name: (p.index(name) + 1) % 2 == 0))
        else:
            candidates.append((f"{name} is in an odd-numbered slot (1, 3, or 5).", lambda p, name=name: (p.index(name) + 1) % 2 == 1))
        w = rng.choice([s for s in range(1, 6) if s != k])
        candidates.append((f"{name} is not in slot {w}.", lambda p, name=name, w=w: (p.index(name) + 1) != w))

    rng.shuffle(candidates)
    all_perms = list(itertools.permutations(names))
    chosen: list[tuple[str, Callable[[tuple[str, ...]], bool]]] = []
    remaining = list(all_perms)

    for clue in candidates:
        if len(remaining) == 1:
            break
        filtered = [p for p in remaining if clue[1](p)]
        if 1 <= len(filtered) < len(remaining):
            chosen.append(clue)
            remaining = filtered

    if len(remaining) != 1:
        for i, name in enumerate(target):
            if len(remaining) == 1:
                break
            c_txt = f"{name} is in slot {i + 1}."
            c_fn = lambda p, name=name, i=i: p[i] == name
            filtered = [p for p in remaining if c_fn(p)]
            if len(filtered) < len(remaining):
                chosen.append((c_txt, c_fn))
                remaining = filtered

    pruned = list(chosen)
    for idx in range(len(pruned) - 1, -1, -1):
        trial = pruned[:idx] + pruned[idx + 1 :]
        if not trial:
            continue
        sols = [p for p in all_perms if all(fn(p) for _, fn in trial)]
        if len(sols) == 1 and list(sols[0]) == target:
            pruned = trial

    clues_md = "\n".join(f"{i + 1}. {txt}" for i, (txt, _) in enumerate(pruned))
    prompt = (
        "### Task 2 (logic_order): Unique 5-Slot Scheduling Puzzle\n"
        "Five modules (`Alpha`, `Beta`, `Gamma`, `Delta`, `Epsilon`) are assigned to slots 1..5 from left to right:\n"
        f"{clues_md}\n"
        "Return `logic_order` as the 5 module names from slot 1 to slot 5."
    )
    return prompt, target


def _gen_svg_tangent(rng: random.Random) -> tuple[str, dict[str, float]]:
    configs = [
        (100, -75, 25, 60),
        (100, 75, 25, 60),
        (120, -90, 20, 110),
        (120, 90, 25, 115),
        (150, 0, 20, 110),
        (125, 0, 25, 60),
        (160, -120, 25, 145),
        (160, 120, 25, 145),
    ]
    dx, dy, r1, r2 = rng.choice(configs)
    x1, y1 = rng.randint(120, 320), rng.randint(180, 360)
    x2, y2 = x1 + dx, y1 + dy

    d = math.hypot(dx, dy)
    ux, uy = dx / d, dy / d
    c = (r1 - r2) / d
    s = math.sqrt(max(0.0, 1.0 - c * c))
    n_plus = (ux * c - uy * s, uy * c + ux * s)
    n_minus = (ux * c + uy * s, uy * c - ux * s)

    def _mid_y(n: tuple[float, float]) -> float:
        return 0.5 * ((y1 + r1 * n[1]) + (y2 + r2 * n[1]))

    chosen_n = n_plus if _mid_y(n_plus) < _mid_y(n_minus) else n_minus
    tx1 = round(x1 + r1 * chosen_n[0], 2)
    ty1 = round(y1 + r1 * chosen_n[1], 2)

    prompt = (
        "### Task 3 (svg_tangent): SVG Spatial Geometry (Upper External Common Tangent)\n"
        "In SVG coordinates (`+x` right, `+y` DOWN):\n"
        f"- Circle `C1` has center `({x1}, {y1})` and radius `r1 = {r1}`.\n"
        f"- Circle `C2` has center `({x2}, {y2})` and radius `r2 = {r2}`.\n"
        "Select the **UPPER** external common tangent (smaller midpoint `y`) and compute its tangent point `(tx1, ty1)` on `C1`, rounded to 2 decimals.\n"
        'Return `svg_tangent` as `{"tx1": number, "ty1": number}`.'
    )
    return prompt, {"tx1": tx1, "ty1": ty1}


def _gen_code_bug_trace(rng: random.Random) -> tuple[str, str]:
    variant = rng.choice([0, 1, 2])
    if variant == 0:
        a, b, c, d, e = rng.sample(["1", "2", "3", "4", "5", "6", "7", "8", "9"], 5)
        prompt = (
            "### Task 4 (code_answer): JavaScript Event Loop Exact Output\n"
            "What exact 5-character string does `out.join('')` produce?\n"
            "```js\n"
            "const out = [];\n"
            f"setTimeout(() => out.push('{e}'), 0);\n"
            "async function run() {\n"
            f"  out.push('{a}');\n"
            "  await Promise.resolve();\n"
            f"  out.push('{c}');\n"
            "}\n"
            "run();\n"
            f"Promise.resolve().then(() => out.push('{d}'));\n"
            f"out.push('{b}');\n"
            "```\n"
            "Return `code_answer` as the 5-digit string."
        )
        return prompt, f"{a}{b}{c}{d}{e}"

    if variant == 1:
        base_ok, void_cnt, null_cnt, no_ref = rng.randint(2, 4), rng.randint(1, 2), rng.randint(1, 2), rng.randint(2, 4)
        rows_o, rows_r, oid = [], [], 1
        for _ in range(base_ok):
            rows_o.append(oid)
            rows_r.append((oid, "APPROVED"))
            oid += 1
        for _ in range(void_cnt):
            rows_o.append(oid)
            rows_r.append((oid, "VOID"))
            oid += 1
        for _ in range(null_cnt):
            rows_o.append(oid)
            rows_r.append((oid, None))
            oid += 1
        for _ in range(no_ref):
            rows_o.append(oid)
            oid += 1
        rng.shuffle(rows_o)
        rng.shuffle(rows_r)
        o_txt = ", ".join(f"({x})" for x in rows_o)
        r_txt = ", ".join(f"({x}, {'NULL' if s is None else repr(s)})" for x, s in rows_r)
        prompt = (
            "### Task 4 (code_answer): SQL LEFT JOIN + NULL Three-Valued Logic\n"
            f"Table `orders(id)`: {o_txt}. Table `refunds(order_id, status)`: {r_txt}.\n"
            "```sql\nSELECT COUNT(*) FROM orders o LEFT JOIN refunds r ON o.id = r.order_id WHERE r.status <> 'VOID';\n```\n"
            "Return `code_answer` as the integer string."
        )
        return prompt, str(base_ok)

    a, b, c, d = rng.randint(10, 30), rng.randint(5, 19), rng.randint(3, 15), rng.randint(2, 9)
    prompt = (
        "### Task 4 (code_answer): Java `try / finally` Semantics\n"
        "What exact string `\"p,q\"` does `f1() + \",\" + f2()[0]` produce?\n"
        "```java\n"
        f"static int f1() {{ int x = {a}; try {{ return x; }} finally {{ x += {b}; }} }}\n"
        f"static int[] f2() {{ int[] arr = new int[]{{{c}}}; try {{ return arr; }} finally {{ arr[0] += {d}; }} }}\n"
        "```\n"
        "Return `code_answer` as `\"p,q\"` (no spaces)."
    )
    return prompt, f"{a},{c + d}"


def generate_iq_challenge(seed: int | None = None) -> dict[str, Any]:
    actual_seed = int(seed) if seed is not None else random.SystemRandom().randint(100_000, 999_999_999)
    rng = random.Random(actual_seed)
    p1, exp_vm = _gen_vm_trace(rng)
    p2, exp_logic = _gen_logic_csp(rng)
    p3, exp_svg = _gen_svg_tangent(rng)
    p4, exp_code = _gen_code_bug_trace(rng)

    prompt = (
        "You are taking a strict closed-book reasoning verification probe.\n"
        "**CRITICAL RULES:**\n"
        "1. Do NOT invoke ANY shell commands, Python, Node, file reads, or external tools.\n"
        "2. Output ONLY the single valid JSON object matching the output schema.\n\n"
        f"{p1}\n\n{p2}\n\n{p3}\n\n{p4}\n"
    )
    return {
        "seed": actual_seed,
        "prompt": prompt,
        "schema": IQ_RESPONSE_SCHEMA,
        "expected": {
            "vm_final": exp_vm,
            "logic_order": exp_logic,
            "svg_tangent": exp_svg,
            "code_answer": exp_code,
        },
    }


def parse_codex_jsonl_telemetry(raw_output: str) -> dict[str, Any]:
    usage = {"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0, "reasoning_output_tokens": 0}
    tool_calls = 0
    last_message = ""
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
        if etype == "turn.completed" and isinstance(evt.get("usage"), dict):
            for k in usage:
                val = evt["usage"].get(k)
                if isinstance(val, (int, float)):
                    usage[k] += int(val)
        elif etype in ("item.started", "item.completed") and isinstance(evt.get("item"), dict):
            item = evt["item"]
            itype = item.get("type")
            if etype == "item.started" and itype in ("command_execution", "tool_call", "mcp_tool_call"):
                tool_calls += 1
            if etype == "item.completed" and itype == "agent_message" and isinstance(item.get("text"), str):
                last_message = item["text"]
    return {"usage": usage, "tool_calls": tool_calls, "last_message": last_message}


def grade_iq_response(expected: dict[str, Any], actual: dict[str, Any] | None, tool_calls: int = 0) -> dict[str, Any]:
    if not isinstance(actual, dict):
        return {
            "score": 0,
            "passed_count": 0,
            "total_checks": 4,
            "cheated": tool_calls > 0,
            "checks": {
                "vm_trace": {"ok": False, "expected": expected["vm_final"], "actual": None},
                "logic_csp": {"ok": False, "expected": expected["logic_order"], "actual": None},
                "svg_tangent": {"ok": False, "expected": expected["svg_tangent"], "actual": None},
                "code_bug_trace": {"ok": False, "expected": expected["code_answer"], "actual": None},
            },
        }

    act_vm = actual.get("vm_final")
    ok_vm = isinstance(act_vm, list) and len(act_vm) == 3 and [int(x) for x in act_vm if isinstance(x, (int, float))] == expected["vm_final"]

    act_logic = actual.get("logic_order")
    ok_logic = isinstance(act_logic, list) and [str(x).strip().lower() for x in act_logic] == [x.lower() for x in expected["logic_order"]]

    act_svg = actual.get("svg_tangent")
    ok_svg = False
    if isinstance(act_svg, dict):
        try:
            ok_svg = (
                abs(float(act_svg.get("tx1")) - float(expected["svg_tangent"]["tx1"])) <= 0.2  # type: ignore[arg-type]
                and abs(float(act_svg.get("ty1")) - float(expected["svg_tangent"]["ty1"])) <= 0.2  # type: ignore[arg-type]
            )
        except Exception:
            ok_svg = False

    act_code = str(actual.get("code_answer", "")).strip()
    ok_code = act_code == str(expected["code_answer"]).strip()

    checks = {
        "vm_trace": {"ok": ok_vm, "expected": expected["vm_final"], "actual": act_vm},
        "logic_csp": {"ok": ok_logic, "expected": expected["logic_order"], "actual": act_logic},
        "svg_tangent": {"ok": ok_svg, "expected": expected["svg_tangent"], "actual": act_svg},
        "code_bug_trace": {"ok": ok_code, "expected": expected["code_answer"], "actual": act_code},
    }
    passed_count = sum(1 for c in checks.values() if c["ok"])
    raw_score = passed_count * 25
    cheated = tool_calls > 0
    return {
        "score": min(raw_score, 50) if cheated else raw_score,
        "raw_score": raw_score,
        "passed_count": passed_count,
        "total_checks": 4,
        "cheated": cheated,
        "checks": checks,
    }


def run_single_codex_iq_probe(
    cfg: HarnessesConfig,
    log_dir: Path,
    timeout_seconds: int = 180,
    seed: int | None = None,
    cancel_event: threading.Event | None = None,
    on_pid: Callable[[int | None], None] | None = None,
) -> dict[str, Any]:
    codex_exe = resolve_codex_exe(cfg.codex_exe)
    if not codex_exe:
        return {
            "timestamp": now_iso(),
            "status": "error",
            "score": 0,
            "passed_count": 0,
            "total_checks": 4,
            "model": cfg.codex_model,
            "effort": cfg.codex_effort,
            "error": "codex executable not found",
        }

    challenge = generate_iq_challenge(seed=seed)
    t0 = time.monotonic()
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"codex_iq_{time.strftime('%Y%m%d_%H%M%S')}_{challenge['seed']}.log"

    with tempfile.TemporaryDirectory(prefix="codex-iq-", ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        schema_file = td_path / "iq_schema.json"
        last_msg_file = td_path / "iq_last.json"
        schema_file.write_text(json.dumps(challenge["schema"], indent=2), encoding="utf-8")

        cmd = [
            codex_exe,
            "exec",
            "-C",
            str(td_path),
            "--skip-git-repo-check",
            "--ephemeral",
            "--ignore-user-config",
            "-s",
            "read-only",
            "-m",
            cfg.codex_model or "gpt-5.3-codex",
            "-c",
            f'model_reasoning_effort="{cfg.codex_effort or "high"}"',
            "-c",
            'approval_policy="never"',
            "--output-schema",
            str(schema_file),
            "--json",
            "-o",
            str(last_msg_file),
            "-",
        ]
        exit_code, timed_out, cancelled, rl_aborted, raw_out = _run_subprocess_streaming(
            cmd=cmd,
            cwd=str(td_path),
            log_path=log_path,
            timeout_seconds=timeout_seconds,
            stdin_text=challenge["prompt"],
            cancel_event=cancel_event,
            on_pid=on_pid,
        )
        elapsed = round(time.monotonic() - t0, 1)
        telemetry = parse_codex_jsonl_telemetry(raw_out)
        quota_hit = rl_aborted or detect_quota_hit(raw_out, exit_code)
        candidate_text = last_msg_file.read_text(encoding="utf-8", errors="replace") if last_msg_file.is_file() else telemetry["last_message"]
        parsed = _try_parse_json_candidate(candidate_text) or _try_parse_json_candidate(telemetry["last_message"])

    graded = grade_iq_response(challenge["expected"], parsed, tool_calls=telemetry["tool_calls"])
    reasoning_tokens = telemetry["usage"]["reasoning_output_tokens"]

    if cancelled:
        status, summary = "cancelled", "Probe cancelled"
    elif quota_hit:
        status, summary = "quota_hit", "Codex quota/rate-limit hit"
    elif timed_out:
        status, summary = "error", f"Probe timed out (>{timeout_seconds}s)"
    elif exit_code != 0 or parsed is None:
        status, summary = "error", f"Probe execution error (exit={exit_code})"
    elif graded["cheated"]:
        status, summary = "warn", f"Ignored no-tool instruction ({telemetry['tool_calls']} tool calls)"
    elif graded["score"] >= 75:
        status, summary = "pass", f"PASS: {graded['passed_count']}/4 ({graded['score']}pts, reasoning {reasoning_tokens}t, {elapsed}s)"
    elif graded["score"] >= 50:
        status, summary = "warn", f"WARN: {graded['passed_count']}/4 ({graded['score']}pts, reasoning {reasoning_tokens}t, {elapsed}s)"
    else:
        status, summary = "degraded", f"DEGRADED: {graded['passed_count']}/4 ({graded['score']}pts, reasoning {reasoning_tokens}t, {elapsed}s)"

    return {
        "timestamp": now_iso(),
        "status": status,
        "summary": summary,
        "seed": challenge["seed"],
        "model": cfg.codex_model,
        "effort": cfg.codex_effort,
        "score": graded["score"],
        "passed_count": graded["passed_count"],
        "total_checks": graded["total_checks"],
        "cheated": graded["cheated"],
        "tool_calls": telemetry["tool_calls"],
        "usage": telemetry["usage"],
        "elapsed_seconds": elapsed,
        "exit_code": exit_code,
        "quota_hit": quota_hit,
        "checks": graded["checks"],
        "log_path": str(log_path),
    }


def run_codex_iq_probe_with_confirm(
    cfg: HarnessesConfig,
    log_dir: Path,
    timeout_seconds: int = 180,
    confirm_on_suspect: bool = True,
    cancel_event: threading.Event | None = None,
    on_pid: Callable[[int | None], None] | None = None,
) -> dict[str, Any]:
    first = run_single_codex_iq_probe(cfg, log_dir, timeout_seconds, cancel_event=cancel_event, on_pid=on_pid)
    if not confirm_on_suspect or first["status"] not in ("warn", "degraded"):
        first["confirmed"] = False
        return first

    second = run_single_codex_iq_probe(cfg, log_dir, timeout_seconds, cancel_event=cancel_event, on_pid=on_pid)
    second["confirmed"] = True
    second["first_attempt"] = {"seed": first["seed"], "score": first["score"], "status": first["status"]}
    if second["status"] in ("pass", "quota_hit"):
        return second
    second["status"] = "degraded"
    return second
