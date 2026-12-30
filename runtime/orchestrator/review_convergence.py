from __future__ import annotations

import re
from typing import Any

from .models import AuditorVerdict

_SEV_PREFIX_RE = re.compile(
    r"^\s*\[?\s*(P[0-3]|CRITICAL|HIGH|BLOCKER|MEDIUM|LOW|INFO|ADVISORY|NIT|高风险|严重|阻断|阻塞|中风险|低风险|建议|可选|优化建议)(?:\s*\]|\s*[：:｜|/\s-]|$)",
    re.IGNORECASE,
)

_STOP_KEYWORDS = {
    "高风险", "中风险", "低风险", "反例", "内存", "快照", "样本", "泄漏", "泄露",
    "验证", "补充", "检查", "测试", "通过", "未通过", "问题", "需要", "返回",
    "建议", "现有", "目前", "要求", "文件", "行未", "完整", "闭环", "修复",
    "aria", "dom", "test", "tests", "src", "dist", "true", "false", "p0", "p1", "p2", "p3",
    "pass", "warn", "error", "info", "file", "line", "code", "check", "update",
}


def steering_requests_fresh_start(steering_text: str) -> bool:
    """Return True when human steering explicitly asks to ignore prior blocked patch and restart fresh."""
    s = str(steering_text or "").lower()
    return any(
        k in s
        for k in ("从零重写", "从头重写", "重新实现", "忽略旧补丁", "丢弃旧补丁", "fresh start", "start from scratch")
    )


def format_finding_text(item: Any) -> str:
    if isinstance(item, dict):
        sev = str(item.get("severity") or "").strip().upper()
        title = str(item.get("title") or "").strip()
        detail = str(item.get("detail") or item.get("summary") or item.get("message") or "").strip()
        head = f"[{sev}] " if sev and sev != "INFO" else ""
        body = f"{title}: {detail}" if (title and detail and title not in detail) else (detail or title)
        return (head + body).strip()
    return str(item or "").strip()


def detect_finding_severity(item: Any) -> str:
    """Classify a single auditor finding/issue strictly into `P0` | `P1` | `P2` | `info`."""
    raw_sev = ""
    raw_lvl = ""
    probe_text = ""
    if isinstance(item, dict):
        raw_sev = str(
            item.get("severity") or item.get("priority") or item.get("risk") or ""
        ).strip()
        raw_lvl = str(item.get("level") or "").strip().lower()
        title = str(item.get("title") or "").strip()
        detail = str(item.get("detail") or item.get("summary") or "").strip()
        probe_text = f"{title} {detail}".strip()
    else:
        probe_text = str(item or "").strip()

    # Pure passing/informational findings stay `info` unless explicitly tagged P0/P1/P2
    if raw_lvl == "pass" and not raw_sev:
        return "info"

    probe = raw_sev or probe_text
    m = _SEV_PREFIX_RE.match(probe)
    tag = (m.group(1) if m else raw_sev).strip().upper()
    if tag in ("P0", "CRITICAL", "BLOCKER", "严重", "阻断", "阻塞"):
        return "P0"
    if tag in ("P1", "HIGH", "MEDIUM", "高风险", "中风险"):
        return "P1"
    if tag in ("P2", "P3", "LOW", "ADVISORY", "NIT", "低风险", "建议", "可选", "优化建议"):
        return "P2"
    if tag == "INFO":
        return "info"

    # Also inspect inline `[P0]` / `[P1]` / `[P2]` tag inside detail text
    m_inline = re.search(r"\[(P[0-2])\]", probe_text, re.IGNORECASE)
    if m_inline:
        return m_inline.group(1).upper()

    if raw_lvl == "error":
        return "P0"
    if raw_lvl == "warn":
        return "P1"
    if raw_lvl == "info":
        return "info"
    return "P1"


def classify_verdict_findings(verdict_obj: AuditorVerdict) -> dict[str, Any]:
    """Partition AuditorVerdict findings into P0/P1 blocking defects vs P2 advisory notes."""
    p0: list[str] = []
    p1: list[str] = []
    p2: list[str] = []
    normalized: list[dict[str, str]] = []

    for f in (verdict_obj.findings or []):
        sev = detect_finding_severity(f)
        txt = format_finding_text(f)
        if not txt:
            continue
        entry = dict(f) if isinstance(f, dict) else {"level": "warn", "detail": txt}
        entry["severity"] = sev
        normalized.append(entry)
        if sev == "P0":
            p0.append(txt)
        elif sev == "P1":
            p1.append(txt)
        elif sev == "P2":
            p2.append(txt)

    # Fallback: if auditor omitted structured findings on a rejection, inspect correction_prompt clauses
    if not p0 and not p1 and not p2 and verdict_obj.verdict == "correct" and (verdict_obj.correction_prompt or "").strip():
        clauses = [c.strip() for c in re.split(r"[\n；;]+", verdict_obj.correction_prompt) if c.strip()]
        for c in clauses[:8]:
            sev = detect_finding_severity(c)
            if sev == "P0":
                p0.append(c)
            elif sev == "P1":
                p1.append(c)
            elif sev == "P2":
                p2.append(c)

    blocking = [*p0, *p1]
    return {
        "normalized": normalized,
        "p0": p0,
        "p1": p1,
        "p2": p2,
        "blocking": blocking,
        "advisory": p2,
        "has_blocking": bool(blocking),
        "advisory_only": (not blocking) and bool(p2),
    }


def apply_p2_convergence_gate(
    verdict_obj: AuditorVerdict,
    *,
    hard_gates_passed: bool,
    regressions: list[str],
    has_code_change: bool,
    enabled: bool = True,
) -> dict[str, Any]:
    """Deterministic P0/P1/P2 convergence gate: P2-only rejections with green hard gates auto-park & merge."""
    cls = classify_verdict_findings(verdict_obj)
    if cls["normalized"]:
        verdict_obj.findings = cls["normalized"]

    if (
        enabled
        and verdict_obj.verdict == "correct"
        and hard_gates_passed
        and not regressions
        and has_code_change
        and cls["advisory_only"]
    ):
        existing_parked = list(verdict_obj.parked_followups or [])
        seen = {x.strip().lower() for x in existing_parked if x.strip()}
        added_p2: list[str] = []
        for note in cls["p2"]:
            key = note.strip().lower()
            if key and key not in seen:
                seen.add(key)
                existing_parked.append(note)
                added_p2.append(note)
        verdict_obj.parked_followups = existing_parked
        verdict_obj.verdict = "continue"
        verdict_obj.correction_prompt = ""
        verdict_obj.drift_detected = False
        advisory_brief = "; ".join(cls["p2"][:3])
        verdict_obj.reason = (
            f"[P2 收敛门禁放行 · 0 项 P0/P1 阻断，已转入 parked_followups：{advisory_brief}] "
            + (verdict_obj.reason or "")
        ).strip()
        return {"overridden": True, "parked_p2": added_p2 or cls["p2"], "classification": cls}

    return {"overridden": False, "parked_p2": [], "classification": cls}


def extract_issue_keywords(texts: list[str]) -> set[str]:
    """Extract topic keywords (English identifiers + Chinese bigrams) after stripping paths & boilerplate."""
    cleaned_parts: list[str] = []
    for raw in texts:
        s = str(raw or "").lower()
        s = re.sub(r"\[p[0-3]\]", " ", s)
        s = re.sub(r"(?:[a-z0-9_.-]+/)+[a-z0-9_.-]+(?::\d+(?:[-–]\d+)?)?", " ", s)
        s = re.sub(
            r"\b[a-z0-9_.-]+\.(?:ts|tsx|js|mjs|cjs|py|java|vue|json|md|yml|yaml)(?::\d+(?:[-–]\d+)?)?",
            " ",
            s,
        )
        cleaned_parts.append(s)
    joined = " ".join(cleaned_parts)
    tokens: set[str] = set()
    for w in re.findall(r"[a-z_][a-z0-9_-]{2,}", joined):
        if w not in _STOP_KEYWORDS:
            tokens.add(w)
    for seg in re.findall(r"[\u4e00-\u9fff]{2,}", joined):
        for idx in range(len(seg) - 1):
            bg = seg[idx : idx + 2]
            if bg not in _STOP_KEYWORDS:
                tokens.add(bg)
    return tokens


def count_diff_insertions(git_diff_text: str) -> int:
    """Estimate insertion line count from either `--shortstat` or unified diff output."""
    text = str(git_diff_text or "")
    m = re.search(r"(\d+)\s+insertions?\(\+\)", text)
    if m:
        return int(m.group(1))
    added = 0
    for ln in text.splitlines():
        if ln.startswith("+") and not ln.startswith("+++"):
            added += 1
    return added


def detect_review_oscillation(reject_history: list[dict[str, Any]]) -> tuple[bool, str]:
    """Detect moving-goalpost oscillation across consecutive auditor rejections."""
    if len(reject_history) < 2:
        return False, ""
    prev = reject_history[-2]
    curr = reject_history[-1]
    prev_texts = [str(x) for x in (prev.get("blocking_issues") or prev.get("issues") or [prev.get("summary") or ""])]
    curr_texts = [str(x) for x in (curr.get("blocking_issues") or curr.get("issues") or [curr.get("summary") or ""])]
    prev_kw = extract_issue_keywords(prev_texts)
    curr_kw = extract_issue_keywords(curr_texts)
    overlap = (len(prev_kw & curr_kw) / len(prev_kw | curr_kw)) if (prev_kw and curr_kw) else 1.0

    diff_counts = [int(h.get("diff_insertions") or 0) for h in reject_history if int(h.get("diff_insertions") or 0) > 0]
    growth = 0.0
    if len(diff_counts) >= 2 and diff_counts[0] > 0:
        growth = (diff_counts[-1] - diff_counts[0]) / diff_counts[0]

    curr_summary = str(curr.get("summary") or "")
    confirmed_prev_fixed = any(
        k in curr_summary.lower()
        for k in ("上次退回", "上轮退回", "已修复", "已闭环", "均已修复", "已解决", "previous issue fixed", "resolved prior")
    )
    if growth >= 0.30 and overlap < 0.22:
        return (
            True,
            f"改动规模持续膨胀 (+{int(growth * 100)}%) 且相邻两轮驳回焦点重合度仅 {int(overlap * 100)}%（疑似移动球门）",
        )
    if confirmed_prev_fixed and overlap < 0.15:
        return (
            True,
            f"复核已确认上轮退回项修复，但再次新增低重合度边缘驳回（重合度 {int(overlap * 100)}%）",
        )
    if bool(prev.get("hard_gates_passed")) and bool(curr.get("hard_gates_passed")) and overlap < 0.18:
        return (
            True,
            f"连续两轮 0-Token 硬门禁全绿下驳回焦点显著漂移（重合度 {int(overlap * 100)}%，疑似移动球门）",
        )
    return False, ""


def build_review_convergence_section(
    reject_history: list[dict[str, Any]] | None,
    *,
    convergence_mode: bool = True,
) -> str:
    """Build round-aware P0/P1/P2 anti-divergence review rules injected into the Auditor prompt."""
    hist = list(reject_history or [])
    attempt = len(hist) + 1

    if not convergence_mode:
        if not hist:
            return ""
        lines = [
            f"- 第 R{h.get('round', '?')} 轮 ({h.get('auditor', '-')}): "
            + ("; ".join(str(x)[:200] for x in (h.get("blocking_issues") or [])[:3]) or str(h.get("summary") or "")[:200])
            for h in hist[-3:]
        ]
        return "\n## Prior Audit Rejections On This Slice\n" + "\n".join(lines) + "\n"

    if attempt <= 1:
        return (
            "\n## P0 / P1 / P2 Severity Grading & Anti-Divergence Contract (Round 1)\n"
            "1. Every item in `findings` MUST carry `severity`: `\"P0\"` (security/secret leak/out-of-scope edit/fake or empty test/broken core function/regression), "
            "`\"P1\"` (explicit violation of this slice's acceptance criteria or core contract), "
            "`\"P2\"` (minor style, local refactor suggestion, or out-of-spec edge hypothesis), or `\"info\"` (passing verification / neutral context).\n"
            "2. You may return `verdict=\"correct\"` ONLY when at least one `P0` or `P1` defect exists. "
            "If hard gates are green and only `P2` observations remain, you MUST return `verdict=\"continue\"` (or `\"done\"` when all project goals are complete) and place `P2` items in `parked_followups`.\n"
            "3. Never invent unbounded speculative red-team requirements outside the slice specification.\n"
        )

    hist_lines: list[str] = []
    for h in hist[-4:]:
        h_issues = [str(x)[:320] for x in (h.get("blocking_issues") or [])[:4]]
        hist_lines.append(
            f"- R{h.get('round', '?')} ({h.get('auditor', '-')}): "
            + ("; ".join(h_issues) or str(h.get("summary") or "")[:220])
        )
    hist_block = "\n".join(hist_lines)

    if attempt == 2:
        return (
            "\n## Round 2 Convergence Review Mode (Anti-Moving-Goalpost Contract)\n"
            f"Prior round blocking defects:\n{hist_block}\n"
            "Strict convergence rules for this re-review:\n"
            "1. First verify item-by-item whether the prior blocking defects above are closed.\n"
            "2. Check ONLY whether this rework introduced a real regression or a genuine `P0` contract/safety defect.\n"
            "3. Once prior defects are closed and hard gates pass, you are FORBIDDEN from moving the goalposts with new out-of-spec red-team hypotheses — record any extra ideas strictly as `severity=\"P2\"` and in `parked_followups`, and return `verdict=\"continue\"`.\n"
        )

    return (
        f"\n## Round {attempt} Final Strict Convergence Mode\n"
        f"Prior rejection history on this slice:\n{hist_block}\n"
        "This is a final convergence re-review: verify ONLY closure of prior blockers + green deterministic hard gates + zero `P0` regressions. "
        "If prior issues are closed, hard gates pass, and no `P0` regression exists, you MUST accept (`verdict=\"continue\"`) and park minor notes as `P2` in `parked_followups`.\n"
    )
