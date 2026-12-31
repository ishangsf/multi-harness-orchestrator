from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .adapters import kill_process_tree
from .models import VerifyProfileConfig
from .state_store import now_iso

_NO_WINDOW_FLAGS = 0x08000000 if os.name == "nt" else 0
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_NODE_PROBE_SCRIPT = r"""
const fs = require('fs');
const path = require('path');
const cfg = JSON.parse(process.env.MHO_VERIFY_CFG || '{}');
(async () => {
  let pw;
  try { pw = require('playwright'); } catch { pw = require(path.join(process.cwd(), 'node_modules', 'playwright')); }
  const browser = await pw.chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  const http5xx = [];
  const screenshots = [];
  const routeReports = [];
  page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text().slice(0, 300)); });
  page.on('pageerror', err => { pageErrors.push(String(err).slice(0, 300)); });
  page.on('response', resp => { if (resp.status() >= 500) http5xx.push(`${resp.status()} ${resp.url()}`.slice(0, 260)); });

  const base = String(cfg.base_url || '').replace(/\/+$/, '');
  const routes = Array.isArray(cfg.routes) && cfg.routes.length ? cfg.routes : ['/'];
  const artDir = cfg.artifacts_dir || '';
  if (artDir) fs.mkdirSync(artDir, { recursive: true });

  for (let i = 0; i < routes.length; i++) {
    const rt = routes[i].startsWith('http') ? routes[i] : (base + (routes[i].startsWith('/') ? routes[i] : '/' + routes[i]));
    const beforeErrs = consoleErrors.length + pageErrors.length + http5xx.length;
    await page.goto(rt, { waitUntil: 'networkidle', timeout: Math.min(30000, (cfg.timeout_seconds || 60) * 1000) });
    await page.waitForTimeout(350);
    const bodyTextLen = await page.evaluate(() => (document.body && document.body.innerText ? document.body.innerText.trim().length : 0));
    const blank = bodyTextLen === 0;
    if (cfg.check_reload_roundtrip && i === 0) {
      await page.reload({ waitUntil: 'networkidle', timeout: 25000 });
      await page.waitForTimeout(250);
    }
    const routeFailed = blank || (consoleErrors.length + pageErrors.length + http5xx.length > beforeErrs);
    let shotPath = '';
    if (artDir && (routeFailed || cfg.always_capture)) {
      shotPath = path.join(artDir, `verify_route_${i}_${Date.now()}.png`);
      await page.screenshot({ path: shotPath, fullPage: false });
      screenshots.push(shotPath);
    }
    routeReports.push({ route: routes[i], url: rt, body_text_len: bodyTextLen, blank, screenshot: shotPath });
  }
  await browser.close();
  console.log(JSON.stringify({ routes_checked: routeReports, console_errors: consoleErrors, page_errors: pageErrors, http_5xx: http5xx, screenshots }));
})().catch(err => {
  console.error(String(err));
  process.exit(1);
});
"""

_PY_PROBE_SCRIPT = r"""
import json, os, time
from pathlib import Path
from playwright.sync_api import sync_playwright

cfg = json.loads(os.environ.get("MHO_VERIFY_CFG", "{}"))
base = str(cfg.get("base_url") or "").rstrip("/")
routes = cfg.get("routes") or ["/"]
art_dir = Path(cfg.get("artifacts_dir") or "") if cfg.get("artifacts_dir") else None
if art_dir:
    art_dir.mkdir(parents=True, exist_ok=True)

console_errors, page_errors, http_5xx, screenshots, route_reports = [], [], [], [], []
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.on("console", lambda m: console_errors.append(m.text[:300]) if m.type == "error" else None)
    page.on("pageerror", lambda e: page_errors.append(str(e)[:300]))
    page.on("response", lambda r: http_5xx.append(f"{r.status} {r.url}"[:260]) if r.status >= 500 else None)
    for i, raw_rt in enumerate(routes):
        rt = raw_rt if raw_rt.startswith("http") else (base + (raw_rt if raw_rt.startswith("/") else "/" + raw_rt))
        before = len(console_errors) + len(page_errors) + len(http_5xx)
        page.goto(rt, wait_until="networkidle", timeout=min(30000, int(cfg.get("timeout_seconds", 60)) * 1000))
        page.wait_for_timeout(350)
        body_len = page.evaluate("() => (document.body && document.body.innerText ? document.body.innerText.trim().length : 0)")
        blank = int(body_len or 0) == 0
        if cfg.get("check_reload_roundtrip") and i == 0:
            page.reload(wait_until="networkidle", timeout=25000)
            page.wait_for_timeout(250)
        failed = blank or (len(console_errors) + len(page_errors) + len(http_5xx) > before)
        shot = ""
        if art_dir and (failed or cfg.get("always_capture")):
            shot = str(art_dir / f"verify_route_{i}_{int(time.time()*1000)}.png")
            page.screenshot(path=shot, full_page=False)
            screenshots.append(shot)
        route_reports.append({"route": raw_rt, "url": rt, "body_text_len": body_len, "blank": blank, "screenshot": shot})
    browser.close()
print(json.dumps({"routes_checked": route_reports, "console_errors": console_errors, "page_errors": page_errors, "http_5xx": http_5xx, "screenshots": screenshots}))
"""


def detect_playwright_runtime(repo_path: str | Path = "") -> dict[str, Any]:
    """Dynamically detect available Playwright runtime (Python or local/global Node) with zero hardcoded paths."""
    py_ok = importlib.util.find_spec("playwright") is not None
    node_exe = shutil.which("node") or shutil.which("node.exe") or ""
    node_pw_ok = False
    if node_exe:
        rp = Path(repo_path).resolve() if repo_path else Path.cwd()
        for cand in (rp / "node_modules" / "playwright", rp / "frontend" / "node_modules" / "playwright"):
            if cand.is_dir():
                node_pw_ok = True
                break
        if not node_pw_ok:
            try:
                chk = subprocess.run(
                    [node_exe, "-e", "require.resolve('playwright')"],
                    cwd=str(rp) if rp.is_dir() else None,
                    capture_output=True,
                    timeout=5,
                    creationflags=_NO_WINDOW_FLAGS,
                )
                node_pw_ok = chk.returncode == 0
            except Exception:
                node_pw_ok = False
    return {
        "available": bool(py_ok or node_pw_ok),
        "python_playwright": py_ok,
        "node_playwright": node_pw_ok,
        "node_exe": node_exe,
        "preferred": "node" if node_pw_ok else ("python" if py_ok else ""),
    }


def should_run_verify_profile(
    profile: VerifyProfileConfig | None,
    *,
    role: str = "",
    playbook: str = "",
    force: bool = False,
) -> bool:
    """Only trigger real browser verification for frontend/fullstack slices or visual-parity playbook (never slow backend-only rounds)."""
    if profile is None or not profile.enabled or not str(profile.base_url or "").strip():
        return False
    if force:
        return True
    if str(playbook or "").strip().lower() == "visual-parity":
        return True
    allowed_roles = {str(r).strip().lower() for r in (profile.roles or ["frontend", "fullstack"]) if str(r).strip()}
    if not allowed_roles or "all" in allowed_roles:
        return True
    cur_role = str(role or "").strip().lower()
    if not cur_role:
        return True
    return cur_role in allowed_roles


def _is_url_reachable(url: str, timeout: float = 1.5) -> bool:
    try:
        req = urllib.request.Request(url, method="GET")
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            return int(getattr(resp, "status", 200)) < 500
    except Exception:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False


def run_playwright_verify_probe(
    profile: VerifyProfileConfig,
    repo_path: str | Path,
    artifacts_dir: str | Path,
    *,
    role: str = "",
    playbook: str = "",
    force: bool = False,
) -> dict[str, Any]:
    """Run a deterministic real-browser Playwright smoke & evidence verification probe (Verification + Playwright)."""
    base_url = str(profile.base_url or "").strip()
    if not force and not should_run_verify_profile(profile, role=role, playbook=playbook):
        return {
            "enabled": bool(profile.enabled),
            "ran": False,
            "passed": True,
            "skipped_reason": f"role={role or 'n/a'} outside verify_profile.roles",
            "routes_checked": [],
            "console_errors": [],
            "page_errors": [],
            "http_5xx": [],
            "screenshots": [],
            "summary": "skipped for non-UI slice",
        }
    if not base_url:
        return {
            "enabled": bool(profile.enabled),
            "ran": False,
            "passed": False,
            "skipped_reason": "base_url_missing",
            "routes_checked": [],
            "console_errors": [],
            "page_errors": [],
            "http_5xx": [],
            "screenshots": [],
            "summary": "verify_profile.base_url 未配置",
        }

    repo = Path(repo_path).resolve()
    art_dir = Path(artifacts_dir).resolve()
    runtime = detect_playwright_runtime(repo)
    if not runtime["available"]:
        return {
            "enabled": True,
            "ran": False,
            "passed": True,
            "skipped_reason": "playwright_not_installed",
            "install_hint": "npm i -D playwright && npx playwright install chromium 或 pip install playwright && playwright install chromium",
            "routes_checked": [],
            "console_errors": [],
            "page_errors": [],
            "http_5xx": [],
            "screenshots": [],
            "summary": "本机未安装 Playwright，已跳过真机浏览器冒烟（不影响单测门禁）",
        }

    started_proc: subprocess.Popen[str] | None = None
    try:
        if not _is_url_reachable(base_url, timeout=1.5):
            if profile.start_command:
                run_cwd = (repo / (profile.cwd or ".")).resolve()
                started_proc = subprocess.Popen(
                    list(profile.start_command),
                    cwd=str(run_cwd),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    creationflags=_NO_WINDOW_FLAGS,
                )
                ready = False
                for _ in range(30):
                    if started_proc.poll() is not None:
                        break
                    if _is_url_reachable(base_url, timeout=1.0):
                        ready = True
                        break
                    time.sleep(0.5)
                if not ready:
                    return {
                        "enabled": True,
                        "ran": True,
                        "passed": False,
                        "routes_checked": [],
                        "console_errors": [],
                        "page_errors": [],
                        "http_5xx": [],
                        "screenshots": [],
                        "summary": f"启动服务失败或 {base_url} 超时不可达",
                    }
            else:
                return {
                    "enabled": True,
                    "ran": True,
                    "passed": False,
                    "routes_checked": [],
                    "console_errors": [],
                    "page_errors": [],
                    "http_5xx": [],
                    "screenshots": [],
                    "summary": f"目标页面 {base_url} 不可达且未配置 start_command",
                }

        always_capture = bool(profile.keep_artifacts_on_pass or str(playbook or "").strip().lower() == "visual-parity")
        probe_cfg = {
            "base_url": base_url,
            "routes": list(profile.routes or ["/"]),
            "artifacts_dir": str(art_dir),
            "check_reload_roundtrip": bool(profile.check_reload_roundtrip),
            "always_capture": always_capture,
            "timeout_seconds": max(15, int(profile.timeout_seconds or 60)),
        }
        env = os.environ.copy()
        env["MHO_VERIFY_CFG"] = json.dumps(probe_cfg, ensure_ascii=False)

        if runtime["preferred"] == "node" and runtime["node_exe"]:
            cmd = [runtime["node_exe"], "-e", _NODE_PROBE_SCRIPT]
        else:
            cmd = [sys.executable, "-c", _PY_PROBE_SCRIPT]

        res = subprocess.run(
            cmd,
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(20, int(profile.timeout_seconds or 60) + 15),
            env=env,
            creationflags=_NO_WINDOW_FLAGS,
        )
        if res.returncode != 0:
            err_tail = (res.stderr or res.stdout or "").strip()[-400:]
            return {
                "enabled": True,
                "ran": True,
                "passed": False,
                "routes_checked": [],
                "console_errors": [],
                "page_errors": [err_tail],
                "http_5xx": [],
                "screenshots": [],
                "summary": f"Playwright 探针执行异常 (exit={res.returncode}): {err_tail[:220]}",
            }

        data: dict[str, Any] = {}
        for ln in reversed((res.stdout or "").splitlines()):
            s = ln.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    data = json.loads(s)
                    break
                except Exception:
                    continue

        routes_checked = list(data.get("routes_checked") or [])
        console_errors = list(data.get("console_errors") or [])
        page_errors = list(data.get("page_errors") or [])
        http_5xx = list(data.get("http_5xx") or [])
        screenshots = list(data.get("screenshots") or [])
        blank_routes = [r["route"] for r in routes_checked if r.get("blank")]

        fail_reasons: list[str] = []
        if blank_routes:
            fail_reasons.append(f"白屏路由: {', '.join(blank_routes)}")
        if profile.fail_on_console_error and console_errors:
            fail_reasons.append(f"console.error({len(console_errors)}): {console_errors[0][:120]}")
        if profile.fail_on_page_error and page_errors:
            fail_reasons.append(f"pageerror({len(page_errors)}): {page_errors[0][:120]}")
        if profile.fail_on_http_5xx and http_5xx:
            fail_reasons.append(f"HTTP 5xx({len(http_5xx)}): {http_5xx[0][:120]}")

        passed = len(fail_reasons) == 0
        if passed and not always_capture:
            for sp in screenshots:
                try:
                    Path(sp).unlink(missing_ok=True)
                except OSError:
                    pass
            screenshots = []

        return {
            "enabled": True,
            "ran": True,
            "passed": passed,
            "collected_at": now_iso(),
            "runtime": runtime["preferred"],
            "base_url": base_url,
            "routes_checked": routes_checked,
            "console_errors": console_errors[:10],
            "page_errors": page_errors[:10],
            "http_5xx": http_5xx[:10],
            "screenshots": screenshots,
            "fail_reasons": fail_reasons,
            "summary": (
                f"✓ 真机验证通过（{len(routes_checked)} 条路由 · 0 console.error · 0 pageerror · 0 HTTP 5xx）"
                if passed
                else "🚨 真机验证失败：" + "；".join(fail_reasons)
            ),
        }
    finally:
        if started_proc is not None and started_proc.poll() is None:
            kill_process_tree(started_proc.pid)
