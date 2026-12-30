from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
BUNDLED_HTML = PLUGIN_ROOT / "runtime" / "web" / "index.html"
ENV_ROOT = Path(os.environ["MHO_ROOT"]).expanduser().resolve() if os.environ.get("MHO_ROOT") else None
SRC_HTML = (ENV_ROOT / "web" / "index.html") if (ENV_ROOT and (ENV_ROOT / "web" / "index.html").is_file()) else BUNDLED_HTML
BRIDGE_TS = PLUGIN_ROOT / "scripts" / "bridge.ts"
DEST_HTML = PLUGIN_ROOT / "assets" / "app.html"


def main() -> int:
    if not SRC_HTML.is_file():
        print(f"ERROR: source HTML not found: {SRC_HTML}", file=sys.stderr)
        return 1
    if not BRIDGE_TS.is_file():
        print(f"ERROR: bridge.ts not found: {BRIDGE_TS}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="mho-app-build-") as td:
        tdir = Path(td)
        npm_cmd = shutil.which("npm.cmd") or shutil.which("npm") or "npm"
        subprocess.run([npm_cmd, "init", "-y"], cwd=str(tdir), check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            [npm_cmd, "install", "--no-audit", "--no-fund", "@modelcontextprotocol/ext-apps", "zod", "esbuild"],
            cwd=str(tdir),
            check=True,
        )
        esbuild = tdir / "node_modules" / ".bin" / ("esbuild.cmd" if os.name == "nt" else "esbuild")
        local_bridge = tdir / "bridge.ts"
        shutil.copy2(BRIDGE_TS, local_bridge)
        bundle_js = tdir / "bridge.bundle.js"
        subprocess.run(
            [
                str(esbuild),
                str(local_bridge),
                "--bundle",
                "--minify",
                "--format=iife",
                "--target=es2020",
                f"--outfile={bundle_js}",
            ],
            cwd=str(tdir),
            check=True,
        )
        bridge_code = bundle_js.read_text(encoding="utf-8")

    src_html = SRC_HTML.read_text(encoding="utf-8")

    old_api = """    async function api(url, method = 'GET', body = null) {
      const opts = { method, headers: {} };
      if (body !== null) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
      const res = await fetch(url, opts);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      return data;
    }"""

    new_api = """    async function api(url, method = 'GET', body = null) {
      if (window.__mhoBridge) {
        return await window.__mhoBridge.callApi(url, method, body);
      }
      const opts = { method, headers: {} };
      if (body !== null) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
      const res = await fetch(url, opts);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      return data;
    }"""

    if old_api not in src_html:
        raise RuntimeError("Could not locate api() block in web/index.html")
    out_html = src_html.replace(old_api, new_api, 1)

    old_boot = """    refresh(true);
    scheduleFlowFrame(true);
    setInterval(tickLiveClocks, 1000);"""

    new_boot = """    scheduleFlowFrame(true);
    if (window.__mhoBridge) {
      window.__mhoBridge.init(() => refresh(true)).then(() => refresh(true)).catch(() => refresh(true));
    } else {
      refresh(true);
    }
    setInterval(tickLiveClocks, 1000);"""

    if old_boot not in out_html:
        raise RuntimeError("Could not locate boot block in web/index.html")
    out_html = out_html.replace(old_boot, new_boot, 1)

    out_html = out_html.replace("  <script>\n", f"  <script>{bridge_code}</script>\n  <script>\n", 1)
    DEST_HTML.parent.mkdir(parents=True, exist_ok=True)
    DEST_HTML.write_text(out_html, encoding="utf-8")
    print(f"OK: rebuilt {DEST_HTML} ({DEST_HTML.stat().st_size} bytes) from {SRC_HTML}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
