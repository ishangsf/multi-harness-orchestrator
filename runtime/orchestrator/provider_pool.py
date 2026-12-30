from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .state_store import atomic_write_json, now_iso, read_json_if_exists


class ZCodeProviderPool:
    """Thread-safe multi-key provider pool with per-key 429 cooldown & project isolation.

    Create `state/zcode_providers.local.json` (git-ignored) with:
    {
      "base_url": "https://api.example.com/v1",
      "model_id": "your-model-id",
      "providers": [
        {"id": "key-01", "name": "Channel 1", "api_key": "sk-..."},
        {"id": "key-02", "name": "Channel 2", "api_key": "sk-..."}
      ]
    }
    """

    def __init__(self, base_dir: str | Path, pool_file: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir)
        self.state_root = self.base_dir / "state"
        self.state_root.mkdir(parents=True, exist_ok=True)
        self.pool_file = Path(pool_file) if pool_file else (self.state_root / "zcode_providers.local.json")
        self.runtime_file = self.state_root / "zcode_pool_state.json"
        self._lock = threading.RLock()

    def _load_definitions(self) -> tuple[str, str, list[dict[str, str]]]:
        raw = read_json_if_exists(self.pool_file)
        if not isinstance(raw, dict):
            return "", "", []
        base_url = str(raw.get("base_url", "")).strip()
        model_id = str(raw.get("model_id", "")).strip()
        seen_keys: set[str] = set()
        providers: list[dict[str, str]] = []
        for item in raw.get("providers") or []:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id", "")).strip()
            ak = str(item.get("api_key", "")).strip()
            if not pid or not ak or ak in seen_keys:
                continue
            seen_keys.add(ak)
            providers.append(
                {
                    "id": pid,
                    "name": str(item.get("name", pid)).strip(),
                    "api_key": ak,
                    "base_url": str(item.get("base_url") or base_url).strip(),
                    "model_id": str(item.get("model_id") or model_id).strip(),
                }
            )
        return base_url, model_id, providers

    def _load_runtime(self, provider_ids: list[str], now_ts: float) -> dict[str, dict[str, Any]]:
        raw = read_json_if_exists(self.runtime_file)
        rt: dict[str, dict[str, Any]] = {}
        for pid in provider_ids:
            entry = (raw.get(pid) if isinstance(raw, dict) else None) or {}
            cd = float(entry.get("cooldown_until", 0.0) or 0.0)
            if cd > 0 and now_ts >= cd:
                cd = 0.0
            rt[pid] = {
                "cooldown_until": cd,
                "in_use_by": str(entry.get("in_use_by", "") or ""),
                "total_runs": int(entry.get("total_runs", 0) or 0),
                "quota_hits": int(entry.get("quota_hits", 0) or 0),
                "last_used_at": str(entry.get("last_used_at", "") or ""),
                "last_error": str(entry.get("last_error", "") or ""),
            }
        return rt

    def _save_runtime(self, rt: dict[str, dict[str, Any]]) -> None:
        atomic_write_json(self.runtime_file, rt)

    def has_definitions(self) -> bool:
        _, _, defs = self._load_definitions()
        return len(defs) > 0

    def has_ready_provider(self, exclude_ids: set[str] | None = None, now_ts: float | None = None) -> bool:
        ts = now_ts if now_ts is not None else time.time()
        excl = exclude_ids or set()
        with self._lock:
            _, _, defs = self._load_definitions()
            if not defs:
                return False
            rt = self._load_runtime([d["id"] for d in defs], ts)
            return any(d["id"] not in excl and rt[d["id"]]["cooldown_until"] <= ts for d in defs)

    def acquire(
        self,
        project_id: str,
        preferred_ids: list[str] | None = None,
        exclude_ids: set[str] | None = None,
        now_ts: float | None = None,
    ) -> dict[str, str] | None:
        ts = now_ts if now_ts is not None else time.time()
        excl = exclude_ids or set()
        pref_rank = {pid: idx for idx, pid in enumerate(preferred_ids or [])}
        with self._lock:
            _, _, defs = self._load_definitions()
            if not defs:
                return None
            rt = self._load_runtime([d["id"] for d in defs], ts)

            for pid, st in rt.items():
                if st["in_use_by"] == project_id:
                    st["in_use_by"] = ""

            candidates = [d for d in defs if d["id"] not in excl and rt[d["id"]]["cooldown_until"] <= ts]
            if not candidates:
                self._save_runtime(rt)
                return None

            def _rank(d: dict[str, str]) -> tuple[int, int, int, int, str]:
                st = rt[d["id"]]
                busy_other = 1 if (st["in_use_by"] and st["in_use_by"] != project_id) else 0
                pref = pref_rank.get(d["id"], 999)
                return (busy_other, st["quota_hits"], st["total_runs"], pref, d["id"])

            candidates.sort(key=_rank)
            chosen = candidates[0]
            st = rt[chosen["id"]]
            st["in_use_by"] = project_id
            st["total_runs"] += 1
            st["last_used_at"] = now_iso()
            self._save_runtime(rt)
            return chosen

    def release(self, provider_id: str, project_id: str) -> None:
        if not provider_id:
            return
        with self._lock:
            _, _, defs = self._load_definitions()
            rt = self._load_runtime([d["id"] for d in defs], time.time())
            if provider_id in rt and rt[provider_id]["in_use_by"] == project_id:
                rt[provider_id]["in_use_by"] = ""
                self._save_runtime(rt)

    def mark_rate_limited(
        self,
        provider_id: str,
        cooldown_seconds: int = 300,
        reason: str = "429 rate limit",
        now_ts: float | None = None,
    ) -> None:
        if not provider_id:
            return
        ts = now_ts if now_ts is not None else time.time()
        with self._lock:
            _, _, defs = self._load_definitions()
            rt = self._load_runtime([d["id"] for d in defs], ts)
            if provider_id in rt:
                rt[provider_id]["cooldown_until"] = ts + max(60, cooldown_seconds)
                rt[provider_id]["in_use_by"] = ""
                rt[provider_id]["quota_hits"] += 1
                rt[provider_id]["last_error"] = reason[:200]
                self._save_runtime(rt)

    def reset_all_cooldowns(self) -> None:
        with self._lock:
            _, _, defs = self._load_definitions()
            rt = self._load_runtime([d["id"] for d in defs], time.time())
            for st in rt.values():
                st["cooldown_until"] = 0.0
                st["last_error"] = ""
                st["in_use_by"] = ""
            self._save_runtime(rt)

    def write_provider_config_file(self, provider: dict[str, str], dest_path: Path) -> str:
        """Write a single-provider ZCode personal config for ZCODE_PERSONAL_PROVIDER_CONFIG_FILE."""
        pid = provider["id"]
        model_id = provider.get("model_id") or "default"
        base_url = provider.get("base_url") or ""
        payload = {
            "schemaVersion": 1,
            "config": {
                "providerOrder": [pid],
                "providerConfigRules": {
                    "providerRules": [
                        {
                            "providerId": pid,
                            "providerName": provider.get("name", pid),
                            "config": {
                                "group": "standard-personal",
                                "access": {
                                    "type": "api-key",
                                    "apiKey": provider["api_key"],
                                },
                                "api": {
                                    "type": "openai-chat-completions",
                                    "baseUrl": base_url,
                                },
                                "personalModelIds": [model_id],
                                "modelOrder": [model_id],
                            },
                        }
                    ]
                },
                "modelConfigRules": {
                    "providerModelRules": [
                        {
                            "modelId": model_id,
                            "config": {"enabled": True},
                            "providerId": pid,
                        }
                    ],
                    "manualProviderModelRules": [],
                },
            },
        }
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest_path.with_suffix(dest_path.suffix + f".tmp.{os.getpid()}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, dest_path)
        return str(dest_path)

    @staticmethod
    def _mask_key(key: str) -> str:
        k = (key or "").strip()
        if len(k) <= 10:
            return "***" if k else ""
        return f"{k[:6]}...{k[-4:]}"

    def get_config_sanitized(self, now_ts: float | None = None) -> dict[str, Any]:
        """Return pool settings & provider list with masked keys for dashboard editing."""
        ts = now_ts if now_ts is not None else time.time()
        with self._lock:
            base_url, model_id, defs = self._load_definitions()
            rt = self._load_runtime([d["id"] for d in defs], ts)
            items: list[dict[str, Any]] = []
            ready_count = 0
            for d in defs:
                st = rt[d["id"]]
                rem = max(0, int(st["cooldown_until"] - ts)) if st["cooldown_until"] > ts else 0
                is_ready = rem == 0
                if is_ready:
                    ready_count += 1
                items.append(
                    {
                        "id": d["id"],
                        "name": d["name"],
                        "base_url": d["base_url"],
                        "model_id": d["model_id"],
                        "key_masked": self._mask_key(d["api_key"]),
                        "ready": is_ready,
                        "cooldown_remaining_seconds": rem,
                        "in_use_by": st["in_use_by"],
                        "total_runs": st["total_runs"],
                        "quota_hits": st["quota_hits"],
                        "last_error": st["last_error"],
                    }
                )
            return {
                "base_url": base_url,
                "model_id": model_id,
                "total": len(items),
                "ready": ready_count,
                "providers": items,
            }

    def save_pool_settings(
        self,
        *,
        base_url: str | None = None,
        model_id: str | None = None,
        add_provider: dict[str, Any] | None = None,
        remove_provider_id: str | None = None,
    ) -> dict[str, Any]:
        """Atomically update `state/zcode_providers.local.json` (git-ignored) without exposing keys."""
        with self._lock:
            cur_base, cur_model, cur_defs = self._load_definitions()
            new_base = cur_base if base_url is None else str(base_url).strip()
            new_model = cur_model if model_id is None else str(model_id).strip()

            providers: list[dict[str, str]] = [dict(d) for d in cur_defs]

            if remove_provider_id:
                rid = str(remove_provider_id).strip()
                providers = [p for p in providers if p["id"] != rid]

            if isinstance(add_provider, dict):
                pid = str(add_provider.get("id", "")).strip()
                ak = str(add_provider.get("api_key", "")).strip()
                pname = str(add_provider.get("name") or pid).strip()
                p_base = str(add_provider.get("base_url") or new_base).strip()
                p_model = str(add_provider.get("model_id") or new_model).strip()
                if not pid:
                    raise ValueError("Provider id is required")
                existing = next((p for p in providers if p["id"] == pid), None)
                if existing:
                    existing["name"] = pname or existing["name"]
                    existing["base_url"] = p_base or existing["base_url"]
                    existing["model_id"] = p_model or existing["model_id"]
                    if ak:
                        existing["api_key"] = ak
                else:
                    if not ak:
                        raise ValueError("API key is required for a new provider")
                    providers.append(
                        {
                            "id": pid,
                            "name": pname or pid,
                            "api_key": ak,
                            "base_url": p_base,
                            "model_id": p_model,
                        }
                    )

            payload = {
                "base_url": new_base,
                "model_id": new_model,
                "providers": [
                    {
                        "id": p["id"],
                        "name": p["name"],
                        "api_key": p["api_key"],
                        **(
                            {"base_url": p["base_url"]}
                            if p.get("base_url") and p["base_url"] != new_base
                            else {}
                        ),
                        **(
                            {"model_id": p["model_id"]}
                            if p.get("model_id") and p["model_id"] != new_model
                            else {}
                        ),
                    }
                    for p in providers
                ],
            }
            atomic_write_json(self.pool_file, payload)
            return self.get_config_sanitized()

    def status_summary(self, now_ts: float | None = None) -> dict[str, Any]:
        """Sanitized pool summary for dashboard API (never includes API keys)."""
        ts = now_ts if now_ts is not None else time.time()
        with self._lock:
            _, model_id, defs = self._load_definitions()
            rt = self._load_runtime([d["id"] for d in defs], ts)
            items: list[dict[str, Any]] = []
            ready_count = 0
            for d in defs:
                st = rt[d["id"]]
                rem = max(0, int(st["cooldown_until"] - ts)) if st["cooldown_until"] > ts else 0
                is_ready = rem == 0
                if is_ready:
                    ready_count += 1
                items.append(
                    {
                        "id": d["id"],
                        "name": d["name"],
                        "ready": is_ready,
                        "cooldown_remaining_seconds": rem,
                        "in_use_by": st["in_use_by"],
                        "total_runs": st["total_runs"],
                        "quota_hits": st["quota_hits"],
                        "last_error": st["last_error"],
                    }
                )
            return {
                "total": len(items),
                "ready": ready_count,
                "model_id": model_id,
                "providers": items,
            }
