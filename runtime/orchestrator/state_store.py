from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from .models import ALL_HARNESSES, HarnessCooldownState, ProjectConfig, ProjectRuntimeState, RoundRecord


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(text, encoding="utf-8")
    for attempt in range(5):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.03 * (attempt + 1))


def atomic_write_json(path: Path, data: Any) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def read_json_if_exists(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


class RepoLock:
    """Single-repo exclusive PID lock stored outside target repositories."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._acquired = False

    def acquire(self, owner: str = "orchestrator") -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        existing = read_json_if_exists(self.lock_path)
        if isinstance(existing, dict):
            old_pid = existing.get("pid")
            if isinstance(old_pid, int) and old_pid != os.getpid() and psutil.pid_exists(old_pid):
                raise RuntimeError(f"Repository lock held by active PID {old_pid} ({existing.get('owner', '')})")
        payload = {"pid": os.getpid(), "owner": owner, "acquired_at": now_iso()}
        atomic_write_json(self.lock_path, payload)
        self._acquired = True

    def release(self) -> None:
        if not self._acquired:
            return
        try:
            existing = read_json_if_exists(self.lock_path)
            if isinstance(existing, dict) and existing.get("pid") == os.getpid():
                self.lock_path.unlink(missing_ok=True)
        finally:
            self._acquired = False

    def __enter__(self) -> "RepoLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class StateStore:
    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)
        self.state_root = self.base_dir / "state"
        self.state_root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def project_dir(self, project_id: str) -> Path:
        p = self.state_root / project_id
        p.mkdir(parents=True, exist_ok=True)
        return p

    def prompts_dir(self, project_id: str) -> Path:
        p = self.project_dir(project_id) / "prompts"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def logs_dir(self, project_id: str) -> Path:
        p = self.project_dir(project_id) / "logs"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def repo_lock(self, project_id: str) -> RepoLock:
        return RepoLock(self.project_dir(project_id) / "repo.lock")

    def is_repo_locked(self, project_id: str) -> bool:
        existing = read_json_if_exists(self.project_dir(project_id) / "repo.lock")
        if isinstance(existing, dict):
            old_pid = existing.get("pid")
            if isinstance(old_pid, int) and psutil.pid_exists(old_pid):
                return True
        return False

    def load_project_state(self, project_cfg: ProjectConfig) -> ProjectRuntimeState:
        with self._lock:
            p = self.project_dir(project_cfg.id) / "state.json"
            data = read_json_if_exists(p)
            if isinstance(data, dict):
                st = ProjectRuntimeState.from_dict(data, project_cfg.id)
                pid_alive = bool(st.active_pid and psutil.pid_exists(st.active_pid))
                if st.status == "running" and not pid_alive and not self.is_repo_locked(project_cfg.id):
                    st.status = "paused"
                    st.active_phase = ""
                    st.active_harness = ""
                    st.active_provider = ""
                    st.active_started_at = ""
                    st.active_pid = None
                return st
            st = ProjectRuntimeState(
                project_id=project_cfg.id,
                burst_mode=project_cfg.routing.burst_mode,
            )
            self.save_project_state(st)
            return st

    def save_project_state(self, state: ProjectRuntimeState) -> None:
        with self._lock:
            p = self.project_dir(state.project_id) / "state.json"
            atomic_write_json(p, state.to_dict())

    def load_metrics_latest(self, project_id: str) -> dict[str, Any] | None:
        return read_json_if_exists(self.project_dir(project_id) / "metrics_latest.json")

    def load_metrics_prev(self, project_id: str) -> dict[str, Any] | None:
        return read_json_if_exists(self.project_dir(project_id) / "metrics_prev.json")

    def save_metrics(self, project_id: str, metrics: dict[str, Any]) -> None:
        with self._lock:
            pdir = self.project_dir(project_id)
            latest_path = pdir / "metrics_latest.json"
            prev_path = pdir / "metrics_prev.json"
            existing = read_json_if_exists(latest_path)
            if isinstance(existing, dict):
                atomic_write_json(prev_path, existing)
            atomic_write_json(latest_path, metrics)

    def append_run(self, record: RoundRecord) -> None:
        with self._lock:
            p = self.project_dir(record.project_id) / "runs.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")

    def list_runs(self, project_id: str, limit: int | None = 25) -> list[dict[str, Any]]:
        p = self.project_dir(project_id) / "runs.jsonl"
        if not p.is_file():
            return []
        lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        selected = lines if (limit is None or limit <= 0) else lines[-limit:]
        out: list[dict[str, Any]] = []
        for ln in selected:
            try:
                out.append(json.loads(ln))
            except Exception:
                continue
        out.reverse()
        return out

    def count_runs(self, project_id: str) -> int:
        p = self.project_dir(project_id) / "runs.jsonl"
        if not p.is_file():
            return 0
        return sum(1 for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())

    def load_harnesses(self) -> dict[str, HarnessCooldownState]:
        with self._lock:
            p = self.state_root / "harnesses.json"
            raw = read_json_if_exists(p)
            result: dict[str, HarnessCooldownState] = {}
            for name in ALL_HARNESSES:
                if isinstance(raw, dict) and isinstance(raw.get(name), dict):
                    st = HarnessCooldownState.from_dict(raw[name])
                    st.name = name
                else:
                    st = HarnessCooldownState(name=name)
                if st.cooldown_until > 0 and time.time() >= st.cooldown_until:
                    st.cooldown_until = 0.0
                    st.available = True
                result[name] = st
            return result

    def save_harnesses(self, states: dict[str, HarnessCooldownState]) -> None:
        with self._lock:
            p = self.state_root / "harnesses.json"
            atomic_write_json(p, {k: v.to_dict() for k, v in states.items()})

    def mark_harness_used(self, name: str) -> None:
        with self._lock:
            states = self.load_harnesses()
            st = states.setdefault(name, HarnessCooldownState(name=name))
            st.total_runs += 1
            st.last_used_at = now_iso()
            self.save_harnesses(states)

    def mark_harness_cooldown(self, name: str, cooldown_seconds: int, reason: str, quota_hit: bool = False) -> None:
        with self._lock:
            states = self.load_harnesses()
            st = states.setdefault(name, HarnessCooldownState(name=name))
            st.available = False
            st.cooldown_until = time.time() + max(30, cooldown_seconds)
            st.last_error = reason[:400]
            st.last_used_at = now_iso()
            if quota_hit:
                st.quota_hits += 1
            self.save_harnesses(states)

    def clear_harness_cooldown(self, name: str) -> None:
        with self._lock:
            states = self.load_harnesses()
            st = states.setdefault(name, HarnessCooldownState(name=name))
            st.available = True
            st.cooldown_until = 0.0
            st.last_error = ""
            self.save_harnesses(states)

    def save_codex_iq_result(self, result: dict[str, Any]) -> None:
        with self._lock:
            latest_path = self.state_root / "codex_iq_latest.json"
            hist_path = self.state_root / "codex_iq_history.jsonl"
            atomic_write_json(latest_path, result)
            hist_path.parent.mkdir(parents=True, exist_ok=True)
            with hist_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(result, ensure_ascii=False) + "\n")

    def load_codex_iq_latest(self) -> dict[str, Any] | None:
        data = read_json_if_exists(self.state_root / "codex_iq_latest.json")
        return data if isinstance(data, dict) else None

    def load_pending_approvals(self, project_id: str) -> list[dict[str, Any]]:
        with self._lock:
            p = self.project_dir(project_id) / "pending_approvals.json"
            raw = read_json_if_exists(p)
            if isinstance(raw, list):
                return [dict(x) for x in raw if isinstance(x, dict)]
            return []

    def save_pending_approvals(self, project_id: str, items: list[dict[str, Any]]) -> None:
        with self._lock:
            p = self.project_dir(project_id) / "pending_approvals.json"
            atomic_write_json(p, list(items or []))

    def latest_event_seq(self, project_id: str) -> int:
        with self._lock:
            p = self.project_dir(project_id) / "events.jsonl"
            if not p.is_file():
                return 0
            lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            for ln in reversed(lines):
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict) and isinstance(obj.get("seq"), int):
                        return int(obj["seq"])
                except Exception:
                    continue
            return len(lines)

    def append_event(
        self,
        project_id: str,
        kind: str = "info",
        title: str = "",
        *,
        summary: str = "",
        severity: str = "info",
        batch_id: str = "",
        round_id: int = 0,
        data: dict[str, Any] | None = None,
        event_type: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            seq = self.latest_event_seq(project_id) + 1
            resolved_kind = str(event_type or kind or "info")
            merged_data = dict(detail or {})
            if isinstance(data, dict):
                merged_data.update(data)
            resolved_batch = str(batch_id or merged_data.get("batch_id") or "")
            resolved_round = int(round_id or merged_data.get("round_id") or 0)
            ev: dict[str, Any] = {
                "seq": seq,
                "ts": now_iso(),
                "project_id": project_id,
                "kind": resolved_kind,
                "type": resolved_kind,
                "title": str(title or resolved_kind)[:200],
                "severity": str(severity or "info"),
                "batch_id": resolved_batch,
                "round_id": resolved_round,
                "summary": str(summary or "")[:400],
                "data": merged_data,
            }
            p = self.project_dir(project_id) / "events.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            return ev

    def list_events(self, project_id: str, after_seq: int = 0, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            p = self.project_dir(project_id) / "events.jsonl"
            if not p.is_file():
                return []
            out: list[dict[str, Any]] = []
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict) and int(obj.get("seq", 0)) > int(after_seq or 0):
                        out.append(obj)
                except Exception:
                    continue
            if limit > 0 and len(out) > limit:
                return out[-limit:]
            return out

    def list_codex_iq_history(self, limit: int = 15) -> list[dict[str, Any]]:
        p = self.state_root / "codex_iq_history.jsonl"
        if not p.is_file():
            return []
        lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        selected = lines if limit <= 0 else lines[-limit:]
        out: list[dict[str, Any]] = []
        for ln in selected:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    out.append(obj)
            except Exception:
                continue
        out.reverse()
        return out
