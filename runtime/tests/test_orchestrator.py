from __future__ import annotations

from datetime import datetime
import json
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from orchestrator.adapters import (
    RunOutcome,
    build_dsh_overlay_patch,
    extract_agy_usage,
    extract_dsh_telemetry,
    extract_verdict_json,
)
from orchestrator.batches import (
    build_handoff_report,
    is_cutoff_reached,
    load_batches,
    normalize_cutoff_time,
    pick_next_batch,
    save_batches,
    summarize_batches,
)
from orchestrator.config_loader import _is_deepseek_harness_cli, load_config
from orchestrator.engine import OrchestratorEngine, stabilize_progress_verdict
from orchestrator.gates.common import collect_git_diff_between
from orchestrator.gates.generic_gate import (
    check_guard_ports,
    check_scope_violations,
    compute_command_progress,
    run_command_gate,
)
from orchestrator.models import (
    AuditorVerdict,
    BatchItem,
    GateCommandConfig,
    GuardrailsConfig,
    HarnessCooldownState,
    HarnessesConfig,
    OrchestratorConfig,
    ProjectConfig,
    ProjectRuntimeState,
    RoleSlotConfig,
    RoutingPolicy,
    ServerConfig,
    StaticRuleConfig,
)
from orchestrator.provider_pool import ZCodeProviderPool
from orchestrator.router import (
    infer_slice_role,
    select_auditor,
    select_auditor_candidates,
    select_auditor_slots,
    select_worker,
    select_worker_slot,
    validate_role_bindings,
)
from orchestrator.state_store import StateStore
from orchestrator.web import create_app
from orchestrator.worktree import RoundWorktree


class DshAdapterTests(unittest.TestCase):
    def test_overlay_patch_utf8_without_bom_and_custom_provider(self) -> None:
        cfg = HarnessesConfig(
            dsh_provider="custom-relay",
            dsh_model="deepseek-v4.1-flash",
            dsh_reasoning_effort="high",
            dsh_base_url="https://api.example.com/v1",
            dsh_api_key_env="CUSTOM_API_KEY",
            dsh_use_local_credentials=True,
            dsh_disable_mcp_ids=["slow-mcp"],
        )
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "overlay.yml"
            out = build_dsh_overlay_patch(cfg, dest)
            self.assertEqual(out, dest)
            raw_bytes = dest.read_bytes()
            # Must NOT start with UTF-8 BOM (dsh YAML parser rejects BOM)
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"))
            parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
            self.assertIsInstance(parsed, list)
            by_id = {entry["id"]: entry for entry in parsed}
            self.assertEqual(by_id["credentials"]["disabled"], False)
            self.assertEqual(by_id["slow-mcp"]["disabled"], True)
            self.assertEqual(by_id["agent-default-model"]["config"]["provider"], "custom-relay")
            self.assertEqual(by_id["agent-default-model"]["config"]["model"], "deepseek-v4.1-flash")
            prov = by_id["llm-pi-ai"]["config"]["providers"]["custom-relay"]
            self.assertEqual(prov["baseURL"], "https://api.example.com/v1")
            self.assertEqual(prov["apiKeyEnv"], "CUSTOM_API_KEY")

    def test_extract_dsh_telemetry_success_and_quota(self) -> None:
        ndjson_ok = "\n".join(
            [
                '{"type":"session","sessionId":"session-123","cwd":"/tmp/demo"}',
                '{"type":"tool_call","callId":"c1","tool":"read","input":{}}',
                '{"type":"tool_call","callId":"c2","tool":"edit","input":{}}',
                '{"type":"status","phase":"step_end","turn":1,"step":1,"usage":{"inputTokens":1000,"cacheReadTokens":500,"outputTokens":40,"totalTokens":1540}}',
                '{"type":"status","phase":"step_end","turn":1,"step":2,"usage":{"inputTokens":200,"cacheReadTokens":1200,"outputTokens":60,"totalTokens":1460}}',
                '{"type":"final","sessionId":"session-123","reason":{"kind":"completed"},"text":"All tests pass."}',
            ]
        )
        tel = extract_dsh_telemetry(ndjson_ok)
        self.assertEqual(tel["session_id"], "session-123")
        self.assertEqual(tel["tool_calls"], 2)
        self.assertEqual(tel["usage"]["input_tokens"], 1200)
        self.assertEqual(tel["usage"]["cached_input_tokens"], 1700)
        self.assertEqual(tel["usage"]["output_tokens"], 100)
        self.assertEqual(tel["final_text"], "All tests pass.")
        self.assertEqual(tel["error_code"], "")

        ndjson_err = '{"type":"final","sessionId":"s2","reason":{"kind":"error","error":{"message":"Insufficient Balance","code":"QUOTA","status":402}},"text":""}'
        tel_err = extract_dsh_telemetry(ndjson_err)
        self.assertEqual(tel_err["error_code"], "QUOTA")
        self.assertEqual(tel_err["error_status"], 402)

    def test_rejects_python_scripts_dsh_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_scripts = Path(td) / "Scripts" / "dsh.exe"
            fake_scripts.parent.mkdir(parents=True)
            fake_scripts.write_text("stub", encoding="utf-8")
            self.assertFalse(_is_deepseek_harness_cli(str(fake_scripts)))

            real_dsh = Path(td) / "DeepSeekHarness" / "resources" / "runtime" / "cli" / "bin" / "dsh.cmd"
            real_dsh.parent.mkdir(parents=True)
            real_dsh.write_text("@echo off", encoding="utf-8")
            self.assertTrue(_is_deepseek_harness_cli(str(real_dsh)))


class RouterAndGateTests(unittest.TestCase):
    def _proj(self, repo: str = ".") -> ProjectConfig:
        return ProjectConfig(
            id="demo",
            name="Demo",
            repo_path=repo,
            routing=RoutingPolicy(
                primary_worker="dsh",
                escalation_worker="agy",
                burst_mode=False,
                auto_escalate=True,
                auditor_pool=["agy", "codex", "dsh"],
            ),
        )

    def test_router_dsh_primary_and_agy_escalation_and_auditor(self) -> None:
        proj = self._proj()
        st = ProjectRuntimeState(project_id="demo")
        hs = {
            "dsh": HarnessCooldownState("dsh"),
            "agy": HarnessCooldownState("agy"),
            "codex": HarnessCooldownState("codex"),
        }
        installed = {"dsh": True, "agy": True, "codex": True}
        w, _ = select_worker(proj, st, hs, installed, now_ts=1000.0)
        self.assertEqual(w, "dsh")

        st.pending_escalation = True
        w_esc, _ = select_worker(proj, st, hs, installed, now_ts=1000.0)
        self.assertEqual(w_esc, "agy")

        a, _ = select_auditor(proj, hs, installed, now_ts=1000.0)
        self.assertEqual(a, "agy")

        hs["agy"] = HarnessCooldownState("agy", available=False, cooldown_until=2000.0)
        a2, _ = select_auditor(proj, hs, installed, now_ts=1000.0)
        self.assertEqual(a2, "codex")

    def test_generic_command_gate_and_progress_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("x = 1  # TODO(BLOCKER)\n", encoding="utf-8")
            (repo / "locked.txt").write_text("do not edit\n", encoding="utf-8")
            for cmd in (
                ["git", "init", "-b", "main"],
                ["git", "config", "user.email", "t@example.com"],
                ["git", "config", "user.name", "Tester"],
                ["git", "add", "."],
                ["git", "commit", "-m", "init"],
            ):
                subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)

            proj = ProjectConfig(
                id="p1",
                name="P1",
                repo_path=str(repo),
                gate_commands=[
                    GateCommandConfig(name="py_check", command=["python", "-c", "import sys; sys.exit(0)"]),
                ],
                protected_paths=["locked.txt"],
                forbidden_patterns=[StaticRuleConfig(name="no_blocker_todo", pattern=r"TODO\(BLOCKER\)", glob="src/**/*.py")],
            )
            m1 = run_command_gate(proj, run_scripts=True)
            self.assertFalse(m1["hard_gates_passed"])
            self.assertEqual(m1["summary"]["static_violations_total"], 1)

            # Fix the static violation and commit
            (repo / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "src/app.py"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "fix todo"], cwd=str(repo), check=True, capture_output=True)

            m2 = run_command_gate(proj, run_scripts=True)
            self.assertTrue(m2["hard_gates_passed"])
            prog, regs, _ = compute_command_progress(m1, m2)
            self.assertTrue(prog)
            self.assertEqual(regs, [])

            # Modify protected file -> regression detected
            (repo / "locked.txt").write_text("tampered\n", encoding="utf-8")
            m3 = run_command_gate(proj, run_scripts=True)
            self.assertFalse(m3["hard_gates_passed"])
            prog3, regs3, _ = compute_command_progress(m2, m3)
            self.assertFalse(prog3)
            self.assertTrue(any("Protected path" in r for r in regs3))


class EngineGuardrailTests(unittest.TestCase):
    def test_hard_gate_blocks_premature_done_and_escalates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            schema = Path(td) / "schema.json"
            schema.write_text("{}", encoding="utf-8")
            cfg = OrchestratorConfig(
                base_dir=td,
                schema_path=str(schema),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(min_free_disk_gb=0.1, max_consecutive_no_progress=2),
                harnesses=HarnessesConfig(),
                projects={
                    "p1": ProjectConfig(
                        id="p1",
                        name="P1",
                        repo_path=td,
                        routing=RoutingPolicy(primary_worker="dsh", escalation_worker="agy", auditor_pool=["agy"]),
                    )
                },
            )
            eng = OrchestratorEngine(cfg)
            fake_metrics = {
                "gate_type": "command",
                "disk_free_gb": 50.0,
                "hard_gates_passed": False,
                "hard_gate_blockers": ["unit_tests failed"],
                "git": {"branch": "main", "head": "aaaa1111", "short_head": "aaaa1111", "tracked_dirty_count": 0, "untracked_count": 0},
                "summary": {"commands_total": 1, "commands_passed": 0, "commands_failed_required": 1, "protected_dirty_count": 0, "static_violations_total": 0},
            }
            premature_done = (
                '{"verdict":"done","progress_pct":100,"progress_range":"100%","drift_detected":false,'
                '"next_slice":"","correction_prompt":"","reason":"looks done","blocking_reason":""}'
            )
            with (
                patch.object(eng, "_installed_map", return_value={"dsh": True, "agy": True, "codex": False, "zcode": False}),
                patch.object(eng, "_run_gate", return_value=fake_metrics),
                patch.object(eng.harnesses, "run_worker", return_value=RunOutcome("dsh", 0, False, False, False, "w.log", "done")),
                patch.object(eng.harnesses, "run_auditor", return_value=RunOutcome("agy", 0, False, False, False, "a.log", premature_done, extract_verdict_json(premature_done))),
            ):
                rec1 = eng.run_single_round("p1")
                self.assertEqual(rec1.verdict["verdict"], "correct")
                self.assertIn("[Hard-Gate Blocked Done]", rec1.verdict["reason"])

                rec2 = eng.run_single_round("p1")
                self.assertEqual(rec2.verdict["verdict"], "correct")
                st2 = eng.store.load_project_state(cfg.projects["p1"])
                self.assertEqual(st2.consecutive_no_progress, 2)
                self.assertTrue(st2.pending_escalation)

    def test_progress_stabilizer_and_state_store_and_pool(self) -> None:
        v = AuditorVerdict("continue", 80.0, "75%-85%", False, "next", "", "ok", "")
        stabilize_progress_verdict(v, prev_pct=50.0, progress_made=False, regressions=[], hard_gates_passed=False)
        self.assertEqual(v.progress_pct, 50.0)

        v2 = AuditorVerdict("continue", 80.0, "75%-85%", False, "next", "", "ok", "")
        stabilize_progress_verdict(v2, prev_pct=50.0, progress_made=True, regressions=[], hard_gates_passed=False, max_step_delta=5.0)
        self.assertEqual(v2.progress_pct, 55.0)

        with tempfile.TemporaryDirectory() as td:
            store = StateStore(td)
            with store.repo_lock("demo") as lock:
                self.assertTrue(lock.lock_path.is_file())
            self.assertFalse(lock.lock_path.is_file())
            store.mark_harness_cooldown("dsh", 60, "QUOTA", quota_hit=True)
            hs = store.load_harnesses()
            self.assertGreater(hs["dsh"].cooldown_until, time.time())
            self.assertEqual(hs["dsh"].quota_hits, 1)

            pfile = Path(td) / "state" / "pool.json"
            pfile.parent.mkdir(parents=True, exist_ok=True)
            pfile.write_text(
                json.dumps({"base_url": "https://api.example.com/v1", "model_id": "m1", "providers": [{"id": "k1", "api_key": "sk-1"}]}),
                encoding="utf-8",
            )
            pool = ZCodeProviderPool(td, pool_file=pfile)
            self.assertEqual(pool.status_summary()["ready"], 1)

    def test_load_example_config(self) -> None:
        cfg = load_config(Path(__file__).resolve().parent.parent / "config.example.yaml")
        self.assertIn("sample-app", cfg.projects)
        self.assertEqual(cfg.projects["sample-app"].routing.primary_worker, "dsh")
        self.assertEqual(cfg.projects["sample-app"].routing.auditor_pool[0], "agy")
        self.assertTrue(cfg.guardrails.worktree_isolation)


class QualityAndEfficiencyArchitectureTests(unittest.TestCase):
    def test_proactive_difficulty_routing_and_auditor_candidates(self) -> None:
        proj = ProjectConfig(
            id="demo",
            name="Demo",
            repo_path=".",
            routing=RoutingPolicy(
                primary_worker="dsh",
                escalation_worker="codex",
                auto_escalate=True,
                auditor_pool=["agy", "codex", "dsh"],
            ),
        )
        hs = {k: HarnessCooldownState(k) for k in ("dsh", "codex", "agy", "zcode")}
        installed = {"dsh": True, "codex": True, "agy": True, "zcode": False}

        st = ProjectRuntimeState(project_id="demo", next_slice_difficulty="hard", recommended_worker="codex")
        w, reason = select_worker(proj, st, hs, installed, now_ts=1000.0)
        self.assertEqual(w, "codex")
        self.assertIn("pre-routed", reason)

        st2 = ProjectRuntimeState(project_id="demo", next_slice_difficulty="hard", recommended_worker="")
        w2, reason2 = select_worker(proj, st2, hs, installed, now_ts=1000.0)
        self.assertEqual(w2, "codex")
        self.assertIn("hard slice", reason2)

        cands = select_auditor_candidates(proj, hs, installed, now_ts=1000.0)
        self.assertEqual(cands, ["agy", "codex", "dsh"])

    def test_in_round_auditor_failover_and_agy_usage(self) -> None:
        agy_json = '{"status":"SUCCESS","response":"{}","usage":{"input_tokens":1200,"cache_read_tokens":400,"output_tokens":200,"thinking_tokens":150,"total_tokens":1800}}'
        u = extract_agy_usage(agy_json)
        self.assertEqual(u["total_tokens"], 1800)
        self.assertEqual(u["cached_input_tokens"], 400)

        with tempfile.TemporaryDirectory() as td:
            schema = Path(td) / "schema.json"
            schema.write_text("{}", encoding="utf-8")
            cfg = OrchestratorConfig(
                base_dir=td,
                schema_path=str(schema),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(min_free_disk_gb=0.1, worktree_isolation=False),
                harnesses=HarnessesConfig(),
                projects={
                    "p1": ProjectConfig(
                        id="p1",
                        name="P1",
                        repo_path=td,
                        routing=RoutingPolicy(primary_worker="dsh", escalation_worker="codex", auditor_pool=["agy", "codex"]),
                    )
                },
            )
            eng = OrchestratorEngine(cfg)
            m_before = {
                "gate_type": "command",
                "disk_free_gb": 50.0,
                "hard_gates_passed": True,
                "hard_gate_blockers": [],
                "git": {"branch": "main", "head": "aaaa1111", "short_head": "aaaa1111", "tracked_dirty_count": 0, "untracked_count": 0},
                "summary": {"commands_total": 1, "commands_passed": 1, "commands_failed_required": 0, "protected_dirty_count": 0, "static_violations_total": 0},
            }
            m_after = {
                **m_before,
                "git": {"branch": "main", "head": "bbbb2222", "short_head": "bbbb2222", "tracked_dirty_count": 0, "untracked_count": 0},
            }
            codex_verdict = (
                '{"verdict":"continue","progress_pct":40,"progress_range":"35%-45%","drift_detected":false,'
                '"next_slice":"complex task","correction_prompt":"","reason":"codex failover ok","blocking_reason":"",'
                '"slice_difficulty":"hard","recommended_worker":"codex"}'
            )
            calls: list[str] = []

            def fake_auditor(**kwargs):
                calls.append(kwargs["harness"])
                if kwargs["harness"] == "agy":
                    return RunOutcome("agy", 1, False, True, True, "a1.log", "429 quota", structured_json=None)
                return RunOutcome(
                    "codex", 0, False, False, False, "a2.log", codex_verdict,
                    structured_json=extract_verdict_json(codex_verdict),
                    usage={"input_tokens": 500, "output_tokens": 100, "total_tokens": 600},
                )

            with (
                patch.object(eng, "_installed_map", return_value={"dsh": True, "agy": True, "codex": True, "zcode": False}),
                patch.object(eng, "_run_gate", side_effect=[m_before, m_after]),
                patch.object(eng.harnesses, "run_worker", return_value=RunOutcome("dsh", 0, False, False, False, "w.log", "ok")),
                patch.object(eng.harnesses, "run_auditor", side_effect=fake_auditor),
            ):
                rec = eng.run_single_round("p1")
                self.assertEqual(calls, ["agy", "codex"])
                self.assertEqual(rec.auditor_harness, "codex")
                self.assertEqual(rec.slice_difficulty, "hard")
                self.assertEqual(rec.auditor_usage.get("total_tokens"), 600)
                st = eng.store.load_project_state(cfg.projects["p1"])
                self.assertEqual(st.recommended_worker, "codex")
                self.assertEqual(st.next_slice_difficulty, "hard")

    def test_transactional_worktree_merge_and_rollback_preserves_deps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            state_dir = root / "state_proj"
            repo.mkdir()
            (repo / ".gitignore").write_text("frontend/node_modules/\n", encoding="utf-8")
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            dep_marker = repo / "frontend" / "node_modules" / "pkg" / "index.js"
            dep_marker.parent.mkdir(parents=True)
            dep_marker.write_text("module.exports = 42;\n", encoding="utf-8")

            for cmd in (
                ["git", "init", "-b", "main"],
                ["git", "config", "user.email", "t@example.com"],
                ["git", "config", "user.name", "Tester"],
                ["git", "add", "."],
                ["git", "commit", "-m", "init"],
            ):
                subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)

            # 1. Clean commit in worktree -> merges cleanly and preserves node_modules target
            wt1 = RoundWorktree(repo, state_dir, "demo", 1)
            self.assertTrue(wt1.setup())
            self.assertTrue((wt1.worktree_dir / "frontend" / "node_modules" / "pkg" / "index.js").is_file())
            (wt1.worktree_dir / "app.py").write_text("x = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], cwd=str(wt1.worktree_dir), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "update x=2"], cwd=str(wt1.worktree_dir), check=True, capture_output=True)
            diff_txt = collect_git_diff_between(str(wt1.worktree_dir), wt1.base_head, subprocess.check_output(["git", "-C", str(wt1.worktree_dir), "rev-parse", "HEAD"], text=True).strip())
            self.assertIn("+x = 2", diff_txt)
            ok, _ = wt1.merge_into_main()
            self.assertTrue(ok)
            wt1.cleanup()
            self.assertEqual((repo / "app.py").read_text(encoding="utf-8"), "x = 2\n")
            self.assertTrue(dep_marker.is_file())  # Junction cleanup MUST NOT delete real node_modules!

            # 2. Failed/dirty round -> exports patch & rolls back leaving main repo untouched
            wt2 = RoundWorktree(repo, state_dir, "demo", 2)
            self.assertTrue(wt2.setup())
            (wt2.worktree_dir / "app.py").write_text("x = 999  # broken\n", encoding="utf-8")
            patch_file = wt2.export_patch()
            self.assertTrue(patch_file and Path(patch_file).is_file())
            self.assertIn("x = 999", Path(patch_file).read_text(encoding="utf-8"))
            wt2.cleanup()
            self.assertEqual((repo / "app.py").read_text(encoding="utf-8"), "x = 2\n")
            self.assertTrue(dep_marker.is_file())

            # Round 3: sandboxed worker cannot run git commit (index.lock outside workspace);
            # host commit_pending_changes commits on isolated branch and ff-merges cleanly.
            wt3 = RoundWorktree(repo, state_dir, "demo", 3)
            self.assertTrue(wt3.setup())
            (wt3.worktree_dir / "app.py").write_text("x = 3\n", encoding="utf-8")
            (wt3.worktree_dir / "helper.py").write_text("y = 42\n", encoding="utf-8")
            ok_c, new_sha = wt3.commit_pending_changes("chore(r3): host-side worktree commit")
            self.assertTrue(ok_c, new_sha)
            ok_m, _ = wt3.merge_into_main()
            self.assertTrue(ok_m)
            wt3.cleanup()
            self.assertEqual((repo / "app.py").read_text(encoding="utf-8"), "x = 3\n")
            self.assertEqual((repo / "helper.py").read_text(encoding="utf-8"), "y = 42\n")
            self.assertTrue(dep_marker.is_file())

    def test_project_upsert_and_delete_for_manual_directory_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target_repo = root / "my-target-app"
            target_repo.mkdir()
            (target_repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "config.yaml").write_text("projects: {}\n", encoding="utf-8")

            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(worktree_isolation=True),
                harnesses=HarnessesConfig(),
                projects={},
            )
            eng = OrchestratorEngine(cfg)
            info0 = eng.get_settings_info()
            self.assertEqual(info0["projects"], [])

            added = eng.upsert_project(
                {
                    "repo_path": str(target_repo),
                    "name": "My Target App",
                    "preset": "python",
                    "protected_paths": ["docs/spec.md"],
                    "initial_goal": "补齐核心单测",
                }
            )
            self.assertEqual(added["project_id"], "my-target-app")
            self.assertIn("my-target-app", eng.cfg.projects)
            self.assertEqual(eng.cfg.projects["my-target-app"].protected_paths, ["docs/spec.md"])

            st = eng.store.load_project_state(eng.cfg.projects["my-target-app"])
            self.assertEqual(st.next_slice, "补齐核心单测")

            deleted = eng.delete_project("my-target-app")
            self.assertEqual(deleted["deleted"], "my-target-app")
            self.assertNotIn("my-target-app", eng.cfg.projects)


class FlexibleRoleAndGovernanceV13Tests(unittest.TestCase):
    def test_flexible_4_role_validation_and_strict_heterogeneous_routing(self) -> None:
        # Flexible arbitrary combination (e.g., zcode backend / dsh frontend / agy audits backend / codex audits frontend)
        ok_errs = validate_role_bindings(
            RoleSlotConfig("zcode", "glm-4.7"),
            RoleSlotConfig("dsh", "deepseek-v4.1-flash"),
            RoleSlotConfig("agy", "gemini-4-neon-high"),
            RoleSlotConfig("codex", "gpt-6.3-astra", "high"),
            strict_heterogeneous=True,
        )
        self.assertEqual(ok_errs, [])

        # Strict mode rejects self-auditing on either backend or frontend
        bad_errs = validate_role_bindings(
            RoleSlotConfig("codex"),
            RoleSlotConfig("agy"),
            RoleSlotConfig("codex"),
            RoleSlotConfig("agy"),
            strict_heterogeneous=True,
        )
        self.assertEqual(len(bad_errs), 2)

        # Relaxed mode permits same harness if user explicitly disables strict_heterogeneous
        relaxed_errs = validate_role_bindings(
            RoleSlotConfig("codex"),
            RoleSlotConfig("agy"),
            RoleSlotConfig("codex"),
            RoleSlotConfig("agy"),
            strict_heterogeneous=False,
        )
        self.assertEqual(relaxed_errs, [])

        proj = ProjectConfig(
            id="p-hetero",
            name="Hetero Demo",
            repo_path=".",
            routing=RoutingPolicy(
                mode="role_heterogeneous",
                strict_heterogeneous=True,
                primary_worker="dsh",
                escalation_worker="codex",
                auditor_pool=["agy", "codex", "dsh"],
                backend_worker=RoleSlotConfig("dsh", "deepseek-v4.1-flash", "high"),
                frontend_worker=RoleSlotConfig("zcode", "glm-4.7"),
                backend_auditor=RoleSlotConfig("agy", "gemini-4-neon-high"),
                frontend_auditor=RoleSlotConfig("codex", "gpt-6.3-astra", "high"),
            ),
        )
        hs = {k: HarnessCooldownState(k) for k in ("dsh", "zcode", "codex", "agy")}
        installed = {k: True for k in ("dsh", "zcode", "codex", "agy")}
        st = ProjectRuntimeState(project_id="p-hetero", next_slice="修复 frontend/src/views/Home.vue 样式与接口")

        self.assertEqual(infer_slice_role(st.next_slice), "frontend")
        w_fe, _, meta_fe = select_worker_slot(proj, st, hs, installed, now_ts=1000.0, zcode_pool_has_ready=True)
        self.assertEqual(w_fe, "zcode")
        self.assertEqual(meta_fe["role"], "frontend")
        self.assertEqual(meta_fe["model_override"], "glm-4.7")

        aud_fe = select_auditor_slots(
            proj, hs, installed, role="frontend", worker_harness="zcode", now_ts=1000.0, zcode_pool_has_ready=True
        )
        self.assertEqual(aud_fe[0]["harness"], "codex")
        self.assertEqual(aud_fe[0]["model_override"], "gpt-6.3-astra")
        self.assertTrue(all(c["harness"] != "zcode" for c in aud_fe))

        w_be, _, meta_be = select_worker_slot(
            proj, st, hs, installed, role="backend", now_ts=1000.0, zcode_pool_has_ready=True
        )
        self.assertEqual(w_be, "dsh")
        self.assertEqual(meta_be["role"], "backend")
        aud_be = select_auditor_slots(
            proj, hs, installed, role="backend", worker_harness="dsh", now_ts=1000.0, zcode_pool_has_ready=True
        )
        self.assertEqual(aud_be[0]["harness"], "agy")
        self.assertTrue(all(c["harness"] != "dsh" for c in aud_be))

    def test_scope_guard_and_guard_ports_hard_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "backend").mkdir()
            (repo / "frontend").mkdir()
            (repo / "backend" / "svc.py").write_text("v = 1\n", encoding="utf-8")
            (repo / "frontend" / "app.ts").write_text("export const v = 1;\n", encoding="utf-8")
            for cmd in (
                ["git", "init", "-b", "main"],
                ["git", "config", "user.email", "t@example.com"],
                ["git", "config", "user.name", "Tester"],
                ["git", "add", "."],
                ["git", "commit", "-m", "init"],
            ):
                subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)

            head_before = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Modify in-scope backend file -> 0 violations
            (repo / "backend" / "svc.py").write_text("v = 2\n", encoding="utf-8")
            self.assertEqual(check_scope_violations(repo, ["backend/**"], head_before=head_before), [])

            # Modify out-of-scope frontend file -> flagged by scope guard & blocks hard gate
            (repo / "frontend" / "app.ts").write_text("export const v = 2;\n", encoding="utf-8")
            viol = check_scope_violations(repo, ["backend/**"], head_before=head_before)
            self.assertEqual(viol, ["frontend/app.ts"])

            # Verify live TCP port check with an ephemeral listening socket + an unused port
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(5)
            alive_port = srv.getsockname()[1]
            dead_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            dead_sock.bind(("127.0.0.1", 0))
            dead_port = dead_sock.getsockname()[1]
            dead_sock.close()
            try:
                gp = check_guard_ports([alive_port, dead_port])
                by_p = {x["port"]: x["alive"] for x in gp}
                self.assertTrue(by_p[alive_port])
                self.assertFalse(by_p[dead_port])

                proj = ProjectConfig(
                    id="p-scope",
                    name="Scope",
                    repo_path=str(repo),
                    guard_ports=[alive_port, dead_port],
                )
                m = run_command_gate(proj, run_scripts=True, allowed_paths=["backend/**"], head_before=head_before)
                self.assertFalse(m["hard_gates_passed"])
                self.assertEqual(m["summary"]["scope_violations_count"], 1)
                self.assertEqual(m["summary"]["guard_ports_down"], 1)
                self.assertTrue(any("Scope guard" in b for b in m["hard_gate_blockers"]))
                self.assertTrue(any(str(dead_port) in b for b in m["hard_gate_blockers"]))
            finally:
                srv.close()

    def test_batches_queue_cutoff_and_handoff_report(self) -> None:
        self.assertEqual(normalize_cutoff_time("7:30"), "07:30")
        self.assertEqual(normalize_cutoff_time(""), "")
        with self.assertRaises(ValueError):
            normalize_cutoff_time("25:99")

        # Overnight cutoff: loop started 23:00, cutoff 07:30 -> not reached at 23:45 or 06:00 next day, reached at 07:35 next day
        t_start = datetime(2026, 12, 23, 23, 0, 0)
        self.assertFalse(is_cutoff_reached("07:30", datetime(2026, 12, 23, 23, 45, 0), t_start))
        self.assertFalse(is_cutoff_reached("07:30", datetime(2026, 12, 24, 6, 0, 0), t_start))
        self.assertTrue(is_cutoff_reached("07:30", datetime(2026, 12, 24, 7, 35, 0), t_start))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = ProjectConfig(
                id="p-batch",
                name="Batch Proj",
                repo_path=str(root),
                cutoff_time="07:30",
                routing=RoutingPolicy(
                    mode="role_heterogeneous",
                    backend_worker=RoleSlotConfig("codex", "gpt-6.3-astra"),
                    frontend_worker=RoleSlotConfig("agy", "gemini-4-neon-high"),
                    backend_auditor=RoleSlotConfig("agy"),
                    frontend_auditor=RoleSlotConfig("codex"),
                ),
            )
            state_dir = root / "state" / "p-batch"
            items = [
                BatchItem(id="B-01", module="auth", title="后端契约", role="backend", priority="high", allowed_paths=["backend/**"]),
                BatchItem(id="B-02", module="auth", title="前端页面", role="frontend", depends_on=["B-01"], allowed_paths=["frontend/**"]),
            ]
            save_batches(proj, state_dir, items)
            loaded, _ = load_batches(proj, state_dir)
            self.assertEqual([b.id for b in loaded], ["B-01", "B-02"])

            nxt = pick_next_batch(loaded)
            self.assertIsNotNone(nxt)
            self.assertEqual(nxt.id, "B-01")
            # Even if resume_batch_id points to B-02, depends_on B-01 blocks it until B-01 is done
            self.assertEqual(pick_next_batch(loaded, resume_batch_id="B-02").id, "B-01")

            loaded[0].status = "done"
            self.assertEqual(pick_next_batch(loaded, resume_batch_id="B-02").id, "B-02")

            summ = summarize_batches(loaded, proj)
            self.assertEqual(summ["done"], 1)
            self.assertEqual(summ["total"], 2)
            self.assertEqual(summ["items"][0]["route_tag"], "codex→agy")
            self.assertEqual(summ["items"][1]["route_tag"], "agy→codex")

            report = build_handoff_report(proj, {"status": "paused", "round_count": 3}, None, [], summ)
            self.assertIn("班次交接报告", report["markdown"])
            self.assertIn("07:30", report["markdown"])
            self.assertIn("B-02", report["markdown"])

    def test_engine_role_routing_persistence_and_web_routes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "demo-repo"
            repo.mkdir()
            (root / "config.yaml").write_text("projects: {}\n", encoding="utf-8")
            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(worktree_isolation=True),
                harnesses=HarnessesConfig(),
                projects={},
            )
            eng = OrchestratorEngine(cfg)
            eng.upsert_project({"repo_path": str(repo), "id": "demo-repo", "name": "Demo Repo"})
            # New projects default to role_heterogeneous
            self.assertEqual(eng.cfg.projects["demo-repo"].routing.mode, "role_heterogeneous")

            # Conflict rejected under strict_heterogeneous
            with self.assertRaises(ValueError):
                eng.update_project_routing(
                    "demo-repo",
                    mode="role_heterogeneous",
                    strict_heterogeneous=True,
                    roles={
                        "backend_worker": {"harness": "dsh"},
                        "backend_auditor": {"harness": "dsh"},
                    },
                )

            # Valid custom 4-role + guard_ports + cutoff_time update persists cleanly
            res = eng.update_project_routing(
                "demo-repo",
                mode="role_heterogeneous",
                strict_heterogeneous=True,
                roles={
                    "backend_worker": {"harness": "codex", "model": "gpt-6.3-astra", "effort": "high"},
                    "frontend_worker": {"harness": "dsh", "model": "deepseek-v4.1-flash"},
                    "backend_auditor": {"harness": "agy"},
                    "frontend_auditor": {"harness": "codex"},
                },
                guard_ports=[8000, 5173],
                cutoff_time="07:30",
            )
            self.assertEqual(res["mode"], "role_heterogeneous")
            self.assertEqual(res["roles"]["backend_worker"]["harness"], "codex")
            self.assertEqual(res["roles"]["frontend_worker"]["harness"], "dsh")
            self.assertEqual(res["guard_ports"], [8000, 5173])
            self.assertEqual(res["cutoff_time"], "07:30")

            # Batch save + update + handoff generation
            bs = eng.save_project_batches(
                "demo-repo",
                [{"id": "S-01", "module": "core", "title": "Init", "role": "backend", "allowed_paths": ["backend/**"]}],
            )
            self.assertEqual(bs["total"], 1)
            eng.update_project_batch("demo-repo", "S-01", {"status": "done"})
            self.assertEqual(eng.get_project_batches("demo-repo")["done"], 1)
            ho = eng.generate_handoff_report("demo-repo")
            self.assertIn("班次交接报告", ho["markdown"])

            # Verify FastAPI app registers all v1.3.0 routes
            app = create_app(str(root / "config.yaml"))
            paths = {r.path for r in app.routes}
            self.assertIn("/api/projects/{project_id}/batches", paths)
            self.assertIn("/api/projects/{project_id}/batches/{batch_id}", paths)
            self.assertIn("/api/projects/{project_id}/handoff", paths)


class ParallelWorktreeConcurrencyV14Tests(unittest.TestCase):
    def test_conflict_free_parallel_batch_scheduler(self) -> None:
        from orchestrator.batches import batches_conflict, pick_parallel_batches

        b_fit = BatchItem(
            id="B-04",
            title="Fitting ddof=1",
            role="backend",
            allowed_paths=["src/engine/fitting.ts", "src/engine/oracleFitting.ts", "tests/**", "PROGRESS.md"],
            priority="high",
        )
        b_pred = BatchItem(
            id="B-05",
            title="Predictor 9 experiments",
            role="backend",
            allowed_paths=["src/engine/timeSeries.ts", "src/engine/classicForecasting.ts", "tests/**", "PROGRESS.md"],
            priority="high",
        )
        b_overlap = BatchItem(
            id="B-05B",
            title="Broad engine overlap",
            role="backend",
            allowed_paths=["src/engine/**", "tests/**"],
            priority="high",
        )
        b_dep = BatchItem(
            id="B-06",
            title="Depends on B-04",
            role="backend",
            allowed_paths=["src/model/formulaEngine.ts"],
            depends_on=["B-04"],
        )
        b_unbounded = BatchItem(id="B-99", title="Unbounded", role="backend", allowed_paths=[])

        # Disjoint source files (even with shared tests/** and PROGRESS.md) are safe to run concurrently
        self.assertFalse(batches_conflict(b_fit, b_pred))
        # Broad wildcard overlaps specific files in src/engine/
        self.assertTrue(batches_conflict(b_fit, b_overlap))
        self.assertTrue(batches_conflict(b_pred, b_overlap))
        # Unbounded batch conservatively conflicts with everything
        self.assertTrue(batches_conflict(b_fit, b_unbounded))

        picked = pick_parallel_batches([b_fit, b_pred, b_overlap, b_dep, b_unbounded], max_slots=3)
        self.assertEqual([b.id for b in picked], ["B-04", "B-05"])

        # Once B-04 is already running, B-05 can still be picked, but B-05B and B-06 cannot
        picked2 = pick_parallel_batches([b_fit, b_pred, b_overlap, b_dep], max_slots=2, running_ids={"B-04"})
        self.assertEqual([b.id for b in picked2], ["B-05"])

    def test_worktree_rebase_onto_moved_main_and_conflict_abort(self) -> None:
        from orchestrator.worktree import RoundWorktree

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            state_dir = root / "state" / "demo"
            repo.mkdir(parents=True)
            subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@local"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
            (repo / "a.txt").write_text("base-a\n", encoding="utf-8")
            (repo / "b.txt").write_text("base-b\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            wt1 = RoundWorktree(repo, state_dir, "demo", 1)
            wt2 = RoundWorktree(repo, state_dir, "demo", 2)
            self.assertTrue(wt1.setup())
            self.assertTrue(wt2.setup())
            try:
                # Lane 1 modifies a.txt and merges first
                (wt1.worktree_dir / "a.txt").write_text("lane1-a\n", encoding="utf-8")
                ok1, _ = wt1.commit_pending_changes("feat: lane1 a.txt")
                self.assertTrue(ok1)
                m_ok1, _ = wt1.merge_into_main()
                self.assertTrue(m_ok1)

                # Lane 2 modifies disjoint b.txt -> rebase onto moved main succeeds and ff-only merges cleanly
                (wt2.worktree_dir / "b.txt").write_text("lane2-b\n", encoding="utf-8")
                ok2, _ = wt2.commit_pending_changes("feat: lane2 b.txt")
                self.assertTrue(ok2)
                reb_ok, rebased, _ = wt2.rebase_onto_main()
                self.assertTrue(reb_ok)
                self.assertTrue(rebased)
                m_ok2, _ = wt2.merge_into_main()
                self.assertTrue(m_ok2)
                self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "lane1-a\n")
                self.assertEqual((repo / "b.txt").read_text(encoding="utf-8"), "lane2-b\n")

                # Concurrent PROGRESS.md checkbox edits on adjacent lines auto-resolve cleanly on rebase!
                (repo / "PROGRESS.md").write_text("- [ ] B-04 fitting\n- [ ] B-05 predictor\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "commit", "-m", "add progress"], check=True, capture_output=True)
                wt_p1 = RoundWorktree(repo, state_dir, "demo", 11)
                wt_p2 = RoundWorktree(repo, state_dir, "demo", 12)
                self.assertTrue(wt_p1.setup())
                self.assertTrue(wt_p2.setup())
                try:
                    (wt_p1.worktree_dir / "PROGRESS.md").write_text("- [x] B-04 fitting\n- [ ] B-05 predictor\n", encoding="utf-8")
                    wt_p1.commit_pending_changes("docs: check B-04")
                    self.assertTrue(wt_p1.merge_into_main()[0])

                    (wt_p2.worktree_dir / "PROGRESS.md").write_text("- [ ] B-04 fitting\n- [x] B-05 predictor\n", encoding="utf-8")
                    wt_p2.commit_pending_changes("docs: check B-05")
                    reb_p2, did_reb_p2, _ = wt_p2.rebase_onto_main()
                    self.assertTrue(reb_p2)
                    self.assertTrue(did_reb_p2)
                    self.assertTrue(wt_p2.merge_into_main()[0])
                    final_prog = (repo / "PROGRESS.md").read_text(encoding="utf-8")
                    self.assertIn("- [x] B-04 fitting", final_prog)
                    self.assertIn("- [x] B-05 predictor", final_prog)
                    self.assertNotIn("<<<<<<<", final_prog)
                finally:
                    wt_p1.cleanup()
                    wt_p2.cleanup()

                # Lane 3 modifies a.txt on stale commit -> conflict is aborted cleanly, main untouched
                wt3 = RoundWorktree(repo, state_dir, "demo", 3)
                self.assertTrue(wt3.setup())
                try:
                    # Advance main on a.txt
                    (repo / "a.txt").write_text("main-override\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
                    subprocess.run(["git", "-C", str(repo), "commit", "-m", "main edit a"], check=True, capture_output=True)
                    # Conflicting edit in wt3
                    (wt3.worktree_dir / "a.txt").write_text("wt3-conflict\n", encoding="utf-8")
                    wt3.commit_pending_changes("feat: wt3 conflict a")
                    reb_ok3, rebased3, msg3 = wt3.rebase_onto_main()
                    self.assertFalse(reb_ok3)
                    self.assertFalse(rebased3)
                    self.assertIn("rebase conflict", msg3)
                    self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "main-override\n")
                finally:
                    wt3.cleanup()
            finally:
                wt1.cleanup()
                wt2.cleanup()

    def test_engine_parallel_two_lanes_end_to_end_with_serial_merge_queue(self) -> None:
        from orchestrator.adapters import RunOutcome
        from typing import Any
        from unittest import mock
        import threading

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir(parents=True)
            subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@local"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
            (repo / "src").mkdir()
            (repo / "src" / "alpha.txt").write_text("v0\n", encoding="utf-8")
            (repo / "src" / "beta.txt").write_text("v0\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            (root / "config.yaml").write_text("projects: {}\n", encoding="utf-8")
            proj = ProjectConfig(
                id="par-demo",
                name="Parallel Demo",
                repo_path=str(repo),
                max_parallel_batches=2,
                routing=RoutingPolicy(
                    mode="role_heterogeneous",
                    strict_heterogeneous=True,
                    backend_worker=RoleSlotConfig(harness="dsh"),
                    backend_auditor=RoleSlotConfig(harness="agy"),
                    frontend_worker=RoleSlotConfig(harness="agy"),
                    frontend_auditor=RoleSlotConfig(harness="dsh"),
                ),
            )
            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(worktree_isolation=True, round_cooldown_seconds=1),
                harnesses=HarnessesConfig(),
                projects={"par-demo": proj},
            )
            eng = OrchestratorEngine(cfg)
            eng.save_project_batches(
                "par-demo",
                [
                    {"id": "B-01", "title": "Update alpha", "role": "backend", "allowed_paths": ["src/alpha.txt"]},
                    {"id": "B-02", "title": "Update beta", "role": "backend", "allowed_paths": ["src/beta.txt"]},
                ],
            )

            # Verify both lanes overlap in flight using a barrier (proves true concurrent execution!)
            barrier = threading.Barrier(2, timeout=10)
            overlap_seen = {"count": 0}
            overlap_lock = threading.Lock()

            def _fake_worker(**kwargs: Any) -> RunOutcome:
                wt_repo = Path(kwargs["repo_path"])
                prompt_text = str(kwargs["prompt_text"])
                barrier.wait()
                with overlap_lock:
                    overlap_seen["count"] += 1
                if "B-01" in prompt_text:
                    (wt_repo / "src" / "alpha.txt").write_text("v1-alpha\n", encoding="utf-8")
                else:
                    time.sleep(0.25)  # Finish second to exercise rebase-onto-moved-main!
                    (wt_repo / "src" / "beta.txt").write_text("v1-beta\n", encoding="utf-8")
                return RunOutcome(
                    harness="dsh",
                    exit_code=0,
                    timed_out=False,
                    cancelled=False,
                    quota_hit=False,
                    output_text="ok",
                    log_path=str(kwargs["log_path"]),
                )

            def _fake_auditor(**kwargs: Any) -> RunOutcome:
                return RunOutcome(
                    harness="agy",
                    exit_code=0,
                    timed_out=False,
                    cancelled=False,
                    quota_hit=False,
                    output_text="{}",
                    log_path=str(kwargs["log_path"]),
                    structured_json={
                        "verdict": "continue",
                        "progress_pct": 50,
                        "progress_range": "50%",
                        "drift_detected": False,
                        "next_slice": "next",
                        "correction_prompt": "",
                        "reason": "verified",
                        "blocking_reason": "",
                    },
                )

            with (
                mock.patch.object(eng, "_installed_map", return_value={"dsh": True, "agy": True, "codex": True, "zcode": False}),
                mock.patch.object(eng.harnesses, "run_worker", side_effect=_fake_worker),
                mock.patch.object(eng.harnesses, "run_auditor", side_effect=_fake_auditor),
            ):
                self.assertTrue(eng.start_loop("par-demo"))
                t = eng._threads["par-demo"]
                t.join(timeout=25)
                self.assertFalse(t.is_alive())

            self.assertEqual(overlap_seen["count"], 2)
            self.assertEqual((repo / "src" / "alpha.txt").read_text(encoding="utf-8"), "v1-alpha\n")
            self.assertEqual((repo / "src" / "beta.txt").read_text(encoding="utf-8"), "v1-beta\n")
            bs = eng.get_project_batches("par-demo")
            self.assertEqual(bs["done"], 2)
            st = eng.store.load_project_state(proj)
            self.assertEqual(st.status, "done")
            runs = eng.store.list_runs("par-demo", limit=10)
            self.assertEqual(len(runs), 2)
            self.assertTrue(all(r.get("worktree_merged") for r in runs))


class RoleHeterogeneousEscalationTests(unittest.TestCase):
    def test_role_heterogeneous_honors_escalation_and_keeps_heterogeneous_judge(self) -> None:
        proj = ProjectConfig(
            id="demo-esc",
            name="Demo Escalation",
            repo_path="/tmp/demo-esc",
            routing=RoutingPolicy(
                mode="role_heterogeneous",
                primary_worker="dsh",
                escalation_worker="agy",
                auto_escalate=True,
                strict_heterogeneous=True,
                auditor_pool=["agy", "codex", "dsh"],
                backend_worker=RoleSlotConfig(harness="dsh"),
                frontend_worker=RoleSlotConfig(harness="agy"),
                backend_auditor=RoleSlotConfig(harness="agy"),
                frontend_auditor=RoleSlotConfig(harness="codex"),
            ),
        )
        installed = {"dsh": True, "agy": True, "codex": True, "zcode": False}
        h_states: dict[str, HarnessCooldownState] = {}

        # Normal state -> uses configured backend_worker (dsh)
        st_normal = ProjectRuntimeState(project_id="demo-esc", pending_escalation=False)
        w1, _, _ = select_worker_slot(proj, st_normal, h_states, installed, role="backend")
        self.assertEqual(w1, "dsh")

        # Escalated state -> upgrades to agy, and auditor dynamically excludes agy (picks codex)
        st_esc = ProjectRuntimeState(project_id="demo-esc", pending_escalation=True, recommended_worker="agy")
        w2, reason2, _ = select_worker_slot(proj, st_esc, h_states, installed, role="backend")
        self.assertEqual(w2, "agy")
        self.assertIn("升级", reason2)

        auds = select_auditor_slots(proj, h_states, installed, role="backend", worker_harness="agy")
        self.assertTrue(len(auds) >= 1)
        self.assertNotEqual(auds[0]["harness"], "agy")
        self.assertEqual(auds[0]["harness"], "codex")

    def test_batch_item_persists_escalate_to_and_consecutive_failures(self) -> None:
        item = BatchItem.from_dict(
            {
                "id": "B-03",
                "title": "Forecast writeback",
                "role": "backend",
                "escalate_to": "AGY",
                "consecutive_failures": 2,
            }
        )
        self.assertEqual(item.escalate_to, "agy")
        self.assertEqual(item.consecutive_failures, 2)
        dumped = item.to_dict()
        self.assertEqual(dumped["escalate_to"], "agy")
        self.assertEqual(dumped["consecutive_failures"], 2)


class HighConcurrencyGuardrailsTests(unittest.TestCase):
    def test_summarize_batches_reports_path_conflict_avoidance(self) -> None:
        from orchestrator.batches import summarize_batches

        proj = ProjectConfig(id="demo-c", name="Demo", repo_path=".")
        items = [
            BatchItem(id="B-06", title="Bool fidelity", status="running", allowed_paths=["src/io/standardXlsx.ts", "src/model/formulaEngine.ts"]),
            BatchItem(id="B-07", title="Correlations", status="pending", allowed_paths=["src/io/**", "src/model/runtimeModels.ts"]),
            BatchItem(id="B-08", title="UI wizard", status="pending", depends_on=["B-07"], allowed_paths=["src/components/**"]),
            BatchItem(id="B-10", title="Independent", status="pending", allowed_paths=["src/other/foo.ts"]),
        ]
        summary = summarize_batches(items, proj)
        by_id = {x["id"]: x for x in summary["items"]}
        self.assertEqual(by_id["B-07"]["conflict_with"], ["B-06"])
        self.assertIn("standardXlsx.ts", by_id["B-07"]["conflict_reason"])
        # B-08 is blocked by dependency B-07, so conflict_with stays empty (shows "等 B-07" instead)
        self.assertEqual(by_id["B-08"]["conflict_with"], [])
        self.assertEqual(by_id["B-10"]["conflict_with"], [])

    def test_gate_semaphore_verified_head_cache_and_six_lane_limit(self) -> None:
        import threading
        import time

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config.yaml").write_text("projects: {}\n", encoding="utf-8")
            proj = ProjectConfig(id="hc-demo", name="HC", repo_path=str(root), max_parallel_batches=6)
            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(
                    worktree_isolation=True,
                    max_concurrent_gates=2,
                    skip_g1_on_verified_head=True,
                    per_harness_max_concurrency={"dsh": 3, "codex": 2, "agy": 3},
                ),
                harnesses=HarnessesConfig(),
                projects={"hc-demo": proj},
            )
            eng = OrchestratorEngine(cfg)

            # Verify gate semaphore bounds simultaneous heavy script runs to 2
            active = 0
            peak = 0
            lk = threading.Lock()

            def fake_gate(_proj, *, run_scripts=True, **_kw):
                nonlocal active, peak
                if run_scripts:
                    with lk:
                        active += 1
                        peak = max(peak, active)
                    time.sleep(0.08)
                    with lk:
                        active -= 1
                return {"hard_gates_passed": True, "git": {"head": "abc1234567", "tracked_dirty_count": 0}}

            eng._run_gate = fake_gate  # type: ignore[method-assign]
            threads = [threading.Thread(target=eng._run_gate_bounded, args=(proj,), kwargs={"run_scripts": True}) for _ in range(5)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            self.assertLessEqual(peak, 2)
            self.assertEqual(peak, 2)

            # Verify verified clean HEAD cache hits & invalidates on dirty/new head
            eng._record_verified_head("hc-demo", {"hard_gates_passed": True, "git": {"head": "abc1234567", "tracked_dirty_count": 0}})
            self.assertIsNotNone(eng._get_verified_head_metrics("hc-demo", "abc1234567"))
            self.assertIsNone(eng._get_verified_head_metrics("hc-demo", "different_head"))

            # Verify routing accepts max_parallel_batches up to 6
            res = eng.update_project_routing("hc-demo", max_parallel_batches=6)
            self.assertEqual(res["max_parallel_batches"], 6)
            with self.assertRaises(ValueError):
                eng.update_project_routing("hc-demo", max_parallel_batches=7)

    def test_progress_checklist_guard_and_top_level_counting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "PROGRESS.md").write_text(
                "### P0 阻断级\n"
                "- [x] **B-01** `[P0]` 主项已完成\n"
                "  - [ ] B-01 缩进子项备注（不计入主分母）\n"
                "- [ ] **B-02** `[P0]` 迭代计算未勾完\n"
                "### P1 核心\n"
                "- [x] **B-03** `[P1]` 已完成\n"
                "  - [x] 子项说明 1\n"
                "  - [x] 子项说明 2\n",
                encoding="utf-8",
            )
            proj = ProjectConfig(id="pg-demo", name="PG", repo_path=str(root), progress_file="PROGRESS.md")
            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(),
                harnesses=HarnessesConfig(),
                projects={"pg-demo": proj},
            )
            eng = OrchestratorEngine(cfg)
            self.assertFalse(eng._is_batch_unchecked_in_progress(proj, "B-01"))
            self.assertTrue(eng._is_batch_unchecked_in_progress(proj, "B-02"))
            self.assertFalse(eng._is_batch_unchecked_in_progress(proj, "B-03"))
            self.assertFalse(eng._is_batch_unchecked_in_progress(proj, "B-02b"))

            live = eng._collect_live_activity(proj, ProjectRuntimeState(project_id="pg-demo", status="idle"))
            self.assertEqual(live["checklist_total"], 3)
            self.assertEqual(live["checklist_done"], 2)
            self.assertEqual(len(live["checklist_items"][0]["sub_items"]), 1)
            self.assertEqual(len(live["checklist_items"][2]["sub_items"]), 2)

    def test_fallback_worker_takeover_and_per_harness_token_stats(self) -> None:
        from orchestrator.models import RoundRecord
        from orchestrator.router import select_auditor_slots, select_worker_slot

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config.yaml").write_text("projects: {}\n", encoding="utf-8")
            proj = ProjectConfig(
                id="fb-demo",
                name="Fallback Demo",
                repo_path=str(root),
                routing=RoutingPolicy(
                    mode="role_heterogeneous",
                    strict_heterogeneous=True,
                    primary_worker="dsh",
                    escalation_worker="codex",
                    auditor_pool=["agy", "dsh", "codex"],
                    backend_worker=RoleSlotConfig(harness="dsh"),
                    frontend_worker=RoleSlotConfig(harness="agy"),
                    fallback_worker=RoleSlotConfig(harness="codex", model="gpt-6.3-astra"),
                    backend_auditor=RoleSlotConfig(harness="agy"),
                    frontend_auditor=RoleSlotConfig(harness="codex"),
                ),
            )
            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(),
                harnesses=HarnessesConfig(),
                projects={"fb-demo": proj},
            )
            eng = OrchestratorEngine(cfg)

            # Fallback target resolves to dedicated fallback_worker (codex) when dsh fails
            self.assertEqual(eng._resolve_fallback_target(proj, "dsh"), "codex")
            installed = {"dsh": True, "codex": True, "agy": True, "zcode": False}
            st_esc = ProjectRuntimeState(project_id="fb-demo", pending_escalation=True, recommended_worker="codex")
            w, reason, meta = select_worker_slot(proj, st_esc, {}, installed, role="backend")
            self.assertEqual(w, "codex")
            self.assertTrue(meta.get("is_fallback"))
            self.assertEqual(meta.get("model_override"), "gpt-6.3-astra")
            self.assertIn("备用接管", reason)
            auds = select_auditor_slots(proj, {}, installed, role="backend", worker_harness="codex")
            self.assertEqual(auds[0]["harness"], "agy")

            # Persist routing preserves fallback_worker
            r_res = eng.update_project_routing("fb-demo", roles={"fallback_worker": {"harness": "codex", "model": "gpt-6.3-astra"}})
            self.assertEqual(r_res["roles"]["fallback_worker"]["harness"], "codex")

            # Token & cache-hit aggregation per harness
            eng.store.append_run(
                RoundRecord(
                    round_id=1,
                    project_id="fb-demo",
                    started_at="2026-12-24T00:00:00Z",
                    finished_at="2026-12-24T00:05:00Z",
                    worker_harness="dsh",
                    auditor_harness="agy",
                    head_before="aaa",
                    head_after="bbb",
                    worker_exit_code=0,
                    worker_timed_out=False,
                    quota_hit=False,
                    progress_made=True,
                    regressions=[],
                    verdict={"verdict": "continue"},
                    worker_log="",
                    auditor_log="",
                    duration_seconds=30.0,
                    worker_usage={"input_tokens": 1000, "cached_input_tokens": 9000, "output_tokens": 500, "total_tokens": 10500},
                    auditor_usage={"input_tokens": 2000, "cached_input_tokens": 2000, "output_tokens": 300, "total_tokens": 4300},
                )
            )
            stats = eng._aggregate_harness_token_stats(["fb-demo"])
            self.assertEqual(stats["dsh"]["total_tokens"], 10500)
            self.assertEqual(stats["dsh"]["cached_input_tokens"], 9000)
            self.assertEqual(stats["dsh"]["cache_hit_pct"], 90.0)
            self.assertEqual(stats["agy"]["total_tokens"], 4300)
            self.assertEqual(stats["agy"]["cache_hit_pct"], 50.0)

    def test_gate_fast_fail_short_circuit_and_warm_relay_patch(self) -> None:
        import sys
        from orchestrator.gates.generic_gate import run_command_gate
        from orchestrator.models import GateCommandConfig
        from orchestrator.prompts import build_worker_prompt

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            marker = root / "should_not_run.txt"
            proj = ProjectConfig(
                id="ff-demo",
                name="FastFail",
                repo_path=str(root),
                gate_commands=[
                    GateCommandConfig(name="fast_build", command=[sys.executable, "-c", "import sys; sys.exit(1)"], required=True),
                    GateCommandConfig(
                        name="slow_full_tests",
                        command=[sys.executable, "-c", f"from pathlib import Path; Path(r'{marker}').write_text('ran')"],
                        required=True,
                    ),
                ],
            )
            m = run_command_gate(proj, run_scripts=True)
            self.assertFalse(m["hard_gates_passed"])
            self.assertFalse(marker.exists())
            self.assertEqual(m["details"]["commands"]["fast_build"]["exit_code"], 1)
            self.assertTrue(m["details"]["commands"]["slow_full_tests"].get("short_circuited"))
            self.assertFalse(m["details"]["commands"]["slow_full_tests"]["ran"])

            # Verify BatchItem preserves last_patch_file and Warm Relay prompt includes it
            bi = BatchItem.from_dict({"id": "B-02b", "title": "Iter", "last_patch_file": "/tmp/round_36.patch"})
            self.assertEqual(bi.last_patch_file, "/tmp/round_36.patch")
            st = ProjectRuntimeState(project_id="ff-demo", last_patch_file=bi.last_patch_file, pending_correction="fix X")
            prompt = build_worker_prompt(proj, st, m, 37, 45, worker_harness="codex")
            self.assertIn("Warm Relay", prompt)
            self.assertIn("/tmp/round_36.patch", prompt)
            self.assertIn("0-Token G2 Hard Gate", prompt)

    def test_structured_verdict_findings_and_telemetry_guardrails(self) -> None:
        from orchestrator.engine import enrich_verdict_findings
        from orchestrator.models import AuditorVerdict

        # 1. Clean passing round: stray error-level finding must be downgraded to info
        v_clean = AuditorVerdict.from_dict(
            {
                "verdict": "done",
                "progress_pct": 100.0,
                "progress_range": "100%",
                "drift_detected": False,
                "next_slice": "",
                "correction_prompt": "",
                "reason": "0 报错拒绝，全部通过",
                "blocking_reason": "",
                "findings": [
                    {"level": "pass", "title": "门禁通过", "detail": "build=0, vitest=0"},
                    {"level": "error", "title": "误标", "detail": "0 报错拒绝"},
                    {"level": "unknown_lvl", "detail": "普通信息"},
                    {"level": "info", "detail": "   "},
                ],
            }
        )
        self.assertEqual(len(v_clean.findings), 3)
        self.assertEqual(v_clean.findings[2]["level"], "info")

        enrich_verdict_findings(
            v_clean,
            worker_exit_code=0,
            worker_timed_out=False,
            quota_hit=False,
            regressions=[],
            hard_gates_passed=True,
            worktree_used=True,
            worktree_merged=True,
        )
        self.assertFalse(any(f["level"] == "error" for f in v_clean.findings))
        self.assertEqual(v_clean.findings[0]["level"], "pass")
        self.assertEqual(v_clean.findings[1]["level"], "info")

        # 2. Failed/timed-out round: deterministic machine-truth errors must be surfaced
        v_fail = AuditorVerdict.from_dict(
            {
                "verdict": "correct",
                "progress_pct": 80.0,
                "progress_range": "75%-85%",
                "drift_detected": True,
                "next_slice": "retry",
                "correction_prompt": "fix regression",
                "reason": "timeout",
                "blocking_reason": "",
            }
        )
        enrich_verdict_findings(
            v_fail,
            worker_exit_code=15,
            worker_timed_out=True,
            quota_hit=False,
            regressions=["vitest_unit_tests: 0 -> 1"],
            hard_gates_passed=False,
            hard_gate_blockers=["vitest failed"],
            worktree_used=True,
            worktree_merged=False,
        )
        titles = [f.get("title") for f in v_fail.findings]
        levels = [f.get("level") for f in v_fail.findings]
        self.assertIn("执行超时", titles)
        self.assertIn("硬门禁回归", titles)
        self.assertIn("沙箱已回滚", titles)
        self.assertIn("检测到偏航", titles)
        self.assertIn("error", levels)

        # 3. JSON schema validates cleanly with findings array
        schema_p = Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"
        schema = json.loads(schema_p.read_text(encoding="utf-8"))
        self.assertIn("findings", schema["properties"])
        self.assertEqual(schema["properties"]["findings"]["items"]["properties"]["level"]["enum"], ["pass", "info", "warn", "error"])

    def test_zero_quality_loss_performance_optimizations(self) -> None:
        import subprocess
        import sys
        from orchestrator.adapters import _run_subprocess_streaming
        from orchestrator.batches import analyze_batch_dag
        from orchestrator.codemap import build_allowed_paths_codemap, build_prioritized_git_diff
        from orchestrator.gates.generic_gate import _build_vitest_related_pregate, _scan_static_rules
        from orchestrator.models import GateCommandConfig, RoleSlotConfig, StaticRuleConfig
        from orchestrator.router import pick_idle_borrowed_worker

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=td, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=td, check=True, capture_output=True)

            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "src" / "formulaEngine.ts").write_text(
                "export interface CalcOpts { maxIter: number }\n"
                "export function evaluateWorkbook(x: number): number {\n  return x + 1;\n}\n",
                encoding="utf-8",
            )
            (repo / "tests" / "formulaEngine.test.ts").write_text(
                "import { evaluateWorkbook } from '../src/formulaEngine';\n",
                encoding="utf-8",
            )
            (repo / "PROGRESS.md").write_text("# Progress\n- [ ] B-01 init\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=td, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=td, check=True, capture_output=True)
            h1 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, check=True, capture_output=True, text=True).stdout.strip()

            # 1. 0-Token Code Map & Related Test Discovery
            cmap = build_allowed_paths_codemap(repo, ["src/formulaEngine.ts", "PROGRESS.md"])
            self.assertIn("src/formulaEngine.ts", cmap)
            self.assertIn("evaluateWorkbook (L2)", cmap)
            self.assertIn("tests/formulaEngine.test.ts", cmap)

            # 2. Prioritized Auditor Diff places src/** BEFORE PROGRESS.md & tests/**
            (repo / "PROGRESS.md").write_text("# Progress\n- [x] B-01 done\n" + ("note\n" * 40), encoding="utf-8")
            (repo / "tests" / "formulaEngine.test.ts").write_text(
                "import { evaluateWorkbook } from '../src/formulaEngine';\n" + ("// test line\n" * 60),
                encoding="utf-8",
            )
            (repo / "src" / "formulaEngine.ts").write_text(
                "export interface CalcOpts { maxIter: number }\n"
                "export function evaluateWorkbook(x: number): number {\n  return x + 2;\n}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "-A"], cwd=td, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "update"], cwd=td, check=True, capture_output=True)
            h2 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, check=True, capture_output=True, text=True).stdout.strip()

            pdiff = build_prioritized_git_diff(repo, h1, h2, max_chars=8000)
            self.assertLess(pdiff.index("Core Implementation Diff"), pdiff.index("Automated Tests Diff"))
            self.assertIn("return x + 2;", pdiff)

            # 3. Single-pass + Incremental Static Rules & Two-Tier Vitest Related Pre-screen
            rules = [StaticRuleConfig(name="no_todo", pattern=r"FORBIDDEN_TOKEN", glob="**/*.ts", max_allowed=0)]
            inc_ok = _scan_static_rules(repo, rules, incremental_files={"src/formulaEngine.ts"})
            self.assertTrue(inc_ok["no_todo"]["passed"])

            pre_cfg = _build_vitest_related_pregate(
                GateCommandConfig(name="vitest_unit_tests", command=["npx.cmd", "vitest", "run", "--reporter=dot"]),
                {"src/formulaEngine.ts", "PROGRESS.md"},
            )
            self.assertIsNotNone(pre_cfg)
            assert pre_cfg is not None
            self.assertIn("related", pre_cfg.command)
            self.assertIn("src/formulaEngine.ts", pre_cfg.command)

            # 4. Heterogeneous Idle-Slot Work-Stealing (never violates strict_heterogeneous)
            proj = ProjectConfig(
                id="ws-demo",
                name="WorkSteal",
                repo_path=td,
                routing=RoutingPolicy(
                    mode="role_heterogeneous",
                    strict_heterogeneous=True,
                    allow_idle_role_borrowing=True,
                    auditor_pool=["agy", "codex", "dsh"],
                    backend_worker=RoleSlotConfig(harness="dsh"),
                    frontend_worker=RoleSlotConfig(harness="agy"),
                    fallback_worker=RoleSlotConfig(harness="codex"),
                    backend_auditor=RoleSlotConfig(harness="agy"),
                    frontend_auditor=RoleSlotConfig(harness="codex"),
                ),
            )
            bh, _, _ = pick_idle_borrowed_worker(
                proj,
                batch_role="backend",
                primary_harness="dsh",
                active_harness_counts={"dsh": 1, "agy": 0, "codex": 0},
                per_harness_caps={"dsh": 3, "agy": 2, "codex": 2},
                harness_states={},
                installed_map={"dsh": True, "agy": True, "codex": True, "zcode": False},
            )
            self.assertEqual(bh, "agy")

            # 5. Batch DAG Critical-Path & Hotspot Analyzer
            dag = analyze_batch_dag(
                [
                    BatchItem(id="B-1", title="1", allowed_paths=["src/a.ts", "PROGRESS.md"]),
                    BatchItem(id="B-2", title="2", allowed_paths=["src/b.ts", "PROGRESS.md"]),
                    BatchItem(id="B-3", title="3", depends_on=["B-1"], allowed_paths=["src/a.ts", "src/c.ts"]),
                ]
            )
            self.assertEqual(dag["max_theoretical_parallelism"], 2)
            self.assertEqual(dag["critical_path_len"], 2)
            self.assertEqual(dag["critical_path_ids"], ["B-1", "B-3"])
            self.assertEqual(dag["hotspot_paths"][0]["path"], "src/a.ts")

            # 6. Stream Stall Idle-Hang Watchdog aborts silent zero-CPU hung subprocesses quickly
            log_p = repo / "hang.log"
            code, to, canc, _, _, stall_reason = _run_subprocess_streaming(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                td,
                log_p,
                timeout_seconds=30,
                idle_timeout_seconds=1,
            )
            self.assertTrue(to)
            self.assertFalse(canc)
            self.assertIn("idle_hang", stall_reason)


class PstackThreeBatchCapabilitiesTests(unittest.TestCase):
    def test_patch_id_smart_rebase_and_orphan_worktree_cleanup(self) -> None:
        import subprocess
        from orchestrator.worktree import RoundWorktree, cleanup_orphan_worktrees

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            state_dir = root / "state_proj"
            repo.mkdir()
            subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True, capture_output=True)
            (repo / "src").mkdir()
            (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
            (repo / "src" / "b.ts").write_text("export const b = 1;\n", encoding="utf-8")
            (repo / "PROGRESS.md").write_text("- [ ] B-1\n- [ ] B-2\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

            wt = RoundWorktree(repo, state_dir, "demo", 1)
            self.assertTrue(wt.setup())
            # Worker modifies src/a.ts in worktree
            (wt.worktree_dir / "src" / "a.ts").write_text("export const a = 42;\n", encoding="utf-8")
            ok_c, _ = wt.commit_pending_changes("feat: update a")
            self.assertTrue(ok_c)

            # Meanwhile main moves ONLY on PROGRESS.md -> rebase must classify as `docs_only_skip` with identical patch-id!
            (repo / "PROGRESS.md").write_text("- [x] B-1\n- [ ] B-2\n", encoding="utf-8")
            subprocess.run(["git", "add", "PROGRESS.md"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "docs: check B-1"], cwd=str(repo), check=True, capture_output=True)

            reb_ok, rebased, _ = wt.rebase_onto_main()
            self.assertTrue(reb_ok)
            self.assertTrue(rebased)
            self.assertTrue(wt.last_rebase_meta["patch_id_identical"])
            self.assertEqual(wt.last_rebase_meta["impact_level"], "docs_only_skip")

            # Now main moves on uncoupled src/b.ts -> rebase must classify as `disjoint_targeted`!
            (repo / "src" / "b.ts").write_text("export const b = 99;\n", encoding="utf-8")
            subprocess.run(["git", "add", "src/b.ts"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "feat: update b"], cwd=str(repo), check=True, capture_output=True)
            reb_ok2, rebased2, _ = wt.rebase_onto_main()
            self.assertTrue(reb_ok2)
            self.assertTrue(rebased2)
            self.assertEqual(wt.last_rebase_meta["impact_level"], "disjoint_targeted")
            wt.cleanup()

            # Orphan worktree cleanup: protects pinned active worktree and archives uncommitted WIP before pruning orphan
            wt_active = RoundWorktree(repo, state_dir, "demo", 2, suffix="active")
            wt_orphan = RoundWorktree(repo, state_dir, "demo", 3, suffix="orphan")
            self.assertTrue(wt_active.setup())
            self.assertTrue(wt_orphan.setup())
            (wt_orphan.worktree_dir / "src" / "a.ts").write_text("export const a = 777; // wip\n", encoding="utf-8")

            clean_res = cleanup_orphan_worktrees(repo, state_dir, active_worktree_dirs={str(wt_active.worktree_dir)})
            self.assertEqual(clean_res["pruned_count"], 1)
            self.assertEqual(len(clean_res["held_back"]), 1)
            self.assertEqual(len(clean_res["archived_patches"]), 1)
            self.assertTrue(Path(clean_res["archived_patches"][0]).is_file())
            self.assertTrue(wt_active.worktree_dir.is_dir())
            self.assertFalse(wt_orphan.worktree_dir.exists())
            wt_active.cleanup()

    def test_attack_premise_fix_hint_hillclimb_and_budget_ladder(self) -> None:
        import sys
        from orchestrator.batches import append_decision_tsv_row, read_decisions_tsv
        from orchestrator.gates.generic_gate import compute_command_progress, run_command_gate
        from orchestrator.models import AuditorVerdict, MetricGateConfig, StaticRuleConfig
        from orchestrator.prompts import build_worker_prompt
        from orchestrator.router import apply_reasoning_budget

        # 1. Global 3-tier reasoning budget ladder
        self.assertEqual(apply_reasoning_budget("xhigh", "large"), "xhigh")
        self.assertEqual(apply_reasoning_budget("xhigh", "medium"), "high")
        self.assertEqual(apply_reasoning_budget("xhigh", "small"), "medium")
        self.assertEqual(apply_reasoning_budget("high", "small"), "low")

        # 2. AuditorVerdict parses parked_followups
        v = AuditorVerdict.from_dict(
            {
                "verdict": "continue",
                "progress_pct": 50,
                "progress_range": "50%",
                "drift_detected": False,
                "next_slice": "B-02",
                "correction_prompt": "",
                "reason": "ok",
                "blocking_reason": "",
                "parked_followups": ["Base branch Lotus flag outside scope"],
            }
        )
        self.assertEqual(v.parked_followups, ["Base branch Lotus flag outside scope"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.ts").write_text("const v = resolve.cachedValue;\n", encoding="utf-8")
            proj = ProjectConfig(
                id="hc",
                name="Hillclimb",
                repo_path=td,
                forbidden_patterns=[
                    StaticRuleConfig(
                        name="no_cache_bypass",
                        pattern=r"resolve\.cachedValue",
                        glob="**/*.ts",
                        max_allowed=0,
                        fix_hint="Cache per-iteration sample probability by (sheet, address, callSiteIndex) instead.",
                    )
                ],
                metric_gate=MetricGateConfig(
                    enabled=True,
                    name="latency_ms",
                    command=[sys.executable, "-c", "print('METRIC=12.5')"],
                    pattern=r"METRIC=([0-9.]+)",
                    direction="minimize",
                    min_delta=1.0,
                    samples=3,
                    target=10.0,
                ),
            )
            # Static rule fails -> blocker embeds self-healing Fix Hint
            m_bad = run_command_gate(proj, run_scripts=True)
            self.assertFalse(m_bad["hard_gates_passed"])
            self.assertTrue(any("Fix Hint: Cache per-iteration sample probability" in b for b in m_bad["hard_gate_blockers"]))

            # Fix static violation -> Hillclimb metric runs 3 samples and records median=12.5
            (root / "app.ts").write_text("const v = sampleProb();\n", encoding="utf-8")
            m_base = run_command_gate(proj, run_scripts=True)
            self.assertTrue(m_base["hard_gates_passed"])
            self.assertEqual(m_base["summary"]["metric_value"], 12.5)

            # Non-improving metric (12.5 -> 12.0 < min_delta=1.0) -> rejected by Hillclimb progress check!
            proj.metric_gate.command = [sys.executable, "-c", "print('METRIC=12.0')"]
            m_noise = run_command_gate(proj, run_scripts=True)
            prog_no, regs_no, _ = compute_command_progress(m_base, m_noise, metric_gate=proj.metric_gate)
            self.assertFalse(prog_no)
            self.assertTrue(any("Hillclimb metric" in r for r in regs_no))

            # Genuine win (12.5 -> 9.2 <= 12.5 - 1.0) -> accepted & target_met=True!
            proj.metric_gate.command = [sys.executable, "-c", "print('METRIC=9.2')"]
            m_win = run_command_gate(proj, run_scripts=True)
            self.assertTrue(m_win["summary"]["metric_target_met"])
            prog_ok, regs_ok, _ = compute_command_progress(m_base, m_win, metric_gate=proj.metric_gate)
            self.assertEqual(regs_ok, [])

            # Attack-the-Premise prompt injection on 2+ failures
            st = ProjectRuntimeState(
                project_id="hc",
                failure_history=["[r1/dsh] CSS failed", "[r2/codex] cache bypass regressed"],
            )
            wp = build_worker_prompt(proj, st, m_base, 3, 30, worker_harness="agy")
            self.assertIn("ATTACK-THE-PREMISE PROTOCOL", wp)
            self.assertIn("[r1/dsh] CSS failed", wp)

            # Append-only decisions.tsv sanitizes formula prefixes on disk and restores cleanly on read
            append_decision_tsv_row(root, phase="B-01", decision="=dangerous", why="test\ttab", evidence="commit abc", result="merged")
            self.assertIn("\t'=dangerous\t", (root / "decisions.tsv").read_text(encoding="utf-8"))
            rows = read_decisions_tsv(root)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["decision"], "=dangerous")

    def test_two_failures_auto_upgrade_to_arena_dual_race_and_interrogate_prove_by_run(self) -> None:
        import subprocess
        import sys
        import time
        from orchestrator.adapters import RunOutcome
        from orchestrator.batches import load_batches, save_batches
        from orchestrator.engine import OrchestratorEngine
        from orchestrator.models import (
            BatchItem,
            GateCommandConfig,
            GuardrailsConfig,
            HarnessesConfig,
            OrchestratorConfig,
            ProjectConfig,
            RoleSlotConfig,
            RoutingPolicy,
            ServerConfig,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            base_dir = root / "orch"
            repo.mkdir()
            base_dir.mkdir()
            (base_dir / "config.yaml").write_text("projects: {}\n", encoding="utf-8")

            subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True, capture_output=True)
            (repo / "calc.py").write_text("VALUE = 0\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

            proj = ProjectConfig(
                id="arena-proj",
                name="ArenaProj",
                repo_path=str(repo),
                gate_commands=[GateCommandConfig(name="check_py", command=[sys.executable, "-c", "import calc; assert calc.VALUE in (0, 100)"])],
                routing=RoutingPolicy(
                    mode="role_heterogeneous",
                    strict_heterogeneous=True,
                    auditor_pool=["agy", "codex", "dsh"],
                    backend_worker=RoleSlotConfig(harness="dsh"),
                    frontend_worker=RoleSlotConfig(harness="agy"),
                    fallback_worker=RoleSlotConfig(harness="codex"),
                    backend_auditor=RoleSlotConfig(harness="agy"),
                    frontend_auditor=RoleSlotConfig(harness="codex"),
                ),
                max_parallel_batches=2,
            )
            cfg = OrchestratorConfig(
                base_dir=str(base_dir),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(worktree_isolation=True, arena_auto_after_failures=2),
                harnesses=HarnessesConfig(),
                projects={"arena-proj": proj},
            )
            eng = OrchestratorEngine(cfg)
            eng._cached_binary_info = lambda ttl=60.0: {  # type: ignore[method-assign]
                h: {"installed": True, "entry": h, "model": h} for h in ("dsh", "codex", "agy", "zcode")
            }

            # Seed batch B-HARD at consecutive_failures=2 so next run MUST auto-upgrade to Dual-Engine Arena Parallel Race!
            p_dir = eng.store.project_dir("arena-proj")
            save_batches(
                proj,
                p_dir,
                [
                    BatchItem(
                        id="B-HARD",
                        title="Hard algorithm",
                        role="backend",
                        allowed_paths=["calc.py"],
                        consecutive_failures=2,
                        failure_history=["[r1/dsh] failed", "[r2/codex] failed"],
                    )
                ],
            )

            spawned_workers: list[str] = []

            def _fake_run_worker(harness: str, repo_path: str, prompt_file: Path, prompt_text: str, log_path: Path, timeout_seconds: int, **kw: Any) -> RunOutcome:
                spawned_workers.append(harness)
                # Fast arm (`codex`) writes valid fix and commits immediately; slow arm (`agy`) waits for cancel_event
                cancel_ev = kw.get("cancel_event")
                if harness == "codex":
                    (Path(repo_path) / "calc.py").write_text("VALUE = 100\n", encoding="utf-8")
                    return RunOutcome(harness=harness, exit_code=0, timed_out=False, cancelled=False, quota_hit=False, log_path=str(log_path), output_text="fixed")
                for _ in range(200):
                    if cancel_ev is not None and cancel_ev.is_set():
                        return RunOutcome(harness=harness, exit_code=-1, timed_out=False, cancelled=True, quota_hit=False, log_path=str(log_path), output_text="cancelled by rival winner")
                    time.sleep(0.05)
                return RunOutcome(harness=harness, exit_code=1, timed_out=True, cancelled=False, quota_hit=False, log_path=str(log_path), output_text="slow")

            def _fake_run_auditor(harness: str, repo_path: str, prompt_file: Path, prompt_text: str, schema_path: Path, log_path: Path, timeout_seconds: int, **kw: Any) -> RunOutcome:
                return RunOutcome(
                    harness=harness,
                    exit_code=0,
                    timed_out=False,
                    cancelled=False,
                    quota_hit=False,
                    log_path=str(log_path),
                    output_text="{}",
                    structured_json={
                        "verdict": "continue",
                        "progress_pct": 100.0,
                        "progress_range": "100%",
                        "drift_detected": False,
                        "next_slice": "",
                        "correction_prompt": "",
                        "reason": "Arena winner verified cleanly.",
                        "blocking_reason": "",
                        "findings": [{"level": "pass", "title": "通过", "detail": "calc.VALUE == 100"}],
                    },
                )

            eng.harnesses.run_worker = _fake_run_worker  # type: ignore[method-assign]
            eng.harnesses.run_auditor = _fake_run_auditor  # type: ignore[method-assign]

            win_rec = eng.run_single_round("arena-proj", batch_id="B-HARD")
            self.assertEqual(len(spawned_workers), 2)
            self.assertEqual(set(spawned_workers), {"codex", "agy"})
            self.assertTrue(win_rec.worktree_merged)
            self.assertEqual(win_rec.worker_harness, "codex")
            self.assertNotEqual(win_rec.auditor_harness, "codex")  # Strict heterogeneous cross-audit preserved!
            self.assertIn("VALUE = 100", (repo / "calc.py").read_text(encoding="utf-8"))

            b_after, _ = load_batches(proj, p_dir)
            self.assertEqual(b_after[0].status, "done")
            self.assertEqual(b_after[0].consecutive_failures, 0)

            # Now test `Interrogate` prove-by-run adversarial audit: keeps real failing repro, drops passing/unproven claim!
            def _fake_interrogate_worker(harness: str, repo_path: str, prompt_file: Path, prompt_text: str, log_path: Path, timeout_seconds: int, **kw: Any) -> RunOutcome:
                if harness == "codex":
                    payload = json.dumps(
                        {
                            "summary": "Found 1 real edge case and 1 false alarm",
                            "findings": [
                                {
                                    "title": "Real reproducible failure",
                                    "repro_command": f'"{sys.executable}" -c "import calc, sys; sys.exit(1 if calc.VALUE == 100 else 0)"',
                                    "observed_output": "exit 1",
                                    "expected_behavior": "exit 0",
                                },
                                {
                                    "title": "Hallucinated non-failing claim",
                                    "repro_command": f'"{sys.executable}" -c "import sys; sys.exit(0)"',
                                    "observed_output": "none",
                                    "expected_behavior": "none",
                                },
                            ],
                        }
                    )
                else:
                    payload = json.dumps({"summary": "Clean", "findings": []})
                return RunOutcome(harness=harness, exit_code=0, timed_out=False, cancelled=False, quota_hit=False, log_path=str(log_path), output_text=payload)

            eng.harnesses.run_worker = _fake_interrogate_worker  # type: ignore[method-assign]
            ir_report = eng.run_interrogate_audit("arena-proj")
            self.assertEqual(ir_report["verified_count"], 1)
            self.assertEqual(ir_report["verified_findings"][0]["title"], "Real reproducible failure")
            self.assertEqual(ir_report["dropped_total"], 1)

            # Handoff report includes Morning Attention scrutiny items & decisions.tsv
            eng.promote_static_rule("arena-proj", name="no_bad_val", pattern=r"BAD_VAL", glob="**/*.py", fix_hint="Use VALUE")
            hoff = eng.generate_handoff_report("arena-proj")
            self.assertTrue(any("Interrogate" in a for a in hoff["attention_items"]))
            self.assertGreaterEqual(len(hoff["decisions_recent"]), 2)


class ProjectUpsertPersistenceAndHotUpgradeTests(unittest.TestCase):
    def test_project_upsert_preserves_concurrency_fallback_and_advanced_fields(self) -> None:
        from fastapi.testclient import TestClient
        from orchestrator.models import MetricGateConfig

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "target-repo"
            repo.mkdir()
            sec_repo = root / "secondary-repo"
            sec_repo.mkdir()
            ref_dir = root / "ref-docs"
            ref_dir.mkdir()
            cfg_file = root / "config.yaml"
            cfg_file.write_text(
                yaml.safe_dump(
                    {
                        "guardrails": {"worktree_isolation": True},
                        "projects": {},
                    },
                    allow_unicode=True,
                    sort_keys=False,
                ),
                encoding="utf-8",
            )

            app = create_app(str(cfg_file))
            eng: OrchestratorEngine = app.state.engine
            client = TestClient(app)

            # 1. Create project initially
            r_add = client.post(
                "/api/projects",
                json={
                    "id": "cb-audit",
                    "name": "CB Audit",
                    "repo_path": str(repo),
                    "progress_file": "AUDIT_PROGRESS.md",
                    "protected_paths": ["artifacts/frozen/"],
                    "reference_paths": [str(ref_dir)],
                    "preset": "generic_git",
                },
            )
            self.assertEqual(r_add.status_code, 200, r_add.text)

            # 2. Configure 5-role routing (including custom fallback_worker), concurrency=4, guard_ports, cutoff
            r_role = client.post(
                "/api/projects/cb-audit/routing",
                json={
                    "mode": "role_heterogeneous",
                    "strict_heterogeneous": True,
                    "roles": {
                        "backend_worker": {"harness": "codex", "model": "gpt-6.3-astra", "effort": "high"},
                        "frontend_worker": {"harness": "agy", "model": "gemini-4-neon-high"},
                        "fallback_worker": {"harness": "dsh", "model": "deepseek-v4.1-flash", "effort": "high"},
                        "backend_auditor": {"harness": "agy"},
                        "frontend_auditor": {"harness": "codex"},
                    },
                    "guard_ports": [5173, 8787],
                    "cutoff_time": "07:30",
                    "max_parallel_batches": 4,
                },
            )
            self.assertEqual(r_role.status_code, 200, r_role.text)

            # Also populate advanced ProjectConfig fields + unknown YAML key to ensure zero loss
            pcfg = eng.cfg.projects["cb-audit"]
            pcfg.secondary_repo_path = str(sec_repo)
            pcfg.batches_file = "custom_batches.json"
            pcfg.enable_headless_browser = True
            pcfg.metric_gate = MetricGateConfig(
                enabled=True,
                name="rmse",
                command=["python", "bench.py"],
                cwd=".",
                direction="minimize",
                min_delta=0.01,
                samples=3,
                target=0.05,
            )
            eng.promote_static_rule(
                "cb-audit",
                name="no_stub",
                pattern=r"STUB_ONLY",
                glob="src/**/*.ts",
                fix_hint="Replace STUB_ONLY with real engine call",
            )
            raw_before = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
            raw_before["projects"]["cb-audit"]["custom_note"] = "preserve-me"
            cfg_file.write_text(yaml.safe_dump(raw_before, allow_unicode=True, sort_keys=False), encoding="utf-8")

            # 3. Exact bug repro: POST /api/projects to update dual gate_commands (without passing roles or max_parallel_batches)
            r_upd = client.post(
                "/api/projects",
                json={
                    "id": "cb-audit",
                    "repo_path": str(repo),
                    "gate_commands": [
                        {
                            "name": "typecheck_and_build",
                            "command": ["npm.cmd", "run", "build"],
                            "cwd": ".",
                            "env": {"NODE_ENV": "production"},
                            "timeout_seconds": 240,
                            "required": True,
                        },
                        {
                            "name": "vitest_unit_tests",
                            "command": ["npx.cmd", "vitest", "run"],
                            "cwd": ".",
                            "timeout_seconds": 300,
                            "required": True,
                        },
                    ],
                },
            )
            self.assertEqual(r_upd.status_code, 200, r_upd.text)
            upd_body = r_upd.json()
            self.assertEqual(upd_body["gate_commands_count"], 2)
            self.assertEqual(upd_body["max_parallel_batches"], 4)
            self.assertEqual(upd_body["fallback_worker"], "dsh")
            self.assertEqual(upd_body["progress_file"], "AUDIT_PROGRESS.md")

            # 4. Partial update omitting repo_path, gate_commands, and preset must keep everything intact
            r_partial = client.post("/api/projects", json={"id": "cb-audit", "name": "CB Audit Renamed"})
            self.assertEqual(r_partial.status_code, 200, r_partial.text)

            # 5. Verify in-memory + /api/overview + /api/settings + fresh load_config(cfg_file) round-trip
            ov = client.get("/api/overview").json()
            ov_proj = next(p for p in ov["projects"] if p["config"]["id"] == "cb-audit")
            self.assertEqual(ov_proj["config"]["progress_file"], "AUDIT_PROGRESS.md")
            self.assertEqual(ov_proj["config"]["max_parallel_batches"], 4)
            self.assertEqual(ov_proj["config"]["roles"]["fallback_worker"]["harness"], "dsh")
            self.assertEqual(ov_proj["config"]["roles"]["fallback_worker"]["model"], "deepseek-v4.1-flash")

            settings = client.get("/api/settings").json()
            s_proj = next(p for p in settings["projects"] if p["id"] == "cb-audit")
            self.assertEqual(s_proj["max_parallel_batches"], 4)
            self.assertEqual(s_proj["fallback_worker"], "dsh")

            reloaded = load_config(str(cfg_file))
            rp = reloaded.projects["cb-audit"]
            self.assertEqual(rp.name, "CB Audit Renamed")
            self.assertEqual(rp.progress_file, "AUDIT_PROGRESS.md")
            self.assertEqual(rp.protected_paths, ["artifacts/frozen/"])
            self.assertEqual(rp.max_parallel_batches, 4)
            self.assertEqual(rp.guard_ports, [5173, 8787])
            self.assertEqual(rp.cutoff_time, "07:30")
            self.assertEqual(rp.batches_file, "custom_batches.json")
            self.assertEqual(Path(rp.secondary_repo_path).resolve(), sec_repo.resolve())
            self.assertTrue(rp.enable_headless_browser)
            self.assertTrue(rp.metric_gate.enabled)
            self.assertEqual(rp.metric_gate.name, "rmse")
            self.assertEqual(rp.metric_gate.target, 0.05)
            self.assertEqual(rp.routing.mode, "role_heterogeneous")
            self.assertEqual(rp.routing.backend_worker.harness, "codex")
            self.assertEqual(rp.routing.frontend_worker.harness, "agy")
            self.assertEqual(rp.routing.fallback_worker.harness, "dsh")
            self.assertEqual(rp.routing.fallback_worker.model, "deepseek-v4.1-flash")
            self.assertEqual(rp.routing.fallback_worker.effort, "high")
            self.assertEqual(rp.routing.backend_auditor.harness, "agy")
            self.assertEqual(rp.routing.frontend_auditor.harness, "codex")
            self.assertEqual(len(rp.gate_commands), 2)
            self.assertEqual(rp.gate_commands[0].env, {"NODE_ENV": "production"})
            self.assertTrue(any(sr.name == "no_stub" and "Replace STUB_ONLY" in sr.fix_hint for sr in rp.forbidden_patterns))

            raw_after = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
            self.assertEqual(raw_after["projects"]["cb-audit"]["custom_note"], "preserve-me")

    def test_sequential_loop_hot_upgrades_to_parallel_coordinator(self) -> None:
        import threading
        from orchestrator.models import RoundRecord

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "hot-repo"
            repo.mkdir()
            cfg_file = root / "config.yaml"
            cfg_file.write_text("projects: {}\n", encoding="utf-8")

            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(worktree_isolation=True, round_cooldown_seconds=0),
                harnesses=HarnessesConfig(),
                projects={},
            )
            eng = OrchestratorEngine(cfg)
            eng.upsert_project({"id": "hot-proj", "repo_path": str(repo), "max_parallel_batches": 1})
            eng.save_project_batches(
                "hot-proj",
                [
                    {"id": "B-01", "title": "Wave 1", "role": "backend", "allowed_paths": ["src/a.py"]},
                    {"id": "B-02", "title": "Wave 2A", "role": "backend", "allowed_paths": ["src/b.py"], "depends_on": ["B-01"]},
                    {"id": "B-03", "title": "Wave 2B", "role": "frontend", "allowed_paths": ["src/c.py"], "depends_on": ["B-01"]},
                ],
            )

            seq_calls: list[str] = []
            parallel_calls: list[str] = []
            barrier = threading.Barrier(2, timeout=5.0)
            both_concurrent = {"ok": False}

            def _fake_single_round(project_id: str, batch_id: str = "") -> RoundRecord:
                seq_calls.append("B-01")
                eng.update_project_batch(project_id, "B-01", {"status": "done"})
                # Hot-upgrade concurrency from 1 -> 3 while loop is already running!
                eng.update_project_routing(project_id, max_parallel_batches=3)
                return RoundRecord(
                    round_id=1,
                    project_id=project_id,
                    started_at="2026-01-01T00:00:00+00:00",
                    finished_at="2026-01-01T00:00:01+00:00",
                    worker_harness="codex",
                    auditor_harness="agy",
                    head_before="a",
                    head_after="b",
                    worker_exit_code=0,
                    worker_timed_out=False,
                    quota_hit=False,
                    progress_made=True,
                    regressions=[],
                    verdict={"verdict": "continue", "progress_pct": 33},
                    worker_log="",
                    auditor_log="",
                    duration_seconds=1.0,
                )

            def _fake_parallel_round(project_id: str, batch: BatchItem, round_num: int, cancel_ev: threading.Event, borrowed_worker=None) -> RoundRecord:
                parallel_calls.append(batch.id)
                barrier.wait()
                both_concurrent["ok"] = True
                eng.update_project_batch(project_id, batch.id, {"status": "done"})
                return RoundRecord(
                    round_id=round_num,
                    project_id=project_id,
                    started_at="2026-01-01T00:00:01+00:00",
                    finished_at="2026-01-01T00:00:02+00:00",
                    worker_harness="codex",
                    auditor_harness="agy",
                    head_before="b",
                    head_after="c",
                    worker_exit_code=0,
                    worker_timed_out=False,
                    quota_hit=False,
                    progress_made=True,
                    regressions=[],
                    verdict={"verdict": "continue", "progress_pct": 100},
                    worker_log="",
                    auditor_log="",
                    duration_seconds=1.0,
                )

            eng.run_single_round = _fake_single_round  # type: ignore[method-assign]
            eng._run_parallel_batch_round = _fake_parallel_round  # type: ignore[method-assign]

            self.assertTrue(eng.start_loop("hot-proj"))
            t = eng._threads["hot-proj"]
            t.join(timeout=10.0)
            self.assertFalse(t.is_alive(), "Loop thread should finish once all batches are done")

            self.assertEqual(seq_calls, ["B-01"])
            self.assertEqual(set(parallel_calls), {"B-02", "B-03"})
            self.assertTrue(both_concurrent["ok"], "B-02 and B-03 must execute concurrently after hot upgrade")
            st = eng.store.load_project_state(eng.cfg.projects["hot-proj"])
            self.assertEqual(st.status, "done")

    def test_progress_doc_table_conflict_auto_resolve_and_503_detection(self) -> None:
        from orchestrator.adapters import detect_transient_upstream_error

        self.assertTrue(RoundWorktree._is_auto_resolvable_progress_doc("AUDIT_20261230_PROGRESS.md"))
        self.assertTrue(RoundWorktree._is_auto_resolvable_progress_doc("docs/PROGRESS.md"))
        self.assertTrue(RoundWorktree._is_auto_resolvable_progress_doc("wave-progress.md"))
        self.assertFalse(RoundWorktree._is_auto_resolvable_progress_doc("src/App.tsx"))

        conflicted = "\n".join(
            [
                "- [x] **C-05** done",
                "<<<<<<< HEAD",
                "| `C-05` | P1 | base | 已验证 C-05 | `t5` |",
                "| `C-06` | P1 | base | 待执行 | `t6` |",
                "| `C-07` | P1 | base | 已验证 C-07 | `t7` |",
                "=======",
                "| `C-05` | P1 | base | 待执行 | `t5` |",
                "| `C-06` | P1 | base | 已验证 C-06 | `t6` |",
                "| `C-07` | P1 | base | 待执行 | `t7` |",
                ">>>>>>> 7244e53",
            ]
        ) + "\n"
        resolved = RoundWorktree._auto_resolve_progress_markdown(conflicted)
        self.assertNotIn("<<<<<<<", resolved)
        self.assertNotIn("=======", resolved)
        self.assertNotIn(">>>>>>>", resolved)
        self.assertIn("已验证 C-05", resolved)
        self.assertIn("已验证 C-06", resolved)
        self.assertIn("已验证 C-07", resolved)
        self.assertNotIn("待执行", resolved)
        self.assertEqual(resolved.count("| `C-06` |"), 1)

        dsh_503 = 'dsh: SERVER: 503: {"type":"server_error","message":"The service could not complete the request. Try again later."}'
        self.assertTrue(detect_transient_upstream_error(dsh_503, 1))
        self.assertFalse(detect_transient_upstream_error(dsh_503, 0))
        self.assertFalse(detect_transient_upstream_error("AssertionError: expected 1 to be 2", 1))

    def test_dag_diagnostics_flags_disjoint_wave_barriers_and_ignores_custom_progress_hotspot(self) -> None:
        from orchestrator.batches import analyze_batch_dag

        items = [
            BatchItem(
                id="C-08",
                title="[P1] OptQuest UI",
                module="P1-optquest-ui",
                role="frontend",
                allowed_paths=["src/App.tsx", "src/styles.css", "AUDIT_20261230_PROGRESS.md"],
                status="running",
                priority="normal",
            ),
            BatchItem(
                id="C-09",
                title="[P2] Fitting Engine",
                module="P2-fitting",
                role="backend",
                allowed_paths=["src/engine/fitting.ts", "AUDIT_20261230_PROGRESS.md"],
                depends_on=["C-08"],
                priority="low",
            ),
            BatchItem(
                id="C-10",
                title="[P2] Predictor Engine",
                module="P2-predictor",
                role="backend",
                allowed_paths=["src/engine/timeSeries.ts", "AUDIT_20261230_PROGRESS.md"],
                depends_on=["C-08"],
                priority="low",
            ),
            BatchItem(
                id="C-11",
                title="[P2] Predictor UI",
                module="P2-predictor-ui",
                role="frontend",
                allowed_paths=["src/App.tsx", "src/components/PredictorResultsChrome.tsx", "AUDIT_20261230_PROGRESS.md"],
                depends_on=["C-10"],
                priority="low",
            ),
            BatchItem(
                id="C-12",
                title="[收口·总门禁] 全量回归",
                module="P1-final-gate",
                role="backend",
                allowed_paths=["tests/**", "AUDIT_20261230_PROGRESS.md"],
                depends_on=["C-09", "C-11"],
                priority="normal",
            ),
        ]

        diag_before = analyze_batch_dag(items)
        self.assertFalse(any(h["path"] == "AUDIT_20261230_PROGRESS.md" for h in diag_before["hotspot_paths"]))
        warn_pairs = {(w["batch"], w["depends_on"]) for w in diag_before["disjoint_dep_warnings"]}
        self.assertIn(("C-09", "C-08"), warn_pairs)
        self.assertIn(("C-10", "C-08"), warn_pairs)
        # Direct backend->frontend pairing (C-10 -> C-11) and final gate (C-12) must NOT be falsely flagged
        self.assertNotIn(("C-11", "C-10"), warn_pairs)
        self.assertFalse(any(w["batch"] == "C-12" for w in diag_before["disjoint_dep_warnings"]))

        # Relax the artificial wave barriers -> peak parallelism jumps 2 -> 3, warnings cleared
        items[1].depends_on = []
        items[2].depends_on = []
        items[3].depends_on = ["C-08", "C-10"]
        diag_after = analyze_batch_dag(items)
        self.assertEqual(diag_after["max_theoretical_parallelism"], 3)
        self.assertEqual(diag_after["critical_path_len"], 3)
        self.assertEqual(diag_after["disjoint_dep_warnings"], [])

    def test_verdict_schema_strict_required_agy_stream_usage_and_multi_lane_logs(self) -> None:
        schema_path = Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        # OpenAI strict JSON schema requires every property key to appear in `required`
        self.assertEqual(set(schema["required"]), set(schema["properties"].keys()))

        # `extract_agy_usage` parses both `--output-format stream-json` and `--output-format json`
        stream_out = "\n".join(
            [
                '{"event":"init","conversation_id":"c1"}',
                '{"event":"step_update","step_update":{"step_index":1,"state":"DONE","usage":{"input_tokens":1000,"output_tokens":50,"thinking_tokens":20,"cache_read_tokens":500,"total_tokens":1050}}}',
                '{"event":"result","result":{"conversation_id":"c1","status":"SUCCESS","response":"OK","usage":{"input_tokens":18724,"output_tokens":27,"thinking_tokens":25,"cache_read_tokens":9000,"total_tokens":18751}}}',
            ]
        )
        u_stream = extract_agy_usage(stream_out)
        self.assertEqual(u_stream["input_tokens"], 18724)
        self.assertEqual(u_stream["cached_input_tokens"], 9000)
        self.assertEqual(u_stream["output_tokens"], 27)
        self.assertEqual(u_stream["thinking_tokens"], 25)
        self.assertEqual(u_stream["total_tokens"], 18751)

        # `read_latest_log` auto-selects a non-empty streaming lane when another active lane is 0-byte buffered
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "log-repo"
            repo.mkdir()
            (root / "config.yaml").write_text("projects: {}\n", encoding="utf-8")
            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(schema_path),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(worktree_isolation=True),
                harnesses=HarnessesConfig(),
                projects={},
            )
            eng = OrchestratorEngine(cfg)
            eng.upsert_project({"id": "log-proj", "repo_path": str(repo)})
            log_empty = root / "r14_agy.log"
            log_stream = root / "r15_codex.log"
            log_empty.write_text("", encoding="utf-8")
            log_stream.write_text('{"type":"turn.started"}\n{"type":"item.completed"}\n', encoding="utf-8")

            st = eng.store.load_project_state(eng.cfg.projects["log-proj"])
            st.status = "running"
            st.last_worker_log = str(log_empty)
            eng.store.save_project_state(st)
            eng._active_lanes["log-proj"] = {
                "C-08": {"batch_id": "C-08", "round_num": 14, "harness": "agy", "worker_log": str(log_empty), "auditor_log": ""},
                "C-09": {"batch_id": "C-09", "round_num": 15, "harness": "codex", "worker_log": str(log_stream), "auditor_log": ""},
            }

            auto_res = eng.read_latest_log("log-proj", kind="worker", tail=50)
            self.assertEqual(auto_res["batch_id"], "C-09")
            self.assertEqual(len(auto_res["lines"]), 2)

            explicit_res = eng.read_latest_log("log-proj", kind="worker", tail=50, batch_id="C-08")
            self.assertEqual(explicit_res["batch_id"], "C-08")
            self.assertEqual(explicit_res["lines"], [])

    @staticmethod
    def _init_git_repo(repo: Path) -> None:
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
        (repo / "app.txt").write_text("init\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    def test_v170_worktree_link_paths_junction_and_commit_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            state_proj = root / "state_proj"
            repo.mkdir()
            state_proj.mkdir()
            self._init_git_repo(repo)
            # Untracked (non-gitignored) fixture directory inside main repo
            fix_dir = repo / "fixtures"
            fix_dir.mkdir()
            (fix_dir / "sample.csv").write_text("x,y\n1,2\n", encoding="utf-8")

            wt = RoundWorktree(repo, state_proj, "demo", 1, extra_link_paths=["fixtures"])
            self.assertTrue(wt.setup(), f"setup failed: {wt.skip_reason}")
            try:
                linked_csv = wt.worktree_dir / "fixtures" / "sample.csv"
                self.assertTrue(linked_csv.is_file())
                self.assertEqual(linked_csv.read_text(encoding="utf-8"), "x,y\n1,2\n")
                self.assertIn("fixtures", wt.linked_rel_paths)

                # Modify tracked code file and commit pending changes -> must NOT stage/commit linked fixtures
                (wt.worktree_dir / "app.txt").write_text("updated\n", encoding="utf-8")
                ok, msg = wt.commit_pending_changes("feat: update app")
                self.assertTrue(ok, msg)
                shown = subprocess.run(
                    ["git", "-C", str(wt.worktree_dir), "show", "--name-only", "--format=", "HEAD"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("app.txt", shown)
                self.assertNotIn("fixtures", shown)
            finally:
                wt.cleanup()
                # Main repo fixture directory must remain 100% intact after worktree cleanup
                self.assertTrue((fix_dir / "sample.csv").is_file())

    def test_v170_preflight_test_gate_static_rules_and_optimize_dag(self) -> None:
        import sys
        from fastapi.testclient import TestClient
        from orchestrator.web import create_app

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "app-repo"
            repo.mkdir()
            self._init_git_repo(repo)
            (repo / "src").mkdir()
            (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
            (repo / "src" / "b.ts").write_text("export const b = 2;\n", encoding="utf-8")
            (repo / "src" / "c.ts").write_text("export const c = 3;\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "add src"], check=True, capture_output=True)

            cfg_file = root / "config.yaml"
            cfg_file.write_text("server:\n  host: 127.0.0.1\n  port: 8787\nguardrails:\n  worktree_isolation: true\nprojects: {}\n", encoding="utf-8")
            app = create_app(str(cfg_file))
            client = TestClient(app)

            # Upsert project with worktree_link_paths and custom gate
            res = client.post(
                "/api/projects",
                json={
                    "id": "demo17",
                    "name": "Demo 1.7",
                    "repo_path": str(repo),
                    "worktree_link_paths": ["fixtures"],
                    "gate_commands": [{"name": "py_ok", "command": [sys.executable, "-c", "print('GATE_OK')"]}],
                },
            )
            self.assertEqual(res.status_code, 200, res.text)
            self.assertEqual(res.json()["worktree_link_paths"], ["fixtures"])

            # Single gate test-gate pass & fail
            tg_ok = client.post(
                "/api/projects/demo17/test-gate",
                json={"name": "py_ok", "command": [sys.executable, "-c", "print('HELLO_GATE')"]},
            )
            self.assertEqual(tg_ok.status_code, 200, tg_ok.text)
            self.assertTrue(tg_ok.json()["passed"])
            self.assertIn("HELLO_GATE", tg_ok.json()["stdout_tail"])

            tg_fail = client.post(
                "/api/projects/demo17/test-gate",
                json={"name": "py_fail", "command": [sys.executable, "-c", "import sys; sys.exit(2)"]},
            )
            self.assertEqual(tg_fail.status_code, 200)
            self.assertFalse(tg_fail.json()["passed"])
            self.assertEqual(tg_fail.json()["exit_code"], 2)

            # Promote & delete static rule
            pr = client.post(
                "/api/projects/demo17/promote-rule",
                json={"name": "no_console", "pattern": r"console\.log\(", "glob": "**/*.ts"},
            )
            self.assertEqual(pr.status_code, 200)
            dl = client.delete("/api/projects/demo17/rules/no_console")
            self.assertEqual(dl.status_code, 200)
            self.assertEqual(dl.json()["deleted"], "no_console")

            # Save batches with artificial wave barrier -> optimize-dag relaxes it
            client.post(
                "/api/projects/demo17/batches",
                json={
                    "batches": [
                        {"id": "B-01", "title": "Core A", "module": "P0-a", "role": "backend", "allowed_paths": ["src/a.ts"], "depends_on": []},
                        {"id": "B-02", "title": "Core B", "module": "P1-b", "role": "backend", "allowed_paths": ["src/b.ts"], "depends_on": ["B-01"]},
                        {"id": "B-03", "title": "Core C", "module": "P1-c", "role": "backend", "allowed_paths": ["src/c.ts"], "depends_on": ["B-01"]},
                    ]
                },
            )
            opt = client.post("/api/projects/demo17/optimize-dag")
            self.assertEqual(opt.status_code, 200, opt.text)
            self.assertGreaterEqual(opt.json()["removed_count"], 2)
            self.assertEqual(opt.json()["after"]["max_theoretical_parallelism"], 3)

            # Preflight reports clean pass (with warn on missing fixtures), then fails when tracked file is dirty
            pf1 = client.post("/api/projects/demo17/preflight")
            self.assertEqual(pf1.status_code, 200)
            checks_map = {c["id"]: c for c in pf1.json()["checks"]}
            self.assertEqual(checks_map["git_clean"]["status"], "pass")
            self.assertEqual(checks_map["worktree_fixtures"]["status"], "warn")

            (repo / "src" / "a.ts").write_text("export const a = 999;\n", encoding="utf-8")
            pf2 = client.post("/api/projects/demo17/preflight")
            self.assertEqual(pf2.status_code, 200)
            self.assertFalse(pf2.json()["ok"])
            checks_map2 = {c["id"]: c for c in pf2.json()["checks"]}
            self.assertEqual(checks_map2["git_clean"]["status"], "fail")

    def test_v170_overview_delta_compact_stream_steps_and_event_inbox(self) -> None:
        import threading
        from typing import Any
        from fastapi.testclient import TestClient
        from orchestrator.web import create_app

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "ev-repo"
            repo.mkdir()
            self._init_git_repo(repo)
            cfg_file = root / "config.yaml"
            cfg_file.write_text("server:\n  host: 127.0.0.1\n  port: 8787\nguardrails:\n  worktree_isolation: true\nprojects: {}\n", encoding="utf-8")
            app = create_app(str(cfg_file))
            eng: OrchestratorEngine = app.state.engine
            client = TestClient(app)

            client.post("/api/projects", json={"id": "evp", "name": "Events Proj", "repo_path": str(repo)})
            client.post(
                "/api/projects/evp/batches",
                json={
                    "batches": [
                        {"id": "E-01", "title": "Task 1", "module": "core", "role": "backend", "goal": "G" * 500, "allowed_paths": ["app.txt"]},
                    ]
                },
            )

            # 1. Compact overview deduplicates modules (batch_ids instead of duplicated batches) & returns rev
            ov1 = client.get("/api/overview?compact=1").json()
            self.assertFalse(ov1["unchanged"])
            rev1 = ov1["rev"]
            self.assertGreater(rev1, 0)
            p0 = ov1["projects"][0]
            self.assertIn("batch_ids", p0["batches"]["modules"][0])
            self.assertNotIn("batches", p0["batches"]["modules"][0])
            self.assertTrue(p0["batches"]["items"][0].get("goal_truncated"))

            # 2. Idle delta poll with matching since_rev short-circuits with unchanged=True
            ov2 = client.get(f"/api/overview?since_rev={rev1}&compact=1").json()
            self.assertTrue(ov2["unchanged"])
            self.assertEqual(ov2["rev"], rev1)

            # 3. Live stream step parsing for codex JSONL & agy stream-json attached to active_lanes
            codex_log = root / "codex_live.log"
            codex_log.write_text(
                "\n".join([
                    '{"type":"turn.started"}',
                    '{"type":"item.started","item":{"type":"command_execution","command":"npm test"}}',
                    '{"type":"item.completed","item":{"type":"file_change","changes":[{"path":"src/foo.ts"}]}}',
                ]) + "\n",
                encoding="utf-8",
            )
            agy_log = root / "agy_live.log"
            agy_log.write_text(
                "\n".join([
                    '{"event":"step_update","step_update":{"step_index":0,"tool_name":"read_file","arguments":{"path":"src/bar.ts"},"state":"DONE"}}',
                    '{"event":"step_update","step_update":{"step_index":2,"tool_name":"edit_file","arguments":{"path":"src/baz.ts"},"state":"RUNNING"}}',
                ]) + "\n",
                encoding="utf-8",
            )
            eng._set_lane_info("evp", "E-01", round_num=1, phase="worker", harness="codex", worker_log=str(codex_log))
            eng._set_lane_info("evp", "E-02", round_num=2, phase="worker", harness="agy", worker_log=str(agy_log))
            ov3 = client.get("/api/overview?compact=1").json()
            lanes_by_id = {ln["batch_id"]: ln for ln in ov3["projects"][0]["active_lanes"]}
            self.assertGreaterEqual(lanes_by_id["E-01"]["live_step"], 3)
            self.assertIn("foo.ts", lanes_by_id["E-01"]["live_last_action"])
            self.assertEqual(lanes_by_id["E-02"]["live_step"], 3)
            self.assertIn("baz.ts", lanes_by_id["E-02"]["live_last_action"])
            eng._clear_lane_info("evp", "E-01")
            eng._clear_lane_info("evp", "E-02")

            # 4. Supervisor binding & native Event Inbox long-poll wakeup
            sup_res = client.post(
                "/api/projects/evp/supervisor",
                json={"supervisor_agent": "antigravity", "supervisor_model": "flash", "supervisor_session_id": "conv-123"},
            )
            self.assertEqual(sup_res.status_code, 200)
            self.assertEqual(sup_res.json()["supervisor_session_id"], "conv-123")
            self.assertIn("mho_watch_events", sup_res.json()["prompt"])

            seq_before = eng.store.latest_event_seq("evp")
            wait_box: dict[str, Any] = {}

            def _waiter() -> None:
                wait_box["res"] = eng.wait_for_project_events("evp", after_seq=seq_before, timeout=5.0)

            th = threading.Thread(target=_waiter, daemon=True)
            th.start()
            time.sleep(0.15)
            eng._emit_project_event("evp", "round_merged", "R1 merged", summary="Merged E-01", severity="success")
            th.join(timeout=3.0)
            self.assertFalse(th.is_alive())
            w_res = wait_box["res"]
            self.assertFalse(w_res["timed_out"])
            self.assertEqual(len(w_res["events"]), 1)
            self.assertEqual(w_res["events"][0]["kind"], "round_merged")

    def test_v180_pstack_playbooks_worker_auditor_prompts_and_supervisor_synergy(self) -> None:
        from fastapi.testclient import TestClient
        from orchestrator.playbooks import normalize_playbook, resolve_effective_playbook
        from orchestrator.prompts import build_auditor_prompt, build_worker_prompt
        from orchestrator.web import create_app

        # 1. Playbook normalization & auto inference
        self.assertEqual(normalize_playbook("bugfix"), "bug-fix")
        self.assertEqual(normalize_playbook("Refactor"), "refactoring")
        self.assertEqual(normalize_playbook("unknown-xyz"), "auto")
        self.assertEqual(resolve_effective_playbook("tdd", "feature", "修复崩溃"), "tdd")
        self.assertEqual(resolve_effective_playbook("auto", "perf-issue", "新增按钮"), "perf-issue")
        self.assertEqual(resolve_effective_playbook("auto", "auto", "修复 Product Launch 错绑 bug"), "bug-fix")
        self.assertEqual(resolve_effective_playbook("auto", "auto", "重构状态管理并清理死代码"), "refactoring")
        self.assertEqual(resolve_effective_playbook("auto", "auto", "像素级视觉对齐表格样式"), "visual-parity")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "ps-repo"
            repo.mkdir()
            self._init_git_repo(repo)
            cfg_file = root / "config.yaml"
            cfg_file.write_text("server:\n  host: 127.0.0.1\n  port: 8787\nprojects: {}\n", encoding="utf-8")
            app = create_app(str(cfg_file))
            eng: OrchestratorEngine = app.state.engine
            client = TestClient(app)

            # 2. /api/playbooks exposes all 7 playbook entries and pstack_info
            pb_res = client.get("/api/playbooks")
            self.assertEqual(pb_res.status_code, 200)
            pb_ids = [x["id"] for x in pb_res.json()["playbooks"]]
            self.assertEqual(pb_ids, ["auto", "feature", "bug-fix", "refactoring", "perf-issue", "visual-parity", "tdd"])
            self.assertIn("installed", pb_res.json()["pstack_info"])

            # 3. Project upsert persists pstack_discipline & default_playbook; batch update persists playbook
            up = client.post(
                "/api/projects",
                json={
                    "id": "psdemo",
                    "name": "Pstack Demo",
                    "repo_path": str(repo),
                    "pstack_discipline": True,
                    "default_playbook": "refactoring",
                },
            )
            self.assertEqual(up.status_code, 200, up.text)
            self.assertTrue(up.json()["pstack_discipline"])
            self.assertEqual(up.json()["default_playbook"], "refactoring")

            client.post(
                "/api/projects/psdemo/batches",
                json={
                    "batches": [
                        {"id": "P-01", "title": "Fix parser crash", "module": "core", "role": "backend", "playbook": "bug-fix", "allowed_paths": ["app.txt"]},
                    ]
                },
            )
            bu = client.post("/api/projects/psdemo/batches/P-01", json={"playbook": "tdd"})
            self.assertEqual(bu.status_code, 200)
            self.assertEqual(bu.json()["items"][0]["playbook"], "tdd")

            # 4. Worker & Auditor prompts inject pstack charter + active playbook when enabled, omit when disabled
            proj = eng.cfg.projects["psdemo"]
            st = eng.store.load_project_state(proj)
            st.next_slice = "Add regression test for edge case"
            metrics = {"git": {"branch": "main", "head": "abc1234"}, "hard_gates_passed": True, "summary": {}}
            wp_on = build_worker_prompt(proj, st, metrics, 1, 30, worker_harness="codex", playbook="tdd")
            ap_on = build_auditor_prompt(proj, st, metrics, metrics, "+foo", True, [], "codex", "ok", playbook="tdd")
            self.assertIn("Active Playbook: `tdd`", wp_on)
            self.assertIn("Laziness Protocol", wp_on)
            self.assertIn("pstack Quality & Playbook Audit Lens (Active Playbook: `tdd`)", ap_on)

            proj.pstack_discipline = False
            wp_off = build_worker_prompt(proj, st, metrics, 1, 30, worker_harness="codex", playbook="tdd")
            ap_off = build_auditor_prompt(proj, st, metrics, metrics, "+foo", True, [], "codex", "ok", playbook="tdd")
            self.assertNotIn("Engineering Playbook & Discipline", wp_off)
            self.assertNotIn("pstack Quality & Playbook Audit Lens", ap_off)

            # 5. Supervisor binding respects use_pstack toggle
            sup_on = client.post(
                "/api/projects/psdemo/supervisor",
                json={"supervisor_agent": "antigravity", "supervisor_model": "flash", "use_pstack": True},
            ).json()
            self.assertTrue(sup_on["supervisor_use_pstack"])
            self.assertIn("Attack-the-Premise", sup_on["prompt"])

            sup_off = client.post(
                "/api/projects/psdemo/supervisor",
                json={"supervisor_agent": "antigravity", "supervisor_model": "flash", "use_pstack": False},
            ).json()
            self.assertFalse(sup_off["supervisor_use_pstack"])
            self.assertNotIn("Attack-the-Premise", sup_off["prompt"])

    def test_v190_factory_kpis_lane_micro_tail_needs_you_resolve_and_blueprint(self) -> None:
        import json as _json
        from datetime import datetime
        from fastapi.testclient import TestClient
        from orchestrator.batches import read_decisions_tsv
        from orchestrator.models import RoundRecord
        from orchestrator.web import create_app

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "factory-app"
            repo.mkdir()
            self._init_git_repo(repo)
            (repo / "requirements.txt").write_text("pytest\n", encoding="utf-8")
            (repo / "package.json").write_text(
                _json.dumps({"name": "factory-app", "scripts": {"build": "vite build", "test": "vitest run"}}),
                encoding="utf-8",
            )
            cfg_file = root / "config.yaml"
            cfg_file.write_text("server:\n  host: 127.0.0.1\n  port: 8787\nprojects: {}\n", encoding="utf-8")
            app = create_app(str(cfg_file))
            eng: OrchestratorEngine = app.state.engine
            client = TestClient(app)

            # 1. Natural-language 0-Token Factory Blueprint synthesizer
            bp_res = client.post(
                "/api/factory/blueprint",
                json={
                    "prompt": "修复全栈核心回归 bug，明早 7:30 前 4 路并发收口",
                    "repo_path": str(repo),
                },
            )
            self.assertEqual(bp_res.status_code, 200, bp_res.text)
            bp = bp_res.json()
            self.assertEqual(bp["playbook"], "bug-fix")
            self.assertEqual(bp["cutoff_time"], "07:30")
            self.assertEqual(bp["max_parallel_batches"], 4)
            self.assertEqual(bp["preset"], "fullstack_py_node")
            self.assertTrue(bp["repo_exists"])
            self.assertEqual(len(bp["workflow"]), 5)
            gate_names = [g["name"] for g in bp["gate_commands"]]
            self.assertIn("unit_tests", gate_names)
            self.assertNotEqual(bp["roles"]["backend_worker"], bp["roles"]["backend_auditor"])
            self.assertNotEqual(bp["roles"]["frontend_worker"], bp["roles"]["frontend_auditor"])

            # Create project from blueprint
            up = client.post(
                "/api/projects",
                json={
                    "id": "fac1",
                    "name": bp["name"],
                    "repo_path": str(repo),
                    "preset": bp["preset"],
                    "gate_commands": bp["gate_commands"],
                    "max_parallel_batches": bp["max_parallel_batches"],
                    "cutoff_time": bp["cutoff_time"],
                    "default_playbook": bp["playbook"],
                },
            )
            self.assertEqual(up.status_code, 200, up.text)

            # Seed 2 merged rounds (1 today) + 1 rolled-back round + 1 cancelled round (excluded from rate)
            today_iso = datetime.now().strftime("%Y-%m-%dT10:00:00+08:00")
            for rid, merged, used, verdict_s, fin in (
                (1, True, True, "continue", today_iso),
                (2, True, True, "continue", "2026-01-01T10:00:00+08:00"),
                (3, False, True, "correct", today_iso),
                (4, False, True, "cancelled", today_iso),
            ):
                eng.store.append_run(
                    RoundRecord(
                        round_id=rid,
                        project_id="fac1",
                        started_at=fin,
                        finished_at=fin,
                        duration_seconds=30.0,
                        worker_harness="dsh",
                        auditor_harness="agy",
                        head_before="aaaa111",
                        head_after="bbbb222" if merged else "aaaa111",
                        worker_exit_code=0,
                        worker_timed_out=False,
                        quota_hit=False,
                        regressions=[],
                        worker_log="",
                        auditor_log="",
                        worktree_used=used,
                        worktree_merged=merged,
                        progress_made=merged,
                        verdict={"verdict": verdict_s, "progress_pct": 50},
                    )
                )

            # Seed batches including 2 blocked batches for Needs-You inbox
            client.post(
                "/api/projects/fac1/batches",
                json={
                    "batches": [
                        {"id": "F-01", "title": "Fix auth", "role": "backend", "status": "blocked", "consecutive_failures": 3, "last_error": "Assertion failed"},
                        {"id": "F-02", "title": "Fix chart", "role": "frontend", "status": "blocked", "consecutive_failures": 2, "last_error": "Timeout"},
                        {"id": "F-03", "title": "Polish UI", "role": "frontend", "status": "pending"},
                    ]
                },
            )

            # 2. Micro-terminal live_tail & live_modified_count on active_lanes + factory_kpis & needs_you_items
            codex_log = root / "lane_codex.log"
            codex_log.write_text(
                "\n".join([
                    '{"type":"item.started","item":{"type":"command_execution","command":"npm run test"}}',
                    '{"type":"item.completed","item":{"type":"command_execution","command":"npm run test","exit_code":0}}',
                    '{"type":"item.completed","item":{"type":"file_change","changes":[{"path":"src/auth.ts"}]}}',
                ]) + "\n",
                encoding="utf-8",
            )
            (repo / "app.txt").write_text("modified-for-telemetry\n", encoding="utf-8")
            eng._set_lane_info("fac1", "F-03", round_num=5, phase="worker", harness="codex", worker_log=str(codex_log), worktree_dir=str(repo))

            ov = client.get("/api/overview?compact=1").json()
            fk = ov["factory_kpis"]
            self.assertEqual(fk["merged_count"], 2)
            self.assertEqual(fk["reverted_count"], 1)
            self.assertEqual(fk["today_merged"], 1)
            self.assertAlmostEqual(fk["merge_rate_pct"], 66.7, places=1)
            self.assertAlmostEqual(fk["rollback_rate_pct"], 33.3, places=1)
            self.assertEqual(fk["needs_you_count"], 2)
            self.assertEqual(fk["active_lanes"], 1)
            self.assertEqual(len(ov["needs_you_items"]), 2)

            ln0 = ov["projects"][0]["active_lanes"][0]
            self.assertGreaterEqual(len(ln0["live_tail"]), 2)
            self.assertTrue(any("$ npm run test" in x for x in ln0["live_tail"]))
            self.assertTrue(any("[edit] auth.ts" in x for x in ln0["live_tail"]))
            self.assertGreaterEqual(ln0["live_modified_count"], 1)
            eng._clear_lane_info("fac1", "F-03")

            # 3. Needs-You resolver endpoints: arena, skip_done, retry, retry_all
            r_arena = client.post(
                "/api/projects/fac1/needs-you/resolve",
                json={"action": "arena", "batch_id": "F-01", "steering": "Try dual arena"},
            )
            self.assertEqual(r_arena.status_code, 200)
            self.assertEqual(r_arena.json()["resolved_batches"], ["F-01"])
            b_after1 = {b["id"]: b for b in client.get("/api/projects/fac1/batches").json()["items"]}
            self.assertEqual(b_after1["F-01"]["status"], "pending")
            self.assertEqual(b_after1["F-01"]["strategy"], "arena_race")

            r_skip = client.post(
                "/api/projects/fac1/needs-you/resolve",
                json={"action": "skip_done", "batch_id": "F-02"},
            )
            self.assertEqual(r_skip.status_code, 200)
            b_after2 = {b["id"]: b for b in client.get("/api/projects/fac1/batches").json()["items"]}
            self.assertEqual(b_after2["F-02"]["status"], "done")
            self.assertEqual(b_after2["F-02"]["last_commit"], "human-approved")

            # Re-block F-01 and test retry_all
            client.post("/api/projects/fac1/batches/F-01", json={"status": "blocked"})
            r_all = client.post("/api/projects/fac1/needs-you/resolve", json={"action": "retry_all"})
            self.assertEqual(r_all.status_code, 200)
            self.assertEqual(r_all.json()["resolved_batches"], ["F-01"])
            b_after3 = {b["id"]: b for b in client.get("/api/projects/fac1/batches").json()["items"]}
            self.assertEqual(b_after3["F-01"]["status"], "pending")

            # Verify decisions.tsv audit trail & native human_resolved event
            dec_rows = read_decisions_tsv(eng.store.project_dir("fac1"))
            self.assertGreaterEqual(len(dec_rows), 3)
            evts = client.get("/api/projects/fac1/events?after_seq=0").json()["events"]
            self.assertTrue(any(e["kind"] == "human_resolved" for e in evts))

    def test_v110_zero_test_guard_p2_convergence_r2_arbitration_and_sanitized_patch_resume(self) -> None:
        import subprocess
        import sys
        from orchestrator.adapters import RunOutcome
        from orchestrator.batches import read_decisions_tsv
        from orchestrator.gates.generic_gate import (
            infer_zero_test_check_kind,
            run_command_gate,
            verify_nonzero_tests_output,
        )
        from orchestrator.models import AuditorVerdict, GateCommandConfig, RoleSlotConfig, RoutingPolicy
        from orchestrator.review_convergence import (
            apply_p2_convergence_gate,
            detect_review_oscillation,
            steering_requests_fresh_start,
        )
        from orchestrator.worktree import (
            RoundWorktree,
            contains_sensitive_text,
            is_patch_safe_path,
            sanitize_patch_text,
        )

        # ---- Pillar 1: Zero-Test Output Guard ----
        self.assertEqual(infer_zero_test_check_kind("ut", ["python", "-m", "unittest", "discover"]), "unittest")
        self.assertEqual(infer_zero_test_check_kind("fe", ["npx.cmd", "vitest", "run"]), "node")
        self.assertEqual(infer_zero_test_check_kind("mvn", ["mvn", "test"]), "maven")
        self.assertEqual(infer_zero_test_check_kind("build", ["npm.cmd", "run", "build"]), "")
        self.assertEqual(infer_zero_test_check_kind("pre__related_pregate", ["npx", "vitest", "related", "--passWithNoTests"]), "")

        self.assertFalse(verify_nonzero_tests_output("maven", "Tests run: 0, Failures: 0, Errors: 0, Skipped: 0")[0])
        self.assertFalse(verify_nonzero_tests_output("maven", "Tests run: 4, Failures: 0, Errors: 0, Skipped: 4")[0])
        self.assertTrue(verify_nonzero_tests_output("maven", "Tests run: 12, Failures: 0, Errors: 0, Skipped: 1")[0])
        self.assertFalse(verify_nonzero_tests_output("node", "ℹ tests 0\nℹ pass 0")[0])
        self.assertTrue(verify_nonzero_tests_output("node", "Test Files  2 passed\nTests  18 passed")[0])
        self.assertFalse(verify_nonzero_tests_output("unittest", "Ran 0 tests in 0.000s\n\nOK")[0])
        self.assertFalse(verify_nonzero_tests_output("unittest", "Ran 2 tests in 0.01s\n\nOK (skipped=2)")[0])
        self.assertTrue(verify_nonzero_tests_output("unittest", "Ran 5 tests in 0.05s\n\nOK")[0])
        self.assertFalse(verify_nonzero_tests_output("pytest", "collected 0 items\nno tests ran in 0.01s")[0])
        self.assertTrue(verify_nonzero_tests_output("pytest", "9 passed in 0.21s")[0])
        self.assertFalse(verify_nonzero_tests_output("go", "?   example.com/pkg [no test files]")[0])
        self.assertTrue(verify_nonzero_tests_output("go", "--- PASS: TestFoo (0.00s)\nPASS\nok  example.com/pkg 0.01s")[0])
        self.assertFalse(verify_nonzero_tests_output("cargo", "test result: ok. 0 passed; 0 failed")[0])
        self.assertTrue(verify_nonzero_tests_output("cargo", "test result: ok. 7 passed; 0 failed")[0])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "v110-repo"
            repo.mkdir()
            self._init_git_repo(repo)
            (repo / "tests").mkdir()
            # All-skipped tests dir: `python -m unittest discover -s tests` exits 0 with `OK (skipped=1)` -> MUST be blocked!
            (repo / "tests" / "test_skip_only.py").write_text(
                "import unittest\nclass S(unittest.TestCase):\n    @unittest.skip('placeholder')\n    def test_skip(self):\n        pass\n",
                encoding="utf-8",
            )
            proj_zt = ProjectConfig(
                id="zt",
                name="ZeroTest",
                repo_path=str(repo),
                gate_commands=[
                    GateCommandConfig(
                        name="unit_tests",
                        command=[sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                        cwd=".",
                    )
                ],
            )
            m_zero = run_command_gate(proj_zt, run_scripts=True)
            self.assertEqual(m_zero["details"]["commands"]["unit_tests"]["exit_code"], 0)
            self.assertFalse(m_zero["hard_gates_passed"])
            self.assertTrue(m_zero["details"]["commands"]["unit_tests"]["zero_tests"])
            self.assertEqual(m_zero["summary"]["zero_tests_failed_count"], 1)
            self.assertTrue(any("zero-test guard" in b for b in m_zero["hard_gate_blockers"]))

            # Replace with 1 real passing test -> passes with test_evidence!
            (repo / "tests" / "test_skip_only.py").unlink()
            (repo / "tests" / "test_real.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "add real test"], cwd=str(repo), check=True, capture_output=True)
            m_ok = run_command_gate(proj_zt, run_scripts=True)
            self.assertTrue(m_ok["hard_gates_passed"])
            self.assertFalse(m_ok["details"]["commands"]["unit_tests"]["zero_tests"])
            self.assertEqual(m_ok["details"]["commands"]["unit_tests"]["test_evidence"], "unittest passed=1")

            # ---- Pillar 2a: P0/P1/P2 Severity Convergence & Oscillation Detection ----
            v_p2 = AuditorVerdict.from_dict(
                {
                    "verdict": "correct",
                    "progress_pct": 60,
                    "progress_range": "55%-65%",
                    "drift_detected": True,
                    "next_slice": "next",
                    "correction_prompt": "[P2] 变量名可更语义化",
                    "reason": "仅剩命名微调建议",
                    "blocking_reason": "",
                    "findings": [{"level": "warn", "severity": "P2", "title": "命名建议", "detail": "可将 tmp 改为 cacheKey"}],
                }
            )
            conv_p2 = apply_p2_convergence_gate(v_p2, hard_gates_passed=True, regressions=[], has_code_change=True, enabled=True)
            self.assertTrue(conv_p2["overridden"])
            self.assertEqual(v_p2.verdict, "continue")
            self.assertEqual(v_p2.correction_prompt, "")
            self.assertTrue(any("cacheKey" in x for x in v_p2.parked_followups))

            v_p1 = AuditorVerdict.from_dict(
                {
                    "verdict": "correct",
                    "progress_pct": 60,
                    "progress_range": "55%-65%",
                    "drift_detected": False,
                    "next_slice": "next",
                    "correction_prompt": "[P1] 缺少空数组边界处理",
                    "reason": "存在 P1 规格缺陷",
                    "blocking_reason": "",
                    "findings": [{"level": "warn", "severity": "P1", "title": "边界缺失", "detail": "空输入抛异常"}],
                }
            )
            conv_p1 = apply_p2_convergence_gate(v_p1, hard_gates_passed=True, regressions=[], has_code_change=True, enabled=True)
            self.assertFalse(conv_p1["overridden"])
            self.assertEqual(v_p1.verdict, "correct")

            osc_hit, osc_msg = detect_review_oscillation(
                [
                    {"round": 1, "auditor": "agy", "summary": "缺少边界校验", "blocking_issues": ["[P1] 缺少分页游标校验"], "diff_insertions": 40, "hard_gates_passed": True},
                    {"round": 2, "auditor": "agy", "summary": "上次退回已修复，但希望补文档注释", "blocking_issues": ["[P1] 缓存过期时间戳格式需扩展国际化"], "diff_insertions": 64, "hard_gates_passed": True},
                ]
            )
            self.assertTrue(osc_hit, osc_msg)
            self.assertTrue(steering_requests_fresh_start("请忽略旧补丁，从零重写"))
            self.assertFalse(steering_requests_fresh_start("请修复边界用例"))

            # ---- Pillar 3a: Sanitized Patch Persistence & Private-Key Fail-Closed ----
            self.assertFalse(is_patch_safe_path(".env.local"))
            self.assertFalse(is_patch_safe_path("certs/prod.pem"))
            self.assertTrue(is_patch_safe_path("src/engine/calc.py"))
            fake_sk = "sk-" + "a1b2c3d4e5f6g7h8i9j0"
            san_txt, red_n, still_sens = sanitize_patch_text(f"+API_KEY = '{fake_sk}'\n")
            self.assertFalse(still_sens)
            self.assertEqual(red_n, 1)
            self.assertNotIn(fake_sk, san_txt)
            self.assertIn("<REDACTED_SK_KEY>", san_txt)
            fake_pk_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
            _, _, pk_sens = sanitize_patch_text(f"+{fake_pk_hdr}\n+MIIE...\n")
            self.assertTrue(pk_sens)
            self.assertTrue(contains_sensitive_text(fake_sk))

            # ---- Pillar 2b + 3b: End-to-End Auto `git apply --index` Resume + R2 Heterogeneous Deadlock Arbitration ----
            cfg = OrchestratorConfig(
                base_dir=str(root),
                schema_path=str(Path(__file__).resolve().parent.parent / "schemas" / "auditor_verdict.schema.json"),
                server=ServerConfig(),
                guardrails=GuardrailsConfig(
                    worktree_isolation=True,
                    round_cooldown_seconds=0,
                    review_convergence_mode=True,
                    auto_arbitrate_on_review_deadlock=True,
                    resume_from_blocked_patch=True,
                ),
                harnesses=HarnessesConfig(),
                projects={
                    "arb": ProjectConfig(
                        id="arb",
                        name="Arbitration Demo",
                        repo_path=str(repo),
                        gate_commands=[
                            GateCommandConfig(
                                name="unit_tests",
                                command=[sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                                cwd=".",
                            )
                        ],
                        routing=RoutingPolicy(
                            mode="role_heterogeneous",
                            strict_heterogeneous=True,
                            primary_worker="dsh",
                            escalation_worker="codex",
                            auditor_pool=["agy", "codex", "dsh"],
                            backend_worker=RoleSlotConfig(harness="dsh"),
                            frontend_worker=RoleSlotConfig(harness="agy"),
                            fallback_worker=RoleSlotConfig(harness="codex"),
                            backend_auditor=RoleSlotConfig(harness="agy"),
                            frontend_auditor=RoleSlotConfig(harness="codex"),
                        ),
                    )
                },
            )
            eng = OrchestratorEngine(cfg)
            eng._installed_map = lambda: {"dsh": True, "agy": True, "codex": True, "zcode": False}  # type: ignore[method-assign]

            worker_calls: list[dict[str, Any]] = []
            auditor_calls: list[str] = []

            def fake_run_worker(**kwargs: Any) -> RunOutcome:
                wt_repo = Path(kwargs["repo_path"])
                prompt_text = str(kwargs["prompt_text"])
                call_idx = len(worker_calls) + 1
                staged_before = subprocess.run(
                    ["git", "-C", str(wt_repo), "diff", "--cached", "--name-only"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                worker_calls.append({"call": call_idx, "staged_before": staged_before, "prompt": prompt_text})
                if call_idx == 1:
                    # Round 1 writes feature.py (including a fake secret that must be redacted on rollback!)
                    (wt_repo / "feature.py").write_text(f"VALUE = 1\nTOKEN_HINT = '{fake_sk}'\n", encoding="utf-8")
                else:
                    # Round 2 sees auto-applied staged feature.py and surgically upgrades VALUE = 2!
                    self.assertIn("feature.py", staged_before)
                    self.assertIn("Auto-Resumed Blocked Patch", prompt_text)
                    (wt_repo / "feature.py").write_text("VALUE = 2\nSAFE = True\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(wt_repo), "add", "feature.py"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(wt_repo), "commit", "-m", f"feat: attempt {call_idx}"], check=True, capture_output=True)
                return RunOutcome(
                    harness=kwargs["harness"],
                    exit_code=0,
                    timed_out=False,
                    cancelled=False,
                    quota_hit=False,
                    log_path=str(kwargs["log_path"]),
                    output_text="done",
                )

            def fake_run_auditor(**kwargs: Any) -> RunOutcome:
                h = str(kwargs["harness"])
                auditor_calls.append(h)
                if len(auditor_calls) == 1:
                    # Round 1 R1 auditor (`agy`) rejects with P1 issue -> triggers rollback + sanitized patch export
                    return RunOutcome(
                        harness=h,
                        exit_code=0,
                        timed_out=False,
                        cancelled=False,
                        quota_hit=False,
                        log_path=str(kwargs["log_path"]),
                        output_text="{}",
                        structured_json={
                            "verdict": "correct",
                            "progress_pct": 40,
                            "progress_range": "35%-45%",
                            "drift_detected": False,
                            "next_slice": "Fix VALUE boundary",
                            "correction_prompt": "[P1] 分页游标边界校验尚未补齐",
                            "reason": "缺少游标边界校验",
                            "blocking_reason": "",
                            "slice_difficulty": "routine",
                            "recommended_worker": "auto",
                            "findings": [{"level": "warn", "severity": "P1", "title": "游标边界", "detail": "缺少分页游标校验"}],
                            "parked_followups": [],
                        },
                    )
                if len(auditor_calls) == 2:
                    # Round 2 R1 auditor (`agy`) moves the goalposts -> triggers R2 heterogeneous arbitrator (`codex`)!
                    return RunOutcome(
                        harness=h,
                        exit_code=0,
                        timed_out=False,
                        cancelled=False,
                        quota_hit=False,
                        log_path=str(kwargs["log_path"]),
                        output_text="{}",
                        structured_json={
                            "verdict": "correct",
                            "progress_pct": 65,
                            "progress_range": "60%-70%",
                            "drift_detected": False,
                            "next_slice": "Extra red-team",
                            "correction_prompt": "[P1] 需新增国际化多时区格式化方案",
                            "reason": "上次退回已修复，但新增国际化格式化要求",
                            "blocking_reason": "",
                            "slice_difficulty": "routine",
                            "recommended_worker": "auto",
                            "findings": [{"level": "warn", "severity": "P1", "title": "移动球门", "detail": "缓存国际化时区格式未扩展"}],
                            "parked_followups": [],
                        },
                    )
                # Call 3: R2 Independent Heterogeneous Arbitrator MUST be 3rd party (`codex`, neither `dsh` nor `agy`)!
                self.assertEqual(h, "codex")
                self.assertIn("R2 Independent Heterogeneous Arbitrator", str(kwargs["prompt_text"]))
                return RunOutcome(
                    harness=h,
                    exit_code=0,
                    timed_out=False,
                    cancelled=False,
                    quota_hit=False,
                    log_path=str(kwargs["log_path"]),
                    output_text="{}",
                    structured_json={
                        "verdict": "continue",
                        "progress_pct": 80,
                        "progress_range": "75%-85%",
                        "drift_detected": False,
                        "next_slice": "Proceed to next slice",
                        "correction_prompt": "",
                        "reason": "L1 硬门禁与实测用例全绿，前序游标边界已闭环，一审最新要求属移动球门",
                        "blocking_reason": "",
                        "slice_difficulty": "routine",
                        "recommended_worker": "auto",
                        "findings": [{"level": "pass", "severity": "info", "title": "仲裁通过", "detail": "核心验收全部满足"}],
                        "parked_followups": ["[P2] 国际化时区格式化可在后续专项处理"],
                    },
                )

            eng.harnesses.run_worker = fake_run_worker  # type: ignore[method-assign]
            eng.harnesses.run_auditor = fake_run_auditor  # type: ignore[method-assign]

            # Round 1: rolls back, saves REDACTED salvage patch (zero raw secret on disk!)
            r1 = eng.run_single_round("arb")
            self.assertFalse(r1.worktree_merged)
            self.assertEqual(r1.verdict["verdict"], "correct")
            st1 = eng.store.load_project_state(cfg.projects["arb"])
            self.assertTrue(st1.last_patch_file and Path(st1.last_patch_file).is_file())
            patch_disk_txt = Path(st1.last_patch_file).read_text(encoding="utf-8")
            self.assertNotIn(fake_sk, patch_disk_txt)
            self.assertIn("<REDACTED_SK_KEY>", patch_disk_txt)
            self.assertFalse((repo / "feature.py").exists())  # main stayed 100% clean!

            # Round 2: auto-applies patch via `git apply --index`, R1 moves goalposts, R2 (`codex`) arbitrates & merges!
            r2 = eng.run_single_round("arb")
            self.assertEqual(r2.salvage_patch_mode, "applied_index")
            self.assertTrue(r2.worktree_merged)
            self.assertEqual(r2.verdict["verdict"], "continue")
            self.assertEqual(r2.arbitration.get("arbitrator"), "codex")
            self.assertEqual(r2.arbitration.get("ruling"), "release")
            self.assertTrue(any("国际化时区" in p for p in r2.verdict.get("parked_followups", [])))
            self.assertTrue((repo / "feature.py").is_file())
            self.assertIn("VALUE = 2", (repo / "feature.py").read_text(encoding="utf-8"))
            self.assertEqual(auditor_calls, ["agy", "agy", "codex"])

            # Verify decisions.tsv & native events recorded both patch_resumed and deadlock_arbitrated
            evts_arb = eng.get_project_events("arb", after_seq=0)["events"]
            ev_kinds = {e["kind"] for e in evts_arb}
            self.assertIn("patch_resumed", ev_kinds)
            self.assertIn("deadlock_arbitrated", ev_kinds)
            decs = read_decisions_tsv(eng.store.project_dir("arb"))
            self.assertTrue(any(d["result"] == "patch_resumed" for d in decs))
            self.assertTrue(any(d["result"] == "arbitrated_merge" for d in decs))

    def test_v111_project_brain_survey_verify_e2e_supervised_merge_dag_and_bombadil(self) -> None:
        """v1.11.0: Project Brain + Codebase Survey, Playwright UI gate, Supervised Approval Merge + Auto-DAG, and Bombadil Fuzzing."""
        from fastapi.testclient import TestClient
        import sys
        from unittest.mock import patch

        from orchestrator.batches import save_batches
        from orchestrator.bombadil_runner import parse_bombadil_output
        from orchestrator.brain import (
            append_brain_entry,
            generate_codebase_survey,
            load_brain_entries,
            query_relevant_brain,
            render_brain_prompt_section,
        )
        from orchestrator.models import BatchItem, VerifyProfileConfig
        from orchestrator.verify_e2e import should_run_verify_profile
        from orchestrator.web import create_app

        # 1. Bombadil output parser (JSON trace file + text shrunk counterexample)
        with tempfile.TemporaryDirectory() as btd:
            trace_p = Path(btd) / "trace.json"
            trace_p.write_text(
                json.dumps(
                    {
                        "violations": [
                            {
                                "property": "no_unhandled_error",
                                "error": "TypeError: Cannot read properties of undefined",
                                "steps": [
                                    "click #open-settings",
                                    "type #limit-input -1",
                                    "click #save-btn",
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            parsed_j = parse_bombadil_output("", trace_path=trace_p)
            self.assertEqual(parsed_j["violations_count"], 1)
            self.assertEqual(parsed_j["violations"][0]["property"], "no_unhandled_error")
            self.assertEqual(len(parsed_j["violations"][0]["minimal_steps"]), 3)

        text_out = (
            "Property layout_no_overflow violated\n"
            "Minimal counterexample:\n"
            "1. Click button 'Export'\n"
            "2. Press Escape\n"
        )
        parsed_t = parse_bombadil_output(text_out)
        self.assertEqual(parsed_t["violations_count"], 1)
        self.assertIn("Click button 'Export'", parsed_t["violations"][0]["minimal_steps"])

        # 2. Playwright should_run_verify_profile scoping
        vp_on = VerifyProfileConfig(enabled=True, base_url="http://127.0.0.1:5173", routes=["/"])
        vp_off = VerifyProfileConfig(enabled=False, base_url="http://127.0.0.1:5173")
        self.assertFalse(should_run_verify_profile(vp_off, role="frontend", playbook="visual-parity"))
        self.assertFalse(should_run_verify_profile(vp_on, role="backend", playbook="feature"))
        self.assertTrue(should_run_verify_profile(vp_on, role="frontend", playbook="feature"))
        self.assertTrue(should_run_verify_profile(vp_on, role="backend", playbook="visual-parity"))

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            (repo / "src" / "backend").mkdir(parents=True)
            (repo / "src" / "frontend").mkdir(parents=True)
            (repo / "tests").mkdir(parents=True)
            (repo / "package.json").write_text(
                json.dumps({"name": "demo-app", "scripts": {"build": "echo ok", "test": "echo ok"}}),
                encoding="utf-8",
            )
            (repo / "src" / "backend" / "api.py").write_text("def health():\n    return {'ok': True}\n", encoding="utf-8")
            (repo / "src" / "frontend" / "App.tsx").write_text("export const App = () => 'ok';\n", encoding="utf-8")
            (repo / "tests" / "test_api.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (repo / "PROGRESS.md").write_text("# Progress\n- [ ] B-01 backend api\n- [ ] B-02 frontend ui\n", encoding="utf-8")
            self._init_git_repo(repo)

            # 3. Project Brain dedup, Top-5 path scoring, 1500-char prompt budget & Codebase Survey
            pdir = base / "state" / "demo111"
            e1 = append_brain_entry(
                pdir,
                category="invariant",
                title="后端 API 必须保留向后兼容字段",
                body="禁止删除 /api/health 返回的 ok 字段，否则外部探针会失败。",
                paths=["src/backend/api.py"],
                source="human",
            )
            self.assertEqual(e1.hits, 1)
            e1_dup = append_brain_entry(
                pdir,
                category="invariant",
                title="后端 API 必须保留向后兼容字段",
                body="禁止删除 /api/health 返回的 ok 字段，否则外部探针会失败。",
                paths=["src/backend/api.py"],
                source="human",
            )
            self.assertEqual(e1_dup.hits, 2)
            append_brain_entry(
                pdir,
                category="gotcha",
                title="前端主题变量不可硬编码",
                body="src/frontend/App.tsx 必须复用 CSS 变量，避免暗色主题闪烁。",
                paths=["src/frontend/App.tsx"],
                source="auto",
            )
            all_entries = load_brain_entries(pdir)
            self.assertEqual(len(all_entries), 2)
            ranked = query_relevant_brain(pdir, allowed_paths=["src/backend/**"], slice_hint="backend api health", max_entries=5)
            self.assertEqual(ranked[0].id, e1.id)
            section = render_brain_prompt_section(pdir, allowed_paths=["src/backend/**"], slice_hint="backend api", max_chars=1500)
            self.assertIn("Project Brain", section)
            self.assertLessEqual(len(section), 1550)

            survey = generate_codebase_survey(repo, pdir)
            self.assertTrue(Path(survey["architecture_path"]).is_file())
            self.assertIn("architecture.md", survey["architecture_path"])
            self.assertIn("src/backend", survey["markdown"])

            # 4. Full Engine + FastAPI TestClient end-to-end: Supervised Merge, Auto-DAG Blueprint, Playwright G2 block, Bombadil
            cfg_file = base / "config.yaml"
            cfg_file.write_text(
                f"""server:
  host: "127.0.0.1"
  port: 8787
guardrails:
  min_free_disk_gb: 0.1
  worktree_isolation: true
  review_convergence_mode: true
harnesses:
  dsh:
    model: "deepseek-chat"
  agy:
    model: "gemini-4-neon-high"
  codex:
    model: "gpt-6.3-astra"
projects:
  demo111:
    name: "Demo v1.11"
    repo_path: "{str(repo).replace(chr(92), '/')}"
    progress_file: "PROGRESS.md"
    merge_mode: "supervised"
    brain_enabled: true
    verify_profile:
      enabled: true
      base_url: "http://127.0.0.1:5173"
      routes: ["/"]
    routing:
      mode: "role_heterogeneous"
      strict_heterogeneous: true
      primary_worker: "dsh"
      escalation_worker: "codex"
      auditor_pool: ["agy", "codex", "dsh"]
      roles:
        backend_worker:
          harness: "dsh"
        frontend_worker:
          harness: "agy"
        fallback_worker:
          harness: "codex"
        backend_auditor:
          harness: "agy"
        frontend_auditor:
          harness: "codex"
    gate_commands:
      - name: "py_unit"
        command: ["{sys.executable.replace(chr(92), '/')}", "-m", "unittest", "discover", "-s", "tests"]
        cwd: "."
        timeout_seconds: 60
        required: true
""",
                encoding="utf-8",
            )
            app = create_app(str(cfg_file))
            eng = app.state.engine
            eng._installed_map = lambda: {"dsh": True, "agy": True, "codex": True, "zcode": False}  # type: ignore[method-assign]
            client = TestClient(app)

            # 4a. Brain REST API + Survey REST API
            r_survey = client.post("/api/projects/demo111/brain/survey")
            self.assertEqual(r_survey.status_code, 200)
            self.assertTrue(Path(r_survey.json()["architecture_path"]).is_file())

            r_add = client.post(
                "/api/projects/demo111/brain/entries",
                json={
                    "category": "invariant",
                    "title": "API 契约不可破坏",
                    "body": "所有 backend api 改动必须保留 health() 返回字典结构。",
                    "paths": ["src/backend/api.py"],
                },
            )
            self.assertEqual(r_add.status_code, 200)
            added_id = r_add.json()["entry"]["id"]

            r_get_brain = client.get("/api/projects/demo111/brain")
            self.assertEqual(r_get_brain.status_code, 200)
            self.assertTrue(any(x["id"] == added_id for x in r_get_brain.json()["invariants"]))

            # 4b. One-Sentence Auto-DAG Blueprint with "人工审批" -> merge_mode=supervised + suggested_batches
            r_bp = client.post(
                "/api/factory/blueprint",
                json={
                    "prompt": "修复全栈后端接口与前端界面交互，需要人工审批后合入，3路并发",
                    "repo_path": str(repo),
                    "decompose_batches": True,
                },
            )
            self.assertEqual(r_bp.status_code, 200)
            bp_data = r_bp.json()
            self.assertEqual(bp_data["merge_mode"], "supervised")
            self.assertEqual(bp_data["max_parallel_batches"], 3)
            self.assertGreaterEqual(len(bp_data.get("suggested_batches") or []), 2)
            self.assertIn("max_theoretical_parallelism", bp_data.get("suggested_dag") or {})

            # 4c. Playwright UI Verification Gate blocks frontend G2 when console_errors found
            with patch(
                "orchestrator.engine.run_playwright_verify_probe",
                return_value={
                    "enabled": True,
                    "ran": True,
                    "passed": False,
                    "skipped": False,
                    "summary": "Playwright 真机验证失败：1 console.error",
                    "console_errors": ["Uncaught ReferenceError: boom"],
                    "page_errors": [],
                    "failed_requests": [],
                    "screenshots": [],
                },
            ):
                gate_fe_fail = eng._run_gate(
                    eng.cfg.projects["demo111"],
                    run_scripts=True,
                    role="frontend",
                    run_verify_ui=True,
                )
                self.assertFalse(gate_fe_fail["hard_gates_passed"])
                self.assertTrue(any("Playwright" in b for b in gate_fe_fail["hard_gate_blockers"]))
                self.assertFalse(gate_fe_fail["summary"]["verify_e2e_passed"])
                # Backend slice skips Playwright gate cleanly!
                gate_be_ok = eng._run_gate(
                    eng.cfg.projects["demo111"],
                    run_scripts=True,
                    role="backend",
                    run_verify_ui=True,
                )
                self.assertTrue(gate_be_ok["hard_gates_passed"])

            # 4d. End-to-End Supervised Approval Merge (Approve & Reject) + Brain prompt injection
            save_batches(
                eng.cfg.projects["demo111"],
                eng.store.project_dir("demo111"),
                [
                    BatchItem(
                        id="B-01",
                        title="Backend API enhancement",
                        role="backend",
                        goal="Enhance src/backend/api.py",
                        allowed_paths=["src/backend/**", "PROGRESS.md"],
                        merge_mode="inherit",
                    ),
                    BatchItem(
                        id="B-02",
                        title="Frontend theme tweak",
                        role="frontend",
                        goal="Tweak src/frontend/App.tsx",
                        allowed_paths=["src/frontend/**", "PROGRESS.md"],
                        merge_mode="supervised",
                    ),
                ],
            )
            seen_prompts: list[str] = []

            def fake_worker(**kwargs: Any) -> RunOutcome:
                wt_repo = Path(kwargs["repo_path"])
                seen_prompts.append(str(kwargs["prompt_text"]))
                if len(seen_prompts) == 1:
                    (wt_repo / "src" / "backend" / "api.py").write_text(
                        "def health():\n    return {'ok': True, 'v': 2}\n",
                        encoding="utf-8",
                    )
                    subprocess.run(["git", "-C", str(wt_repo), "add", "src/backend/api.py"], check=True, capture_output=True)
                else:
                    (wt_repo / "src" / "frontend" / "App.tsx").write_text(
                        "export const App = () => 'v2';\n",
                        encoding="utf-8",
                    )
                    subprocess.run(["git", "-C", str(wt_repo), "add", "src/frontend/App.tsx"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(wt_repo), "commit", "-m", f"feat: step {len(seen_prompts)}"], check=True, capture_output=True)
                return RunOutcome(
                    harness=kwargs["harness"],
                    exit_code=0,
                    timed_out=False,
                    cancelled=False,
                    quota_hit=False,
                    log_path=str(kwargs["log_path"]),
                    output_text="ok",
                )

            def fake_auditor(**kwargs: Any) -> RunOutcome:
                return RunOutcome(
                    harness=kwargs["harness"],
                    exit_code=0,
                    timed_out=False,
                    cancelled=False,
                    quota_hit=False,
                    log_path=str(kwargs["log_path"]),
                    output_text="{}",
                    structured_json={
                        "verdict": "continue",
                        "progress_pct": 50,
                        "progress_range": "45%-55%",
                        "drift_detected": False,
                        "next_slice": "next",
                        "correction_prompt": "",
                        "reason": "代码清晰且硬门禁通过",
                        "blocking_reason": "",
                        "slice_difficulty": "routine",
                        "recommended_worker": "auto",
                        "findings": [{"level": "pass", "severity": "info", "title": "验收通过", "detail": "一切正常"}],
                        "parked_followups": [],
                    },
                )

            eng.harnesses.run_worker = fake_worker  # type: ignore[method-assign]
            eng.harnesses.run_auditor = fake_auditor  # type: ignore[method-assign]

            # Round 1 (B-01 backend): Brain injected, worktree branch held in awaiting_approval, main untouched!
            r1 = eng.run_single_round("demo111", batch_id="B-01")
            self.assertIn("Project Brain", seen_prompts[0])
            self.assertIn("API 契约不可破坏", seen_prompts[0])
            self.assertFalse(r1.worktree_merged)
            self.assertNotIn("'v': 2", (repo / "src" / "backend" / "api.py").read_text(encoding="utf-8"))

            ov1 = client.get("/api/overview").json()
            ny_items = [x for x in ov1["needs_you_items"] if x["project_id"] == "demo111" and x["kind"] == "pending_approval"]
            self.assertEqual(len(ny_items), 1)
            ap1_id = ny_items[0]["approval_id"]
            ap1_branch = ny_items[0]["branch_name"]
            self.assertEqual(ny_items[0]["batch_id"], "B-01")

            # Approve via REST -> merges into main, deletes temp branch, marks B-01 done!
            r_app = client.post(f"/api/projects/demo111/approvals/{ap1_id}/approve")
            self.assertEqual(r_app.status_code, 200)
            self.assertTrue(r_app.json()["approved"])
            self.assertIn("'v': 2", (repo / "src" / "backend" / "api.py").read_text(encoding="utf-8"))
            branches_after = subprocess.run(
                ["git", "-C", str(repo), "branch", "--list", ap1_branch],
                capture_output=True,
                text=True,
            ).stdout.strip()
            self.assertEqual(branches_after, "")

            # Round 2 (B-02 frontend with passing Playwright probe) -> held, then REJECTED with steering -> Brain gotcha recorded!
            with patch(
                "orchestrator.engine.run_playwright_verify_probe",
                return_value={"enabled": True, "ran": True, "passed": True, "skipped": False, "summary": "ok"},
            ):
                r2 = eng.run_single_round("demo111", batch_id="B-02")
            self.assertFalse(r2.worktree_merged)
            ov2 = client.get("/api/overview").json()
            ny2 = [x for x in ov2["needs_you_items"] if x["project_id"] == "demo111" and x["kind"] == "pending_approval"]
            self.assertEqual(len(ny2), 1)
            ap2_id = ny2[0]["approval_id"]

            r_rej = client.post(
                f"/api/projects/demo111/approvals/{ap2_id}/reject",
                json={"steering": "不要改动默认暗色主题背景变量"},
            )
            self.assertEqual(r_rej.status_code, 200)
            self.assertTrue(r_rej.json()["rejected"])
            # Main untouched & human steering captured in Brain gotchas!
            self.assertIn("'ok'", (repo / "src" / "frontend" / "App.tsx").read_text(encoding="utf-8"))
            brain_after_rej = client.get("/api/projects/demo111/brain").json()
            self.assertTrue(any("暗色主题背景变量" in g["body"] for g in brain_after_rej["gotchas"]))

            # 4e. Bombadil Interrogate mode (uninstalled graceful skip + mocked violation -> Brain gotcha)
            with patch(
                "orchestrator.engine.run_bombadil_ui_fuzz",
                return_value={
                    "mode": "bombadil_fuzz",
                    "skipped": True,
                    "installed": False,
                    "reason": "未检测到 bombadil CLI",
                    "install_hint": "Install from https://github.com/antithesishq/bombadil",
                    "verified_findings": [],
                    "dropped_total": 0,
                },
            ):
                r_b_skip = client.post(
                    "/api/projects/demo111/interrogate",
                    json={"mode": "bombadil_fuzz", "url": "http://127.0.0.1:5173", "duration_seconds": 30},
                )
                self.assertEqual(r_b_skip.status_code, 200)
                self.assertTrue(r_b_skip.json()["skipped"])

            with patch(
                "orchestrator.engine.run_bombadil_ui_fuzz",
                return_value={
                    "mode": "bombadil_fuzz",
                    "skipped": False,
                    "installed": True,
                    "url": "http://127.0.0.1:5173",
                    "scope": "bombadil:http://127.0.0.1:5173",
                    "adversaries": ["bombadil"],
                    "verified_findings": [
                        {
                            "adversary": "bombadil",
                            "title": "Bombadil violation: rapid_click_crash",
                            "repro_command": "bombadil test http://127.0.0.1:5173",
                            "exit_code": 1,
                            "minimal_steps": ["click #submit", "click #submit"],
                            "verified_output": "double submit crash",
                        }
                    ],
                    "dropped_total": 0,
                },
            ):
                r_b_hit = client.post(
                    "/api/projects/demo111/interrogate",
                    json={"mode": "bombadil_fuzz", "url": "http://127.0.0.1:5173", "duration_seconds": 30},
                )
                self.assertEqual(r_b_hit.status_code, 200)
                self.assertEqual(len(r_b_hit.json()["verified_findings"]), 1)
                brain_after_b = client.get("/api/projects/demo111/brain").json()
                self.assertTrue(any("rapid_click_crash" in g["title"] for g in brain_after_b["gotchas"]))

            # Delete Brain entry via REST
            r_del = client.delete(f"/api/projects/demo111/brain/entries/{added_id}")
            self.assertEqual(r_del.status_code, 200)
            self.assertTrue(r_del.json()["deleted"])


if __name__ == "__main__":
    unittest.main()
