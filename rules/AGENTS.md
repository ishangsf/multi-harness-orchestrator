# Multi-Harness Orchestrator Guardrails

- Never write plaintext API keys into `config.yaml` or any git-tracked file; store secrets in OS user environment variables, `~/.dsh/.credentials.yaml`, or git-ignored `state/zcode_providers.local.json`.
- Keep all orchestrator runtime artifacts (`state/`, logs, prompts, PID locks) inside the orchestrator directory — never pollute orchestrated target repositories.
- Respect 0-Token hard gates: never override or declare a project `done` when `hard_gates_passed` is `false`.
- Before restarting the local orchestrator Web server (`127.0.0.1:8787`), check `/api/overview` first so an actively running Worker round is not interrupted unexpectedly without user confirmation.
