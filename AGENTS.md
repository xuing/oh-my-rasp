# Agent rules

Run `python3 scripts/gates.py run --changed` after changes (`--slow` before PRs touching `java-agent/`).
Java agent domain rules: [java-agent/AGENTS.md](java-agent/AGENTS.md). PR workflow: [CONTRIBUTING.md](CONTRIBUTING.md).
Keep only `main` on GitHub. Open a PR for a branch when you push it, and delete the branch as soon as it is merged, replaced or given up.
Shared S2510082 experiment storage: allocate/reuse paths via [scripts/project_storage.py](scripts/project_storage.py) (`path <area> [key] --create`, `candidate JAR --create`, `check`).
