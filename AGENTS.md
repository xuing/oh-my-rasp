# Agent rules

Run `python3 scripts/gates.py run --changed` after changes (`--slow` before PRs touching `java-agent/`).
Java agent domain rules: [java-agent/AGENTS.md](java-agent/AGENTS.md). PR workflow: [CONTRIBUTING.md](CONTRIBUTING.md).
Shared S2510082 experiment storage: allocate/reuse paths via [scripts/project_storage.py](scripts/project_storage.py) (`path <area> [key] --create`, `candidate JAR --create`, `check`).

## Mistakes that were made more than once

Each has something that fails when it comes back. When a person corrects you, repair the mistake and add its line here. When the line was here already and nothing held it, make something hold it in the same change: a design in which it cannot happen, then a type or a check, then a test, and words only for what takes judgment. Take a line out once its mistake cannot be made any more.

| Rule | What holds it |
|---|---|
| Only `main` and the branches of open pull requests are on GitHub. Open the pull request when you push | `scripts/branches.py`: `branches.yml` deletes what is over every two hours, and fails for a branch without a pull request |
| No pipe ends in a reader that leaves early (`grep -q`, `head`). Ask `ohmyrasp_running` whether a container runs | `scripts/check-shell.py`, in the gate `docs` |
| A test closes a dialog with `close()`, `closeUnsaved()` or `startClosing()`, and goes on when it is gone | ESLint, for `console/e2e/*.spec.ts` |
| Every test file is run by a gate, and every gate by CI | `scripts/test_gates.py` |
| A function named `check_…` in `check-agent-rules.py` runs | `checks()` there finds them by their names |
| Every attack scenario was tried and stopped, and none was skipped | `live.py --attacks-done`, the job `attacks` of `live.yml` |
| Nobody drops the Future of `submit()` | `check_futures` in `check-agent-rules.py` |
| No branch for each letter on the way of every request | `acceptance/load/load.py`, the state `starting` |
| A text of a client is judged in a time that grows with its length and no faster | `itTakesNoLongerThanTheTextIsLong` in `GlanceTest`, and its like in the tests of `core` |
| A number in a document comes from more than one measurement, made side by side with what it is compared to | nothing: whoever writes it has to know how it was made |
