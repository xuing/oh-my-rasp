# Local test dashboard

The two questions are whether the current build detects or prevents a known problem, and whether it changes a normal application. Open the URL printed by [the server](server.py). The page and [terminal report](progress.py) use the same [SQLite tables](progress.sql).

```sh
python3 scripts/coverage-dashboard/server.py
python3 scripts/coverage-dashboard/progress.py --next
python3 scripts/coverage-dashboard/progress.py --slowest
python3 scripts/coverage-dashboard/progress.py --tree --case app-jetty
python3 scripts/coverage-dashboard/progress.py --case CVE-2023-46604
python3 scripts/coverage-dashboard/progress.py --rule write_code
```

[Advisories](advisories.json) describe causes and fixes. [Rule checks](rule_checks.json) explain the operation, the distinguishing evidence and a normal comparison. Their associations never establish detection. The database counts each CVE once across scenarios and keeps combined results separate from outcomes for individual vulnerabilities.

[Relationships](explorer.py) connect cases to rules and [hook locations](hook_points.json). JVM stack samples show observed calls only. Use [risk types](risk_types.json) to explore further checks and normal examples. The SQL index keeps source locations and digests. The [source reader](rule_sources.py) gets excerpts from the measured Git revision for display. Search, filters and navigation stay in the browser.

## Collect a complete example first

For a new normal application, run its [registered workload](../../java-agent/acceptance/corpus/README.md) with protection off and on. Keep the original test reports, logs, recordings and environment metadata locally. Use the same source and configuration for both runs.

```sh
python3 java-agent/acceptance/corpus/run.py --app "$APP" --agent "$JAR" --jfr \
  --archive-dir "$(python3 scripts/project_storage.py path jvm)"
```

For a vulnerability scenario, [the reader](protection_result.py) checks existing results from the measured test step. A successful script exit alone cannot confirm detection or prevention. Historical data is useful for later checks but never counts as a current full test.

## Saved quick checks

Until December 2026 a quick check replayed saved inputs of earlier runs against a new agent, one operation at a time. The agent now decides by what the request of an operation brought, which those inputs do not hold, so that check is gone. [Rule cases](../../java-agent/docs/RULE-CASES.md) test the packaged agent with whole requests on every JDK. The dashboard still shows the quick check that was published last. [The reader](layer_view.py) accepts it only with its original inputs and build.

## Stored evidence

For a large archive, [verify application pairs](verify_pairs.py) before refreshing the cohort. Workers use separate processes. A new verification supplies both the per-application receipt and the result used by the cohort report. A saved result is reusable only when it agrees with the matching receipt, verifier, build and sealed inputs. Use `--force` to re-read the original files. The command checks recorded results without running an application.

```sh
python3 scripts/coverage-dashboard/verify_pairs.py --project "$PROJECT" --build "$BUILD_SHA256" --jobs 4
```

`PROJECT` contains the shared `evidence/` and `operations/` directories. Run this command on a compute node when using a cluster. Use the local path to the same project directory on that node.

[Application review](cohort_audit.py) checks original results. [Measurements](application_measurements.py) bind them to the exact build. [The analysis index](acceptance_index.py) supports read-only queries over archived checks.

The server rebuilds `dashboard/progress.sqlite3` and `dashboard/index.html` from the local evidence. The portable HTML opens offline. `evidence/candidates/current-layers.json` selects the build and report. Copying an older file or restoring its timestamp cannot change that selection. If an archive has several builds and no selection, start the server with `--default-candidate` and the full SHA-256 of the build to display. Restart the server after upgrading its Python code or SQLite schema.

For a private static site, `--json-snapshot <path>.json` writes the same filtered response as `/api/coverage.json` whenever the results change. Keep the export behind the same access controls as the dashboard. It includes test summaries and rule excerpts. Raw JVM recordings and the SQLite file stay in the project archive.
