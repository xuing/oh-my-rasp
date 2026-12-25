# Local test dashboard

The two questions are whether the current build detects or prevents a known problem, and whether it changes a normal application. Open the URL printed by [the server](server.py). The page and [terminal report](progress.py) use the same [SQLite tables](progress.sql).

```sh
python3 scripts/coverage-dashboard/server.py
python3 scripts/coverage-dashboard/progress.py --next
python3 scripts/coverage-dashboard/progress.py --slowest
python3 scripts/coverage-dashboard/progress.py --tree --case app-jetty
python3 scripts/coverage-dashboard/progress.py --case CVE-2023-46604
python3 scripts/coverage-dashboard/progress.py --rule java_compile_runtime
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

## Fast offline regression checks

Use a trusted local JAR and the matching saved input file. [Selective verification](verification_plan.py) stops at a difference or when a test answers the specific question. Collect a full measurement for a new case. If only a subset has been measured, a failure still stops the behavior check. A passing subset leaves the full result unverified. The quick checker never starts an application.

```sh
tool=scripts/coverage-dashboard/offline_acceptance.py
python3 "$tool" check "$PACK" --jar "$JAR" --verify rule --rule "$RULE" --record
python3 "$tool" check "$PACK" --jar "$JAR" --verify decision --case CVE-2017-5638 --record
python3 "$tool" check "$PACK" --jar "$JAR" --verify prevention --case CVE-2017-5638 --record
python3 "$tool" check "$PACK" --jar "$JAR" --measurements "$PAIRS" --verify behavior --case "app/$APP" --record
```

Use `--stage` to inspect one [stage](stages.py) and `--group` to select applications or advisories. A complete run with `--publish` updates the dashboard. A selective check with `--record` saves its steps separately. [The command](offline_acceptance.py) documents time limits, options and exit codes in `check --help`.

[The package check](package_policy.py) compares the decisions, saved inputs and archive paths of a pack on every Java version that the probes cover. It needs a directory of full JDKs named by version, such as a copy of `/opt/jdk` from the probe image.

```sh
python3 scripts/coverage-dashboard/package_policy.py "$PACK" --jar "$JAR" --jdks "$JDKS"
```

Packs from before 25 December 2026 hold recordings of older agents, whose rule ids start with `java8_`, `java11_` or `java17_`. The agent must still report the inputs they reported and let the others pass. The name of the rule may differ. For later recordings the rule must be the same.

`--verify decision` checks a policy with saved inputs. `--verify detection` needs a verified observation of an alert or block from the current build. `--verify prevention` requires a block in that observation. Neither accepts a past build, an installation check or a combined result for several CVEs.

[Compiler checks](compiler_inputs.py) bind previously reviewed alerts to complete source files from the recorded application revision. The reader treats these files as text. Keep the resulting inputs in the local evidence archive.

For a pack with archived runner findings, [the field reader](detector_fields.py) can verify a complete parameter or SQL string against the pack's reference agent and a benign control. Its index stores hashes. Rechecking requires the same local archive. The reader never evaluates the text or connects to a database. A field match says nothing about whether the current application executed the hook or blocked a request.

## Stored evidence

For a large archive, [verify application pairs](verify_pairs.py) before refreshing the cohort. Workers use separate processes. A new verification supplies both the per-application receipt and the result used by the cohort report. A saved result is reusable only when it agrees with the matching receipt, verifier, build and sealed inputs. Use `--force` to re-read the original files. The command checks recorded results without running an application.

```sh
python3 scripts/coverage-dashboard/verify_pairs.py --project "$PROJECT" --build "$BUILD_SHA256" --jobs 4
```

`PROJECT` contains the shared `evidence/` and `operations/` directories. Run this command on a compute node when using a cluster. Use the local path to the same project directory on that node.

[Application review](cohort_audit.py) checks original results. [Measurements](application_measurements.py) bind them to the exact build. [Input preparation](detector_inputs.py) and [the history reader](runner_findings.py) retain the source of each comparison. [The analysis index](acceptance_index.py) supports read-only queries over archived checks.

The server rebuilds `dashboard/progress.sqlite3` and `dashboard/index.html` from the local evidence. The portable HTML opens offline. A complete `--publish` atomically selects the build and report in `evidence/candidates/current-layers.json`. Copying an older file or restoring its timestamp cannot change that selection. If an older archive has several builds and no selection, publish a complete check or start the server with `--default-candidate` and the full SHA-256 of the build to display. Restart the server after upgrading its Python code or SQLite schema.

For a private static site, `--json-snapshot <path>.json` writes the same filtered response as `/api/coverage.json` whenever the results change. Keep the export behind the same access controls as the dashboard. It includes test summaries and rule excerpts. Raw JVM recordings and the SQLite file stay in the project archive.
