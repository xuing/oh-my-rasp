# Local coverage dashboard

Run the dashboard from a trusted checkout with the standard Python library. Open the local URL printed by the server. The standalone HTML file is written under `coverage-dashboard/index.html` in the chosen archive. It includes search, filters and evidence details and can be opened directly without a network connection.

```sh
ARCHIVE=/mnt/s2510082/Codex/projects/oh-my-rasp/evidence
python3 scripts/coverage-dashboard/server.py --archive "$ARCHIVE"
```

The default archive is `/mnt/s2510082/Codex/projects/oh-my-rasp/evidence`, the parent of the corpus runner's `jvm-evidence` directory. The dashboard looks for `coverage-dashboard-evidence/vulhub-inventory.json` there. Use `--historical-inventory FILE` to select a different saved JSON inventory from [the offline evidence inventory](../../java-agent/scripts/vulhub_evidence.py). The inventory records historical observations. When the inventory is absent the page identifies the missing historical event source. The dashboard discovers local Vulhub runner summaries in `~/.cache/oh-my-rasp*/runs`. Pass one or more `--vulhub-reports DIR` options for different runs directories. `--snapshot FILE` changes the portable file destination and `--once` generates it without starting a server.

For automatic startup and refresh under the current user's systemd manager:

```sh
python3 scripts/coverage-dashboard/install-service.py --archive "$ARCHIVE"
systemctl --user status ohmyrasp-coverage-dashboard
```

The service binds IPv4 loopback. It checks file changes periodically, including newly committed phases of an in-progress run. It prefers the read-only SQLite index when it matches the run manifest, and verifies phase-summary hashes when a run is ahead of the index. Completed-run comparisons use the archive audit when one names the exact run and candidate, otherwise the corpus report logic is applied to the archived measurements. The running server keeps its last good snapshot when an input read fails. Each successful refresh replaces the portable file atomically.

A batch can finish both phases for one application before starting another. The page reports the application's phase counts, its comparison verdict and the overall run state independently. A candidate ledger can still mark a row incomplete while that batch is open. Run-named offline reports beside the ledger are matched by run, JAR SHA, application, arm and test totals. The detail view identifies which arms were recomputed from XML, whether the protected event stream was recomputed, and any disagreement. Summary-only comparisons remain available before offline verification and for older attempts.

The runner can also write `RUN/APP/verification.json` and a version-named copy beside it. The dashboard watches these files independently of the index and candidate ledger. It checks both layers of the receipt against the candidate, workload and sealed phase hashes, the recorded counts, and the selected application's raw evidence provenance. The reader's verifier digest takes precedence. Among receipts from that verifier the embedded UTC check time selects the newest result, irrespective of file write order. Other verifier versions remain visible as historical receipts. Without a bound current receipt the page still supports the older run-named reports and candidate ledgers.

The vulnerability view reads [the Vulhub ledger](../../docs/development/vulhub-coverage.md). The [rule registry](../../java-agent/rules/registry.json) resolves known aliases. A multi-target ledger row retains the rules associated with the entire row. Acceptance reports describe whole scripts, including legacy and boundary scripts. For a same-candidate receipt the summary must specify the complete agent SHA-256 in the result or run metadata. Historical observations from shared logs retain their shared status. In the application view the XML comparison and observed rule events describe separate aspects of a run.

Only the HTML and the normalized JSON snapshot have HTTP routes. The portable file contains projected counts, identifiers and source references. It omits event payloads, console output, test names, filesystem paths outside the upstream catalogue, and human-entered experiment labels.

```sh
python3 -m unittest discover -s scripts/coverage-dashboard
```
