# Local coverage dashboard

Run the dashboard from a trusted checkout with the standard Python library. Open the local URL printed by the server. The portable HTML snapshot includes search, filters and evidence details and opens directly without a network connection.

```sh
ARCHIVE=$(python3 scripts/project_storage.py path evidence)
python3 scripts/coverage-dashboard/server.py --archive "$ARCHIVE"
```

## Project layout

| Location relative to the project | Contents |
|---|---|
| `evidence/jvm-evidence/` | Run directories and their SQLite index |
| `evidence/candidates/<candidate>/checks/` | Candidate application ledger and run-named offline reports |
| `evidence/candidates/fix*/corpus-progress.json` | Historical application cohort |
| `cache/build-and-test/runs/<run>/summary.json` | Archived Vulhub runner summaries |
| `dashboard/index.html` | Automatically refreshed portable snapshot |
| `dashboard/sources/vulhub-inventory.json` | Optional retained [historical evidence inventory](../../java-agent/scripts/vulhub_evidence.py) |
| `dashboard/verification/` | Dashboard validation records kept by the operator |
| `operations/cohort-audits/<candidate>/` | Audit status, input signatures and reusable offline review results |

The default archive and dashboard directories come from the [project storage utility](../project_storage.py). Snapshot publication checks the shared mount and dashboard area before creating its output. Paths on other filesystems support independent exports. The reader also discovers older candidate directories directly under an archive. If both locations contain the same candidate ledger, the copy under `candidates/` takes precedence. With a legacy archive, use `--snapshot FILE` and `--historical-inventory FILE` to specify independent paths. Archives with the old flat layout and a root name other than `evidence` keep their previous default output locations. A missing optional inventory is identified on the page. The dashboard discovers Vulhub runner summaries in the project cache and in legacy `~/.cache/oh-my-rasp*/runs` directories. SHA-256 of the full file identifies copied summaries. Distinct summaries sharing a run ID retain their reported results, including conflicts. One or more `--vulhub-reports DIR` options replace both default sources. `--once` writes a snapshot and exits.

For automatic startup and refresh under the current user's systemd manager:

```sh
python3 scripts/coverage-dashboard/install-service.py --archive "$ARCHIVE"
systemctl --user status ohmyrasp-coverage-dashboard
```

The service binds IPv4 loopback. It checks file changes periodically, including newly committed phases of an in-progress run. It prefers the read-only SQLite index when it matches the run manifest, and verifies phase-summary hashes when a run is ahead of the index. Run comparisons use bound per-application receipts, offline reports and the corpus report logic described below. The running server keeps its last good snapshot when an input read fails. Each successful refresh replaces the portable file atomically.

The formal application summary follows the workload manifest whose SHA-256 the candidate ledger declares. It compares the complete workload definition, including preparation and test selection. The ledger's selected run is shown first among exact paired attempts. When no run is designated, the latest exact attempt is shown. Older archives without a pinned workload use the repository definition. If the candidate's working manifest has changed, the dashboard looks for a byte-identical archived input from the same candidate. The formal workload stays unconfirmed if no copy matches the ledger's digest.

For an initialized candidate, enable the formal ledger's separate offline review timer. Set `CANDIDATE` to the candidate directory name and `COHORT` to the absolute path of the original cohort JSON whose digest appears in its ledger.

```sh
python3 scripts/coverage-dashboard/install-service.py --cohort-timer --candidate "$CANDIDATE" --cohort "$COHORT"
systemctl --user status "ohmyrasp-cohort-audit-${CANDIDATE}.timer"
```

For the first ledger of a new candidate, also pass the full SHA-256 of the candidate JAR and of the chosen original cohort. The optional workload path is relative to that candidate's `checks/` directory.

```sh
python3 scripts/coverage-dashboard/install-service.py --cohort-timer \
  --candidate "$CANDIDATE" --candidate-sha256 "$JAR_SHA256" \
  --cohort "$COHORT" --cohort-sha256 "$COHORT_SHA256" \
  --workload-file complete-applications/workloads.toml
```

The first ledger appears after the repository verifier has compared a matching baseline/block pair using the original JUnit results and protected event stream. Both pins continue to apply on later timer runs. The live page and portable export show one current build. They follow the most recently published verified full quick check, including a failing check. Reloading an old ledger or opening an older bookmarked URL cannot pin the page to that build. The publication time comes from the report pointer. Before any quick check is available, the server uses the configured formal ledger or the most recently updated ledger. Historical builds remain available for [local analysis](#query-the-local-evidence).

The worker reads the configured candidate workload file (by default `checks/workloads.toml`), the original cohort and sealed run manifests. It chooses each application's latest exact baseline/block attempt, including an unfinished attempt. A different recipe, a single arm or a separately named measurement cannot advance that application's formal result. Each selected application has a signature binding its JAR, archived workload, sealed phases, collector and relevant image manifests, requested arms and repository verifier version. The worker reuses the original verification for a matching signature. For a changed application it invokes the checkout's [offline verifier](../../java-agent/acceptance/corpus/evidence.py) to check original files, including raw JUnit and protected events. The worker reads archived files as data.

A candidate-specific lock serializes manual and timer invocations. Before each atomic publication the worker scans the selected attempts again. Applications whose selected run and hashes still match publish their verified results together. A row that changed meanwhile names the newly selected run, keeps its attempts and shows pending review until a subsequent pass verifies it. The scan start and end, per-application receipt times and single ledger publication time are recorded separately. Changes to the candidate, cohort, canonical workload, verifier or worker invalidate the whole pass. Failures leave the last published ledger available. The private status records start and verification times, the last input signature and which groups were rechecked. Earlier ledgers and workload manifests remain in `checks/cohort-history/` by content hash. To trigger the same check immediately, run `cohort_audit.py` with the same candidate and cohort arguments. Page requests continue using the last published results during review.

A changed recipe or separately named workload can appear in the application's supplementary measurements if its upstream repository and complete commit match. An alias with ambiguous ownership stays unlinked. The detail shows the measurement name, recipe fingerprint, test counts and observed rules. The rules view links these events back to the measurement separately from its formal application totals. Only the formal summary contributes to the application's coverage and blocking counts.

A batch can finish both phases for one application before starting another. The page reports the application's phase counts, its comparison verdict and the overall run state independently. A candidate ledger can still mark a row incomplete while that batch is open. Run-named offline reports beside the ledger are matched by run, JAR SHA, application, arm and test totals. The detail view identifies which arms were recomputed from XML, whether the protected event stream was recomputed, and any disagreement. An empty JUnit archive is displayed as its own material status when the sealed phase declares zero XML files and the retained ZIP matches its checksum and has no members. Only a phase with actual XML reports can satisfy the XML replay check. Summary-only comparisons remain available before offline verification and for older attempts.

The runner can also write `RUN/APP/verification.json` and a version-named copy beside it. The dashboard watches these files independently of the index and candidate ledger. It checks both layers of the receipt against the candidate, workload and sealed phase hashes, the recorded counts, and the selected application's raw evidence provenance. The reader's verifier digest takes precedence. Among receipts from that verifier the embedded UTC check time selects the newest result, irrespective of file write order. Other verifier versions remain visible as historical receipts. Without a bound current receipt the page still supports the older run-named reports and candidate ledgers.

The vulnerability view reads [the Vulhub ledger](../../docs/development/vulhub-coverage.md). The [rule registry](../../java-agent/rules/registry.json) resolves known aliases. A multi-target ledger row retains the rules associated with the entire row. Acceptance reports describe whole scripts, including legacy and boundary scripts. For a same-candidate receipt the summary must specify the complete agent SHA-256 in the result or run metadata. Historical observations from shared logs retain their shared status. In the application view the XML comparison and observed rule events describe separate aspects of a run.

A candidate's `checks/retained-policy-comparison/comparison.json` appears in the vulnerability view. The reader checks the candidate JAR and the build manifest, recomputes the offline totals from the reported decision rows, and links historical observations to existing ledger scenarios. The panel reports candidate-bound runner receipts separately. Offline comparisons never create run receipts, successful tests or actual blocking events. The same separation applies in the portable snapshot.

Application detail can display supplemental observations for one exact candidate, run, application and protected arm. Files in `checks/junit-output-observations/` bind their event stream and JUnit archive to the sealed phase. The reader repeats the archived output comparison and projects counts by rule, output level and stream. Suite output identifies the containing suite only. Files in `checks/process-start-observations/` bind each recording to that phase. Recording metadata distinguishes a missing `jdk.ProcessStart` type from an unknown type. Both panels preserve the formal verdict and omit Java names, event details, commands and private paths.

Only the HTML and the normalized JSON snapshot have HTTP routes. The portable file contains projected counts, identifiers and source references. It omits event payloads, console output, test names, filesystem paths outside the upstream catalogue, and human-entered experiment labels.

```sh
python3 -m unittest discover -s scripts/coverage-dashboard
```

[Handoff regressions](handoff_outcomes.py) compare original failed test identities with formal pairs and selected upstream test classes. A shared Jetty fixture can be retained once under its original build using `jetty_fixture_owner_sha256`. The reader checks the owner's artifact, the common input pack, both execution environments and the logs from the historical and current JARs. A passing class-level comparison stays separate from the full application verdict.

## Fast offline regression checks

Without a private archive, run `python3 scripts/gates.py run packaged-readers`. The [public controls](check_packaged_readers.py) exercise the policy, classifier and hook readers on temporary synthetic inputs, including mutable request routes, Unicode forms and file-read decisions. The [wrapper](check-packaged-readers.sh) reuses the build helper and runs the checks in a networkless container. Agent CI supplies the JAR it has just packaged. These controls never publish corpus results.

Freeze the original application roster, independently verified paired results and retained advisory observations once. Use the same pack to check successive universal agent JARs. The freeze command prints its content-addressed output path. Keep the pack and JSON reports in the local evidence archive.

```sh
tool=scripts/coverage-dashboard/offline_acceptance.py
pack=$(python3 "$tool" freeze "$REFERENCE_CANDIDATE_DIR" --cohort "$ORIGINAL_COHORT_JSON" --java "$JDK_BIN/java")
python3 "$tool" check "$pack" --jar "$CANDIDATE_JAR" --java "$JDK_BIN/java"
python3 "$tool" check "$pack" --jar "$CANDIDATE_JAR" --java "$JDK_BIN/java" --case app/spring-boot
```

For a gate on the available decision inputs after a code change, add `--gate replay`. Select one rule with `--rule RULE_ID` or specific rows with `--case`. The replay gate requires agreement on at least one retained finding, attributed classifier input or measured hook control per case. Generated class-name negatives alone cannot satisfy it. The JSON retains the independent behavior status.

Pass `--jetty-history "$CORPUS_TAR_ZST" "$HISTORICAL_JAR"` to `freeze` to include the ordinary Jetty redeployment regression. The preparer checks the original event sequence against the measured old JAR before recording the reference outputs. Use `--gate replay --case app/jetty` to compare a new JAR. For measured applications the report includes the frozen test IDs with changed outcomes and newly failing assertions when available.

Pass `--inspect-workers` to `freeze` to check the launch options recorded by JFR for identifiable Gradle and Maven Surefire test workers. The pack stores counts by arm, distinct JVM identities are counted once, and unreadable or missing metadata is reported separately. A measured test worker with conflicting arm or agent options fails the behavior gate for its measured JAR. Launch options establish what the JVM was asked to load; execution coverage of individual hooks requires its own evidence. Test processes without a recording or a recognizable entry point remain outside this count.

With `--include-samples`, preparation also verifies completed supplemental recipe pairs for the same candidate, application and upstream revision. A formal application row lists its archived samples under `reference_supplemental_runs`. Select a sample by that ID with `--case sample/APP/RUN`. A supplemental result applies only to that workload; the default case count and original application gate keep their original scope.

Use a full JDK capable of loading the agent classes and running Java source files. Case IDs appear under `cases` in the JSON output. Repeat `--case` for several applications or advisories. The default runs the entire pack under a single wall-clock budget, including JVM startup. Expiration terminates the worker and its JVM. Pack preparation is a separate archive operation.

| Result field | What the check establishes |
|---|---|
| `replay_status` | Per-case result across the policy and all selected classifier and hook checks. A difference takes precedence. Matching outputs from an unrecognized rule yield `unknown-rule`. A case with no replayable input yields `no-input`. The batch totals appear in `replay_counts`. |
| `policy` | The supplied JAR's rule lookup, canonical ID and block-mode decision for retained findings, across primary/backport, request presence and the outside-request switch. Shared advisory streams are marked. |
| `credential_classifier` | Where matching Spring Boot source-fixture evidence exists, the packaged classifier is called on recorded paths with a representative public smoke-test credential and an empty-header control. Differences include the input key and both outputs. |
| `fixture_write_hook` | With the optional Jetty fixture, the packaged Java 17 servlet and write hooks see the archived JSP path before and after a simulated dispatch. The report identifies each write whose action or decision basis changed. |
| `behavior` | An original application pair applies only to its byte-identical JAR. Advisory cases and unmeasured builds have `unverified` behavior. |
| `no-input` | On the policy layer this means there is no retained finding. On the aggregate replay it means there is no qualifying replay input. Paired behavior is judged separately. |

The default behavior gate requires a passing paired result for every selected case. The [command](offline_acceptance.py) lists its time limit and exit codes in `check --help`. The JSON distinguishes changed results, missing evidence and agreement. Freshly observed findings, hooks and application side effects require additional evidence when the candidate changes.


### Check new application pairs against fixed replay inputs

Once [the application ledger](cohort_audit.py) has been refreshed for the build, seal its original pairs separately. Keep the comparison pack in its original location. If an audit has advanced the reference ledger, the reader checks the original bytes saved in `checks/cohort-history/` against the digest in the pack.

```sh
measurements=$(python3 "$tool" measure "$layered" "$CANDIDATE_DIR" --java "$JDK_BIN/java" --cohort "$COHORT")
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_DIR/ohmyrasp-agent-all.jar" \
  --measurements "$measurements" --group applications --gate behavior --summary
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_DIR/ohmyrasp-agent-all.jar" \
  --group advisories --gate replay --summary
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_DIR/ohmyrasp-agent-all.jar" \
  --measurements "$measurements" --case app/mybatis-3 --gate behavior --summary
```

The optional `--cohort` argument points to the historical roster used by the audit. It adds verified supplemental pairs from the same repository and revision, with each workload counted separately. The behavior gate requires the original workload even when a subset passes. The group filter restricts quick checks to one cohort. Only complete reports can be sealed, compared across builds or published.

The preparation step verifies the roster, workload manifest, current verifier, raw review receipts, JVM options and phase hashes. Repeating it with `--reuse "$measurements"` reuses worker and Gradle records only for unchanged receipts. The [native Gradle comparison](gradle_identities.py) also accepts the resulting file as its `--attach-to-pack` target. Supply the enriched output to the next check.

The optional `--measurements` file contributes behavior for the exact JAR it measures. Other JARs ignore it. An application subset cannot replace its original workload. The policy, detector and hook comparison inputs remain fixed, so a full check can still use `--compare-to` with a different build. Published checks bind the separate measurements by SHA-256. Keep that file in the measured build's `checks/offline-acceptance/` directory.

### Exercise the packaged classifiers and servlet hooks

[Prepare a detector pack](detector_inputs.py) from a frozen policy pack. Pass the original application archive after [adding application history](#include-findings-from-the-original-application-runs). The servlet option uses the [pinned servlet APIs](../../java-agent/probes/common/servlet_fixture.py) from the JVM object store and the smoke and supplemental measurements in the pack.

```sh
layered=$(python3 scripts/coverage-dashboard/detector_inputs.py "$pack" \
  --candidate "$REFERENCE_CANDIDATE_DIR" --archive "$CORPUS_TAR_ZST" \
  --logs "$LOCAL_ADVISORY_LOGS" --handoff-jar "$HANDOFF_JAR" \
  --java "$JDK_BIN/java" --jfr "$JDK_BIN/jfr" --servlet)
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_JAR" --all --gate replay --summary
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_JAR" --changed --base HEAD --summary
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_JAR" --rule file_sensitive_read --gate detector
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_JAR" --case app/jetty --gate hook
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_JAR" --rule report_route --gate hook
```

Only use trusted local JARs. The default JAR is the existing universal build output in the checkout. The checker never builds an agent. The reported SHA identifies the code actually exercised. Use a full JDK capable of loading the primary agent. The backport classifiers run on that JDK using their packaged line descriptors. Native-JDK policy comparisons have [their own command](#check-the-packaged-policies-on-the-supported-jdks).

Preparation keeps the original pack intact. It stores raw advisory streams under the reference candidate's private object directory. For repeat preparation use `--reuse "$layered"` in place of `--logs` to read the exact same objects. The detector inputs include local data such as application paths. Keep the packs, reports and objects off Git. A check reads only its pack, the supplied JAR, the repository harness and any pinned servlet API objects. Use `--jvm-store` when the JVM archive is outside the standard project layout.

During preparation, optional `--jfr` reads the [verified ProcessStart observations](../../java-agent/acceptance/corpus/process_events.py). A logged script-evaluation finding must have one unique temporal match in both directions. Only frame owners are supplied to the packaged stack predicate. Ambiguous links, missing recordings and unconfirmed starts have no such input. The time match cannot identify a JVM with certainty. Quick checks need no JFR reader.

The JSON separates observations by the code they exercise.

| Source | Evidence boundary |
|---|---|
| `finding` | Policy on a previously classified finding. |
| `runner-finding` | Policy on a detection printed by the original runner. The original script status stays separate. |
| `rule-control` | Selected primary-engine JUnit assertions on in-memory request data. These exercise both matching and ordinary examples of related rule families. They do not supply historical inputs, an application run or a backport result. |
| `archived-event` | A [literal classifier](ArchivedClassifiers.java) receives the relevant preserved field. Type names, protected path locations, naming schemes and URI normalization each cover a predicate. The reader never deserializes recorded classes or opens the recorded files or destinations. |
| `archive-read` | Negative path predicates on archive files observed open in unprotected JVMs. |
| `archive-path` | The [packaged read hook](ArchiveReadHooks.java) receives those path strings on the engine line associated with the baseline. Every read must be allowed with no events. Fixed marker strings before and after the batch must each produce a denial and the correct event. |
| `test-resource` and `resource-path` | Path predicate and read hook on literal resource filenames that passed in both sets of Spring Security parameterized tests. The reader never opens the files or deserializes anything. |
| `form-encoding` | A Servlet control reuses matching Keycloak form parameters from the two passing JUnit reports. It checks URI encoding of field values, callback counts, a marker denial and the exact event sequence. These are synthetic server-side checks, separate from the original client test. |
| `uri-policy` | A controller changes a request path between reading it and dispatching. A separate JVM with an explicit URI rule must redirect before the callback and then allow the same object on a permitted route. The original default-policy health check runs independently and retains its one-read expectation. |
| `test-class` and `control` | Negative controls constructed from passing test class names and ordinary constants. A class name in a test report says nothing about whether the application deserialized that type. |
| `smoke` | The Spring Boot classifier controls described above. |
| `servlet` | Standalone [servlet controls](ServletControls.java) compare callbacks, getter counts, returned values and exception identity across uninstrumented and instrumented JVMs. An explicit test policy must deny its selected report and emit the expected event. A hand-dispatched health request checks the extra URI read. These fixtures do not run the original applications. |
| `fixture-write` | Jetty lifecycle write decisions and the emitted event sequence. |

### Include the original runner output

With a retained handoff archive, pass `--runner-archive "$OUTPUT_TAR_ZST" "$OUTPUT_SHA256"` to [detector pack preparation](detector_inputs.py). The [runner reader](runner_findings.py) checks every shard digest, script and package fingerprint, case status and corresponding log path. It reads regular files in memory. It keeps the rule, decision basis, action and counts from complete structured detection lines. It discards repeated copies of the same record and never exports event messages or operands.

Some logs contain earlier decisions absent from a separate event inventory. The policy input set is the union of the two sources. A repeated rule and basis exercise each policy condition once. The original handoff JAR and reference JAR must agree on these projections before the pack is extended. A printed event cannot establish the execution phase, supply a missing classifier operand or certify application behavior.

### Verify rules related to setup-only records

Add `--request-controls` to the [detector pack preparation](detector_inputs.py) when the archive includes the verified Confluence and Jira setup markers. The [control selection](request_rule_controls.py) pins the trusted JUnit libraries in the JVM object store and the repository test sources. Rebuild the pack if these tests change. Each check compiles only the test classes and launcher. The launcher checks that the request engine comes from the supplied JAR.

```sh
python3 "$tool" check "$layered" --jar "$CANDIDATE_JAR" --java "$JDK_BIN/java" \
  --case advisory/confluence/setup-boundaries.sh --case advisory/jira/11581-setup-boundary-java8.sh \
  --gate rule-controls --summary
```

The rule control gate requires these independent assertions for every selected record. A changed assertion fails all gates. Even when both the positive and benign assertions match, the original setup-only records still lack a detector observation. The replay and detector gates preserve this gap.

[JUnit argument extraction](junit_inputs.py) uses the intersection of passing literal arguments from matching test identities, with separate hashes for both reports. It excludes unmatched random values and the longer values for which the original test changes encoding modes. An application with only input controls can show replay agreement while still lacking a policy finding and a complete paired run.

A historical advisory stream must match the complete rule, basis, action and count inventory to be associated with its scenario. Independent literal comparisons from unassigned streams are reported under `classifiers.unassigned` on full and rule checks. A difference in these controls fails the check without giving an advisory any credit. Individual scenario selections omit these controls. Shared, missing, mismatched, incomplete and unsupported evidence stays visible in `gaps`. URI projections that the independently pinned handoff JAR cannot reproduce stay in the pack's `historical_paths.rejected` and supply no positive comparison. Candidate outputs never set the oracle. Each input is keyed by line, predicate and literal. The JVM evaluates each unique input once. Layer counts describe case bindings, while `archived_event_occurrences` preserves repeated observations.

Every gate fails on an observed difference. The detector gate also requires substantive classifier inputs with no known event gaps for every selected case. The hook gate requires a measured hook control for each case. The replay gate counts a checked hook with its positive control as evidence for that input. Missing policy findings stay visible. A replay match never grants a paired application result to a different JAR. With `--changed`, the `impact.priority` list highlights likely affected cases and the whole formal pack still runs to catch cross-rule effects. Use `--summary` for a short result, or omit it for the full comparison.

To update the local **快速验收** tab add `--publish` to a full check on a content-addressed candidate. Publication writes a digest-named report and atomically replaces the local pointer even for a measured failure. Invalid input or a partial selection cannot publish. The dashboard validates the pointer, report bytes, candidate JAR, reference pack and roster, then exposes only coverage metadata. Existing formal verdicts remain separate.

#### Compare two packaged builds

Run a full check on the earlier build with `--seal --summary`. It saves the immutable report and returns `report_sha256` without replacing the live page. Use that digest for the comparison and reserve `--publish` for the current build. An existing `latest-layers.json` pointer can also identify a compatible reference.

```sh
python3 "$tool" check "$layered" --java "$JDK_BIN/java" --jar "$CANDIDATE_JAR" \
  --all --gate replay --summary --compare-to "$PREVIOUS_CANDIDATE_DIR/checks/offline-acceptance/layers-$REPORT_SHA256.json"
```

The checker requires the same pack, test readers, JDK release metadata and per-layer scope. It reports fixed, persistent, different and new failures separately. Changes in the evidence available for a layer remain separate from a fix. A known discrepancy still fails the gate. The comparison covers the quick checks. Application measurements continue to require the measured JAR.

#### Query the local evidence

[The SQLite reader](acceptance_index.py) rebuilds its tables in memory from the latest full reports. It checks report and pack digests and the corresponding JARs before indexing. Use `--output` for a disposable SQLite copy in the operations directory. The existing JVM archive index remains the home for raw measurements. Join its run identifier to `cases.reference_run` when tracing a measured app.

```sh
index=scripts/coverage-dashboard/acceptance_index.py
python3 "$index" --query 'select scenario, layer, transition, prior_differences, differences from layers where transition is not null'
python3 "$index" --query "select distinct scenario from rules where rule='file_sensitive_read' and layer='detector'"
python3 "$index" --query 'select reason, sum(occurrences) from gaps group by reason'
python3 "$index" --query 'select scenario, run, tests, blocked, behavior from application_pairs join cases using(candidate,scenario)'
python3 "$index" --query 'select scenario, run, tests, blocked, behavior from application_samples'
python3 "$index" --query 'select scenario, positive, benign, failed from rule_controls'
python3 "$index" --query 'select scenario, action, records from runner_findings'
```

The `application_pairs` table links separately measured pairs to their current run. The `cases.reference_run` field always refers to the frozen replay input.

Use `reports` to map a candidate to its source pack and receipt, `sources` for per-layer counts and `classifier_inputs` for input digests and their original evidence digests. Input rows are shared across candidates using a common pack. An unassigned input has a null scenario. The index excludes literal classifier inputs. Queries on the command line are read-only.

### Compare archived Gradle test identities

Use [the Gradle comparison](gradle_identities.py) when XML display names differ. It opens the sealed Gradle binary results and JUnit XML for both arms of the same run. Its reader runs inside the locally installed Gradle image pinned in the agent Dockerfile. Supply `--gradle-home` to use a trusted installation that matches the writer inside that image. The only workload inputs mounted in the reader are the result stores. No target application runs.

```sh
python3 scripts/coverage-dashboard/gradle_identities.py "$RUN" --app "$APP" --attach-to-pack "$PACK"
```

Each Gradle leaf must match the task directory, class, XML display name, outcome and occurrence count in its own arm. The comparison then uses Gradle's test name, its iteration identifier and the native parent hierarchy. A changed passing display must have one XML occurrence and an unambiguous native owner on both sides. The report retains the changed native names and both phase fingerprints. A timed-out or failed arm returns a failure even when its surviving results agree. Parent outcomes, the writer version, available Gradle reader JAR fingerprints and the Gradle task execution records are checked before a display-only difference can be accepted. Cached or unconfirmed tasks cannot certify a new measurement.

The optional attachment writes a new immutable pack and prints its path in `output_pack`. Its behavior gate can accept a display-only difference for a measured pair whose tests all passed with zero blocks when the native result explains the original XML outcome changes. The original verdict and raw XML differences remain in the report. Other JARs still require their own behavior evidence.

### Include findings from the original application runs

Use [the application history reader](application_history.py) to add findings from a retained application archive to a frozen pack:

```sh
python3 scripts/coverage-dashboard/application_history.py "$PACK" --candidate "$REFERENCE_CANDIDATE_DIR" --archive "$CORPUS_TAR_ZST" --java "$JDK_BIN/java"
```

Use the immutable pack printed by the command for subsequent checks. The reader verifies both JVM event formats against the archived summary, checks the application source revision and JDK line, and evaluates the normalized rule and decision basis on the reference JAR. Each application row keeps the earlier JAR digest, action counts and command and image-tag comparisons under `historical_application`. Its `reference_observations` field identifies inputs from the measured reference case. Per-case replay and package policy checks include both sources. The paired application verdict still belongs to its measured JAR and workload.

### Recover additional historical advisory observations

[The recovery command](recover_advisory_inputs.py) checks the original runner fingerprints against the pinned script blobs and agent line JARs. It reads existing detection streams from the declared log locations, including supported literal arguments to directory templates. It can also validate the original setup-boundary output against the handoff archive. Run `recover_advisory_inputs.py --help` for its source arguments.

Recovery saves the original policy report by digest, archives evidence in the local candidate directory, re-evaluates both packaged decision cores and atomically publishes the augmented report. Freeze a new pack to use the additional inputs. A case's `historical_runner` field identifies the historical build and runner fingerprint. Its `setup_output_verified` flag records a checked setup-boundary result. The original runner status is preserved even where one version or phase recorded a block.

Use the [starting-revision comparison](starting_revision.py) with `--reference`, `--candidate` and `--java` to audit the clean pre-handoff baseline. It authenticates the original script blobs and package fingerprints, deduplicates retained runner summaries by content and compares normalized findings on both packaged decision cores. Missing baseline receipts remain explicit in the result. The handoff, clean starting revision and current candidate each have their own counts.

### Check the packaged policies on the supported JDKs

[The package policy checker](package_policy.py) reads the build digests and uses the JDK/JAR combinations in [the runtime matrix](../../java-agent/probes/lines.toml). Supply a JDK directory with one subdirectory per Java major, as in the local probe image. For example:

```sh
python3 scripts/coverage-dashboard/package_policy.py "$PACK" --candidate "$CANDIDATE_DIR" --jdks "$JDK_ROOT" --cohort advisories
python3 scripts/coverage-dashboard/package_policy.py "$layered" --candidate "$CANDIDATE_DIR" --jdks "$JDK_ROOT" --archive-reads
```

With `--archive-reads`, each matrix cell also launches its real agent on its native JDK. It checks every distinct eligible path for portability across packages. The quick check uses one host JDK and starts the selected backport hook directly. Both paths pass literal strings, with neither disk reads of the target paths nor class loading from application archives. Archive-read discrepancies affect the exit status, and `cases_without_inputs` still refers specifically to missing policy findings.

Each JVM reports its runtime version and evaluates the selected build's rule registry and policy outcomes for its own engine family. The report identifies changed conditions, affected cases and cases without retained finding inputs. Use `--case` to select an individual application, advisory or supplemental workload. The package check shares the offline time limit. The command reports agreement, differences, missing evidence and execution errors through the exit statuses listed by its [CLI](package_policy.py) with `--help`. These decisions begin after a finding has been classified; the application behavior and end-to-end advisory receipts are tracked separately.

### Retain existing CI reports

Use [the Actions report importer](archive_ci_summaries.py) with `--repo OWNER/REPO --run RUN_ID --expected-head COMMIT --history HISTORY_DIR`. It reads completed runs with the local GitHub CLI. It verifies each report artifact's GitHub SHA-256, repository run and commit, and compares the dated summary with its `latest` copy when present. The private project history keeps the original ZIP, one extracted summary and their provenance. Default discovery checks their bindings again before including the summaries. Explicit `--runs-dir` selections keep their own scope. Pass `--actions-run RUN_ID` to the starting-revision comparison to require unique shards, a complete original roster and matching script and package fingerprints before aggregating the individual outcomes. Add `--attach-to-pack "$PACK"` to create a new immutable pack with the checked starting-revision result under each advisory’s `historical_runner`. Its candidate behavior evidence stays tied to the measured JAR.
