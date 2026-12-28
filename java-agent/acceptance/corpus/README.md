# Local JVM evidence

The corpus runner can preserve each experiment in a new run directory. Configure the parent directory once in the checkout, or pass `--archive-dir PATH` on an individual run. The directory may be on a mounted filesystem. The application still writes its live measurements locally.

```sh
mkdir -p "$EVIDENCE_DIR"
git config --local ohmyrasp.evidenceDir "$EVIDENCE_DIR"
git config --local ohmyrasp.evidenceJfr true
python3 java-agent/acceptance/corpus/run.py --app mybatis-3 --agent "$AGENT_JAR" --label "MyBatis compatibility"
```

On S2510082, set `EVIDENCE_DIR` using `python3 scripts/project_storage.py path jvm --create`. Every worktree can share this archive and its content-addressed objects.

A run binds its Docker export by the hash of its image receipt. If two engines export different TAR files for the same immutable platform manifest, the importer keeps the alternate under `images/<platform>/variants/<receipt-sha256>/`. Offline replay and SQLite both resolve the exact export recorded by that run.

For sampled JVMs, `heap-options` records explicit numeric initial and maximum heap flags visible on the process command line. JVM ergonomics and values supplied only inside an argument file can be checked separately from runtime diagnostics.
When Gradle ends a JVM command line with its worker main class and a numeric test executor label, the sampler saves the number in `gradle-test-executor` under the PID/start-ticks directory. Linux samples include the main thread's state, context-switch counters, and cumulative scheduler runtime, runnable wait and slice counts when available from procfs. These fields let a failed worker be investigated even when it leaves no JFR file; scheduler counters describe the main thread only.


For `fresh_prepare` workloads, preparation runs in a temporary clone at the pinned commit, with the usual dependency cache. This keeps prior inputs such as seeded databases or already-modularized JARs out of the new build. Use `--fresh-prepare` to apply the same isolation to a previously archived recipe. The run manifest records the override. An explicit `--skip-prepare` instead uses the caller's existing prepared checkout. For workloads that declare an `aggregate_report`, both aggregate and individual XML files are kept. Counts come from individual reports; suite name, host, timestamp, test identity, elapsed time, failure details and multiplicity must agree with the aggregate for a conclusive comparison.

When a workload declares `prepared_fixture`, the archive stores a deterministic ZIP of the selected files as a shared object before the test starts. For a directory fixture, member names are relative to that directory. For a single file or a glob, they are relative to the checkout. Offline JSON lists the verified object under `initial_fixtures[APP/ARM].zip_path`, relative to the archive root. Both the ZIP checksum and the measured filenames, byte count and content digest are checked. Earlier receipts can identify the input without a corresponding ZIP.

Before each archived test arm starts, the runner records the actual Git commit and the binary diff of tracked application files against that commit. `source-tree.json` identifies the shared patch object by SHA-256. This captures local edits such as a changed Maven fork policy. Untracked files, ignored build outputs and uncommitted edits inside submodules are outside this snapshot. Offline replay verifies the patch and compares both starting trees. Older archives without this observation retain their original evidence scope.

The runner prints the run directory before starting the app. `--jfr` enables HotSpot Flight Recorder for child JVMs; `--no-jfr` keeps passive process sampling. JFR is opt-in for checkouts without the local setting. Recording affects timing, so compare arms with the same capture settings. Measurements take place before the evidence is copied to the archive.

| Location | Contents |
|---|---|
| `RUN/run.json`, `apps.toml`, `collector/`, `agent.jar` | Selection, completion state, capture settings, digests, pinned workload definition, collector source and the supplied candidate bytes. Baseline-only runs need no agent. |
| `RUN/APP/ARM/` | Container identity and limits, timestamps and exit status, console, agent event stream when present, test statuses and summary, prepared fixture receipt when configured, and `files.json` with SHA-256 digests. |
| `junit.zip`, `classpath.json` inside an arm | Original XML and report paths, reported JDKs, observed classpaths, their sources, and the availability of each entry. |
| `maven-diagnostics.zip` inside an arm | New or rewritten Surefire and Failsafe text reports, captured test stdout and fork dumps, with their original paths. Present when a measured test arm produced these files. |
| `gradle-test-results.zip` inside an arm | New or rewritten Gradle binary test results and output, including in-progress data from a worker that stopped before XML publication. The offline verifier uses JUnit XML for test outcomes. |
| `jvm/` inside an arm | PID and process start ticks, parent, executable, working directory, JDK release, loaded JVM library paths, selected launch options, resource limits and time series. On timeout the sampler attempts a recording dump and a Java thread dump before the container is stopped. |
| `jvm/jfr/`, `jvm/repository/` | Per-JVM exit recordings and any remaining recorder chunks. Each JVM uses a bounded 64 MiB recording. The profile captures class loading, CPU samples, threads, contention, GC and, on JDKs that expose it, the process-start event with its Java call stack, child PID, command and working directory. |
| `objects/`, `images/` beside the run directories | Content-addressed classpath and observed open archives, bytecode from recognized production and test build directories, and local Docker image archives keyed by the measured platform manifest (or immutable image ID on older engines). Shared objects are stored once. |
| `index.sqlite3` beside the run directories | Read-only catalog derived from the files. A completed run refreshes the catalog automatically. |

The sampler also records JAR and ZIP paths held open in the mounted project or dependency cache when it first sees a JVM and every fifth polling pass. The phase inventory keeps these paths and JVM identities separately from declared classpath order. The collector saves the file found at that path at the end of the phase. A sampled handle indicates that the JVM opened the path. Class loading and a file replaced between sampling and collection need separate evidence.

For declared Maven `target/test-classes` directories and Gradle `build/classes/<language>/<sourceSet>` directories with “test” in the source-set name, the collector stores regular class files, including nested classes, in a ZIP and records each file’s SHA-256. It skips symlinks and other test resources. Use `evidence.py <run-dir> --class-name <binary-name> --json` to locate the saved bytecode and compare digests across runs. The offline check verifies the whole archive and each class without loading it. The files show what was present at collection time. Older captures may contain only hashes or lack this inventory.

The one-second process sampler can miss short-lived launchers. Agent startup events, test XML and JFR provide independent observations. The archive records unresolved classpath entries, including transient launch JARs, paths outside the application mounts, and build directories for which only metadata is retained. Original output, JVM launch records and test reports can contain application-generated values. The collector does not dump heaps or enumerate the host environment.

Use `quiet_jfr_startup` for HotSpot workloads on JDK 17 or later whose child JVM output is application data. The test image passes the same argument file to every invocation of its `java` launcher, including calls through `java.home`. Both arms disable class data sharing and the informational agent banner. When JFR is enabled the JVM still records events and omits its normal startup announcement. The launcher records each invocation separately. The protected arm needs an agent startup event for each launch. The harness leaves both output streams untouched.

A shared test failure cannot establish compatibility. The comparison reports whether the failed tests have different error messages. It uses a digest of the test identities, error types, messages and their repetitions. Host names and timing can affect a message, so a difference still needs investigation. The original XML stays in the local archive.

When the sampler can verify its membership in a cgroup v2 filesystem, `jvm/cgroup-samples.tsv` records cumulative CPU usage and quota throttling, current memory and the OOM-kill counter. Each row has timestamps before and after sampling. Method wait analysis reports counter changes only between samples entirely within the wait. These are observations of the container's whole cgroup, including its other processes.

### Shared host resources

A shared test host can assign a memory budget in MiB, a CPU quota and a limit on concurrently measured applications through local Git configuration. Set the values for that host:

```sh
git config --local ohmyrasp.corpusMemoryMiB "$MEMORY_MIB"
git config --local ohmyrasp.corpusCpus "$CPU_COUNT"
git config --local ohmyrasp.corpusMaxApps "$APP_COUNT"
```

The runner reads these settings once per invocation. They apply to the preparation and test containers. Database and other sibling containers created by a workload use their own limits. The memory value also caps memory plus swap at the same amount. HotSpot receives matching MaxRAM and ActiveProcessorCount settings so that JVM ergonomics and build worker counts reflect the budget on JDKs that otherwise see host resources. The concurrent application slots are shared by runners using the same corpus cache. Each arm records the Docker limits at startup and exit. A change between these observations or a difference between arms gets its own comparison verdict. Older records with only a startup observation support the between-arm comparison. On images with `timeout`, the test command also has a deadline inside the container. It gives the host an additional 30 seconds to collect diagnostics if needed. Archived containers carry the run, application and arm as Docker labels.

For timing-sensitive tests, the optional `ohmyrasp.corpusCpuSet` setting pins the same logical CPUs during preparation and both test arms. Use a comma-separated list of IDs or inclusive ranges available to Docker. This setting leaves the CPU quota and JVM worker budget in place. Separate runners can select disjoint sets through process-local Git configuration. Compare the saved `CpusetCpus` values and the cgroup counters alongside the results. A passing repeat by itself cannot establish why a timing assertion failed.

A workload with `docker_socket` can start sibling services and publish their ports through that daemon. To reserve such workloads for a private test host, set `git config --local ohmyrasp.corpusDockerSocket false` in the shared checkout. The runner checks the selection before creating the live measurement. Offline verification continues to use the retained records.

### Automatic application verification

Once the baseline and block arms of an application are committed, the runner rechecks their saved evidence in a fresh local verifier before moving on. The per-application `verification.json` binds the candidate, workload and both phase manifests to the parser fingerprint. The archive also keeps `verification.<fingerprint>.json` so that rechecking with another parser preserves the earlier result. The run state in a receipt is the state at verification time. Another application in the same run can still be collecting or can later fail.

A failing application can have a consistent replay. The receipt records the verdict, the sources available for each field and agreement with the original measurements. To recheck an existing pair after a parser update, run the following from a trusted checkout:

```sh
python3 java-agent/acceptance/corpus/evidence.py "$RUN" --app "$APP" --write-receipt
```

### Multi-command workloads

A manifest's `test` can be a list of commands. Each step starts in the application checkout in the same container. Every step runs, and any failed step makes the arm fail. The shell records its exit codes in `test-steps.tsv`. Offline comparison checks the individual exits, including missing steps after interruption, against the saved summary.

The offline JSON reports `xml_occurrences` when both arms have marked, readable JUnit reports that agree with the sealed summaries. It counts matching occurrences by report path, suite, class, test name and outcome, preserving repetitions. The two remaining counts show observations present only on each side. A single assertion changing from passed to failed contributes one to each remaining count. A failed command retains its verdict even when most tests match.

When Gradle reports a test executor exiting with a nonzero status, the comparison records the arm, Gradle task, executor number and exit code under `gradle_worker_exits`. Matching partial XML cannot certify the run even if the outer command returned zero. Offline comparison can recover these exits from older sealed consoles. The cgroup OOM-kill counter gives separate evidence about memory pressure.

## JUnit Platform identities

Workloads marked `junit_platform_ids` in `apps.toml` add a read-only test listener to the application's own JUnit Platform. The runner builds it with the shared module's test toolchain, mounts it only during measurement, and saves the listener bytes and raw plans in each arm. The workload command specifies the Gradle init script or Surefire additional classpath. Each finished plan records the arm, Gradle task or Maven module, platform ID, node type, reported outcome and display name. New Gradle plans record the test task's configured JUnit XML directory so a logical project name can differ from its checkout directory. A shared or conflicting output location leaves the XML unlinked. Legacy plans use the original checkout-path convention. A final record binds the number of events in that plan.

`platform_identity_comparison` compares the multiset of task, ID, node type and outcome across both arms. The JSON also shows XML and platform outcome counts, including skipped containers. A passing XML group can use native identity only when its report task or module, Java class, precise display name, outcome and occurrence count agree in that arm, and each native ID belongs exclusively to that group. Failed, skipped and ambiguous entries retain their exact XML keys. The report can resolve changed display names when both the complete native multiset and the complete linked XML multiset match. This yields `matched-tests-different-labels` for a nonblocking comparison. The original differences remain in `xml_display_comparison`, and strict clean acceptance still requires matching labels. Missing or changed native identities prevent a clean verdict for a workload requesting the listener. Native IDs establish which iterations executed. Parameter values can still change between runs.

## Confirming a complete workload

From `java-agent/`, use `python3 acceptance/corpus/run.py --app flink --report --require-full --agent "$jar"`
to compare saved baseline and block results for a specific JAR. Both summaries must explicitly show that the
runner passed no class filter to the pinned test command. Receipts made before scope was recorded give
`unknown-test-scope`. Two otherwise identical runs of just the selected classes give `filtered-tests`. This
option checks only block pairs and rejects unmarked test reports. The JSON output lists the file names
and how many tests were skipped when the runner recorded that detail. Keep `classes.tsv`, `tests.json` and
`summary.json` for both runs, any input receipts, and the block run's `events.jsonl` and `test.console.log`.
The check verifies an agent-free baseline, matching class sets and test counts, and the original startup
events. The direct agent can start even when it cannot instrument a class. A warning about unwatched classes
in the captured console, a hook failure or missing evidence invalidates a clean comparison. The report
does not start an application.

To check several workloads in a directory of saved runs, name each partitioned application explicitly.
For example, the following command checks a whole Flink run and a Kafka run in parts.

```bash
python3 acceptance/corpus/run.py --report "$results" --require-full --agent "$jar" \
    --app flink --app kafka --from-parts kafka --json
```

Put each baseline under `$results/APP/baseline`. Keep an unsplit candidate under `$results/APP/block` and
split candidates under `$results/parts/I-of-K/APP/block`. Each `--from-parts` application contributes one row.
The report checks all parts in that directory. Keep different plans in separate directories. A missing worker
or a mixture of plans fails the comparison even if there is also a successful unsplit result for that application.
Omit `--app` to require every declared workload. Any missing or inconclusive result gives a nonzero exit.

## Matching inputs across arms

Kafka's `PluginScannerTest` passes fresh scanner instances to ten parameterized methods. The standard string
representation of each instance contains an object hash. Preparation uses JUnit's `Named` wrapper to display
the implementation class name and pass the original scanner to the test. Each method still runs with both
implementations. The comparison keeps every character of the resulting IDs. Refresh any Kafka cache prepared
before this change. In `OffsetStorageReaderTest` the first task now signals from inside the mocked
`Future.get()`. Signalling before the store returns that future lets the test verify a call that the
worker has yet to make. The checks of both the call and cancellation and the original timeout stay in place.

Keycloak's HTTP encoding tests include the input text in four JUnit names. The upstream parameter provider
generates new values on each run, which makes equal totals inconclusive. During preparation we use the same
Keycloak generator for the 1,000- and 1,024-character samples and put them in a test resource. The only source
edits in the prepared checkout are the two reads in that parameter provider. The test bodies, assertions and
application classes stay unchanged. Each arm receives a copy of the prepared fixture and records its digest.
A new preparation generates new samples. Rebuild old Keycloak caches before using `--skip-prepare`.

## Checking a complete workload in parts

Use a clean baseline from the same pinned application. The example below runs the entire Flink workload once
without the agent and then in two parts with the same candidate. It keeps the baseline separate from the
individual part directories. Start in `java-agent/` with the candidate JAR already built.

```bash
runner=acceptance/corpus/run.py
check=acceptance/corpus/suite_parts.py
base=logs/corpus/flink/baseline
jar=agents/all/build/libs/ohmyrasp-agent-all.jar
python3 "$runner" --app flink --arm baseline --no-archive
python3 "$check" "$base" --plan 2
for part in 1/2 2/2; do
  python3 "$runner" --app flink --arm block --agent "$jar" --no-archive --skip-prepare \
    --split-from "$base" --part "$part"
done
python3 "$check" "$base" --agent "$jar" logs/corpus/parts/{1,2}-of-2/flink/block
```

For concurrent runs, give each part a separate prepared checkout and home with `OHMYRASP_CORPUS_CACHE`.
The example runs them in sequence so they can reuse one checkout. Keep the same CPU and memory limits. Assign
the longest class to the lightest group first. Class times can overlap inside a JVM or across JVMs, so the plan
shows summed class times, not predicted elapsed time.

A summary written by this runner records `selected_classes` as null for an unfiltered command or as the list
given to the build tool. An older summary without this field cannot establish the baseline. Use an unsplit
comparison for workloads requiring native JUnit Platform identities or classes with names the build tool cannot
select literally. The comparison needs the baseline's `summary.json`, `classes.tsv` and `tests.json`; keep
`events.jsonl` and `test.console.log` as well for each block part. Keep `initial-fixture.json` on both sides when the workload has
a prepared fixture. Its path and digest must match.

For a fresh comparison, you can schedule from a previous clean baseline of the same workload and run the new
baseline alongside the candidate. Each worker records a digest of the ordered lists of selected classes for
**all** parts. The check reconstructs the plan from the workers and checks its digest against each of them.
The new baseline must still match the complete selection and all observed results. For older receipts without
the digest, keep the original baseline because its class times determine the assignment.

One successful part does not establish equivalence. The final check requires the same candidate and workload,
every planned part, each reported class once across the group, and the same test IDs, outcomes and occurrence
counts. Repeated IDs must also match by report. A test engine may run a child with its parent in another part.
The check names those moves and still rejects missing or duplicated classes. A detection or failed test requires
review. This comparison uses the recorded results and is separate from verification of a sealed archive.

## Offline checks

Use a trusted checkout of these tools. The following commands read saved data without starting the application, Docker, or an archived JAR.

```sh
python3 java-agent/acceptance/corpus/evidence.py "$RUN" --json
python3 java-agent/acceptance/corpus/evidence.py "$RUN" --app mybatis-3 --class-name org.apache.ibatis.session.SqlSession
jfr summary "$RECORDING"
jfr print --events jdk.ClassLoad,jdk.GarbageCollection "$RECORDING"
jfr print --events jdk.ProcessStart "$RECORDING"
```

The checker verifies recorded digests and recomputes startup, detection and test comparisons from available raw files. The JSON identifies summary-only historical fields and reports disagreement with the original parser output. Class lookup reports providers and bytecode major versions, including versioned JAR entries. The recording supplies evidence of what actually loaded. Use `--require-clean` to make a complete clean block comparison part of the exit condition. An archive can be complete even if an application test failed.

A new parser or offline check can use the same saved inputs. Whether a *different* agent would have blocked an operation or changed an HTTP response still requires an appropriate execution with that agent.

To investigate a stalled test, query the sealed recordings for waits containing its exact class and method on the recorded stack. The profile requests monitor waits and socket reads and writes lasting at least 20 ms. When the recording supplies them, the offline result includes the transfer size, read timeout and end-of-stream flag. It omits network addresses and application data.

```sh
python3 java-agent/acceptance/corpus/method_waits.py "$RUN" --app "$APP" --arm block \
  --class-name "$TEST_CLASS" --method "$TEST_METHOD" --java "$JDK17_HOME/bin/java"
```

The result groups wait intervals by recording and shows the recorded GC pause overlap and CPU samples in each interval. The reader uses the local JDK and verifies the JAR, phase manifest, JUnit bundle and selected recordings. Use `--junit-name` when the XML display name differs. XML rows and observed method stacks remain separate where the same method ran more than once. A missing stack, absent counter or truncated recording leaves a gap in what can be inferred.

For a logged process detection, the following check reads the archived JSONL and recordings. Each recording reports whether its metadata declares the process-start event. This distinguishes a missing event type from a declared type with zero observed starts. Older JFR tools that cannot inspect the metadata leave the field unknown. A match requires the same rendered command, a subsequent JFR start inside the specified time window and a unique partner in each direction. The output includes the Java caller stack and child PID for such observations. A missing match leaves execution unverified. A block is never counted as a process start. The command itself stays in the raw files.

```sh
python3 java-agent/acceptance/corpus/process_events.py "$RUN" --app "$APP" --window-ms 100
```

Some test frameworks retain the agent's JSON log line in a JUnit output stream. To locate exact copies of a recorded detection, run:

```sh
python3 java-agent/acceptance/corpus/report_events.py "$RUN" --app "$APP" --rule "$RULE"
```

The result links the original event line to a report, its suite or test-case ordinal, and stdout or stderr. Ordinals start at one within each report. Suite-level output can cover several tests. Identical agent records and multiple output locations remain ambiguous. The result omits request fields, event operands and captured log text.

## SQLite

The `open_archives` table links a sampled process key and archive path to a retained digest when available. The standard Python SQLite library is sufficient. The indexer builds or updates the database on local storage, then atomically publishes a single snapshot under the archive root. If the local temporary filesystem runs out of space or reaches its user quota, the indexer retries in a private directory under `/var/tmp` when available. Readers can copy the published snapshot or open it read-only. Keep the run directories, `images/` and `objects/` together when moving archives.

```sh
python3 java-agent/acceptance/corpus/evidence_index.py "$EVIDENCE_DIR" --rebuild
python3 java-agent/acceptance/corpus/evidence_index.py "$EVIDENCE_DIR" --query \
  "SELECT run, app, arm, tests, failed, events, blocks FROM phases WHERE arm='block' ORDER BY run, app"
python3 java-agent/acceptance/corpus/evidence_index.py "$EVIDENCE_DIR" --query \
  "SELECT run, app, algorithm, count(*) AS n FROM events WHERE action='block' GROUP BY run,app,algorithm"
```

`test_cases` stores each displayed ID and its worst outcome; the XML preserves individual occurrences. `platform_receipts` and `platform_cases` index archived JUnit Platform plan completeness, native IDs, outcomes and occurrence counts. `events.line` points to the original JSONL line within that phase. `jvms` and `samples` describe observed OS processes. `files`, `classpath` and `runtime_images` locate the captured artifacts. Use a run ID in queries when comparing candidates or importing older records.
