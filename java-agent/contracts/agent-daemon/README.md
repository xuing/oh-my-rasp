# Agent-daemon contract fixtures

The Java agent and the Rust daemon share two local files and no code: the agent appends **events** to an NDJSON spool, and the daemon writes a **control** document the agent polls. The daemon also knows [one thread of the agent](#how-the-daemon-sees-that-the-agent-runs) by its name. [Architecture](../../../docs/architecture.md#agent-to-daemon-local-file-contract) explains the exchange. The files here are the examples both sides are tested against, and they are the reference for which fields exist and what they look like. A format change on one side fails a test on the other until the example is regenerated and the diff reviewed.

The directory is under `java-agent/` because the Gradle container the project uses mounts only `java-agent/` (see `scripts/check-agent.sh` and `.github/workflows/agent.yml`). The daemon tests read it as `../java-agent/contracts/agent-daemon`. There is one copy.

## What changed after agent 0.5

An event has the same members as before. What it says in them is new:

- `algorithm` is one of the present [rules](../../docs/DETECTION-COVERAGE.md#rule-scope), such as `read_private`. The daemon passes on whatever name it reads; the control plane and the present agent know the older names as aliases.
- `details` says who decided the operation (`decision_basis`), which text did (`decided`), and in which input it stood (`parameter`). The operation itself is one more member, named after its kind: `path`, `command`, `query`, `url`. [Reading an event](../../../docs/detection.md#reading-an-event) explains them.
- The top-level member `evidence_scope` is gone. Its one value, `background`, marked a decision outside a request. An event outside a request now has an empty `request`, and that is all.
- `"action":"observe"` is gone for detections. The agent blocks with `block`, says `monitor` in monitor mode for what it would block in block mode, and records everything else with `log`.

Daemon and API take both forms, so upgrade in any order. For the events that only older agents send, the daemon does this:

- `evidence_scope` (`backport/detection-background.json`): it lowers the severity when format, action, rule and evidence agree, and keeps the member in the uploaded attributes. Missing request members alone change nothing.
- `action=observe` with `html_filename_only` (`backport/observation-html.json`: the name of a plain HTML upload) or `module_cache_class` (`backport/observation-module-cache.json`: a class loader fills its cache): it counts the event under `observations` and uploads it as a `hook` event. When any member contradicts that, the event stays an attack.

## Files

| Path | Produced by | Compared or read by |
|---|---|---|
| `events/primary/*.json` | `EventContractTest`, `TelemetryContractTest`, `HookMissContractTest` and `ControlRefusalTest` in `agents/java21`: the real hooks, transformer and `JsonEventLogger` | The same tests (equality); `daemon/src/contract_tests.rs` (parsing and upload body) |
| `events/backport/*.json` | Recordings of what the agents of older releases send, which were separate programs for Java 8, 11 and 17. No test writes them | `daemon/src/contract_tests.rs`: a host that still runs such an agent must keep working with the current daemon |
| `control/*.json` | `daemon/src/contract_tests.rs`: the real `Controller`, driven through the desired states | The same test (equality, and a reload by the daemon); `ControlContractTest` in `agents/java21` |
| `control/expected.properties` | By hand | Both control tests, the daemon's and the agent's: what each control document means |
| `control/hand-edited/*.json`, `control/hand-edited/expected.properties` | By hand | `ControlContractTest` (the agent applies the mode the manifest says); `daemon/src/contract_tests.rs` (the daemon keeps the document and rewrites the canonical mode) |
| `control/limits.properties` | By hand | The size limit of a control document, which `daemon/src/control.rs` and the agent's control test compare their own constant with; and the room the control plane keeps for what the daemon writes around a policy, which `daemon/src/contract_tests.rs` measures and `api/internal/control` is tested against |
| `running.properties` | By hand | `HookMissContractTest` in `agents/java21` and `daemon/src/jvms.rs`, each against its own constants: the names of the thread by which the daemon sees that [the agent runs](#how-the-daemon-sees-that-the-agent-runs) |
| `control/rejected/*.json` | By hand | `ControlContractTest`: each must leave the agent's state unchanged |

Each event file is one line. The control documents are the daemon's pretty-printed output.

## What the examples cover

- **Events the agent writes (`events/primary/`):** a blocked detection inside an HTTP request, with `request` fields, the peer's `remote_addr` among them, and the redaction of `parameters`, `headers` and the sensitive values inside `query`; a monitored detection outside a request, whose `request` is empty; a detection whose data holds the strings that mark a diagnostic (`detection-reserved-strings.json`: the writer escapes them, so they stay inside a string and the daemon reads a detection); a latency telemetry line; a rule-timing line; the start line, whose `agent_line` is `java21` on every JDK and whose `java_version` names the JDK.
- **Recorded events of older agents (`events/backport/`):** a blocked detection after a request was entered, whose `request` holds only the peer's `remote_addr`; a monitored detection outside a request; the same kind of detection with the diagnostic marker strings inside its command (`detection-reserved-strings.json`); a latency telemetry line; a rule-timing line; the agent start line, one file per agent. A detection of these agents carries the `event` member, a numeric `timestamp`, no `kind` or `latency_us`, and no `request` when the peer is not known. Their start line has `event` and no `kind` or `timestamp`. In the files, `javaN` stands for the agent's own token (`java8`, `java11` or `java17`), so one file serves all of them; `contract_tests.rs` puts the real token in where a rule depends on it.
- **Diagnostics:** a hook that did not apply to a library class it was meant for (`primary/diagnostic-hook-miss.json`: a synthetic `OgnlUtil` whose `getValue` changed its signature; `backport/hook-miss.json`: a `BaseStatementHandler` whose `prepare` did; each loaded from a JAR with an `Implementation-Version`), and the one line an agent writes when it stops reporting them (`primary/diagnostic-hook-miss-suppressed.json`, `backport/hook-miss-suppressed.json`); and a failure of the agent itself inside a hook, after which the program went on and this call was not checked (`primary/diagnostic-hook-failure.json`: the hook, the type of the exception and the place in the agent's own code, never the message, which may quote a client; one line for each such place); and a control file that the agent does not follow (`primary/diagnostic-control-refused.json`: the file, the reason and the mode the agent keeps, repeated every minute while it lasts). The agent names them in a `diagnostic` member next to `"kind":"diagnostic"`; the recorded lines have no `kind` and name them in `event`. Neither has an `algorithm` or an `action`. What the members mean is in [docs/agent.md](../../../docs/agent.md#hooks-that-did-not-apply).
- **Control:** each mode; `outside_request` set to log by the host's console (the top-level member) and by a cloud policy whose `config.hardening` carries it (the policy only: the daemon does not copy it), that policy withdrawn (nothing of it is left), and the host's `block` beside the cloud's `log` (the agent logs: blocking needs both); a per-algorithm switch off and one explicitly on; a policy installed, with its string escapes; the same state after the policy is withdrawn, which drops the `policy` key. Every document carries the `revision` the daemon wrote. A document whose host never set `outside_request` has no such member.
- **Hand-edited control documents:** the daemon's document with `mode` changed to each spelling the agent accepts (`disabled`, `none`, `record`, `observe`, `log`, `blocking`, `protect`), to upper and mixed case, and padded with spaces. The agent must apply the mode, and the daemon must read the document instead of reinitialising it, and write the canonical word next time. Four concern `outside_request`: ` LOG ` (applied as `log`, rewritten `log`), a word nobody accepts (an agent ignores it and keeps the value it had; the daemon keeps it as found and reports it), `null` (the start-up value; the daemon writes no member), and a document that names `mode` and `outside_request` twice (every reader takes the last occurrence).
- **Rejected control documents:** `truncated`, `not-an-object`, `invalid-utf8`, `nested-too-deep`, `trailing-text` and `utf8-bom`. Each says `"mode":"off"` where it parses far enough to say anything, so an agent that applied it would change state.

## How the daemon reads a line

The daemon classifies each line by `kind` when it has one, and by its other members when it has none (`AgentEvent::class` in `daemon/src/model.rs`; `daemon/src/contract_tests.rs` checks every example against it).

| Line | Read as | What the daemon does |
|---|---|---|
| `kind` is `detection`; or no `kind` and `event` is `ohmyrasp-detection`; or the line has an `algorithm` and an `action` (and no `kind`, or `"kind":"diagnostic"`): a record shaped like a detection is one whatever diagnostic marker it also carries | detection | Attack log, detection counters, upload |
| `kind` is `telemetry` | telemetry | Latency panel only |
| `kind` is `lifecycle`; or no `kind` and `event` is `ohmyrasp-<line>-agent-start` | lifecycle | The `agent` entry of `/api/stats` (agent line, Java version and vendor); nothing else |
| `kind` is `diagnostic`; or no `kind` and `event` is `ohmyrasp-hook-miss` or `ohmyrasp-hook-miss-suppressed`; in both cases on a line that is not shaped like a detection (the detection inference comes first, so a diagnostic marker never takes a detection out of the attack log and the upload) | diagnostic | One warning in the daemon log per new hook miss (unit, class and code identity: file name, path and version), and an entry in `hook_misses` of `/api/stats`, bounded (strings cut to 512 characters, lists to 16 entries, a limited number of distinct misses; `hook_misses_dropped` counts the lines past that bound, repeats included). The first suppressed line sets `hook_misses_suppressed` and logs one warning. Every diagnostic line counts in `diagnostics`, a `hook_failure` nowhere else. A `control_refused` line sets `control_refused` of `/api/stats` for the next two and a half minutes and logs one warning for each new reason. Meanwhile the heartbeat reports the mode that the line names, and `control_write_refused` as true. Never the attack log, never a detection counter, never uploaded: the cloud has no channel for agent health |
| Any other `kind` (a `kind` of `diagnostic` is read above), including a `kind` that is present and not a string (counted as `(non-string)`, never inferred from the other members); or no `kind` and nothing above matches | ignored | Counted under `ignored_kinds` in `/api/stats` (a label is cut to 64 characters, at most 32 distinct labels are kept and the kinds after them are counted under `(other)`) and logged at debug level; never a detection, never uploaded |

`timestamp` is an RFC 3339 string, kept as written, or a number of epoch milliseconds, which the daemon converts to RFC 3339 UTC. A line with neither, or with a number it cannot convert (negative, or past year 9999), has no time of its own and the upload carries the time the daemon read it as `occurred_at`.

## How the daemon sees that the agent runs

One thread of the agent is called `ohmyrasp-on`. It starts when the hooks are on and ends when the JVM exits, with every setting of the log and the control file. While the mode of the agent is off, wherever that mode comes from, the thread is called `ohmyrasp-off`. A start that fails leaves no such thread. Every user of the host can read the names of threads in `/proc/<pid>/task/<tid>/comm`, so the daemon needs no rights over the JVM and does nothing to it.

An older JDK 8, such as 8u171, gives the system no names of its threads. So the thread also writes its name itself, to `/proc/thread-self/comm`, which Linux has since 3.17.

Nothing else in `/proc` says that the agent runs. After a start that failed, the JVM has the agent's JAR open just the same, and its command line names it.

## Spellings of the mode

An operator can edit the control file by hand, and the agent accepts more spellings than the three words the daemon writes: `off`, `disabled`, `none` for off; `monitor`, `record`, `observe`, `log` for monitor; `block`, `blocking`, `protect` for block; in any letter case, with characters up to U+0020 around the word ignored. The daemon reads exactly that set (`Mode::parse` in `daemon/src/control.rs`) and writes the canonical word (`off`, `monitor` or `block`) the next time it writes the file. A value nobody accepts is ignored by the agent, which keeps its mode, while the daemon reinitialises the file; the console and `--default-mode` take the same spellings.

`outside_request` is `block` or `log`, read with the same case and padding rules by the agent (`OutsideRequest.parse`), the daemon (`OutsideRequest::parse`) and the control-plane API (`control.ParseOutsideRequest`); the daemon and the API store the lowercase word. Two parties set it and the agent needs both to allow blocking: the host's top-level member (absent or `null`: the agent's start-up value) and the cloud policy's `config.hardening.outside_request`, which the agent reads from the `policy` member and which leaves with the policy. A top-level value nobody accepts is ignored by the agent, which keeps the value it had; the daemon keeps it as found, logs a warning and reports it (`outside_request.source` is `invalid` in `/api/stats`), instead of rewriting it or reinitialising the document. The daemon's console answers such a value with `400`, and `null` there clears the host's member.

## The size limit of the control file

The agent ignores a control file larger than `max_control_bytes` of [`control/limits.properties`](control/limits.properties) (a file of exactly that size is read), which also stops mode changes from reaching it. The daemon therefore refuses to write a larger document, whether the change is a cloud policy or a console update: it keeps the previous document, logs an error that names the size and the limit, and reports the refusal until a write succeeds, as `control_status.write_refused` in `/api/stats`, as the `ohmyrasp_control_write_refused` gauge of `/metrics`, as a line in the local console, and as a `409` answer to `POST /api/control`. The size is measured on the file as found, not on the document the daemon would write from it: a file padded with blanks past the limit is one the agents were ignoring, mode changes included. At start-up the daemon writes such a file again when the document fits, logs a warning that names the size found, the size written and the limit, and says in `control_status.oversized_file_replaced` that the agents apply it from then on. When the document does not fit either, the file is left as it is and reported as a refusal (`change` is `existing`) whose `agents_apply_state` is false: the agents ignore the file and keep the mode they had, so they are not applying the daemon's in-memory state. `agents_apply_state` is decided by the file as it lies on disk after the attempt, not by the kind of refusal: a refused policy or console change has it true while that file is within the limit (the agents read the daemon's last document), and false while it is not, so a change refused on top of an ignored file does not turn the status into "the agents apply it". A refused cloud policy is identified by its assignment (the policy id and version the cloud reports, else a hash of the policy text), not by the size of the document, and logged once per assignment however often the heartbeat pulls it again. The policy version the daemon reports upstream (in the status and in each uploaded event) is the one last written successfully to the control file, never derived from the assignment (a refused policy, or one whose pull failed, is not applied) or from whether a refusal is outstanding: the upload schema has no way to say "assigned, but refused", so the refusal is visible only locally, in `control_status.write_refused`. The refusal is cleared by the next successful write, and when the cloud's policy becomes the installed one again (or is withdrawn while none is installed).

## Normalisation of volatile fields

A test first checks that what the writer produced ends with exactly one newline (the daemon's tailer reads only lines that end with one), then normalises it and compares it to the file byte for byte (a file ends with one newline). The fixed values below are what the files hold.

| Field | Rule |
|---|---|
| `timestamp` | An ISO-8601 instant string, replaced by `2026-01-01T00:00:00Z`. The test fails if the field is not one. |
| `latency_us` | Replaced by `1234`. |
| `headers`, `details` | The agent emits `details` in hash order and `headers` in the order of the request, so the test sorts both by key before comparing. The files hold them sorted. |
| Hook-miss `code_source_path` | The test's JAR is in a temporary directory: the directory is replaced by `/opt/app/lib/`, the file name kept. |
| Control `updated_at` | An RFC 3339 UTC time, replaced by `2026-01-01T00:00:00Z`. The test fails if the field is not one. |

No stack text, host name or process id appears in these lines. A new volatile field needs a rule here and in the normaliser of each test that reads it. The recordings in `events/backport/` hold fixed values too, and nothing normalises them again.

## Changing the format

A deliberate change to either file's format is one command and a reviewed diff. Each side rewrites the files it produces; run it, read `git diff` on this directory, and then run both suites without the flag so the other side is checked against the new files.

```bash
# Daemon: control/*.json
(cd daemon && OHMYRASP_CONTRACTS_UPDATE=1 cargo test --locked contract_tests)

# Agent: events/primary/*.json. Run from the repository root.
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/gradle-home \
  -v "$HOME/.cache/ohmyrasp-gradle-home:/gradle-home" -v "$PWD/java-agent:/workspace" -w /workspace \
  "$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' java-agent/Dockerfile)" \
  gradle --no-daemon --no-problems-report -Pcontracts.update=true \
  :agents:java21:test --tests '*ContractTest' --tests '*ControlRefusalTest'
```

`expected.properties` and `rejected/` are written by hand: change them with the format. Leave `events/backport/` as it is: the agents that write those lines are already released.
