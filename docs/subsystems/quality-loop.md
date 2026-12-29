# Continuous quality loop

[rasp-loop.py](../../scripts/rasp-loop.py) reports the checks it ran, their inputs and the results. The targets below describe the desired behavior. Each measurement covers a specific sample.

## Four north-star metrics

| Metric | Target predicate | Verification source |
|---|---|---|
| False positives | No ordinary operation is stopped: the benign rule cases on every tested JDK, the list for the unit tests, and ordinary traffic in block mode | [RULE-CASES.md](../../java-agent/docs/RULE-CASES.md), [ordinary.txt](../../java-agent/core/src/test/resources/ordinary.txt), [benign-app-replay](../../java-agent/probes/benign-app-replay/check.py) |
| Vulnerability recall | `100%` pass on the rule cases on every tested JDK and on the Vulhub fix replays | [RULE-CASES.md](../../java-agent/docs/RULE-CASES.md), [test_rule_cases.py](../../java-agent/scripts/test_rule_cases.py), [replay-fixes.sh](../../deploy/shirudo/replay-fixes.sh) |
| Runtime performance and footprint | `0` `invokedynamic` sites in the agent JAR, `0` lazy agent classloads in hooks, valid preloads, non-regressing startup and per-rule latency | [check-dynamic-calls.py](../../java-agent/scripts/check-dynamic-calls.py), [verify-preload.sh](../../deploy/shirudo/lib/verify-preload.sh), [bench-agent-startup.py](../../scripts/bench-agent-startup.py), [RuleTimer.java](../../java-agent/shared/src/main/java/io/ohmyrasp/agent/telemetry/RuleTimer.java) |
| Architecture and doc integrity | `0` doc drift, `0` drift between the contract and the generated console client, and all shrink-only ratchets within ceiling | [gates.py](../../scripts/gates.py), [check-docs.py](../../scripts/check-docs.py), [ratchet_baseline.py](../../scripts/ratchet_baseline.py), [check-clean.ts](../../console/scripts/check-clean.ts) |

The [nightly quality workflow](../../.github/workflows/quality-nightly.yml) runs the standard verifier and scorecard with benign rule-case selection. The [Spring Boot replay](../../java-agent/acceptance/benign/replay.sh) checks CRUD, search, multipart receipts and rendered reports against an uninstrumented baseline. The same acceptance runner exercises owner creation, lookup, update, search and deletion on the pinned upstream [Spring PetClinic REST image](https://github.com/spring-petclinic/spring-petclinic-rest). Both JSON reports record request counts, latency percentiles and differences from their corresponding baselines.

## Compare decisions on the same inputs

Run the first command before a change to the judge and the second after it. Set `RESULTS` to a directory outside the checkout.

```bash
python3 scripts/rasp-loop.py scorecard --mode quick --accuracy --out "$RESULTS/before.json"
python3 scripts/rasp-loop.py scorecard --mode quick --accuracy --compare "$RESULTS/before.json" --out "$RESULTS/after.json"
```

`--accuracy` adds the offline measurement to quick mode. Standard and full include it automatically. The judge reads stored observations and in-memory controls. It never runs a recorded program or submits a query. `--benign-only` selects JVM rule cases and leaves these fixed samples intact.

The measurement uses `scorecard-gradle` under `--agent-cache` unless you supply `OHMYRASP_GRADLE_HOME`. This lets a separate checkout measure decisions while another Gradle container holds the default cache lock.

| JSON group under `decisions` | Unit and denominator | How to read the result |
|---|---|---|
| `searches` | Each search phrase × distinct query including dialect × caller category, for queries in `statements.txt` or the ordinary or everyday recordings | A block is a false positive in this experiment. The application query is independent of the search. |
| `other_searches` | The same combinations for queries found only in positive recordings | The refusal ledger includes these decisions, but they have no ordinary application source. Report counts separately. |
| `ordinary_controls` | Each case in `ordinary.txt` × caller category | A block is a false positive. An unexplained operation can legitimately produce a record. |
| `submitted_writes` | Each insert, update, delete, create, alter or drop in `statements.txt`, supplied in full by a stranger | The caller now supplies the entire statement. Each must be blocked. |
| `submitted_reads` | Each select or with statement in the same file, supplied in full by a stranger | Counts only. A constant connection check can legitimately produce no signal. |
| `positive_recordings` | Each positive recording, counted once by its strongest operation decision | The false negative rate counts files with no signal. The non-block rate also counts files with only a record. Request-level checks and the eventual outcome are outside this measurement. |
| `reference_blocks` | Each operation marked as blocked in the stored positive recordings | A lost block matters even when another block keeps the file covered. This measures retention of prior decisions. |
| `ordinary_operations` and `everyday_operations` | Each recorded operation in the respective directory | These suites include mixed expectations. The report gives counts only. |

Rates in JSON are fractions. A signal is a record or a block. Positive recordings and reference blocks overlap and must be reported separately. None of these frequencies estimates the prevalence of errors in production traffic.

Even without a baseline, the scorecard fails if an ordinary control is blocked, a submitted write or reference block is missed, or the two search groups together exceed `refused_phrases`. The unit tests also check the refusal ledger by case.

`--compare` checks both blocks and signals by case ID. The comparison fails on a new block or signal in either search group or the ordinary controls, or a lost block or signal in the positive recordings, reference blocks or submitted statements. This catches changes that need review even when the total improves. The JSON lists new and resolved IDs for each channel, without storing the input text. A missing group, incompatible population fingerprint or inconsistent count fails the comparison. When updating fixtures, measure both revisions again against the same frozen inputs.

Case IDs are one-based row numbers within the group. The SHA-256 fingerprint covers the ordered input fields with their lengths. For positive recordings, count files in sorted path order. For reference blocks, count stored blocks in file and line order. For searches, follow `PhrasesTest` in query order within each group, then phrase order, then the stranger and unknown caller. Submitted statements follow file order within their group. The IDs absent from both `blocked_ids` and `recorded_ids` received no signal.

## Agent iteration workflow

1. Capture a baseline scorecard before editing.
   ```bash
   python3 scripts/rasp-loop.py scorecard --mode standard --out /tmp/rasp-before.json
   ```
2. For any bug, false positive, or missed detection, write a failing case first (in `java-agent/rules/cases/*.toml`, `ordinary.txt`, or unit tests) and confirm it fails before applying the fix.
3. Re-run the scorecard against the baseline. Keep the change only if every predicate passes and zero tracked metrics regress.
   ```bash
   python3 scripts/rasp-loop.py scorecard --mode standard --compare /tmp/rasp-before.json --out /tmp/rasp-after.json
   ```
4. When a refactor reduces a monolith file size, lock in the win immediately with `python3 scripts/rasp-loop.py ratchet --prune`.
5. Run the calibrated interleaved A/B benchmark whenever changing ASM transformers or hook hot paths.
   ```bash
   python3 scripts/bench-agent-startup.py --jar-a /path/to/baseline.jar --jar-b /path/to/candidate.jar --runs 5
   ```
6. Turn a defect that comes back into an automated gate or ratchet test rather than a warning in prose.
