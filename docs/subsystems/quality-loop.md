# Continuous quality loop

OhMyRASP treats security precision, recall, runtime overhead, and structural hygiene as executable invariants verified on every iteration by [rasp-loop.py](../../scripts/rasp-loop.py).

## Four north-star metrics

| Metric | Target predicate | Verification source |
|---|---|---|
| False positives | No ordinary operation is stopped: the benign rule cases on every tested JDK, the list for the unit tests, and ordinary traffic in block mode | [RULE-CASES.md](../../java-agent/docs/RULE-CASES.md), [ordinary.txt](../../java-agent/core/src/test/resources/ordinary.txt), [benign-app-replay](../../java-agent/probes/benign-app-replay/check.py) |
| Vulnerability recall | `100%` pass on the rule cases on every tested JDK and on the Vulhub fix replays | [RULE-CASES.md](../../java-agent/docs/RULE-CASES.md), [test_rule_cases.py](../../java-agent/scripts/test_rule_cases.py), [replay-fixes.sh](../../deploy/shirudo/replay-fixes.sh) |
| Runtime performance and footprint | `0` `invokedynamic` sites in the agent JAR, `0` lazy agent classloads in hooks, valid preloads, non-regressing startup and per-rule latency | [check-dynamic-calls.py](../../java-agent/scripts/check-dynamic-calls.py), [verify-preload.sh](../../deploy/shirudo/lib/verify-preload.sh), [bench-agent-startup.py](../../scripts/bench-agent-startup.py), [RuleTimer.java](../../java-agent/shared/src/main/java/io/ohmyrasp/agent/telemetry/RuleTimer.java) |
| Architecture and doc integrity | `0` doc drift, `0` drift between the contract and the generated console client, and all shrink-only ratchets within ceiling | [gates.py](../../scripts/gates.py), [check-docs.py](../../scripts/check-docs.py), [ratchet_baseline.py](../../scripts/ratchet_baseline.py), [check-clean.ts](../../console/scripts/check-clean.ts) |

The [nightly quality workflow](../../.github/workflows/quality-nightly.yml) runs the standard verifier and scorecard with benign rule-case selection. The [Spring Boot replay](../../java-agent/acceptance/benign/replay.sh) checks CRUD, search, multipart receipts and rendered reports against an uninstrumented baseline. The same acceptance runner exercises owner creation, lookup, update, search and deletion on the pinned upstream [Spring PetClinic REST image](https://github.com/spring-petclinic/spring-petclinic-rest). Both JSON reports record request counts, latency percentiles and differences from their corresponding baselines.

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
