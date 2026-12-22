# Java agent domain rules

Fast local iteration (unit tests + benign corpus + optional packaged probe):

```bash
java-agent/scripts/check-agent.sh --line java17 file-read
java-agent/scripts/check-agent.sh --artifact all --line java17 file-read
java-agent/scripts/check-agent.sh --tests '*FileAccessDetectorTest'
java-agent/scripts/check-agent.sh --line java25 rule-cases --file readFile_unwanted --print-actual
```

## Rules

- **Backport parity.** Shared backport logic lives once in `shared/src/main/java/io/ohmyrasp/agent/backport/`. Express per-line differences via `BackportLine` (`Java<N>RaspLine`), never by branching on the JDK line. Put shared tests in `backport-tests/`; keep a test in one line's `src/test` only when other lines cannot run it (state why on line 1). When recording intentional syntax drift with `python3 java-agent/scripts/check-backport-drift.py --update`, explain why in the commit.
- **No `invokedynamic` in backports or backport-reachable `shared/`.** Backport hooks execute inside JDK bootstrap classes where lambda/method-ref/record/pattern-switch linkage can re-enter hooked calls. Use anonymous or static nested classes there (plain `var`, text blocks, enum/string `switch`, and `instanceof` patterns are fine).
- **Preloaded and warmup-safe hooks.** Keep static initializers in preloaded classes free of JDK objects that freeze runtime settings (store plain bytes/primitives, as `NetworkHost` does). Hooks added to `Warmup` must perform no file, socket, or process I/O and leave event logs and `stderr` silent.
- **Inert when `HookActivation` is off.** Every method called by injected bytecode begins with `if (HookActivation.inactive()) return ...;`, returning uninstrumented behavior with zero state mutation or throw. Scope exits check `if (token == null) return;` and restore the parent token without reading `HookActivation` (hooks may toggle mid-scope).
- **Primary detector layout.** Place each rule in its owning `<Family>Detector` under `agents/java21/.../detect/` (not `DetectorEngine`, which owns only the HTTP request chain). Put helpers shared across families in package utilities (`DetectorStrings`, `FilePaths`, `RequestDecoding`, `RequestValues`, `RequestJson`), not another `*Detector` class.
- **Third-party library hooks.** Record target libraries in `probes/hook-targets/libraries.toml` (oldest common version, API-change version, newest, with a one-line reason; prefix unfixed gaps with `FINDING`), run `hook-targets --update` on affected lines, review `probes/hook-targets/recorded/`, and run `gen-hook-targets.py`.
- **Rule cases record current behavior.** Each rule id gets attack + benign cases in `rules/cases/<id>.toml` (or an entry in `rules/cases/uncovered.toml` with its reason). Paste actual `[case.primary]` / `[case.backport]` tables from `--print-actual` — record what engines do today, not what they should do — with a one-sentence `why` on every unblocked attack.
- **A new rule id needs a title and a description.** The console shows both. The title is a short phrase in `rules/registry.json`. The description is a sentence in `rules/general.json` or `rules/product.json`, for a reader who does not know the code.
- **Vulhub scripts name the rules that may stop their attack.** Call `ohmyrasp_expect_block "$protected_log" "<attack>" <rule id>...` from `acceptance/lib/events.sh`, with the rule that stops it today first. A block by any other rule fails the script. Ask the application for a harmless page afterwards instead of demanding a status code for the attack.
- **Vulhub scripts download their attack tool.** Add the released file and its checksum to `acceptance/lib/attack-tools.sh` and call `ohmyrasp_attack_tool`. Building one from source needs hundreds of downloads.
- **Contract examples.** When changing event spool or `control.json` formats, regenerate `contracts/agent-daemon/` fixtures per its README, inspect the diff, and run daemon tests.
