# Java agent domain rules

There is one agent. Its source is `agents/java21` (written in Java 21) and `shared` (Java 8 source: the launcher, the
platform package, shared rules and visitors). `agents/all` lowers the agent's bytecode to Java 8 and packs the one JAR,
`agents/all/build/libs/ohmyrasp-agent-all.jar`, which runs on JDK 8, 11, 17, 21, 25 and later. The unit tests run the
classes as compiled; the probes run the JAR on each JDK.

Fast local iteration (unit tests + benign corpus + optional packaged probe on one JDK):

```bash
java-agent/scripts/check-agent.sh --line java8 file-read
java-agent/scripts/check-agent.sh --tests '*FileAccessDetectorTest'
java-agent/scripts/check-agent.sh --line java25 rule-cases --file readFile_unwanted --print-actual
```

## Rules

- **One place to add a hook.** A hook is a `HookModule` in `agents/java21/.../asm/`, listed in `HookRegistry`, that injects a call to a method of `agents/java21/.../hook/`. Name JDK classes as JDK 8 names them where the names differ, as well as the current name (`java/lang/UNIXProcess` beside `java/lang/ProcessImpl`, `sun/misc/URLClassPath` beside `jdk/internal/loader/URLClassPath`); the `linkage` and `hook-targets` probes and the hook-miss report say when a JDK lacks what a hook names.
- **Only `platform` knows the JDK.** Everything that differs by Java release (walking the stack, modules, the object input filter, threads without inherited thread locals, the compiler's class loader) is behind `shared/.../agent/platform/Platform`, chosen once at start: `Jdk8Platform` for Java 8, `Jdk9Platform` (source set `shared/src/jdk9`, compiled for Java 9, never loaded on 8) for later. No other code reads the Java version or calls an API that Java 8 lacks without a stand-in. Add a method to `Platform` with both implementations instead.
- **New Java in the source, Java 8 in the JAR.** `agents/java21` may use records, sealed types, pattern switches, lambdas and library methods newer than Java 8. The lowering (`agents/all`: JvmDowngrader, then `src/lowering`) rewrites them; a lambda becomes a plain class, so the JAR holds no `invokedynamic` (`scripts/check-dynamic-calls.py --check`). A newer library method needs a stand-in the build allows: `agents/all/build.gradle.kts` lists them (`allowedStandIns`) and fails on a new one until someone has read what it does on Java 8. The tool leaves a call it has no stand-in for as it is, silently; the `linkage` probe finds it on the JDK that lacks it. `shared` is Java 8 source and is not lowered: no lambdas there.
- **Preloaded and warmup-safe hooks.** Keep static initializers in preloaded classes free of JDK objects that freeze runtime settings (store plain bytes/primitives, as `NetworkHost` does). Hooks added to `Warmup` must perform no file, socket, or process I/O and leave event logs and `stderr` silent.
- **Inert when `HookActivation` is off.** Every method called by injected bytecode begins with `if (HookActivation.inactive()) return ...;`, returning uninstrumented behavior with zero state mutation or throw. Scope exits check `if (token == null) return;` and restore the parent token without reading `HookActivation` (hooks may toggle mid-scope).
- **None of our locks around the program's code.** Everything of the program that we call (a class loader, a getter, `toString`) takes locks of its own and comes back to us through another hook. So work an answer out first, then lock and store it; no `computeIfAbsent` around it. Never ask a loader for a class to answer a question of ours: remember who defines it (`Login.defined`).
- **Detector layout.** Place each rule in its owning `<Family>Detector` under `agents/java21/.../detect/` (not `DetectorEngine`, which owns only the HTTP request chain). Put helpers shared across families in package utilities (`DetectorStrings`, `FilePaths`, `RequestDecoding`, `RequestValues`, `RequestJson`), not another `*Detector` class.
- **Third-party library hooks.** Record target libraries in `probes/hook-targets/libraries.toml` (oldest common version, API-change version, newest, with a one-line reason; prefix unfixed gaps with `FINDING`), run `hook-targets --update`, review `probes/hook-targets/recorded/`, and run `gen-hook-targets.py`.
- **Rule cases record current behavior.** Each rule id gets attack + benign cases in `rules/cases/<id>.toml` (or an entry in `rules/cases/uncovered.toml` with its reason). Paste the actual `[case.primary]` table from `--print-actual` — record what the agent does today, not what it should do — with a one-sentence `why` on every unblocked attack.
- **A new rule id needs a title and a description.** The console shows both. The title is a short phrase in `rules/registry.json`. The description is a sentence in `rules/general.json` or `rules/product.json`, for a reader who does not know the code.
- **Vulhub scripts name the rules that may stop their attack.** Call `ohmyrasp_expect_block "$protected_log" "<attack>" <rule id>...` from `acceptance/lib/events.sh`, with the rule that stops it today first. A block by any other rule fails the script. Ask the application for a harmless page afterwards instead of demanding a status code for the attack.
- **Vulhub scripts download their attack tool.** Add the released file and its checksum to `acceptance/lib/attack-tools.sh` and call `ohmyrasp_attack_tool`. Building one from source needs hundreds of downloads.
- **Contract examples.** When changing event spool or `control.json` formats, regenerate `contracts/agent-daemon/` fixtures per its README, inspect the diff, and run daemon tests.
