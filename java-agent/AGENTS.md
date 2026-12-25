# Java agent domain rules

There is one agent. Its source is `core` (the judgement), `agents/java21` (what surrounds it), both written in Java 21,
and `shared` (Java 8 source: the launcher, the platform package, policy, redaction, the recorder of request bodies).
`agents/all` lowers the bytecode of the first two to Java 8 and packs the one JAR,
`agents/all/build/libs/ohmyrasp-agent-all.jar`, which runs on JDK 8, 11, 17, 21, 25 and later. The unit tests run the
classes as compiled; the probes run the JAR on each JDK.

Fast local iteration (unit tests + benign corpus + optional packaged probe on one JDK):

```bash
java-agent/scripts/check-agent.sh --line java8 linkage
java-agent/scripts/check-agent.sh --tests '*NamedRulesTest'
java-agent/scripts/check-agent.sh --line java25 rule-cases --file read_private --print-actual
```

## Rules

`scripts/check-agent-rules.py` checks what a script can check here: the launcher, static initializers, the shape of `OhMyRaspHooks`, that every hook a table names exists there with those types, and what `core` may name, import and hold.

- **One place to add a hook.** A hook is a line in one of the tables (`HookTable`) in `agents/java21/.../asm/`, listed in `HookRegistry`. Write a `HookModule` by hand only for what a line cannot say, such as every class that implements an interface. Name a JDK method as every supported JDK names it: one line for JDK 8's name and one for the later name where they differ. The `linkage` and `hook-targets` probes and the hook-miss report say when a JDK lacks what a hook names.
- **Only `platform` knows the JDK.** Everything that differs by Java release (walking the stack, modules, the object input filter, threads without inherited thread locals, the compiler's class loader) is behind `shared/.../agent/platform/Platform`, chosen once at start: `Jdk8Platform` for Java 8, `Jdk9Platform` (source set `shared/src/jdk9`, compiled for Java 9, never loaded on 8) for later. No other code decides by the Java version (`JsonEventLogger` only writes it into the start line) or calls an API that Java 8 lacks without a stand-in. Add a method to `Platform` with both implementations instead.
- **New Java in the source, Java 8 in the JAR.** `core` and `agents/java21` may use records, sealed types, pattern switches, lambdas and library methods newer than Java 8. The lowering (`agents/all`: JvmDowngrader, then `src/lowering`) rewrites them; a lambda becomes a plain class, so the JAR holds no `invokedynamic` (`scripts/check-dynamic-calls.py --check`). A newer library method needs a stand-in the build allows: `agents/all/build.gradle.kts` lists them (`allowedStandIns`) and fails on a new one until someone has read what it does on Java 8. The tool leaves a call it has no stand-in for as it is, silently; the `linkage` probe finds it on the JDK that lacks it. `shared` is Java 8 source and is not lowered: no lambdas there.
- **Preloaded and warmup-safe hooks.** Keep static initializers in preloaded classes free of JDK objects that freeze runtime settings (compare addresses as text, as `core/Address` does). Hooks added to `Warmup` must perform no file, socket, or process I/O and leave event logs and `stderr` silent.
- **Inert when `HookActivation` is off.** Every method of `OhMyRaspHooks` is one statement that asks `inactive()` first and then only passes on; while the agent is off the program behaves as if it were not there. What ends a request asks for the token that the start gave out instead, because the agent may be switched off in between.
- **None of our locks around the program's code.** Everything of the program that we call (a class loader, a getter, `toString`) takes locks of its own and comes back to us through another hook. So work an answer out first, then lock and store it; no `computeIfAbsent` around it. Never ask a loader for a class to answer a question of ours: remember who defines it (`Login.defined`).
- **From a table to the judgement.** One line in a table of `asm/` names a method of `OhMyRaspHooks`. That method passes the call to one method of `observe/Operations` (requests and answers go to `RequestHooks` and `ResponseHooks`), which describes what the program is about to do. The judgement is in `core`, where `Judge` asks who wrote what decided it. A new kind of danger is a new `Operation` that says which part decides what; a new library is a new line in a table. No product gets a detector of its own: what cannot be said that way goes to `NamedRules` or `KnownBugs`, with the reason.
- **Core stays small and general.** It needs nothing but Java and has less than 3,000 lines of code. Names of programs, products, libraries and JDK classes stand only in `CommandLine`, `Places`, `Database`, `KnownAttack`, `Query`, `Platform`, `WebPath`, `Start` (environment variables that run code) and `Address` (where clouds keep metadata).
- **Third-party library hooks.** Record target libraries in `probes/hook-targets/libraries.toml` (oldest common version, API-change version, newest, with a one-line reason; prefix unfixed gaps with `FINDING`), run `hook-targets --update`, review `probes/hook-targets/recorded/`, and run `gen-hook-targets.py`.
- **Rule cases say what the agent should do.** Each rule has attacks and the ordinary uses closest to them in `rules/cases/<id>.toml` (or an entry in `rules/cases/uncovered.toml` with its reason). Put the text where an attacker sends it: a parameter, a header or the body of the case's request. An attack that is only recorded has a one-sentence `why`. When the agent answers otherwise, that is a finding about the agent, and the case stays as it is.
- **A new rule id needs a title and a description.** The console shows both. The title is a short phrase in `rules/registry.json`. The description is a sentence in `rules/general.json` or `rules/product.json`, for a reader who does not know the code.
- **Vulhub scripts name the rules that may stop their attack.** Call `ohmyrasp_expect_block "$protected_log" "<attack>" <rule id>...` from `acceptance/lib/events.sh`, with the rule that stops it today first. A block by any other rule fails the script. Ask the application for a harmless page afterwards instead of demanding a status code for the attack.
- **Vulhub scripts download their attack tool.** Add the released file and its checksum to `acceptance/lib/attack-tools.sh` and call `ohmyrasp_attack_tool`. Building one from source needs hundreds of downloads.
- **Contract examples.** When changing event spool or `control.json` formats, regenerate `contracts/agent-daemon/` fixtures per its README, inspect the diff, and run daemon tests.
