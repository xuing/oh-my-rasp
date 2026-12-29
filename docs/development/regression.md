# Regression: what runs when, and what it shows

The agent does two things. It **captures** what a program does (a command it starts, a file it opens, a query it
sends) as an observation, and it **judges** the observation: allow, record or block. The judgement lives in
`java-agent/core` and is a function of the observation alone. It reads no clock, no file and no network.

That is what the regression is built on. Capturing needs a running JVM and takes minutes per program. Judging needs
only the observation, so what real programs did is recorded once and judged again in seconds on every build.

Use the [offline decision scorecard](../subsystems/quality-loop.md#compare-decisions-on-the-same-inputs) to compare
two judgements on the same controls. It keeps record-only decisions separate from blocks and reports both
recording-level coverage and the retention of individual reference blocks.

## The steps

| Step | Runs | Takes | Shows | Cannot show |
|---|---|---|---|---|
| Unit tests of the judgement: `java-agent/core/src/test` | every build (`gradle check`, `agent.yml`) | about ten seconds | The rules as stated cases, and one example for every entry of the judgement's tables (`core/src/test/resources/tables.txt`). | That real programs look like the cases. |
| Recorded corpus: `CorpusTest` | every build (`gradle check`, `agent.yml`) | about 3 seconds | Every recorded operation is judged as when the corpus was made. No operation of ordinary work is blocked or recorded. Every attack has an operation that is blocked. The same holds for ordinary work when a stranger's request holds a word of the operation by chance. Nothing of ordinary work would be blocked if the client were somewhere else, though nearly every recorded client ran on the machine of the application. | Whether the agent still captures these operations: a change of a hook does not change a recording. Applications, versions and attacks that nobody recorded. That blocking one operation of an attack stops the attack; the live check shows that. |
| Phrases: `PhrasesTest` | every build (`gradle check`, `agent.yml`) | about five seconds | About 200 phrases that people type, such as `where id = ?` or `docker run -p 8080:8080 nginx`, stop no query of the corpus and none of 229 statements of other products, except for those in a list that may only get shorter. Each phrase is sent the way a browser sends a search: as a parameter, in the query beside another field, and in the address of the page before. Nobody tells the judge that the program's own code holds the query, so this is the worst case. What else the programs of the corpus do meets the same phrases in `CorpusTest`. | Phrases that nobody thought of. |
| Mutation check: `gradle :core:mutation` | Six CI shares when the judgement, recordings or build inputs change, plus local checks for judgement and corpus changes | Depends on the busiest share. Include the time waiting for workers when measuring a pull request. | Which breakages of the judgement no test and no recorded operation would notice. Each condition, returned value, constant and table entry of core is switched to a wrong one in turn. | Faults that are more than one wrong place. That a number is the right one, such as how much of a text is looked at: numbers stay as they are. That a noticed place is judged rightly: a test that expects the wrong verdict notices a breakage too. |
| Live check: `live.yml` | pull requests that touch `java-agent/`, and every night | about a quarter of an hour; 16 jobs for the applications and 8 for the attacks | On the one agent JAR in block mode: every attack scenario of `acceptance/vulhub` is stopped, and the chosen test classes of every application of `acceptance/corpus/apps.toml` pass as they do without the agent, with nothing blocked. | What the test classes that were not chosen do. They run in the weekly step. |
| Everyday products: `acceptance/everyday/everyday.py --crowd`, in `live.yml` | pull requests that touch `java-agent/`, and every night | about a quarter of an hour; 8 jobs | About fifty products run as their publishers ship them, on the agent JAR in block mode. An administrator and users from the Internet do with each what it is there for. Meanwhile strangers type some seventy ordinary texts into the same server, such as `for update` or `localhost:8080`, and they have typed all of them before the work begins. Nothing may be refused, and what was asked for has to happen. | Other versions, other settings, and work that no script does. |
| Load: `acceptance/load/load.py`, in `live.yml` | pull requests that touch `java-agent/`, and every night | about ten minutes | What the agent costs a busy server, once it has settled and while it is starting: the processor time for one page and for one order of a Tomcat application, and for one page of a server that leaves its work to other threads, each without the agent and with it. An order is a JSON document of a kilobyte, half of them with a note in Chinese and Japanese, that goes into two tables. More than 2.5 times as much fails. The programs do next to nothing else, so this is about the worst case. `GlanceTest` says on every build that ordinary work never has a request taken apart. | How fast a server is that has been up for a while. The JVM stops at a step on the way there, or it would take a quarter of an hour. "Starting" is the step at which it counts every branch. |
| Known vulnerabilities: `vulnerabilities.yml` | once a day | a few minutes | For everything about Java that CISA lists as used in attacks, somebody has written down what the agent does, also where that is nothing. Every kind of known vulnerability has a [card](../../java-agent/docs/VULNERABILITIES.md). It downloads the public lists and reads descriptions; no program runs. | That what is written there is right: it names the test that shows it, and the steps above run those. That a product is written in Java when no description says so. |
| Complete suites: `live-weekly.yml` | once a week | about half an hour; 16 jobs for the applications, 8 for the products and 8 for the attacks | Every application's complete suite, every product and every attack with the recording JAR. It chooses the test classes again and says which kinds of operation the choice lacked. Its recordings are what the corpus is made from. | It blocks nothing, so it does not show what block mode breaks. |

`scripts/gates.py` knows the first three as the gate `judgement` and the live check as the slow gate `live`. The gate
`vulnerabilities` checks the cards against the tests they name.

## Updating the examples

A change confined to the two playground `build.gradle.kts` files runs the `playground` workflow in place of the
Java agent and live suites. The workflow starts both JDK 25 WARs on the three Tomcat lines used by Compose and
both compatibility WARs on Java 8. It checks a query, an expression and a template against their expected answers.
Run `java-agent/playgrounds/check.sh` locally. The regular nightly Tomcat suite still covers the wider JDK matrix.

The servlet probes have their own API dependencies in `stageServletProbe`. Changes to shared Gradle configuration,
the compatibility script or Java sources still select the wider checks, even alongside an example dependency update.

## Mutation workers

Before allocating the workers, CI compares the tested tree with the PR base or the previous push. The comparison
covers the judgement, its tests, the corpus, and the shared build and verification inputs in `scripts/gates.py`.
A release note or a product readiness check alone leaves those inputs unchanged. Other agent checks still run.
Manual and scheduled runs and pushes without a usable base run every share.

Each worker reads the same operations in a separate class loader. A recorded method call can occur millions of
times across the corpus. Each worker keeps one immutable frame per distinct call for this batch. The position,
multiplicity, and surrounding calls remain part of each observation.

The initial run records every test that reaches each decision. When one test notices a mutation, the worker
can stop asking other unit tests about that mutation. It still checks the recorded operations independently.
A mutation that no test catches must still go through all relevant tests and recordings. Changing the number
of shares redistributes the same names, including entries in `unnoticed.txt`.

To check the distribution, start the **agent** workflow manually with `mutation_only` selected. It runs the
offline checks and retains each worker's report for seven days. The normal PR, scheduled and push checks
do not accept this option. Download the reports into an empty directory and compare with an unsharded
report from the same commit. From the repository root with Docker available, run

```bash
(cd java-agent && source acceptance/lib/agent-build.sh && ohmyrasp_build :core:mutation -Preport=reference.tsv)
gh run download "$RUN_ID" --pattern 'mutation-*' --dir reports
python3 scripts/compare_mutations.py java-agent/reference.tsv reports/mutation-*/mutation.tsv
```

A worker that exits without reporting a selected mutation fails its share. A hit on the first recording
and a completed miss both count as finished.

The comparison rejects missing, extra or repeated names and changes in whether each mutation was noticed.
It reports differences in which test or recorded operation noticed a mutation first. The same mutation can
have more than one witness. A comparison of two empty reports fails.

## The files

- `java-agent/corpus/ordinary/<application>.jsonl.gz`, `everyday/<product>.jsonl.gz` and
  `attacks/<scenario>.jsonl.gz`: recorded operations, one JSON line each, with the verdict of the day the corpus was
  made. The first are from the test suites of applications, the second from what the people of a product do with it
  (`acceptance/everyday`). There nothing may be blocked; what an administrator does may be recorded.
- `java-agent/corpus/summary.txt`: the same in words. **Read the difference of this file in a review**; the
  compressed files are its data.
- `java-agent/corpus/known-misses.toml`: every attack that is not stopped and every ordinary operation that is not
  allowed, with the reason. It is the only place where such a thing may stand, and it may only get shorter. The
  number of its entries is the ceiling `known_misses` in `scripts/ratchets.json`; the pull-request check refuses a
  raised ceiling, so a new entry needs somebody who says so in the review.
- `java-agent/core/unnoticed.txt`: the breakages that nobody notices, under their reasons, with the ceiling
  `unnoticed_breakages`.
- `java-agent/core/src/test/resources/refused.txt`: the queries that a phrase stops by chance, each with the phrase and
  who sent it, with the ceiling `refused_phrases`. Each dialect counts separately even when the query text is identical.
  The default SQL dialect has no prefix. `phrases.txt` and `statements.txt` beside it hold what is tried.
- `java-agent/acceptance/corpus/classes/<application>.txt`: the test classes the live check runs. An application
  without such a file runs its complete suite.
- `java-agent/acceptance/corpus/seconds.tsv`: how long each application took to get ready, to run its chosen classes
  and to run its complete suite. `acceptance/vulhub/seconds.tsv` says the same of each attack. The shares are cut from
  them.

## A kind of operation

The corpus, the choice of test classes and the weekly comparison all ask "is this a kind of operation we have
already?" and they share one answer (`Kind.java`): the operation and its detail (the scheme of an address, the name
of a started program), who sent the request it happened in, what content was being interpreted, the verdict, and
the type of the nearest caller that is not the platform.

The corpus keeps two examples of every kind per file, and the first operation that notices each breakage of the
mutation check. The maker shows each breakage a few hundred operations at most, and beyond them only those of a kind
that is new. So the corpus notices nearly every breakage that the whole recordings notice, at a twentieth of the
lines. What limits its size is the call stack, which is most of a line; long texts are cut where the verdict
stays the same.

## After a change of the judgement

1. `gradle :core:test`. When `CorpusTest.everyOperationIsJudgedAsWhenTheCorpusWasMade` fails, its message lists the
   operations that are judged differently now. Decide for each whether that is what the change was for.
2. `gradle :core:corpus` writes the new verdicts into the corpus. Read `git diff java-agent/corpus/summary.txt`.
3. An attack that is stopped now, or an ordinary operation that is allowed now, makes
   `CorpusTest.everyKnownMissIsStillOne` fail until its entry is taken out of `known-misses.toml`. Lower the
   ceiling in `scripts/ratchets.json` with it.
4. `gradle :core:mutation`. For a new unnoticed breakage write the test that fails when the judgement is broken
   there. `-Preport=FILE` writes which test or which recorded operation notices each breakage.

All of this takes minutes and no running program. The live check on the pull request then shows the same on real
JVMs.

## After a change of the capture

A hook, the recorder, or what an observation holds: the corpus cannot see such a change, because it holds what the
capture produced on the day of the recording. The live check is the first step that can.

To record again, build both JARs (`gradle :agents:all:agentAllJar :agents:all:recordingAgentJar`) and run

    python3 java-agent/acceptance/corpus/run.py --arm record --app <application>
    cd java-agent && gradle :core:corpus -Praw=logs/corpus

and for what the people of a product do

    python3 java-agent/acceptance/everyday/everyday.py --watch --agent <the recording JAR> <product>
    cd java-agent && gradle :core:corpus -Praw=logs/everyday

The recorder writes every judged operation, with the test class that was running, to
`logs/corpus/<application>/record/`. `-Praw` takes any number of directories, of any age: a recording in a
directory `<name>/record` is ordinary work of `<name>`, one in `everyday/<name>` is what people did with the product
`<name>`, one in `vulhub-<name>-protected` is the attack `<name>`.
Files of the corpus that get no new recording stay. The maker replaces the name below `/home` and the name of its
own machine, masks what looks like a token, and prints for each recording how many operations are judged
differently than when they were recorded.

The weekly run records every application, every product and every attack and uploads the recordings, so most of the
time the raw input is an artifact to download. Leave out the recording of an attack whose script failed: it may not hold the
attack at all, and `CorpusTest.everyAttackIsStopped` then says so. `live.yml`, started by hand with `recording`,
records the attacks alone.

## A new vulnerability

1. Write its scenario in `java-agent/acceptance/vulhub` as before. The live check runs it from then on.
2. State the rule in `JudgeTest` with the smallest observation that shows it.
3. Record the scenario: run its script with `OHMYRASP_AGENT_JAR` set to the recording JAR. The recorder writes
   `operations-<pid>.jsonl.gz` next to the agent's log, in the directory `vulhub-<name>-protected`. Add it with
   `gradle :core:corpus -Praw=<that directory's parent>`.
4. When the judgement does not stop it yet, `CorpusTest.everyAttackIsStopped` fails. Fix the judgement, or add the
   attack to `known-misses.toml` with what was found and raise the ceiling, which the review will see.

## The choice of test classes

A complete suite repeats itself: most test classes do operations that other classes have shown already.
`gradle :core:choose -Precording=<dir> -Pchosen=<file>` reads a complete recording and picks the classes that
together show every kind of operation, the cheapest first by seconds. Classes that are on the list stay, so the
list changes only by what a new recording adds. With `-Prerun=<dir>`, a recording of the chosen classes alone
(`run.py --arm record --chosen`), it prints instead which kinds that run did not show.

Kinds that happen outside every test class (while the build tool starts) come with any run. Kinds in which nobody
but the program has a part differ only in who called, and which class loads a type first changes from run to run.
So a later recording adds a few classes for kinds that are not new: the weekly table names them, and the weekly
job fails only when the choice lacked a kind with a request, with content or with a choice in it.

The recorder names the class that stands right below the test engine, because that is the class a build tool can
select. The live check fails for a chosen class that did not run.

An application without a list runs its complete workload. OFBiz hands its tests to JUnit in a way the recorder
cannot see. For PDFBox, an interrupted recording produced a list from just two of the four modules. A new selection
from an intact recording also missed operations when run by itself, so PDFBox runs all four modules.
The weekly job updates existing lists only. To start a new one, run `:core:choose` explicitly and compare a
recording of the selected classes with the complete recording before committing the list.

Some modules require a test even if other classes cover all their operations. Spring Boot's JUnit Vintage
smoke test fails the build when its task executes no tests. Keep its only class,
`smoketest.SampleJUnitVintageApplicationTests`, in the selection and run the Spring Boot workload in one part.

A recording with incomplete test results must not replace the selection or update the timing estimate. A build
that fails after writing successful XML files can still have zero reported test failures. The runner checks the
build exit, individual command receipts, test workers, reports, agent mode and previously selected classes before
choosing a new list. For a single command that exits with reported test failures, the existing comparison with the
baseline and retry still applies.

## What the live check keeps

The live check keeps each prepared checkout and its home directory together as a workflow artifact. Some build
tools download the test runner only when a test starts. For those applications, `prepared.py build` runs the
chosen tests for up to ten minutes to populate the cache. Its results do not count towards acceptance.

Kafka's preparation resolves the runtime classpath of all three Gradle test tasks and runs their prerequisites,
including Checkstyle and SpotBugs. It sets `test_runtime_prepared = true` in `apps.toml`. A failure to
resolve these libraries stops preparation. Every scheduled application check still runs its usual tests.

The name of the archive is
`prepared-<application>-<key>`. The key is a hash of what decides the content (the commit, the image, the commands of
`prepare`), so a change of one of these asks for an archive that does not exist yet. A changed `test` command does not.
`java-agent/acceptance/corpus/prepared.py` packs, finds and unpacks them.

- **For how long:** 90 days, the longest that GitHub keeps an artifact.
- **How it is made again:** `live.yml` and `live-weekly.yml` first call `live-prepare.yml`, which looks which archives
  are missing and makes each of these in a job of its own. The nightly run also makes those again that are gone in
  two weeks, so a pull request waits for an archive only when it changes the entry in `apps.toml`.
- **What to do when one is gone or damaged:** nothing. The next run makes it. A share that finds none gets the
  application ready itself, as if nothing had ever been kept, and only takes longer.
- **How to throw away what is kept,** because it holds something wrong: start `live-prepare.yml` by hand with
  `days: 100` (and `apps`), and it makes them again, whatever is there. After a change of `run.py`, `prepared.py` or
  `live-prepare.yml` that changes what an archive holds, raise `FORMAT` in `prepared.py`.

A run takes archives only from runs of this repository's own branches, and from itself. Anybody can open a pull
request from a fork, and its run could upload something else under the same name.

## The shares

An application runs in one job with others, a share. `python3 java-agent/acceptance/live.py --plan 16` prints which
runs where, and how long it should take. An application that takes longer than `LONGEST` in `live.py` is cut into
parts, each with some of its chosen classes. One class of jetty alone takes ten minutes, so more shares would hardly
make the whole run shorter.

The table at the end of a job says for each application how long it took to get ready and to run its tests. When the
shares are no longer of about the same length, take the numbers of a run over with
`python3 java-agent/acceptance/live.py --measured <run>` and commit both `seconds.tsv`. To change the number of shares,
change it in the matrix of `live.yml` and in the two lines below that name it. GitHub runs up to 40 jobs of this account
at once. One pull request needs up to 33: these 16, the 8 of the attacks, and up to 9 of `PR verification`. When two run
at the same time, some jobs wait.

A class with a failed test runs again without the agent, and when it passes there, once more with it. Only a test that
fails both times with the agent counts against it. What `acceptance/corpus/expected.toml` lets fail is not repeated.

An application that takes one and a half times its seconds and five more minutes is ended. Its share then fails with
`timed out`, and `threads.txt` in the artifact of that share says where every thread of its JVMs stood.

## Complete application workloads in block mode

The daily check runs selected classes. The weekly check records operations in monitor mode. To run every class
in the workload defined by each `apps.toml` command with blocking enabled, add `--all-classes` to the application
check. An entry in that file can itself select modules or tests. A complete workload means the declared command.

```bash
python3 java-agent/acceptance/live.py --all-classes --plan 16
python3 java-agent/acceptance/live.py --applications 1/1 --app mybatis-3 --all-classes --fetch
```

The planner uses the recorded whole-suite column. Its estimates do not include time in the runner queue. A check
of coverage and outcomes against a full baseline is independent of the duration estimate. For a long workload,
[split the baseline by class time](../../java-agent/acceptance/corpus/README.md#checking-a-complete-workload-in-parts)
and verify all parts together before counting that workload as complete.

Use `--balance-with` to offer a baseline to the planner. Pass it once for each long application with a
clean baseline, using the same folders and inputs on every runner. Keep each baseline outside the results tree,
since a later run replaces files there. The planner tries more workers while the average part exceeds the
cost of another start and the duration of the longest class. It includes preparation on each worker and keeps
a split only when the longest estimated share gets shorter. A workload without a baseline stays whole.

```bash
python3 java-agent/acceptance/live.py --plan 16 --all-classes --balance-with "$BASELINES/kafka"
python3 java-agent/acceptance/live.py --applications 1/16 --all-classes --balance-with "$BASELINES/kafka" --fetch
```

Each split worker writes to `logs/corpus/parts/I-of-K/APP/block/` under `java-agent/`. Collect the outputs
with an unfiltered baseline for each application. Run `suite_parts.py` for one group or
[check whole and partitioned workloads together](../../java-agent/acceptance/corpus/README.md#confirming-a-complete-workload)
with `run.py --report`. A worker reports that comparison is pending. These timings do not replace whole-suite
estimates. A successful run of one share says nothing about the other shares.

## Running the live check here

    python3 java-agent/acceptance/live.py --applications 1/1 --app flink --app keycloak --fetch
    python3 java-agent/acceptance/live.py --attacks 1/8

`--fetch` downloads what a run on GitHub got ready (it asks with the token of `gh`); without it, or when there is
none, the application is cloned and built here. `--skip-prepare` uses what is here already. Each prints the table that
the workflow shows at the end of a job: what ran, what was blocked in ordinary work, which attacks got through, and how
long it took.
