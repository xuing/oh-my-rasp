# Regression: what runs when, and what it shows

The agent does two things. It **captures** what a program does (a command it starts, a file it opens, a query it
sends) as an observation, and it **judges** the observation: allow, record or block. The judgement lives in
`java-agent/core` and is a function of the observation alone. It reads no clock, no file and no network.

That is what the regression is built on. Capturing needs a running JVM and takes minutes per program. Judging needs
only the observation, so what real programs did is recorded once and judged again in seconds on every build.

## The steps

| Step | Runs | Takes | Shows | Cannot show |
|---|---|---|---|---|
| Unit tests of the judgement: `JudgeTest`, `TablesTest` | every build (`gradle check`, `agent.yml`) | under a second | The rules as stated cases, and one example for every entry of the judgement's tables (`core/src/test/resources/tables.txt`). | That real programs look like the cases. |
| Recorded corpus: `CorpusTest` | every build (`gradle check`, `agent.yml`) | about 3 seconds | Every recorded operation is judged as when the corpus was made. No operation of ordinary work is blocked or recorded. Every attack has an operation that is blocked. The same holds for ordinary work when a stranger's request holds a word of the operation by chance. | Whether the agent still captures these operations: a change of a hook does not change a recording. Applications, versions and attacks that nobody recorded. That blocking one operation of an attack stops the attack; the live check shows that. |
| Mutation check: `gradle :core:mutation` | every pull request (`agent.yml`) | about a minute and a half | Which breakages of the judgement no test and no recorded operation would notice. Each condition, returned value, constant and table entry of core is switched to a wrong one in turn. | Faults that are more than one wrong place. That a noticed place is judged rightly: a test that expects the wrong verdict notices a breakage too. |
| Live check: `live.yml` | pull requests that touch `java-agent/`, and every night | aims at half an hour; 16 jobs for the applications and 8 for the attacks | On the one agent JAR in block mode: every attack scenario of `acceptance/vulhub` is stopped, and the chosen test classes of every application of `acceptance/corpus/apps.toml` pass as they do without the agent, with nothing blocked. | What the test classes that were not chosen do. They run in the weekly step. |
| Known vulnerabilities: `vulnerabilities.yml` | once a day | a few minutes | For everything about Java that CISA lists as used in attacks, somebody has written down what the agent does, also where that is nothing. Every kind of known vulnerability has a [card](../../java-agent/docs/VULNERABILITIES.md). It downloads the public lists and reads descriptions; no program runs. | That what is written there is right: it names the test that shows it, and the steps above run those. That a product is written in Java when no description says so. |
| Complete suites: `live-weekly.yml` | once a week | hours, in 16 jobs | Every application's complete suite and every attack with the recording JAR. It chooses the test classes again and says which kinds of operation the choice lacked. Its recordings are what the corpus is made from. | It blocks nothing, so it does not show what block mode breaks. |

`scripts/gates.py` knows the first three as the gate `judgement` and the live check as the slow gate `live`. The gate
`vulnerabilities` checks the cards against the tests they name.

## The files

- `java-agent/corpus/ordinary/<application>.jsonl.gz` and `attacks/<scenario>.jsonl.gz`: recorded operations, one
  JSON line each, with the verdict of the day the corpus was made.
- `java-agent/corpus/summary.txt`: the same in words. **Read the difference of this file in a review**; the
  compressed files are its data.
- `java-agent/corpus/known-misses.toml`: every attack that is not stopped and every ordinary operation that is not
  allowed, with the reason. It is the only place where such a thing may stand, and it may only get shorter. The
  number of its entries is the ceiling `known_misses` in `scripts/ratchets.json`; the pull-request check refuses a
  raised ceiling, so a new entry needs somebody who says so in the review.
- `java-agent/core/unnoticed.txt`: the breakages that nobody notices, under their reasons, with the ceiling
  `unnoticed_breakages`.
- `java-agent/acceptance/corpus/classes/<application>.txt`: the test classes the live check runs. An application
  without such a file runs its complete suite.
- `java-agent/acceptance/corpus/seconds.tsv`: what each application took, which the shares are cut from.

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

The recorder writes every judged operation, with the test class that was running, to
`logs/corpus/<application>/record/`. `-Praw` takes any number of directories, of any age: a recording in a
directory `<name>/record` is ordinary work of `<name>`, one in `vulhub-<name>-protected` is the attack `<name>`.
Files of the corpus that get no new recording stay. The maker replaces the name below `/home` and the name of its
own machine, masks what looks like a token, and prints for each recording how many operations are judged
differently than when they were recorded.

The weekly run records every application and every attack and uploads the recordings, so most of the time the raw
input is an artifact to download. Leave out the recording of an attack whose script failed: it may not hold the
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

The choice saves time where the tests are the time. Where most of a run is the build tool starting and compiling,
it saves little, and the fixed cost of an application in the live check is getting it ready: cloning and building
it. `python3 java-agent/acceptance/live.py --plan 16` prints the shares and their seconds.

## Running the live check here

    python3 java-agent/acceptance/live.py --applications 1/1 --app flink --app keycloak
    python3 java-agent/acceptance/live.py --attacks 1/8

Each prints the table that the workflow shows at the end of a job: what ran, what was blocked in ordinary work,
which attacks got through, and how long it took.
