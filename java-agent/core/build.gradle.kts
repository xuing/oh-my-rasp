// The detection algorithm and nothing else: who wrote each part of an operation, what that part decided, one table.
// No JDK version, product or library name belongs here (see README.md); facts arrive as an Observation.
plugins {
    `java-library`
}

tasks.jar { archiveBaseName.set("ohmyrasp-agent-core") }

dependencies {
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    // The mutation check starts the unit tests itself, once for every breakage.
    testImplementation("org.junit.platform:junit-platform-launcher:6.1.3")
}

// The agent runs this inside calls the JDK makes while it starts. A string concatenation or lambda call site links on
// first use and can re-enter the hooked call, so neither may appear.
tasks.named<JavaCompile>("compileJava") {
    options.release.set(21)
    options.compilerArgs.addAll(listOf("-XDstringConcat=inline", "-Xlint:all", "-Werror"))
}

// The compiled classes as they are, for :agents:all to lower with the agent's own.
val agentClasses = configurations.create("agentClasses") {
    isCanBeConsumed = true
    isCanBeResolved = false
}
artifacts {
    add(agentClasses.name, tasks.compileJava.flatMap { it.destinationDirectory }) { builtBy(tasks.compileJava) }
}

// The corpus: operations that real programs did, recorded once and judged again by CorpusTest on every build.
// docs/development/regression.md says what each of these steps can and cannot show.
val corpus = layout.projectDirectory.dir("../corpus")
tasks.test {
    inputs.dir(corpus)
    maxHeapSize = "2g"
}

fun tool(name: String, about: String, main: String, arguments: () -> List<String>) = tasks.register<JavaExec>(name) {
    group = "verification"
    description = about
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("io.ohmyrasp.agent.core.$main")
    maxHeapSize = "6g"
    // Each thread has a copy of the judgement of its own, and Java compiles each. When there is no room for that any more, it goes on
    // without compiling, thirty times slower.
    jvmArgs("-XX:ReservedCodeCacheSize=1g")
    argumentProviders.add(CommandLineArgumentProvider { arguments() })
}

// Paths are given from java-agent, where the recordings and the lists are.
fun given(name: String) = (findProperty(name) as String?)?.split(",").orEmpty().map { rootProject.file(it).path }

tool("corpus", "Makes ../corpus again: from the recordings below -Praw=DIRECTORY,..., and without them from itself after a change of the judgement.",
    "Corpus") { listOf(corpus.asFile.path) + given("raw") }
tool("mutation", "Breaks the judgement in every place where it decides, and fails when a breakage that no test notices is not in unnoticed.txt. "
    + "With -Ponly=Decoded only where the name of the place begins like that, with -Pshare=2/4 only the second of four shares.",
    "Mutation") { listOf(corpus.asFile.path, "unnoticed.txt") + given("report") }.configure {
        systemProperty("only", findProperty("only") ?: "")
        systemProperty("share", findProperty("share") ?: "1/1")
    }
tool("choose", "Chooses the test classes of an application from -Precording=DIRECTORY, a complete run with the recorder, into -Pchosen=FILE. "
    + "With -Prerun=DIRECTORY, a run of the chosen classes, it says instead which kinds that run did not show.",
    "Classes") { given("recording") + given("chosen") + given("rerun") }
tool("accuracy", "Judge the fixed controls and recorded operations offline for the quality scorecard.",
    "Accuracy") { emptyList() }
