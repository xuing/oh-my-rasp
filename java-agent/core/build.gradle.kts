// The detection algorithm and nothing else: who wrote each part of an operation, what that part decided, one table.
// No JDK version, product or library name belongs here (see README.md); facts arrive as an Observation.
plugins {
    `java-library`
}

tasks.jar { archiveBaseName.set("ohmyrasp-agent-core") }

dependencies {
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:6.1.3")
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
