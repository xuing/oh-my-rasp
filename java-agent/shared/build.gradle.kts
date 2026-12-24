// What the hooks and the transformer call. :agents:all lowers only the classes of :agents:java21 and packs these as
// they are, so this module is Java 8 source. It has no lambdas either: a lambda is linked the first time it runs,
// and that would be inside a hook. The launcher (io.ohmyrasp.agent.launch.AgentLauncher) lives here too, because it
// must load on every Java version the JAR can be attached to.
plugins {
    `java-library`
}

dependencies {
    // Hook visitors extend ASM types; the agent JAR relocates ASM into io.ohmyrasp.agent.shaded.asm.
    api("org.ow2.asm:asm:9.11.1")
    api("org.ow2.asm:asm-commons:9.11.1")

    // JUnit 5: JUnit 6 needs Java 17, and these tests compile at release 8 like the code they test.
    testImplementation("org.junit.jupiter:junit-jupiter:5.14.5")
    testImplementation("org.eclipse.jetty:jetty-servlet:9.4.57.v20241219")
    testImplementation("io.undertow:undertow-servlet:2.3.27.Final")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.14.5")
}

// The platform package (io.ohmyrasp.agent.platform) has one implementation per JDK range. The one for Java 9 and
// later is this source set: compiled for Java 9, so it calls StackWalker, Module and ObjectInputFilter directly, and
// packaged as it is (the lowering in :agents:all never sees it). It is loaded only on Java 9 and later.
val jdk9: SourceSet by sourceSets.creating
// What the Java 8 implementation compiles against and --release 8 does not offer: stand-ins for sun.misc classes
// of JDK 8. Compile-only; they are in no JAR.
val jdk8Api: SourceSet by sourceSets.creating
dependencies {
    compileOnly(jdk8Api.output)
    "jdk9Implementation"("org.ow2.asm:asm:9.11.1")
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(if (name == "compileJdk9Java") 9 else 8)
    // From release 9 javac links string concatenation through invokedynamic, which a hook must never do.
    if (name == "compileJdk9Java") options.compilerArgs.add("-XDstringConcat=inline")
}

tasks.jar {
    archiveBaseName.set("ohmyrasp-agent-shared")
}

// The agent JAR's entry class (io.ohmyrasp.agent.launch.AgentEntry) is class-file version 49, so a Java 6
// or 7 JVM can load it and report that it is too old instead of aborting. javac cannot emit version 49,
// so EntryGenerator writes the class with ASM and the directory it writes joins this module's main output:
// the JAR and the test classpath get it as if compiled here.
val entryGenerator: SourceSet by sourceSets.creating
dependencies {
    "entryGeneratorImplementation"("org.ow2.asm:asm:9.11.1")
}
val launcherEntriesDir = layout.buildDirectory.dir("generated/launcher-entries")
val generateLauncherEntries = tasks.register<JavaExec>("generateLauncherEntries") {
    group = "build"
    description = "Writes the version 49 launcher entry class."
    classpath = entryGenerator.runtimeClasspath
    mainClass.set("io.ohmyrasp.agent.launch.EntryGenerator")
    val output = launcherEntriesDir
    outputs.dir(output)
    argumentProviders.add(CommandLineArgumentProvider { listOf(output.get().asFile.absolutePath) })
    doFirst { output.get().asFile.deleteRecursively() }
}
sourceSets.main {
    output.dir(mapOf("builtBy" to generateLauncherEntries), launcherEntriesDir)
}
// The Java 9 implementation compiles against the main classes and then joins the main output like the entries do.
val mainClasses = sourceSets.main.get().java.destinationDirectory
jdk9.compileClasspath += files(mainClasses)
tasks.named<JavaCompile>("compileJdk9Java") { dependsOn(tasks.compileJava) }
sourceSets.main {
    output.dir(mapOf("builtBy" to tasks.named("compileJdk9Java")), jdk9.java.destinationDirectory)
}
// For tests of other modules that call the Java 9 implementation directly: their compile classpath is this
// module's main classes directory, which does not hold it.
val jdk9Classes = configurations.create("jdk9Classes") {
    isCanBeConsumed = true
    isCanBeResolved = false
}
artifacts {
    add(jdk9Classes.name, jdk9.java.destinationDirectory) { builtBy(tasks.named("compileJdk9Java")) }
}

// Tomcat's own request-body classes, one Tomcat line each (the versions probes/hook-targets/libraries.toml records
// for tomcat-embed-core): RequestBodyVisitorTest rewrites the real CoyoteInputStream and reads through Tomcat's
// own InputBuffer, whose read(ByteBuffer) contract the recorder must follow.
val tomcatBodyLines = mapOf("9" to "9.0.124", "10" to "10.1.62", "11" to "11.0.29")
val tomcatBodyClasspaths = tomcatBodyLines.map { (line, version) ->
    val configuration = configurations.create("tomcatBody$line") { isTransitive = false }
    dependencies.add(configuration.name, "org.apache.tomcat.embed:tomcat-embed-core:$version")
    line to configuration.incoming.files
}
tasks.test {
    tomcatBodyClasspaths.forEach { (_, files) -> inputs.files(files) }
    val paths = tomcatBodyClasspaths
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        paths.map { (line, files) -> "-Dohmyrasp.test.tomcat$line=${files.asPath}" }
    })
}

// A test-runtime listener for the external application corpus. Only its own class and SPI entry go in the JAR.
val corpusPlatformListener by sourceSets.creating {
    java.setSrcDirs(listOf(rootProject.file("acceptance/corpus/platform-listener/src")))
    resources.setSrcDirs(listOf(rootProject.file("acceptance/corpus/platform-listener/resources")))
    compileClasspath = configurations.testRuntimeClasspath.get()
}

tasks.register<Jar>("corpusPlatformListenerJar") {
    archiveFileName.set("corpus-platform-listener.jar")
    from(corpusPlatformListener.output)
}
