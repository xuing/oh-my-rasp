import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar
import java.security.MessageDigest
import java.util.Properties
import java.util.jar.JarFile

// The agent JAR. The agent (:agents:java21) is written in Java 21; here its classes are lowered to class-file
// version 52 and packed with :shared and shaded ASM, so that one JAR runs on Java 8 and every later Java.
//
// The lowering has two steps. JvmDowngrader rewrites the newer bytecode forms (records, sealed types, pattern
// switches) and marks each call of a library method newer than Java 8. Then src/lowering sends these calls to our own
// classes in src/standins (StandIns), and turns every lambda and method reference into a plain class, so the JAR holds
// no invokedynamic call site: one would be linked on its first use, inside a hook. It also puts a handler around every
// method that hooks call, so that no failure of the agent gets into the program.
// :shared is Java 8 source without lambdas already, and its classes for Java 9 and later (shared/src/jdk9, loaded
// only there) must stay as they are, so only the agent's own classes go through the lowering. Of all classes one
// attribute is taken away that old releases of Tomcat 7 trip over (src/lowering, Parameters).
plugins {
    java
    id("com.gradleup.shadow")
}

val entryClass = "io.ohmyrasp.agent.launch.AgentEntry"

val jvmDowngrader = configurations.create("jvmDowngrader") {
    isCanBeConsumed = false
    isTransitive = false
}
val agentClasses = configurations.create("agentClasses") { isCanBeConsumed = false }
val agentRuntime = configurations.create("agentRuntime") { isCanBeConsumed = false }
val sharedJar = configurations.create("sharedJar") {
    isCanBeConsumed = false
    isTransitive = false
}
dependencies {
    // A build tool under the LGPL-2.1. None of its classes gets into our JAR (verifyAgentAllJars). The version and the
    // checksum below change together.
    jvmDowngrader("xyz.wagyourtail.jvmdowngrader:jvmdowngrader:2.0.1:all")
    agentClasses(project(":agents:java21", "agentClasses"))
    agentClasses(project(":core", "agentClasses"))
    agentRuntime(project(":shared"))
    sharedJar(project(":shared"))
}
// The second lowering step, ours (src/lowering), and what takes the place of the methods that Java 8 lacks.
val lowering = sourceSets.create("lowering")
val standIns = sourceSets.create("standins")
tasks.named<JavaCompile>("compileStandinsJava") {
    options.release.set(8)
    options.compilerArgs.add("-Xlint:-options")
}
dependencies {
    testImplementation(standIns.output)
    "loweringImplementation"("org.ow2.asm:asm:9.11.1")
    "loweringImplementation"("org.ow2.asm:asm-commons:9.11.1")
    "loweringImplementation"("org.ow2.asm:asm-tree:9.11.1")
    testImplementation(lowering.output)
    testImplementation("org.ow2.asm:asm:9.11.1")
    testImplementation("org.ow2.asm:asm-commons:9.11.1")
    testImplementation("org.ow2.asm:asm-tree:9.11.1")
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:6.1.3")
}
// As the agent compiles: string concatenation without invokedynamic, so the fixture's only call sites are lambdas.
tasks.named<JavaCompile>("compileTestJava") { options.compilerArgs.add("-XDstringConcat=inline") }

val jvmDowngraderSha256 = "60a5bd57846fb4be1756fb93e6f63b3d9a63c2759a63e763c44553b086326107"
val downgradedDir = layout.buildDirectory.dir("lowered/work/downgraded")
val loweredDir = layout.buildDirectory.dir("lowered/classes")

// The tool lowers one directory: the agent's classes and the algorithm's (:core) are put into one.
val gatherAgentClasses = tasks.register<Sync>("gatherAgentClasses") {
    group = "build"
    description = "Puts the classes that are to be lowered into one directory."
    duplicatesStrategy = DuplicatesStrategy.FAIL
    from(agentClasses)
    into(layout.buildDirectory.dir("lowered/input"))
}

val downgradeAgent = tasks.register<JavaExec>("downgradeAgent") {
    group = "build"
    description = "Lowers the agent's classes to class-file version 52."
    val tool: FileCollection = jvmDowngrader.incoming.files
    val input: FileCollection = files(gatherAgentClasses)
    val library: FileCollection = agentRuntime.incoming.files
    val output = downgradedDir
    val expected = jvmDowngraderSha256
    val scratch = layout.buildDirectory.dir("lowered/work")
    inputs.files(tool).withPropertyName("tool")
    inputs.files(input).withPropertyName("agentClasses")
    inputs.files(library).withPropertyName("library")
    inputs.property("sha256", expected)
    outputs.dir(output)
    classpath = tool
    mainClass.set("xyz.wagyourtail.jvmdg.cli.Main")
    // The tool keeps a downgraded copy of its API JAR in ./.jvmdg.
    workingDir = scratch.get().asFile
    argumentProviders.add(CommandLineArgumentProvider {
        listOf(
            "--classVersion", "52",
            // Calls left as they are, because Java 8 has the method and the stand-in only wraps the same call:
            // Class.isArray (which Java 12 moved to TypeDescriptor.OfField) and System.getProperty (which Java 18
            // taught native.encoding). Each is named by the tool's stand-in for it.
            // And the stand-in for the Buffer methods that Java 9 gave covariant return types is left out whole: it
            // names a class the tool does not ship. Source calls them on java.nio.Buffer (a cast), as Java 8 has them.
            "debug",
            "--skipStub", "Lxyz/wagyourtail/jvmdg/j9/stub/java_base/J_N_Buffer;",
            "--skipStub", "Lxyz/wagyourtail/jvmdg/j12/stub/java_base/J_L_I_TypeDescriptor\$OfField;",
            "--skipStub", "Lxyz/wagyourtail/jvmdg/j18/stub/java_base/J_L_System;getProperty;(Ljava/lang/String;)Ljava/lang/String;",
            "downgrade", "--classpath", library.asPath, "--target", input.singleFile.absolutePath, output.get().asFile.absolutePath,
        )
    })
    doFirst {
        val jar = tool.singleFile
        val actual = MessageDigest.getInstance("SHA-256").digest(jar.readBytes()).joinToString("") { "%02x".format(it) }
        require(actual == expected) { "${jar.name} has SHA-256 $actual, the build pins $expected" }
        scratch.get().asFile.deleteRecursively()
        scratch.get().asFile.mkdirs()
    }
}


val lowerAgent = tasks.register<JavaExec>("lowerAgent") {
    group = "build"
    description = "Sends calls of newer methods to src/standins, makes a plain class of each lambda, and guards the methods that hooks call."
    val input = downgradedDir
    val ours: FileCollection = standIns.output.classesDirs
    val output = loweredDir
    dependsOn(downgradeAgent)
    inputs.dir(input).withPropertyName("downgraded")
    inputs.files(ours).withPropertyName("standIns")
    inputs.files(lowering.runtimeClasspath).withPropertyName("tool")
    outputs.dir(output)
    classpath = lowering.runtimeClasspath
    mainClass.set("io.ohmyrasp.lowering.Lowering")
    argumentProviders.add(CommandLineArgumentProvider {
        listOf(input.get().asFile.absolutePath, output.get().asFile.absolutePath, ours.singleFile.absolutePath)
    })
    doFirst { output.get().asFile.deleteRecursively() }
}

val unpackShared = tasks.register<Sync>("unpackShared") {
    group = "build"
    description = "Puts the classes of :shared into a directory."
    dependsOn(sharedJar)
    from({ sharedJar.map { zipTree(it) } }) { exclude("META-INF/MANIFEST.MF") }
    into(layout.buildDirectory.dir("lowered/shared-input"))
}
val plainShared = tasks.register<JavaExec>("plainShared") {
    group = "build"
    description = "Takes the attribute MethodParameters out of the classes of :shared."
    val input: FileCollection = files(unpackShared)
    val output = layout.buildDirectory.dir("lowered/shared")
    inputs.files(input).withPropertyName("shared")
    inputs.files(lowering.runtimeClasspath).withPropertyName("tool")
    outputs.dir(output)
    classpath = lowering.runtimeClasspath
    mainClass.set("io.ohmyrasp.lowering.Lowering")
    argumentProviders.add(CommandLineArgumentProvider { listOf(input.singleFile.absolutePath, output.get().asFile.absolutePath, "plain") })
    doFirst { output.get().asFile.deleteRecursively() }
}

extra["preloadLoweredClasses"] = loweredDir
extra["preloadLoweredBy"] = lowerAgent.name
apply(from = rootProject.file("gradle/preload-index.gradle.kts"))

val shirudoMode = (providers.gradleProperty("shirudoMode").orNull ?: "block").trim().lowercase()
require(shirudoMode in setOf("block", "monitor")) {
    "shirudoMode must be 'block' or 'monitor', got: '$shirudoMode'"
}
// Whether a finding outside an HTTP request blocks (block) or is only logged (log); see
// io.ohmyrasp.agent.rules.OutsideRequest. Under lock_config only the baked value counts.
val shirudoOutsideRequest = (providers.gradleProperty("shirudoOutsideRequest").orNull ?: "block").trim().lowercase()
require(shirudoOutsideRequest in setOf("block", "log")) {
    "shirudoOutsideRequest must be 'block' or 'log', got: '$shirudoOutsideRequest'"
}
val shirudoLockConfig = (providers.gradleProperty("shirudoLockConfig").orNull ?: "true").trim().lowercase()
require(shirudoLockConfig in setOf("true", "false")) {
    "shirudoLockConfig must be 'true' or 'false', got: '$shirudoLockConfig'"
}

val shirudoGeneratedDir = layout.buildDirectory.dir("generated/shirudo")

val generateShirudoDefaults = tasks.register("generateShirudoDefaults") {
    group = "build"
    description = "Generates META-INF/ohmyrasp-shirudo.properties for the JAR of the package for shirudo."
    val outDir = shirudoGeneratedDir
    // Local copies: a task action that reads the script's own properties cannot be stored in the configuration cache.
    val mode = shirudoMode
    val outsideRequest = shirudoOutsideRequest
    val lockConfig = shirudoLockConfig
    inputs.property("shirudoMode", mode)
    inputs.property("shirudoOutsideRequest", outsideRequest)
    inputs.property("shirudoLockConfig", lockConfig)
    outputs.dir(outDir)
    doLast {
        val propsFile = outDir.get().file("META-INF/ohmyrasp-shirudo.properties").asFile
        propsFile.parentFile.mkdirs()
        propsFile.writeText(
            """
            standalone=true
            lock_config=$lockConfig
            mode=$mode
            outside_request=$outsideRequest
            control=none
            log=stderr
            latency_sample=0
            """.trimIndent() + "\n",
            Charsets.UTF_8
        )
    }
}


fun ShadowJar.agentContent(title: String) {
    archiveClassifier.set("")
    archiveVersion.set("")
    // Every class has one source: a second one would mean two inputs disagree about it.
    duplicatesStrategy = DuplicatesStrategy.FAIL
    configurations = listOf(agentRuntime)
    dependencies { exclude(project(":shared")) }
    manifest {
        attributes(
            "Premain-Class" to entryClass,
            "Agent-Class" to entryClass,
            "Can-Redefine-Classes" to "true",
            "Can-Retransform-Classes" to "true",
            "Implementation-Title" to title,
        )
    }
    from(lowerAgent)
    from(plainShared)
    from(tasks.named("generatePreloadIndex"))
    // What the JAR embeds from others, with its licence.
    from(rootProject.file("licenses/NOTICE.txt")) { into("META-INF"); rename { "NOTICE" } }
    // The agent JAR is appended to the bootstrap search. ASM under its own package name there would shadow the
    // instrumented application's ASM (Spring CGLIB, Hibernate, Byte Buddy, Groovy) and break it on any version
    // mismatch, so it is relocated into a package of ours.
    relocate("org.objectweb.asm", "io.ohmyrasp.agent.shaded.asm")
    exclude("**/module-info.class", "META-INF/versions/**")
}

val agentAllJar = tasks.register<ShadowJar>("agentAllJar") {
    group = "build"
    description = "Builds the agent JAR, for Java 8 and every later Java."
    archiveBaseName.set("ohmyrasp-agent-all")
    agentContent("OhMyRasp Java Agent")
}

// The package for shirudo is the same agent with its settings baked in, and with a class that shirudo's own agent loads:
// a shield (src/shield). The JAR still names our entry as well, so a JVM without shirudo can take it as its -javaagent.
val shieldClass = "io.ohmyrasp.agent.shirudo.OhMyRaspShield"
val shieldEntries = "META-INF/ohmyrasp/shield.txt"

// shirudo's agent brings the interfaces of a shield along. We only compile against them.
val compileShirudoApi = tasks.register<JavaCompile>("compileShirudoApi") {
    source(rootProject.file("probes/shirudo-shield/shirudo/upatches/java-agent/src/com/shirudo/agent/api"))
    classpath = files()
    destinationDirectory.set(layout.buildDirectory.dir("classes/shirudoApi"))
    options.release.set(8)
    options.compilerArgs.add("-Xlint:-options")
}
val compileShield = tasks.register<JavaCompile>("compileShield") {
    source("src/shield/java")
    classpath = files(compileShirudoApi)
    destinationDirectory.set(layout.buildDirectory.dir("classes/shield"))
    options.release.set(8)
    options.compilerArgs.add("-Xlint:-options")
}
val listShieldEntries = tasks.register("listShieldEntries") {
    group = "build"
    description = "Lists what the shield puts on the bootstrap search."
    val packed = agentAllJar.flatMap { it.archiveFile }
    val output = layout.buildDirectory.dir("generated/shield")
    val list = shieldEntries
    val settings = "META-INF/ohmyrasp-shirudo.properties"
    inputs.file(packed)
    outputs.dir(output)
    doLast {
        val names = JarFile(packed.get().asFile).use { jar ->
            jar.entries().asSequence().filter { !it.isDirectory && it.name != JarFile.MANIFEST_NAME }.map { it.name }.toList()
        }
        val file = output.get().file(list).asFile
        file.parentFile.mkdirs()
        file.writeText((names + settings).sorted().joinToString("") { it + "\n" })
    }
}

val shirudoUpatchJar = tasks.register<Jar>("shirudoUpatchJar") {
    group = "build"
    description = "Builds the JAR of the package for shirudo (ohmyrasp.jar)."
    val packed = agentAllJar.flatMap { it.archiveFile }
    archiveBaseName.set("ohmyrasp")
    archiveVersion.set("")
    duplicatesStrategy = DuplicatesStrategy.FAIL
    from(zipTree(packed)) { exclude("META-INF/MANIFEST.MF") }
    from(generateShirudoDefaults)
    from(compileShield) { include("**/*.class") }
    from(listShieldEntries)
    manifest {
        attributes(
            "Premain-Class" to entryClass,
            "Agent-Class" to entryClass,
            "Can-Redefine-Classes" to "true",
            "Can-Retransform-Classes" to "true",
            "Implementation-Title" to "OhMyRasp Java Agent (shirudo upatch)",
            "OhMyRasp-Shirudo-Upatch" to "true",
            "Shirudo-Agent-Version" to "2",
            "Shirudo-Shield-Class" to shieldClass,
        )
    }
}

// The same agent with a recorder in it, for tests: it writes down every operation, so that the judgement can be
// repeated without the program (:core, Replay). A script that takes OHMYRASP_AGENT_JAR records with it as it is.
val compileRecorder = tasks.register<JavaCompile>("compileRecorder") {
    val packed = files(agentAllJar.flatMap { it.archiveFile })
    source("src/recorder/java")
    classpath = packed
    destinationDirectory.set(layout.buildDirectory.dir("classes/recorder"))
    options.release.set(8)
    options.compilerArgs.add("-Xlint:-options")
}
tasks.register<Jar>("recordingAgentJar") {
    group = "verification"
    description = "Builds the agent JAR with a recorder of operations, for tests."
    val packed = agentAllJar.flatMap { it.archiveFile }
    archiveBaseName.set("ohmyrasp-agent-recording")
    archiveVersion.set("")
    from(zipTree(packed)) { exclude("META-INF/MANIFEST.MF") }
    from(compileRecorder)
    manifest {
        attributes(
            "Premain-Class" to "io.ohmyrasp.agent.recorder.RecordingAgent",
            "Can-Redefine-Classes" to "true",
            "Can-Retransform-Classes" to "true",
        )
    }
}

val shirudoProperties = "META-INF/ohmyrasp-shirudo.properties"

val verifyAgentAllJars = tasks.register("verifyAgentAllJars") {
    group = "verification"
    description = "Verifies the agent JARs: manifest, entry class, class-file versions, foreign classes, preload list, hook table, shirudo properties."
    val general = agentAllJar.flatMap { it.archiveFile }
    val shirudo = shirudoUpatchJar.flatMap { it.archiveFile }
    val hookTable = project(":shared").layout.projectDirectory
        .file("src/main/resources/META-INF/ohmyrasp/hook-expectations/primary.txt")
    val mode = shirudoMode
    val outsideRequest = shirudoOutsideRequest
    val lockConfig = shirudoLockConfig
    val entry = entryClass
    val shield = shieldClass
    val shieldList = shieldEntries
    val propertiesEntry = shirudoProperties
    val standIns = "io/ohmyrasp/agent/lowered"
    inputs.file(general)
    inputs.file(shirudo)
    inputs.file(hookTable)
    inputs.property("shirudoMode", mode)
    inputs.property("shirudoOutsideRequest", outsideRequest)
    inputs.property("shirudoLockConfig", lockConfig)
    doLast {
        val entryPath = entry.replace('.', '/') + ".class"
        for (jarFile in listOf(general.get().asFile, shirudo.get().asFile)) {
            require(jarFile.isFile) { "Missing ${jarFile.absolutePath}" }
            JarFile(jarFile).use { jar ->
                val attributes = jar.manifest?.mainAttributes ?: error("Missing manifest in ${jarFile.name}")
                require(attributes.getValue("Premain-Class") == entry) { "Unexpected Premain-Class in ${jarFile.name}" }
                require(attributes.getValue("Agent-Class") == entry) { "Unexpected Agent-Class in ${jarFile.name}" }
                require(attributes.getValue("Boot-Class-Path") == null) {
                    "${jarFile.name} must not carry Boot-Class-Path: the agent appends its own JAR"
                }
                val tooNew = mutableListOf<String>()
                val withParameters = mutableListOf<String>()
                val foreign = mutableListOf<String>()
                val ofTheTool = mutableListOf<String>()
                val classes = HashSet<String>()
                var propertiesCount = 0
                for (item in jar.entries().asSequence()) {
                    if (item.name == propertiesEntry) propertiesCount++
                    require(!item.name.startsWith("META-INF/versions/")) { "Unexpected ${item.name} in ${jarFile.name}" }
                    if (item.isDirectory || !item.name.endsWith(".class")) continue
                    val name = item.name.removeSuffix(".class")
                    classes += name
                    if (!name.startsWith("io/ohmyrasp/agent/")) foreign += name
                    val type = jar.getInputStream(item).use { it.readBytes() }
                    val major = ((type[6].toInt() and 0xFF) shl 8) or (type[7].toInt() and 0xFF)
                    // The shaded ASM has the name in its code.
                    if (!name.startsWith("io/ohmyrasp/agent/shaded/") && "MethodParameters" in String(type, Charsets.ISO_8859_1)) withParameters += name
                    if ("wagyourtail" in String(type, Charsets.ISO_8859_1)) ofTheTool += name
                    // Java 8 loads everything but the platform classes for Java 9 and later, and the entry class is
                    // Java 5 bytecode so that a Java 6 or 7 JVM can load it and say why the agent does not start.
                    val limit = when {
                        item.name == entryPath -> 49
                        name.startsWith("io/ohmyrasp/agent/platform/Jdk9") -> 53
                        else -> 52
                    }
                    if (major > limit || (item.name == entryPath && major != 49)) tooNew += "${item.name}: major $major, limit $limit"
                }
                require(entryPath.removeSuffix(".class") in classes) { "${jarFile.name} has no $entryPath" }
                require(foreign.isEmpty()) { "Classes outside io/ohmyrasp/agent in ${jarFile.name}: ${foreign.take(10)}" }
                require(tooNew.isEmpty()) { "Class files too new in ${jarFile.name}:\n  " + tooNew.joinToString("\n  ") }
                require(withParameters.isEmpty()) {
                    "Classes in ${jarFile.name} with the attribute MethodParameters, which keeps applications on Tomcat 7.0.54 from starting: ${withParameters.take(10)}"
                }
                require(ofTheTool.isEmpty()) { "Classes in ${jarFile.name} that are JvmDowngrader's or call one of its classes: ${ofTheTool.take(10)}" }

                // The agent reads these two from the JAR it was started from and cannot start, or report hook misses, without them.
                val preload = jar.getJarEntry("META-INF/ohmyrasp/preload/java21.txt")
                    ?: error("${jarFile.name} has no preload list")
                val names = jar.getInputStream(preload).bufferedReader(Charsets.UTF_8).readLines().filter { it.isNotEmpty() }
                require(names.isNotEmpty()) { "${jarFile.name}: the preload list is empty" }
                val missing = names.filter { it.replace('.', '/') !in classes }
                require(missing.isEmpty()) { "${jarFile.name}: the preload list names classes the JAR does not hold: ${missing.take(10)}" }
                val unlistedStandIns = classes.filter { it.startsWith("$standIns/") && it.replace('/', '.') !in names }
                require(unlistedStandIns.isEmpty()) { "${jarFile.name}: stand-ins missing from the preload list: ${unlistedStandIns.take(10)}" }
                val table = jar.getJarEntry("META-INF/ohmyrasp/hook-expectations/primary.txt")
                    ?: error("${jarFile.name} has no hook-expectation table: its hook-miss report would be off")
                require(jar.getInputStream(table).use { it.readBytes() }.contentEquals(hookTable.asFile.readBytes())) {
                    "${jarFile.name}: the hook-expectation table differs from the generated one in :shared"
                }
                require(jar.getJarEntry("META-INF/NOTICE") != null) { "${jarFile.name} has no META-INF/NOTICE" }

                val isShirudo = jarFile == shirudo.get().asFile
                if (!isShirudo) {
                    require(propertiesCount == 0) { "${jarFile.name} must not carry $propertiesEntry" }
                    return@use
                }
                require(jarFile.length() < 16L * 1024L * 1024L) {
                    "${jarFile.name} exceeds the 16 MiB shirudo limit: ${jarFile.length()} bytes"
                }
                require(attributes.getValue("OhMyRasp-Shirudo-Upatch") == "true") {
                    "Missing OhMyRasp-Shirudo-Upatch: true in ${jarFile.name}"
                }
                // What shirudo asks of a shield (util/jar.c there): the version, the class, and the manifest in front.
                require(attributes.getValue("Shirudo-Agent-Version") == "2") { "${jarFile.name} is of another Shirudo-Agent-Version" }
                require(attributes.getValue("Shirudo-Shield-Class") == shield && shield.replace('.', '/') in classes) { "${jarFile.name} has no shield" }
                require(attributes.getValue("Shirudo-Shield-Required") == null) { "${jarFile.name} must not keep a JVM from starting" }
                require(jar.entries().asSequence().take(2).map { it.name }.toList() == listOf("META-INF/", JarFile.MANIFEST_NAME)) {
                    "${jarFile.name} does not begin with its manifest"
                }
                val carried = jar.getInputStream(jar.getJarEntry(shieldList)).bufferedReader(Charsets.UTF_8).readLines()
                val others = jar.entries().asSequence().filter { !it.isDirectory }.map { it.name }.toSet() - carried.toSet()
                require(others == setOf(JarFile.MANIFEST_NAME, shieldList, shield.replace('.', '/') + ".class")) {
                    "$shieldList of ${jarFile.name} leaves out $others"
                }
                require(propertiesCount == 1) { "${jarFile.name} carries $propertiesEntry $propertiesCount times" }
                val props = Properties()
                jar.getInputStream(jar.getJarEntry(propertiesEntry)).use { props.load(it.reader(Charsets.UTF_8)) }
                val expected = mapOf(
                    "standalone" to "true", "lock_config" to lockConfig, "mode" to mode, "outside_request" to outsideRequest,
                    "control" to "none", "log" to "stderr", "latency_sample" to "0",
                )
                for ((key, value) in expected) {
                    require(props.getProperty(key) == value) { "Expected $key=$value, got ${props.getProperty(key)}" }
                }
            }
        }
    }
}

tasks.assemble {
    dependsOn(agentAllJar, shirudoUpatchJar)
}

tasks.check {
    dependsOn(verifyAgentAllJars)
}
