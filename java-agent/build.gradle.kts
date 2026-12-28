plugins {
    java
    id("com.gradleup.shadow") version "9.6.1" apply false
}

allprojects {
    group = "io.ohmyrasp"
}

subprojects {
    if (path in setOf(":agents", ":playgrounds")) return@subprojects

    apply(plugin = "java")

    java {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(25))
        }
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        options.release.set(25)
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        // Event reporting is asynchronous in production; tests assert on the spool
        // immediately after invoking a hook, so write inline during tests.
        systemProperty("ohmyrasp.log.sync", "true")
        // The agent-daemon contract fixtures (contracts/agent-daemon/README.md). They are task inputs, so
        // a changed fixture re-runs the tests; -Pcontracts.update=true rewrites the files the Java
        // side writes instead of comparing against them.
        val contracts = rootProject.file("contracts/agent-daemon")
        inputs.dir(contracts).withPropertyName("agentDaemonContracts").withPathSensitivity(PathSensitivity.RELATIVE)
        systemProperty("ohmyrasp.contracts", contracts.path)
        systemProperty("ohmyrasp.contracts.update", providers.gradleProperty("contracts.update").getOrElse("false"))
    }
}

// Kept separate from agent packaging: these libraries run the upstream REST admission fixture.
val yarnProbeRuntime = configurations.create("yarnProbeRuntime") {
    isCanBeConsumed = false
}
dependencies {
    val hadoop = "2.8.1"
    yarnProbeRuntime("org.apache.hadoop:hadoop-yarn-server-resourcemanager:$hadoop")
    yarnProbeRuntime("org.apache.hadoop:hadoop-yarn-common:$hadoop")
    yarnProbeRuntime("org.apache.hadoop:hadoop-common:$hadoop")
    yarnProbeRuntime("javax.servlet:javax.servlet-api:4.0.1")
}
tasks.register<Sync>("stageYarnProbe") {
    from(yarnProbeRuntime)
    into(layout.buildDirectory.dir("yarn-probe"))
}

// These are the probe fixtures in probes/common/servlet_fixture.py, independent of the examples.
val servletProbe = configurations.create("servletProbe") { isTransitive = false }
dependencies {
    servletProbe("javax.servlet:javax.servlet-api:3.1.0")
    servletProbe("jakarta.servlet:jakarta.servlet-api:5.0.0")
}
tasks.register<Sync>("stageServletProbe") {
    from(servletProbe)
    into(layout.buildDirectory.dir("servlet-probe"))
}

// The libraries that the rule cases call, each with its own class path. All of them run on every Java version we test on.
// Most are old on purpose: there an attack still gets past the library and reaches the agent. The versions stand apart from
// the names because Dependabot would move them.
tasks.register<Sync>("stageRuleCasesProbe") {
    val libraries = mapOf(
        "com.alibaba:fastjson" to "1.2.24", "com.h2database:h2" to "2.1.214", "com.thoughtworks.xstream:xstream" to "1.4.21",
        "com.unboundid:unboundid-ldapsdk" to "7.0.7", "commons-jxpath:commons-jxpath" to "1.3", "ognl:ognl" to "3.1.26", "org.apache.commons:commons-text" to "1.9",
        "org.apache.logging.log4j:log4j-core" to "2.14.1", "org.apache.velocity:velocity-engine-core" to "2.3",
        "org.codehaus.groovy:groovy" to "3.0.25", "org.freemarker:freemarker" to "2.3.34", "org.mozilla:rhino" to "1.7.14",
        "org.springframework:spring-expression" to "5.3.39", "org.yaml:snakeyaml" to "1.33",
    )
    for ((library, version) in libraries) {
        into(library.substringAfter(':')) {
            from(rootProject.configurations.detachedConfiguration(rootProject.dependencies.create("$library:$version")))
        }
    }
    into(layout.buildDirectory.dir("rule-cases-probe"))
}

// WebFlux replay uses the same Spring Boot platform as the real servlet replay.
tasks.register<Sync>("stageReactiveContext") {
    val platform = rootProject.dependencies.platform("org.springframework.boot:spring-boot-dependencies:4.2.1")
    val runtime = listOf("org.springframework.boot:spring-boot-starter-webflux", "io.micrometer:context-propagation")
        .map { rootProject.dependencies.create(it) }
    from(rootProject.configurations.detachedConfiguration(platform, *runtime.toTypedArray()))
    into(layout.buildDirectory.dir("reactive-context"))
}

tasks.register<Sync>("stageReplayJdbc") {
    val h2 = rootProject.dependencies.create("com.h2database:h2:2.2.224")
    from(rootProject.configurations.detachedConfiguration(h2))
    into(layout.buildDirectory.dir("replay-jdbc"))
}

// One release of every server line that applications still run on, each with its own class path. A line keeps to its own
// releases: the next one has another servlet package or needs a later Java. The versions stand apart from the names
// because Dependabot would move all lines of a library to the newest one.
tasks.register<Sync>("stageEntrancesProbe") {
    val servers = mapOf(
        "tomcat8.5" to ("org.apache.tomcat.embed:tomcat-embed-core" to "8.5.100"),
        "tomcat9" to ("org.apache.tomcat.embed:tomcat-embed-core" to "9.0.125"),
        "tomcat10" to ("org.apache.tomcat.embed:tomcat-embed-core" to "10.1.63"),
        "tomcat11" to ("org.apache.tomcat.embed:tomcat-embed-core" to "11.0.30"),
        "jetty9" to ("org.eclipse.jetty:jetty-servlet" to "9.4.58.v20250814"),
        "jetty10" to ("org.eclipse.jetty:jetty-servlet" to "10.0.26"),
        "jetty11" to ("org.eclipse.jetty:jetty-servlet" to "11.0.26"),
        "jetty12" to ("org.eclipse.jetty.ee10:jetty-ee10-servlet" to "12.0.42"),
        "undertow2.2" to ("io.undertow:undertow-servlet" to "2.2.41.Final"),
        "undertow2.3" to ("io.undertow:undertow-servlet" to "2.3.27.Final"),
    )
    for ((server, library) in servers) {
        val (name, version) = library
        into(server) { from(rootProject.configurations.detachedConfiguration(rootProject.dependencies.create("$name:$version"))) }
        // What pages are written with stands apart, because other probes use these servers too.
        val pages = listOfNotNull("org.freemarker:freemarker:2.3.33", if (server.startsWith("tomcat")) "${name.replace("core", "jasper")}:$version" else null)
        into("$server-pages") { from(rootProject.configurations.detachedConfiguration(*pages.map { rootProject.dependencies.create(it) }.toTypedArray())) }
    }
    into(layout.buildDirectory.dir("entrances-probe"))
}

// The HTTP clients that applications fetch a URL with. They run beside the Tomcat 9 of stageEntrancesProbe.
tasks.register<Sync>("stageConnectionsProbe") {
    val clients = listOf("commons-httpclient:commons-httpclient:3.1", "org.apache.httpcomponents:httpclient:4.5.14",
        "org.apache.httpcomponents.client5:httpclient5:5.5", "com.squareup.okhttp3:okhttp:4.12.0",
        "io.netty:netty-transport-native-epoll:4.1.138.Final:linux-x86_64")
        .map { rootProject.dependencies.create(it) }
    from(rootProject.configurations.detachedConfiguration(*clients.toTypedArray()))
    into(layout.buildDirectory.dir("connections-probe"))
}

// shirudo's agent and two of its shields, for the package that we have for it. Its own scripts make them, from its sources in
// probes/shirudo-shield/shirudo and the libraries that it names there with their checksums.
val shirudoSources = tasks.register<Sync>("shirudoSources") {
    val bouncyCastle = "1.87"
    val libraries = listOf("org.bouncycastle:bcprov-jdk18on:$bouncyCastle", "org.bouncycastle:bcutil-jdk18on:$bouncyCastle",
        "org.bouncycastle:bctls-jdk18on:$bouncyCastle", "org.ow2.asm:asm:9.11.1")
        .map { rootProject.dependencies.create(it) }
    from("probes/shirudo-shield/shirudo")
    into("upatches/java-pqc-tls/target/libs") {
        from(rootProject.configurations.detachedConfiguration(*libraries.toTypedArray()).apply { isTransitive = false })
    }
    into(layout.buildDirectory.dir("shirudo-sources"))
}
val buildShirudo = tasks.register<Exec>("buildShirudo") {
    val compiler = javaToolchains.compilerFor { languageVersion.set(JavaLanguageVersion.of(25)) }
        .get().metadata.installationPath.file("bin").asFile.path
    dependsOn(shirudoSources)
    workingDir(layout.buildDirectory.dir("shirudo-sources/upatches"))
    environment("PATH", compiler + File.pathSeparator + System.getenv("PATH"))
    commandLine("sh", "-ec", "for each in java-agent java-base64 java-pqc-tls; do sh \$each/build.sh --jar-only; done")
}
tasks.register<Sync>("stageShirudoProbe") {
    dependsOn(buildShirudo)
    from(layout.buildDirectory.dir("shirudo-sources/upatches")) {
        include("*/*.jar")
        eachFile { path = name }
        includeEmptyDirs = false
    }
    into(layout.buildDirectory.dir("shirudo-probe"))
}

// Expression languages, object builders and databases as applications have them, some at a version with a known hole. They
// run beside the Tomcat 9 of stageEntrancesProbe, on Java 8 too. The versions stand apart from the names because Dependabot
// would close the holes.
tasks.register<Sync>("stageLibrariesProbe") {
    val libraries = mapOf(
        "org.springframework:spring-context" to "5.3.39", "ognl:ognl" to "3.1.12",
        "org.apache.commons:commons-jexl" to "2.1.1", "org.apache.commons:commons-jexl3" to "3.2.1",
        "org.apache.groovy:groovy" to "4.0.31", "org.mozilla:rhino" to "1.7.14", "org.apache-extras.beanshell:bsh" to "2.0b6",
        "com.googlecode.aviator:aviator" to "5.4.4", "com.alibaba:QLExpress" to "3.3.4", "com.alibaba:qlexpress4" to "4.1.4",
        "org.apache.tomcat:tomcat-jasper-el" to "9.0.124", "org.apache.velocity:velocity-engine-core" to "2.4.1",
        "org.freemarker:freemarker" to "2.3.33", "org.apache.commons:commons-text" to "1.9",
        "commons-jxpath:commons-jxpath" to "1.3", "org.dom4j:dom4j" to "2.1.4", "jaxen:jaxen" to "1.2.0",
        "xerces:xercesImpl" to "2.12.2", "org.codehaus.janino:janino" to "3.1.12",
        "org.apache.logging.log4j:log4j-core" to "2.14.1", "com.alibaba:fastjson" to "1.2.24",
        "com.alibaba.fastjson2:fastjson2" to "2.0.40", "com.fasterxml.jackson.core:jackson-databind" to "2.13.5",
        "com.thoughtworks.xstream:xstream" to "1.4.17", "org.yaml:snakeyaml" to "1.33", "com.caucho:hessian" to "4.0.66",
        "com.alibaba:hessian-lite" to "3.2.5", "commons-collections:commons-collections" to "3.2.1!!",
        "org.apache.commons:commons-collections4" to "4.0", "com.mchange:c3p0" to "0.9.5.2",
        "org.apache.activemq:activemq-client" to "5.16.5", "org.apache.activemq:activemq-openwire-legacy" to "5.16.5",
        "com.h2database:h2" to "2.2.224", "org.xerial:sqlite-jdbc" to "3.55.0.0", "org.mybatis:mybatis" to "3.5.19",
    ).map { (name, version) -> rootProject.dependencies.create("$name:$version") }
    into("all") { from(rootProject.configurations.detachedConfiguration(*libraries.toTypedArray())) }
    // The last MVEL for Java 8 needs a class that Java 21 took away.
    for ((java, version) in mapOf("java8" to "2.4.15.Final", "java11" to "2.6.0.Final")) {
        into(java) { from(rootProject.configurations.detachedConfiguration(rootProject.dependencies.create("org.mvel:mvel2:$version"))) }
    }
    into(layout.buildDirectory.dir("libraries-probe"))
}

// The libraries that the probe observed uses, each version with its own class path. probes/observed/libraries.toml lists
// them, one [[library]] each with its name and its JARs on one line.
val observedLibraries = providers.fileContents(layout.projectDirectory.file("probes/observed/libraries.toml")).asText.map { text ->
    val quoted = Regex("\"([^\"]+)\"")
    val libraries = linkedMapOf<String, List<String>>()
    var name = ""
    for (line in text.lines()) {
        if (line.startsWith("name = ")) name = quoted.find(line)!!.groupValues[1]
        if (line.startsWith("jars = ")) libraries[name] = quoted.findAll(line).map { it.groupValues[1] }.toList()
    }
    libraries
}
tasks.register<Sync>("stageObservedProbe") {
    for ((name, jars) in observedLibraries.get()) {
        if (jars.isEmpty()) continue
        val libraries = jars.map { rootProject.dependencies.create(it) }.toTypedArray()
        into(name) { from(rootProject.configurations.detachedConfiguration(*libraries)) }
    }
    into(layout.buildDirectory.dir("observed-probe"))
}

// What the servers without servlets are made of, and a Tomcat with WebSocket. Netty comes with its native code that goes past
// the platform, and the newer one with the engines for TLS that stand in for that of the platform.
tasks.register<Sync>("stageOwnServersProbe") {
    val old = "4.1.138.Final"
    val new = "4.2.20.Final"
    val tomcat = "9.0.125"
    val servers = mapOf(
        "netty-4.1" to listOf("io.netty:netty-codec-http2:$old", "io.netty:netty-transport-native-epoll:$old:linux-x86_64"),
        "netty-4.2" to listOf("io.netty:netty-codec-http2:$new", "io.netty:netty-transport-native-epoll:$new:linux-x86_64",
            "io.netty:netty-transport-native-io_uring:$new:linux-x86_64",
            "io.netty:netty-tcnative-classes:2.0.86.Final", "io.netty:netty-tcnative-boringssl-static:2.0.86.Final:linux-x86_64",
            "org.conscrypt:conscrypt-openjdk-uber:2.5.2", "org.bouncycastle:bctls-jdk18on:1.87", "org.wildfly.openssl:wildfly-openssl:2.3.0.Final"),
        "tomcat" to listOf("org.apache.tomcat.embed:tomcat-embed-websocket:$tomcat", "org.apache.tomcat:tomcat-coyote-ffm:$tomcat@jar"),
    )
    for ((server, libraries) in servers) {
        into(server) { from(rootProject.configurations.detachedConfiguration(*libraries.map { rootProject.dependencies.create(it) }.toTypedArray())) }
    }
    into(layout.buildDirectory.dir("own-servers-probe"))
}

// A real transport codec for the isolated release check; it is outside the agent classpaths.
tasks.register<Sync>("stageElasticLz4Probe") {
    val release = rootProject.dependencies.create("org.elasticsearch:elasticsearch:8.19.23")
    from(rootProject.configurations.detachedConfiguration(release))
    into(layout.buildDirectory.dir("elastic-lz4-probe"))
}

// ASM's analysis, with which probes/linkage verifies the classes of the platform that the agent rewrites. It runs outside the agent.
tasks.register<Sync>("stageLinkageProbe") {
    val analysis = rootProject.dependencies.create("org.ow2.asm:asm-analysis:9.11.1")
    from(rootProject.configurations.detachedConfiguration(analysis))
    into(layout.buildDirectory.dir("linkage-probe"))
}

// Real library versions the agent hooks. probes/hook-targets reads them as ZIP entries and loads none of them.
// The list is probes/hook-targets/libraries.toml: one [[library]] per module, its group, artifact and
// versions each on one line. Parsed here at configuration time, so the file is a configuration-cache input.
val hookTargetModules = providers.fileContents(layout.projectDirectory.file("probes/hook-targets/libraries.toml"))
    .asText.map { text ->
        val modules = mutableListOf<Triple<String, String, String>>()
        var group = ""
        var artifact = ""
        for (line in text.lines()) {
            fun quoted(from: String) = line.removePrefix(from).substringAfter('"').substringBefore('"')
            when {
                line.startsWith("[[library]]") -> { group = ""; artifact = "" }
                line.startsWith("group = ") -> group = quoted("group = ")
                line.startsWith("artifact = ") -> artifact = quoted("artifact = ")
                line.startsWith("versions = ") ->
                    Regex("\"([^\"]+)\"").findAll(line.substringAfter('=')).forEach { modules += Triple(group, artifact, it.groupValues[1]) }
            }
        }
        require(modules.isNotEmpty()) { "no libraries found in probes/hook-targets/libraries.toml" }
        modules
    }
tasks.register<Sync>("stageHookTargets") {
    // One detached configuration per version: a single one would resolve each module to its newest version.
    for ((group, artifact, version) in hookTargetModules.get()) {
        val library = rootProject.dependencies.create("$group:$artifact:$version@jar")
        into("$group/$artifact/$version") {
            from(rootProject.configurations.detachedConfiguration(library).apply { isTransitive = false })
        }
    }
    into(layout.buildDirectory.dir("hook-targets"))
}
