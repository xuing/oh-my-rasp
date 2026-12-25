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

    if (path.startsWith(":playgrounds:")) {
        tasks.withType<War>().configureEach {
            webXml = rootProject.file("playgrounds/jakarta/archive-upload-web.xml")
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

// Reuse the servlet APIs already resolved to compile the compatibility playgrounds.
tasks.register<Sync>("stageServletProbe") {
    from(rootProject.project(":playgrounds:java8").configurations.named("compileClasspath")) { include("javax.servlet-api-*.jar") }
    from(rootProject.project(":playgrounds:java8-jakarta").configurations.named("compileClasspath")) { include("jakarta.servlet-api-*.jar") }
    into(layout.buildDirectory.dir("servlet-probe"))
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

// Keep Jetty servlet editions and Jakarta API versions in separate runtime classpaths.
val jettyDispatchFixtures = mapOf("ee10" to "6.0.0", "ee11" to "6.1.0").mapValues { (edition, apiVersion) ->
    val runtime = configurations.create("jettyDispatch" + edition + "Runtime") { isCanBeConsumed = false }
    dependencies.add(runtime.name, "org.eclipse.jetty.${edition}:jetty-${edition}-servlet:12.1.15")
    dependencies.add(runtime.name, "jakarta.servlet:jakarta.servlet-api:${apiVersion}")
    runtime
}
tasks.register<Sync>("stageJettyDispatchProbe") {
    into(layout.buildDirectory.dir("jetty-dispatch"))
    jettyDispatchFixtures.forEach { (edition, runtime) -> from(runtime) { into(edition) } }
}

// One release of every server line that applications still run on, each with its own class path. A line keeps to its own
// releases: the next one has another servlet package or needs a later Java. The versions stand apart from the names
// because Dependabot would move all lines of a library to the newest one.
tasks.register<Sync>("stageEntrancesProbe") {
    val servers = mapOf(
        "tomcat9" to ("org.apache.tomcat.embed:tomcat-embed-core" to "9.0.125"),
        "tomcat10" to ("org.apache.tomcat.embed:tomcat-embed-core" to "10.1.63"),
        "tomcat11" to ("org.apache.tomcat.embed:tomcat-embed-core" to "11.0.30"),
        "jetty9" to ("org.eclipse.jetty:jetty-servlet" to "9.4.58.v20250814"),
        "jetty12" to ("org.eclipse.jetty.ee10:jetty-ee10-servlet" to "12.0.42"),
        "undertow2.2" to ("io.undertow:undertow-servlet" to "2.2.41.Final"),
        "undertow2.3" to ("io.undertow:undertow-servlet" to "2.3.27.Final"),
    )
    for ((server, library) in servers) {
        val (name, version) = library
        into(server) { from(rootProject.configurations.detachedConfiguration(rootProject.dependencies.create("$name:$version"))) }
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

// Expression languages, object builders and databases as applications have them, some at a version with a known hole. They
// run beside the Tomcat 9 of stageEntrancesProbe.
tasks.register<Sync>("stageLibrariesProbe") {
    val libraries = listOf(
        "org.springframework:spring-context:5.3.39", "ognl:ognl:3.1.12",
        "org.apache.commons:commons-jexl:2.1.1", "org.apache.commons:commons-jexl3:3.2.1", "org.apache.groovy:groovy:4.0.31",
        "org.mozilla:rhino:1.7.14", "org.apache-extras.beanshell:bsh:2.0b6", "com.googlecode.aviator:aviator:5.4.4",
        "com.alibaba:QLExpress:3.3.4", "com.alibaba:qlexpress4:4.1.4", "org.apache.tomcat:tomcat-jasper-el:9.0.124",
        "org.apache.velocity:velocity-engine-core:2.4.1", "org.freemarker:freemarker:2.3.33", "org.apache.commons:commons-text:1.9",
        "commons-jxpath:commons-jxpath:1.3", "org.dom4j:dom4j:2.1.4", "jaxen:jaxen:1.2.0", "xerces:xercesImpl:2.12.2",
        "org.codehaus.janino:janino:3.1.12", "org.apache.logging.log4j:log4j-core:2.14.1",
        "com.alibaba:fastjson:1.2.24", "com.alibaba.fastjson2:fastjson2:2.0.40", "com.fasterxml.jackson.core:jackson-databind:2.13.5",
        "com.thoughtworks.xstream:xstream:1.4.17", "org.yaml:snakeyaml:1.33", "com.caucho:hessian:4.0.66", "com.alibaba:hessian-lite:3.2.5",
        "commons-collections:commons-collections:3.2.1!!", "org.apache.commons:commons-collections4:4.0", "com.mchange:c3p0:0.9.5.2",
        "org.apache.activemq:activemq-client:5.16.5", "org.apache.activemq:activemq-openwire-legacy:5.16.5",
        "com.h2database:h2:2.2.224", "org.xerial:sqlite-jdbc:3.55.0.0", "org.mybatis:mybatis:3.5.19",
    ).map { rootProject.dependencies.create(it) }
    into("all") { from(rootProject.configurations.detachedConfiguration(*libraries.toTypedArray())) }
    // The last MVEL for Java 8 needs a class that Java 21 took away.
    for ((java, version) in mapOf("java8" to "2.4.15.Final", "java11" to "2.6.0.Final")) {
        into(java) { from(rootProject.configurations.detachedConfiguration(rootProject.dependencies.create("org.mvel:mvel2:$version"))) }
    }
    into(layout.buildDirectory.dir("libraries-probe"))
}

// Netty, with the native code that goes past the platform, for the servers without servlets.
val nettyVersions = listOf("4.1.138.Final", "4.2.20.Final")
tasks.register<Sync>("stageNettyProbe") {
    for (version in nettyVersions) {
        val library = rootProject.dependencies.create("io.netty:netty-transport-native-epoll:$version:linux-x86_64")
        into("netty-$version") { from(rootProject.configurations.detachedConfiguration(library)) }
    }
    into(layout.buildDirectory.dir("netty-probe"))
}

// A real transport codec for the isolated release check; it is outside the agent classpaths.
tasks.register<Sync>("stageElasticLz4Probe") {
    val release = rootProject.dependencies.create("org.elasticsearch:elasticsearch:8.19.23")
    from(rootProject.configurations.detachedConfiguration(release))
    into(layout.buildDirectory.dir("elastic-lz4-probe"))
}

// Exercise the bean lifecycle on Java 8-compatible Spring and on the libraries of the jakarta playground.
tasks.register<Sync>("stageSpringProcessProbe") {
    val legacy = listOf("spring-context", "spring-web").map {
        rootProject.dependencies.create("org.springframework:$it:5.3.39")
    }
    into("legacy") { from(rootProject.configurations.detachedConfiguration(*legacy.toTypedArray())) }
    into("modern") {
        from(rootProject.project(":playgrounds:jakarta").configurations.named("runtimeClasspath"))
        include("spring-*.jar", "commons-logging-*.jar", "micrometer-*.jar")
    }
    into(layout.buildDirectory.dir("spring-process-probe"))
}

// The runtime fixture only uses the vendor-fixed release. The older JARs are read as data by the layout audit.
tasks.register<Sync>("stageOpenWireProbe") {
    for ((folder, release) in mapOf("fixed" to "5.15.16", "layout" to "5.17.3")) {
        val modules = listOf("activemq-client", "activemq-openwire-legacy").map {
            rootProject.dependencies.create("org.apache.activemq:$it:$release@jar")
        }
        into(folder) {
            from(rootProject.configurations.detachedConfiguration(*modules.toTypedArray()).apply { isTransitive = false })
        }
    }
    into(layout.buildDirectory.dir("openwire-probe"))
}

// Local DTO round trips only; these codecs are not agent runtime dependencies. They stay at these releases:
// the hessian-allocation probe asserts how they decode its DTOs (a later hessian-lite decodes one differently).
tasks.register<Sync>("stageHessianProbe") {
    val dubbo = "2.7.3"
    val libraries = listOf("com.caucho:hessian:4.0.66@jar", "com.alibaba:hessian-lite:3.2.5@jar",
        "org.apache.dubbo:dubbo-common:$dubbo@jar", "org.apache.dubbo:dubbo-serialization-api:$dubbo@jar",
        "org.apache.dubbo:dubbo-serialization-hessian2:$dubbo@jar").map { rootProject.dependencies.create(it) }
    from(rootProject.configurations.detachedConfiguration(*libraries.toTypedArray()).apply { isTransitive = false })
    into(layout.buildDirectory.dir("hessian-probe"))
}

// The Apache XML-RPC parser and its codec utility are used only by the in-memory RPC fixture.
tasks.register<Sync>("stageXmlRpcProbe") {
    val parser = rootProject.dependencies.create("org.apache.xmlrpc:xmlrpc-common:3.1.3")
    from(rootProject.configurations.detachedConfiguration(parser)) {
        include("xmlrpc-common-*.jar", "ws-commons-util-*.jar")
    }
    into(layout.buildDirectory.dir("xmlrpc-probe"))
}

// Fixed library versions exercise ordinary functor values on both API lines.
tasks.register<Sync>("stageCollectionsProbe") {
    val modules = listOf("commons-collections:commons-collections:3.2.2@jar",
        "org.apache.commons:commons-collections4:4.6.0@jar").map { rootProject.dependencies.create(it) }
    from(rootProject.configurations.detachedConfiguration(*modules.toTypedArray()).apply { isTransitive = false })
    into(layout.buildDirectory.dir("collections-probe"))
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
