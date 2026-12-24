plugins {
    java
}

dependencies {
    implementation(project(":shared"))
    implementation(project(":core"))
    // ASM 9.8 is the first release whose ClassReader can read Java 25 (class
    // file major version 69). The agent instruments genuine Java 21 and Java 25
    // application bytecode at runtime, so it must stay >= 9.8. 9.11.1 is itself
    // Java-5-compatible library bytecode; the version is pinned (not a dynamic
    // selector) for reproducible, supply-chain-reviewable builds.
    implementation("org.ow2.asm:asm:9.11.1")
    implementation("org.ow2.asm:asm-commons:9.11.1")

    testCompileOnly(project(":shared", "jdk9Classes"))
    testImplementation(localGroovy())
    testImplementation("com.alibaba:fastjson:1.2.83")
    testImplementation("org.eclipse.jetty.ee10:jetty-ee10-servlet:12.1.16") { isTransitive = false }
    testImplementation("org.eclipse.jetty.ee9:jetty-ee9-nested:12.1.16") { isTransitive = false }
    testImplementation("org.codehaus.janino:commons-compiler:3.1.12") { isTransitive = false }
    testImplementation("org.codehaus.janino:janino:3.1.12") { isTransitive = false }
    testImplementation("com.github.pagehelper:pagehelper:4.2.1") { isTransitive = false }
    testImplementation("org.apache.struts:struts2-core:7.5.1") { isTransitive = false }
    testImplementation("com.mchange:c3p0:0.15.1")
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    // HooksActiveListener (a LauncherSessionListener) compiles against the launcher API.
    testImplementation("org.junit.platform:junit-platform-launcher:6.1.3")
}

// HookActivationTest takes the library side of its inventory of injected agent calls from the recorded hook map.
tasks.named<Test>("test") {
    val primaryHookMap = rootProject.file("probes/hook-targets/recorded/primary.txt")
    inputs.file(primaryHookMap).withPropertyName("primaryHookMap").withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("ohmyrasp.hookTargets.primary", primaryHookMap.path)
}

// Real MySQL-family drivers, each in a class loader of its own (Connector/J 8.0 and 5.1 both define com.mysql.jdbc
// classes), and none on the test class path: MysqlDeserializationUrlDriverTest reads URLs with the drivers' own
// parsers as the oracle for the shared MySQL rule (shared/.../sql/MysqlDeserializationUrl). 8.0.33 and 5.1.49 are
// the last of the lines that still deserialize; MariaDB has no autoDeserialize and is the oracle for its host forms.
val jdbcOracleDrivers = mapOf(
    "connectorj8" to "com.mysql:mysql-connector-j:8.0.33",
    "connectorj51" to "mysql:mysql-connector-java:5.1.49",
    "mariadb" to "org.mariadb.jdbc:mariadb-java-client:4.0.0",
)
val jdbcOracleClasspaths = jdbcOracleDrivers.map { (name, coordinates) ->
    val configuration = configurations.create("jdbcOracle_$name") { isTransitive = false }
    dependencies.add(configuration.name, coordinates)
    name to configuration.incoming.files
}
tasks.test {
    jdbcOracleClasspaths.forEach { (_, files) -> inputs.files(files) }
    val paths = jdbcOracleClasspaths
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        paths.map { (name, files) -> "-Dohmyrasp.test.jdbc.$name=${files.asPath}" }
    })
}

tasks.register<Sync>("stageC3p0Probe") {
    from(configurations.testRuntimeClasspath) { include("c3p0-*.jar", "mchange-commons-java-*.jar") }
    into(layout.buildDirectory.dir("c3p0-probe"))
}

// The agent is written in Java 21. :agents:all lowers these classes to Java 8 bytecode for the JAR; the unit
// tests here run them as compiled.
tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
    // StringBuilder concatenation, not StringConcatFactory: an invokedynamic concat site links on its first use,
    // and several hooks run inside JDK calls (scripts/check-dynamic-calls.py checks the JAR).
    options.compilerArgs.add("-XDstringConcat=inline")
}

// The compiled classes as they are, for :agents:all to lower.
val agentClasses = configurations.create("agentClasses") {
    isCanBeConsumed = true
    isCanBeResolved = false
}
artifacts {
    add(agentClasses.name, tasks.compileJava.flatMap { it.destinationDirectory }) { builtBy(tasks.compileJava) }
}
