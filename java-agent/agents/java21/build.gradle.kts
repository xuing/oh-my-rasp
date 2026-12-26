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
    testImplementation("org.codehaus.janino:commons-compiler:3.1.12") { isTransitive = false }
    testImplementation("org.codehaus.janino:janino:3.1.12") { isTransitive = false }
    testImplementation("com.mchange:c3p0:0.15.1")
    // Formats that name types, for TypeNamesTest.
    testImplementation("com.esotericsoftware:kryo:5.6.2")
    testImplementation("com.alipay.sofa:hessian:3.5.6")
    testImplementation("org.apache.dubbo:dubbo-common:2.7.23") { isTransitive = false }
    testImplementation("de.ruedigermoeller:fst:3.0.3")
    testImplementation("org.codehaus.castor:castor-xml:1.4.1")
    testImplementation("com.cedarsoftware:json-io:4.56.0")
    testImplementation("com.esotericsoftware.yamlbeans:yamlbeans:1.17")
    testImplementation("org.jboss.marshalling:jboss-marshalling-river:2.0.16.Final")
    testImplementation("org.apache.fory:fory-core:0.12.3")
    testImplementation("io.protostuff:protostuff-core:1.8.0")
    testImplementation("io.protostuff:protostuff-runtime:1.8.0")
    testImplementation("com.owlike:genson:1.6")
    testImplementation("com.fasterxml.jackson.core:jackson-databind:2.21.4")
    testImplementation("com.thoughtworks.xstream:xstream:1.4.21")
    testImplementation("org.yaml:snakeyaml:2.4")
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    // HooksActiveListener (a LauncherSessionListener) compiles against the launcher API.
    testImplementation("org.junit.platform:junit-platform-launcher:6.1.3")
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
