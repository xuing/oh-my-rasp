// Only the cross-JDK Tomcat suite needs these versions. Compile the same sources against the
// oldest servlet API of each namespace, and keep this class path out of the JDK 25 examples.
val sets = the<SourceSetContainer>()
val compatibility = sets.create("compatibility") {
    java.source(sets.getByName("main").java)
}
dependencies {
    add(compatibility.compileOnlyConfigurationName, when (project.name) {
        "javax" -> "javax.servlet:javax.servlet-api:3.1.0"
        "jakarta" -> "jakarta.servlet:jakarta.servlet-api:5.0.0"
        else -> error("Unknown servlet namespace: ${project.name}")
    })
    add(compatibility.implementationConfigurationName, "com.h2database:h2:2.1.214")
    add(compatibility.implementationConfigurationName, "org.apache.velocity:velocity-engine-core:2.5")
    add(compatibility.implementationConfigurationName, "org.springframework:spring-expression:5.3.39")
}
tasks.named<JavaCompile>(compatibility.compileJavaTaskName) {
    options.release.set(8)
}

val compatibilityWar = tasks.register<War>("compatibilityWar") {
    archiveFileName.set("playground-${project.name}.war")
    webAppDirectory.set(project(":playgrounds:javax").layout.projectDirectory.dir("src/main/webapp"))
    setClasspath(compatibility.runtimeClasspath)
}

// Existing callers of war also expect the compatibility archive under its original name.
tasks.named<War>("war") {
    dependsOn(compatibilityWar)
    archiveFileName.set("playground-${project.name}-jdk25.war")
}
