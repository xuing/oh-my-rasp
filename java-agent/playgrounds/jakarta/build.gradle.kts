plugins {
    war
}

val javax = project(":playgrounds:javax").layout.projectDirectory
val sources = layout.buildDirectory.dir("generated/sources/jakarta/java")

// The playground is written once, in playgrounds/javax.
val generateSources = tasks.register<Sync>("generateSources") {
    from(javax.dir("src/main/java"))
    into(sources)
    filter { line: String -> line.replace("javax.servlet", "jakarta.servlet") }
}

sourceSets {
    main {
        java.srcDir(generateSources)
    }
}

dependencies {
    providedCompile("jakarta.servlet:jakarta.servlet-api:6.0.0")
    implementation("com.h2database:h2:2.6.260")
    implementation("org.apache.velocity:velocity-engine-core:2.5")
    implementation("org.springframework:spring-expression:7.1.1")
}

tasks.war {
    webAppDirectory.set(javax.dir("src/main/webapp"))
}

apply(from = "../compatibility.gradle.kts")
