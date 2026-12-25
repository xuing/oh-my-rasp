plugins {
    war
}

// One WAR for Tomcat 8.5 and 9 on every Java version that the agent is tested on. playgrounds/jakarta compiles the same
// sources for Tomcat 10 and later.
dependencies {
    providedCompile("javax.servlet:javax.servlet-api:3.1.0")
    implementation("com.h2database:h2:2.1.214")
    implementation("org.apache.velocity:velocity-engine-core:2.4.1")
    implementation("org.springframework:spring-expression:5.3.39")
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(8)
}

tasks.war {
    archiveFileName.set("playground-javax.war")
}
