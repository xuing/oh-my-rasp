plugins {
    war
}

dependencies {
    providedCompile("javax.servlet:javax.servlet-api:4.0.1")
    implementation("com.h2database:h2:2.6.260")
    implementation("org.apache.velocity:velocity-engine-core:2.5")
    implementation("org.springframework:spring-expression:7.1.1")
}

apply(from = "../compatibility.gradle.kts")
