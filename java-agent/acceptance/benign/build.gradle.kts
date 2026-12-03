plugins { application }

dependencies {
    implementation(platform("org.springframework.boot:spring-boot-dependencies:3.5.16"))
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-thymeleaf")
    implementation("org.mybatis.spring.boot:mybatis-spring-boot-starter:4.1.0")
    runtimeOnly("com.h2database:h2")
}

application { mainClass.set("io.ohmyrasp.replay.ReportApplication") }
tasks.withType<JavaCompile>().configureEach { options.release.set(17) }
