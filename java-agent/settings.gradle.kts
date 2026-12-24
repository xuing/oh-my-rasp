pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
    }
}

rootProject.name = "ohmyrasp"

include("core")
include("shared")
include("agents:all")
include("agents:java8")
include("agents:java11")
include("agents:java17")
include("agents:java21")
include("playgrounds:jakarta")
include("playgrounds:javax")
include("playgrounds:spring-body")
include("playgrounds:java8")
include("playgrounds:java8-jakarta")
include("playgrounds:java11")
include("playgrounds:java11-jakarta")
include("playgrounds:java17")
include("playgrounds:java17-jakarta")
include("acceptance:benign")
