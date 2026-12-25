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
include("agents:java21")
include("playgrounds:jakarta")
include("playgrounds:javax")
include("acceptance:benign")
