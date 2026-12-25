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
        // Jiffle, which only probes use, is nowhere else.
        exclusiveContent {
            forRepository { maven("https://repo.osgeo.org/repository/release/") }
            filter {
                includeGroupAndSubgroups("it.geosolutions")
                includeGroup("javax.media")
            }
        }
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
