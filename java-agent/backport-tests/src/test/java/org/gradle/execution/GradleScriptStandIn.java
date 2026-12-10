package org.gradle.execution;

import groovy.lang.standin.GroovyScriptStandIn;

/** A Gradle frame above a Groovy frame, as an ordinary build script's process launch has. */
public final class GradleScriptStandIn {
  private GradleScriptStandIn() {}

  public static void launch(String... argv) {
    GroovyScriptStandIn.launch(argv);
  }
}
