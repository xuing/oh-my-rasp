package org.elasticsearch.script;

import groovy.lang.standin.GroovyScriptStandIn;

/** A frame in Elasticsearch's script service above a Groovy frame, as its scripted process launch has. */
public final class ScriptServiceStandIn {
  private ScriptServiceStandIn() {}

  public static void launch(String... argv) {
    GroovyScriptStandIn.launch(argv);
  }
}
