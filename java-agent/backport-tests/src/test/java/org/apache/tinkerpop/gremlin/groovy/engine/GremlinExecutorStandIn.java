package org.apache.tinkerpop.gremlin.groovy.engine;

import groovy.lang.standin.GroovyScriptStandIn;

/** A frame of the Gremlin server above a Groovy frame, as a script sent to HugeGraph has when it starts a process. */
public final class GremlinExecutorStandIn {
  private GremlinExecutorStandIn() {}

  public static void launch(String... argv) {
    GroovyScriptStandIn.launch(argv);
  }
}
