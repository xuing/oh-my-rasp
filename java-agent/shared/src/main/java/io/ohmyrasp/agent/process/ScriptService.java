package io.ohmyrasp.agent.process;

import java.util.List;

/**
 * A server whose own endpoint runs the scripts a client sends it, over a protocol the agent sees no servlet request
 * of: Elasticsearch, and the Gremlin server of TinkerPop that HugeGraph runs (CVE-2024-27348). A process such a script
 * starts was asked for from outside, unlike one a build script starts.
 */
public final class ScriptService {
  private static final String[] OWNERS = {"org.elasticsearch.script.", "org.apache.tinkerpop.gremlin."};

  private ScriptService() {}

  public static boolean onStack(StackTraceElement[] stack) {
    for (StackTraceElement frame : stack) {
      if (owns(frame.getClassName())) return true;
    }
    return false;
  }

  public static boolean onStack(List<String> classNames) {
    if (classNames == null) return false;
    for (String name : classNames) {
      if (name != null && owns(name)) return true;
    }
    return false;
  }

  private static boolean owns(String className) {
    for (String owner : OWNERS) {
      if (className.startsWith(owner)) return true;
    }
    return false;
  }
}
