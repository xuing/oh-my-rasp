package io.ohmyrasp.agent.rules.product.rocketmq;

import java.util.List;

/** Execution boundaries for server launchers that consume mutable configuration. */
public final class RocketMqFilterServer {
  private static final String OWNER = "org.apache.rocketmq.broker.filtersrv.FilterServerManager";
  private static final String DELEGATE = "org.apache.rocketmq.broker.filtersrv.FilterServerUtil";

  private RocketMqFilterServer() {}

  private static boolean isOwner(String name) {
    return name != null && (OWNER.equals(name) || name.startsWith(OWNER + "$"));
  }

  /**
   * The filter server manager when it, or its own shell helper for it, is what called the process API; else null.
   * {@code stack} holds the class names of a stack captured inside a process API entry hook, innermost frame first.
   */
  public static String directOwner(List<String> stack) {
    if (stack == null) {
      return null;
    }
    int depth = stack.size();
    int i = 0;
    while (i < depth && !isProcessApi(stack.get(i))) {
      i++;
    }
    while (i < depth && isProcessApi(stack.get(i))) {
      i++;
    }
    if (i == depth) {
      return null;
    }
    String caller = stack.get(i);
    if (DELEGATE.equals(caller) && i + 1 < depth) {
      caller = stack.get(i + 1);
    }
    return isOwner(caller) ? caller : null;
  }

  private static boolean isProcessApi(String className) {
    return "java.lang.ProcessImpl".equals(className) || "java.lang.ProcessBuilder".equals(className)
        || "java.lang.Runtime".equals(className);
  }
}
