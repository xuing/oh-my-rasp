package io.ohmyrasp.agent.naming;

/**
 * Whether the remote-JNDI lookup being reported was made by the JDK's own JMX RMI connector: a JMX client
 * connecting to {@code service:jmx:rmi:///jndi/rmi://host:port/jmxrmi} looks up its registry through
 * {@code javax.management.remote.rmi.RMIConnector.findRMIServerJNDI}, and that lookup is the protocol's own
 * plumbing, not an application resolving an attacker-chosen name. Recognised on the current thread's stack:
 * the nearest {@code javax.naming.InitialContext.lookup} frame, then consecutive InitialContext frames skipped,
 * and the next frame is {@code RMIConnector.findRMIServerJNDI}. Java 8 source, no lambdas: backport hooks read it.
 */
public final class JmxConnectorLookup {
  private static final String INITIAL_CONTEXT = "javax.naming.InitialContext";
  private static final String RMI_CONNECTOR = "javax.management.remote.rmi.RMIConnector";
  private static final String FIND_SERVER = "findRMIServerJNDI";

  private JmxConnectorLookup() {}

  public static boolean onStack() {
    StackTraceElement[] stack = Thread.currentThread().getStackTrace();
    int lookup = -1;
    for (int i = 0; i < stack.length; i++) {
      if (INITIAL_CONTEXT.equals(stack[i].getClassName()) && "lookup".equals(stack[i].getMethodName())) {
        lookup = i;
        break;
      }
    }
    if (lookup < 0) {
      return false;
    }
    int next = lookup + 1;
    while (next < stack.length && INITIAL_CONTEXT.equals(stack[next].getClassName())) {
      next++;
    }
    return next < stack.length
        && RMI_CONNECTOR.equals(stack[next].getClassName())
        && FIND_SERVER.equals(stack[next].getMethodName());
  }
}
