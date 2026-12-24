package io.ohmyrasp.agent.core;

/** What the classes of the Java platform do with a call, as far as it matters to who named the called method. */
final class Platform {
  private Platform() {}

  /** Whether this only calls a method it was handed. It cannot say who chose the method. */
  static boolean callsWhatItIsHanded(Frame frame) {
    String type = frame.type();
    String method = frame.method();
    if (type.startsWith("java.lang.reflect.")) return method.equals("invoke") || method.startsWith("newInstance");
    if (type.startsWith("jdk.internal.reflect.") || type.startsWith("sun.reflect.")) return type.contains("Accessor");
    if (type.startsWith("java.lang.invoke.")) {
      return type.startsWith("java.lang.invoke.LambdaForm$") || type.endsWith("$Holder") || method.equals("invokeWithArguments");
    }
    return type.equals("java.lang.Class") && method.equals("newInstance") || type.contains("$$InjectedInvoker");
  }

  /** Whether this stands in for an interface. Whoever called it named the interface's method. */
  static boolean isProxy(Frame frame) {
    return frame.type().startsWith("jdk.proxy") || frame.type().startsWith("com.sun.proxy.$Proxy");
  }

  /** Whether this calls what some data names. What any other class of the platform calls is the platform's own affair. */
  static boolean runsData(Frame frame) {
    String type = frame.type();
    return type.startsWith("java.beans.") || type.startsWith("com.sun.beans.") || type.startsWith("java.io.ObjectInputStream")
        || type.startsWith("java.io.ObjectStreamClass") || type.startsWith("com.sun.org.apache.xalan.internal.") || type.startsWith("jdk.nashorn.");
  }
}
