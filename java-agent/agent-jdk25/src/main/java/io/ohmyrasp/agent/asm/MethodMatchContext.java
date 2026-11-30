package io.ohmyrasp.agent.asm;

/** Immutable per-method matching context passed to {@link HookModule} during class transformation. */
final class MethodMatchContext {
  private static final String[] NO_INTERFACES = new String[0];

  private final String className;
  private final String superName;
  private final String[] interfaces;
  private final boolean bodyHooks;
  private final boolean jdbcImplementation;
  private final int access;
  private final String methodName;
  private final String descriptor;
  private final TransformState state;

  MethodMatchContext(
      String className,
      String superName,
      String[] interfaces,
      boolean bodyHooks,
      boolean jdbcImplementation,
      int access,
      String methodName,
      String descriptor,
      TransformState state) {
    this.className = className;
    this.superName = superName;
    this.interfaces = interfaces == null || interfaces.length == 0 ? NO_INTERFACES : interfaces.clone();
    this.bodyHooks = bodyHooks;
    this.jdbcImplementation = jdbcImplementation;
    this.access = access;
    this.methodName = methodName;
    this.descriptor = descriptor;
    this.state = state;
  }

  String className() {
    return className;
  }

  String superName() {
    return superName;
  }

  String[] interfaces() {
    return interfaces.length == 0 ? NO_INTERFACES : interfaces.clone();
  }

  boolean bodyHooks() {
    return bodyHooks;
  }

  boolean jdbcImplementation() {
    return jdbcImplementation;
  }

  int access() {
    return access;
  }

  String methodName() {
    return methodName;
  }

  String descriptor() {
    return descriptor;
  }

  TransformState state() {
    return state;
  }
}
