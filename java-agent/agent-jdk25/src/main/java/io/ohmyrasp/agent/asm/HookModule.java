package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;

interface HookModule {
  boolean matchesClass(String className);

  /** Whether the module rewrites this class, knowing its direct superclass (null when it has none). */
  default boolean matchesClass(String className, String superName) {
    return matchesClass(className);
  }

  /**
   * Whether this module should be consulted for the method described by {@code context}. By default this checks
   * {@link #matchesClass(String)}; modules that match by superclass/loader visibility, JDBC implementation
   * interfaces, or specific multipart getter signatures override this method.
   */
  default boolean matchesMethod(MethodMatchContext context) {
    return matchesClass(context.className());
  }

  /**
   * Whether the hook-miss report expects this module to instrument the class when the table names it for the module:
   * by default, when it selects the class by name. A module that selects classes by something the name does not
   * show (a superclass) says here which of the table's classes it means.
   */
  default boolean expectedFor(String className) {
    return matchesClass(className);
  }

  /** Whether the hook-miss report expects this module given whether the class's loader can see the agent. */
  default boolean expectedFor(String className, boolean bodyHooks) {
    return expectedFor(className);
  }

  default MethodVisitor visitMethod(MethodMatchContext context, MethodVisitor methodVisitor) {
    return visitMethod(
        context.className(),
        methodVisitor,
        context.access(),
        context.methodName(),
        context.descriptor());
  }

  MethodVisitor visitMethod(
      String className,
      MethodVisitor methodVisitor,
      int access,
      String methodName,
      String descriptor);
}
