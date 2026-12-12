package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.http.ServletParameterVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Advises servlet parameter accessors of direct HttpServletRequest implementations; see ServletParameterVisitor. */
final class ServletParameterHookModule implements HookModule {
  private static final Type HOOKS = Type.getObjectType("io/ohmyrasp/agent/hook/OhMyRaspHooks");

  @Override
  public boolean matchesClass(String className) {
    return false;
  }

  /** Every class the table names for this module: selection is by its direct interfaces, not by its name. */
  @Override
  public boolean expectedFor(String className) {
    return true;
  }

  @Override
  public boolean matchesMethod(MethodMatchContext context) {
    return ServletParameterVisitor.matches(context.superName(), context.interfaces());
  }

  @Override
  public MethodVisitor visitMethod(MethodMatchContext context, MethodVisitor visitor) {
    return ServletParameterVisitor.wrap(visitor, context.access(), context.methodName(), context.descriptor(),
        HOOKS, context.state().covariantServletAccessors);
  }

  @Override
  public MethodVisitor visitMethod(
      String className, MethodVisitor methodVisitor, int access, String methodName, String descriptor) {
    return ServletParameterVisitor.wrap(methodVisitor, access, methodName, descriptor, HOOKS);
  }
}
