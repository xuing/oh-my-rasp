package io.ohmyrasp.agent.asm;

import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;

final class HookClassVisitor extends ClassVisitor {
  private final String className;
  private final HookRegistry registry;
  private final boolean jdbcImplementation;
  private final boolean bodyHooks;
  private final TransformState state;
  private String superName;
  private String[] interfaces;

  HookClassVisitor(String className, HookRegistry registry, ClassVisitor delegate, boolean jdbcImplementation) {
    this(className, registry, delegate, jdbcImplementation, true, new TransformState());
  }

  HookClassVisitor(String className, HookRegistry registry, ClassVisitor delegate, boolean jdbcImplementation,
      boolean bodyHooks, TransformState state) {
    super(OhMyRaspTransformer.api(), delegate);
    this.className = className;
    this.registry = registry;
    this.jdbcImplementation = jdbcImplementation;
    this.bodyHooks = bodyHooks;
    this.state = state;
  }

  @Override
  public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
    this.superName = superName;
    this.interfaces = interfaces;
    super.visit(version, access, name, signature, superName, interfaces);
  }

  @Override
  public MethodVisitor visitMethod(
      int access, String name, String descriptor, String signature, String[] exceptions) {
    MethodVisitor methodVisitor = super.visitMethod(access, name, descriptor, signature, exceptions);
    if (methodVisitor == null) {
      return null;
    }
    MethodMatchContext context =
        new MethodMatchContext(
            className, superName, interfaces, bodyHooks, jdbcImplementation, access, name, descriptor, state);
    return registry.visitMethod(context, methodVisitor);
  }
}
