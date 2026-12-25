package io.ohmyrasp.agent.asm;

import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Lets every class loader of the program find the agent. Those of OSGi and of some application servers know only what
 * their module asks for, so code that we change could not call us there. A loader is asked for a class through
 * {@code loadClass}, whatever it does then.
 */
final class AgentReachHookModule implements HookModule {
  private static final String REACH = "io/ohmyrasp/agent/hook/AgentReach";

  @Override
  public boolean matchesClass(String className) {
    return false;
  }

  @Override
  public boolean matchesMethod(MethodMatchContext context) {
    return context.methodName().equals("loadClass")
        && (context.descriptor().equals("(Ljava/lang/String;)Ljava/lang/Class;") || context.descriptor().equals("(Ljava/lang/String;Z)Ljava/lang/Class;"))
        && (context.access() & (Opcodes.ACC_STATIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) == 0;
  }

  @Override
  public MethodVisitor visitMethod(String className, MethodVisitor methodVisitor, int access, String methodName, String descriptor) {
    Object[] locals = descriptor.indexOf('Z') < 0 ? new Object[] {className, "java/lang/String"} : new Object[] {className, "java/lang/String", Opcodes.INTEGER};
    return new MethodVisitor(OhMyRaspTransformer.api(), methodVisitor) {
      @Override
      public void visitCode() {
        super.visitCode();
        var others = new Label();
        super.visitVarInsn(Opcodes.ALOAD, 1);
        super.visitMethodInsn(Opcodes.INVOKESTATIC, REACH, "isAgents", "(Ljava/lang/String;)Z", false);
        super.visitJumpInsn(Opcodes.IFEQ, others);
        super.visitVarInsn(Opcodes.ALOAD, 1);
        super.visitMethodInsn(Opcodes.INVOKESTATIC, REACH, "load", "(Ljava/lang/String;)Ljava/lang/Class;", false);
        super.visitInsn(Opcodes.ARETURN);
        super.visitLabel(others);
        super.visitFrame(Opcodes.F_NEW, locals.length, locals, 0, new Object[0]);
        // The program's own first instruction may have a frame too, and two cannot stand in one place.
        super.visitInsn(Opcodes.NOP);
      }
    };
  }
}
