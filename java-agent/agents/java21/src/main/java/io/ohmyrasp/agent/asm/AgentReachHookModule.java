package io.ohmyrasp.agent.asm;

import java.util.List;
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
  private static final List<String> LOADS = List.of("loadClass(Ljava/lang/String;)Ljava/lang/Class;", "loadClass(Ljava/lang/String;Z)Ljava/lang/Class;");

  @Override
  public boolean concerns(ClassShape type) {
    return type.declares(LOADS.get(0)) || type.declares(LOADS.get(1));
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.hasCode() || method.isStatic() || !LOADS.contains(method.signature())) return visitor;
    String owner = method.type().name();
    Object[] locals = method.descriptor().indexOf('Z') < 0 ? new Object[] {owner, "java/lang/String"} : new Object[] {owner, "java/lang/String", Opcodes.INTEGER};
    return new MethodVisitor(OhMyRaspTransformer.api(), visitor) {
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
