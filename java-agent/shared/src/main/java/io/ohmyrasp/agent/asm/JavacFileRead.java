package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

/** Observe the sole successful return of javac's forwarding getCharContent method. */
public final class JavacFileRead {
  public static final String OWNER = "com/sun/tools/javac/api/ClientCodeWrapper$WrappedFileObject";
  private static final String CONTENT = "(Z)Ljava/lang/CharSequence;";
  private JavacFileRead() {}

  private static AbstractInsnNode code(AbstractInsnNode n) {
    while (n != null && n.getOpcode() < 0) n = n.getNext();
    return n;
  }

  private static boolean load(AbstractInsnNode n, int opcode, int slot) {
    return n instanceof VarInsnNode && n.getOpcode() == opcode && ((VarInsnNode) n).var == slot;
  }

  // Match the real FileObject call and its one direct return. Unknown implementations keep the entry inspection.
  private static AbstractInsnNode delegatedReturn(MethodNode m) {
    AbstractInsnNode n = code(m.instructions.getFirst());
    if (!load(n, Opcodes.ALOAD, 0)) return null;
    n = code(n.getNext());
    if (!(n instanceof FieldInsnNode)) return null;
    FieldInsnNode field = (FieldInsnNode) n;
    if (field.getOpcode() != Opcodes.GETFIELD || !OWNER.equals(field.owner)
        || !"clientFileObject".equals(field.name) || !"Ljavax/tools/FileObject;".equals(field.desc)) return null;
    n = code(n.getNext());
    if (!load(n, Opcodes.ILOAD, 1)) return null;
    n = code(n.getNext());
    if (!(n instanceof MethodInsnNode)) return null;
    MethodInsnNode call = (MethodInsnNode) n;
    if (call.getOpcode() != Opcodes.INVOKEINTERFACE || !"javax/tools/FileObject".equals(call.owner)
        || !"getCharContent".equals(call.name) || !CONTENT.equals(call.desc)) return null;
    // A denial must leave through javac's normal client-exception channel, including a task run on a worker.
    int position = m.instructions.indexOf(call);
    boolean handled = false;
    for (TryCatchBlockNode handler : m.tryCatchBlocks) {
      if ("java/lang/RuntimeException".equals(handler.type) && m.instructions.indexOf(handler.start) <= position
          && position < m.instructions.indexOf(handler.end)) handled = true;
    }
    if (!handled) return null;
    AbstractInsnNode result = code(n.getNext());
    if (result == null || result.getOpcode() != Opcodes.ARETURN) return null;
    for (n = result.getNext(); n != null; n = n.getNext()) if (n.getOpcode() == Opcodes.ARETURN) return null;
    return result;
  }

  public static MethodVisitor wrap(final MethodVisitor visitor, int access, String name, String desc, final Type hooks) {
    if ((access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != 0
        || !"getCharContent".equals(name) || !CONTENT.equals(desc)) return visitor;
    return new MethodNode(Opcodes.ASM9, access, name, desc, null, null) {
      @Override public void visitEnd() {
        AbstractInsnNode result = delegatedReturn(this);
        if (result != null) {
          InsnList check = new InsnList();
          check.add(new InsnNode(Opcodes.DUP));
          check.add(new VarInsnNode(Opcodes.ALOAD, 0));
          check.add(new VarInsnNode(Opcodes.ALOAD, 0));
          check.add(new FieldInsnNode(Opcodes.GETFIELD, OWNER, "clientFileObject", "Ljavax/tools/FileObject;"));
          check.add(new MethodInsnNode(Opcodes.INVOKESTATIC, hooks.getInternalName(), "observedSource",
              "(Ljava/lang/CharSequence;Ljava/lang/Object;Ljava/lang/Object;)V", false));
          // Keep this callback in the JDK forwarding call's handler range. javac then propagates a
          // policy denial like any exception from a client component, before consuming the returned text.
          AbstractInsnNode call = result.getPrevious();
          while (call.getOpcode() < 0) call = call.getPrevious();
          instructions.insert(call, check);
          visitAnnotation("Lio/ohmyrasp/agent/hook/JavacSourceReads$Observed;", true).visitEnd();
        }
        accept(visitor);
      }
    };
  }
}
