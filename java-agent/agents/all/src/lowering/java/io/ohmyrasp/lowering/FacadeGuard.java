package io.ohmyrasp.lowering;

import java.util.ArrayList;
import java.util.List;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

/**
 * Build step: puts a handler around every method that the agent's code in other classes calls and that returns nothing, so
 * that no failure of the agent gets into the program. It is
 *
 * <pre>
 * try { ... } catch (Throwable failure) { Findings.failed("beforeRead", failure); }
 * </pre>
 *
 * and {@code failed} throws on what is meant to stop the program.
 *
 * <p>The source does not have it, because then no unit test could see such a failure: they run the classes as compiled.
 * A method that returns something knows itself what to return when it fails.
 */
final class FacadeGuard {
  /** What the agent and its tests call themselves. They want to hear of a failure. */
  private static final String FOR_US = "installPolicy";

  private FacadeGuard() {}

  /** @param findings the class that has {@code failed} */
  static byte[] guard(byte[] facade, String findings) {
    ClassNode node = new ClassNode();
    new ClassReader(facade).accept(node, 0);
    for (MethodNode method : node.methods) {
      boolean isHook = (method.access & Opcodes.ACC_PUBLIC) != 0 && (method.access & Opcodes.ACC_STATIC) != 0
          && Type.getReturnType(method.desc) == Type.VOID_TYPE && !method.name.equals(FOR_US);
      if (isHook) guard(method, findings);
    }
    ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    node.accept(writer);
    return writer.toByteArray();
  }

  private static void guard(MethodNode method, String findings) {
    LabelNode from = new LabelNode();
    LabelNode handler = new LabelNode();
    method.instructions.insert(from);
    method.instructions.add(handler);
    List<Object> locals = new ArrayList<>();
    for (Type each : Type.getArgumentTypes(method.desc)) locals.add(inFrame(each));
    method.instructions.add(new FrameNode(Opcodes.F_FULL, locals.size(), locals.toArray(), 1, new Object[] {"java/lang/Throwable"}));
    method.instructions.add(new LdcInsnNode(method.name));
    method.instructions.add(new InsnNode(Opcodes.SWAP));
    method.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, findings, "failed", "(Ljava/lang/String;Ljava/lang/Throwable;)V", false));
    method.instructions.add(new InsnNode(Opcodes.RETURN));
    // Behind the handlers that the method has already, which come first.
    method.tryCatchBlocks.add(new TryCatchBlockNode(from, handler, handler, "java/lang/Throwable"));
  }

  private static Object inFrame(Type type) {
    switch (type.getSort()) {
      case Type.LONG: return Opcodes.LONG;
      case Type.DOUBLE: return Opcodes.DOUBLE;
      case Type.FLOAT: return Opcodes.FLOAT;
      case Type.OBJECT:
      case Type.ARRAY: return type.getInternalName();
      default: return Opcodes.INTEGER;
    }
  }
}
