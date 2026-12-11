package io.ohmyrasp.agent.asm;

import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.AdviceAdapter;
import org.objectweb.asm.commons.Method;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/** Identifies javac's consumption of the explicitly supplied units and its straight-through API bridges. */
public final class JavacTaskInputs {
  public static final String TOOL = "com/sun/tools/javac/api/JavacTool";
  private static final String CONTEXT = "com/sun/tools/javac/util/Context";
  private static final String WRAPPER = "com/sun/tools/javac/api/ClientCodeWrapper";
  private static final String WRAP_DESC = "(Ljava/lang/Iterable;)Ljava/lang/Iterable;";
  private static final Method CHECK_UNITS = Method.getMethod("void beforeJavaCompilationUnits(String, Object)");
  private final Set<String> consumers = new HashSet<String>();
  private final Set<String> forwards = new HashSet<String>();

  public JavacTaskInputs(ClassReader reader) {
    if (!TOOL.equals(reader.getClassName()) || (reader.getAccess() & Opcodes.ACC_FINAL) == 0) return;
    final Map<String, MethodNode> methods = new HashMap<String, MethodNode>();
    reader.accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        if (!name.equals("getTask") || (access & Opcodes.ACC_STATIC) != 0) return null;
        Type[] args = Type.getArgumentTypes(descriptor);
        if (args.length < 6 || !args[5].getDescriptor().equals("Ljava/lang/Iterable;")) return null;
        // All preceding parameters occupy one local slot in the public JavaCompiler API.
        for (int i = 0; i < 5; i++) if (args[i].getSort() != Type.OBJECT) return null;
        MethodNode method = new MethodNode(Opcodes.ASM9, access, name, descriptor, signature, exceptions);
        methods.put(descriptor, method);
        return method;
      }
    }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    Map<String, String> edges = new HashMap<String, String>();
    for (MethodNode method : methods.values()) {
      if (consumesSuppliedUnits(method)) consumers.add(method.desc);
      else {
        String to = forwardedDescriptor(method);
        if (to != null) edges.put(method.desc, to);
      }
    }
    for (String from : edges.keySet()) {
      String target = from;
      Set<String> seen = new HashSet<String>();
      while (target != null && seen.add(target) && !consumers.contains(target)) target = edges.get(target);
      if (consumers.contains(target)) forwards.add(from);
    }
  }

  public boolean coversCompilerApi(String descriptor) {
    return forwards.contains(descriptor) || consumers.contains(descriptor);
  }

  /** Keep the entry inspection on unfamiliar javac implementations and overloads. */
  public MethodVisitor wrap(MethodVisitor visitor, int access, String descriptor, final Type hooks, final Type traversal) {
    if (forwards.contains(descriptor)) return visitor;
    if (consumers.contains(descriptor)) {
      return new MethodVisitor(Opcodes.ASM9, visitor) {
        @Override public void visitMethodInsn(int op, String owner, String name, String desc, boolean itf) {
          if (isWrapperCall(op, owner, name, desc)) {
            // [receiver, original] -> [receiver, original, replacement] -> [receiver, replacement].
            super.visitInsn(Opcodes.DUP2);
            super.visitLdcInsn(Type.getObjectType(owner));
            super.visitMethodInsn(Opcodes.INVOKESTATIC, traversal.getInternalName(), "forWrapper",
                "(Ljava/lang/Object;Ljava/lang/Iterable;Ljava/lang/Class;)Ljava/lang/Iterable;", false);
            super.visitInsn(Opcodes.SWAP);
            super.visitInsn(Opcodes.POP);
            // Retain the handoff token below the original invocation. The compiler receives its original result.
            super.visitInsn(Opcodes.DUP_X1);
            super.visitMethodInsn(op, owner, name, desc, itf);
            super.visitInsn(Opcodes.DUP_X1);
            super.visitMethodInsn(Opcodes.INVOKESTATIC, traversal.getInternalName(), "finishedWrapper",
                "(Ljava/lang/Iterable;Ljava/lang/Iterable;)V", false);
            return;
          }
          super.visitMethodInsn(op, owner, name, desc, itf);
        }
      };
    }
    Type[] args = Type.getArgumentTypes(descriptor);
    if (args.length < 6 || !"Ljava/lang/Iterable;".equals(args[5].getDescriptor())) return visitor;
    return new AdviceAdapter(Opcodes.ASM9, visitor, access, "getTask", descriptor) {
      @Override protected void onMethodEnter() {
        push("javac");
        loadArg(5);
        invokeStatic(hooks, CHECK_UNITS);
      }
    };
  }

  private static AbstractInsnNode code(AbstractInsnNode n) {
    while (n != null && n.getOpcode() < 0) n = n.getNext();
    return n;
  }

  private static AbstractInsnNode next(AbstractInsnNode n) { return n == null ? null : code(n.getNext()); }

  private static boolean load(AbstractInsnNode n, int slot) {
    return n instanceof VarInsnNode && n.getOpcode() == Opcodes.ALOAD && ((VarInsnNode) n).var == slot;
  }

  // Only a direct call on this with the original operands (optionally adding a fresh javac Context).
  private static String forwardedDescriptor(MethodNode method) {
    if (!method.tryCatchBlocks.isEmpty() || Type.getArgumentTypes(method.desc).length != 6) return null;
    AbstractInsnNode n = code(method.instructions.getFirst());
    int context = -1;
    if (n instanceof TypeInsnNode && n.getOpcode() == Opcodes.NEW && CONTEXT.equals(((TypeInsnNode) n).desc)) {
      n = next(n);
      if (n == null || n.getOpcode() != Opcodes.DUP) return null;
      n = next(n);
      if (!(n instanceof MethodInsnNode)) return null;
      MethodInsnNode ctor = (MethodInsnNode) n;
      if (ctor.getOpcode() != Opcodes.INVOKESPECIAL || !CONTEXT.equals(ctor.owner)
          || !"<init>".equals(ctor.name) || !"()V".equals(ctor.desc)) return null;
      n = next(n);
      if (!(n instanceof VarInsnNode) || n.getOpcode() != Opcodes.ASTORE || ((VarInsnNode) n).var < 7) return null;
      context = ((VarInsnNode) n).var;
      n = next(n);
    }
    for (int slot = 0; slot <= 6; slot++) {
      if (!load(n, slot)) return null;
      n = next(n);
    }
    if (context >= 0) {
      if (!load(n, context)) return null;
      n = next(n);
    }
    if (!(n instanceof MethodInsnNode)) return null;
    MethodInsnNode call = (MethodInsnNode) n;
    n = next(n);
    return call.getOpcode() == Opcodes.INVOKEVIRTUAL && TOOL.equals(call.owner) && "getTask".equals(call.name)
        && n != null && n.getOpcode() == Opcodes.ARETURN && next(n) == null ? call.desc : null;
  }

  private static boolean isWrapperCall(int op, String owner, String name, String desc) {
    return op == Opcodes.INVOKEVIRTUAL && WRAPPER.equals(owner) && "wrapJavaFileObjects".equals(name)
        && WRAP_DESC.equals(desc);
  }

  // Every successful path for non-null units must pass the same handoff. Unknown layouts keep the entry hook.
  private static boolean consumesSuppliedUnits(MethodNode method) {
    AbstractInsnNode handoff = null;
    for (AbstractInsnNode n = method.instructions.getFirst(); n != null; n = n.getNext()) {
      if (!(n instanceof MethodInsnNode)) continue;
      MethodInsnNode call = (MethodInsnNode) n;
      if (!isWrapperCall(call.getOpcode(), call.owner, call.name, call.desc)) continue;
      AbstractInsnNode store = next(n);
      if (handoff != null || !load(n.getPrevious(), 6) || !(store instanceof VarInsnNode)
          || store.getOpcode() != Opcodes.ASTORE || ((VarInsnNode) store).var != 6) return false;
      handoff = n;
    }
    if (handoff == null) return false;
    ArrayDeque<AbstractInsnNode> todo = new ArrayDeque<AbstractInsnNode>();
    todo.add(method.instructions.getFirst());
    for (TryCatchBlockNode handler : method.tryCatchBlocks) todo.add(handler.handler);
    Set<AbstractInsnNode> seen = new HashSet<AbstractInsnNode>();
    while (!todo.isEmpty()) {
      AbstractInsnNode n = todo.removeLast();
      if (!seen.add(n) || n == handoff) continue;
      int op = n.getOpcode();
      if (op == Opcodes.ATHROW) continue;
      if (load(n, 6)) {
        AbstractInsnNode use = n.getNext();
        if (use == null || (use != handoff && use.getOpcode() != Opcodes.IFNULL
            && use.getOpcode() != Opcodes.IFNONNULL)) return false;
      }
      if (op == Opcodes.ARETURN || op == Opcodes.RET || op == Opcodes.JSR
          || op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH
          || (op == Opcodes.ASTORE && ((VarInsnNode) n).var == 6)) return false;
      if (n instanceof JumpInsnNode) {
        boolean unitsGuard = load(n.getPrevious(), 6);
        if (!(op == Opcodes.IFNULL && unitsGuard)) todo.add(((JumpInsnNode) n).label);
        if (op == Opcodes.GOTO || (op == Opcodes.IFNONNULL && unitsGuard)) continue;
      }
      if (n.getNext() != null) todo.add(n.getNext());
    }
    return true;
  }
}
