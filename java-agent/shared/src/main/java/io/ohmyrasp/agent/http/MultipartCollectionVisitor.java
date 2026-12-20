package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.asm.ScopedMethodAdvice;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

/** Propagate a multipart collection through the element accesses the application itself performs. */
public final class MultipartCollectionVisitor extends ClassVisitor {
  private final String hooks;
  private boolean changed;

  public MultipartCollectionVisitor(ClassVisitor delegate, Type hooks) {
    super(Opcodes.ASM9, delegate);
    this.hooks = hooks.getInternalName();
  }

  public boolean changed() { return changed; }

  @Override public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] exceptions) {
    MethodVisitor next = super.visitMethod(access, name, desc, sig, exceptions);
    if (next == null) return null;
    final MethodVisitor accesses = new MethodVisitor(Opcodes.ASM9, next) {
      @Override public void visitMethodInsn(int op, String owner, String method, String descriptor, boolean itf) {
        boolean iterator = ("iterator".equals(method) && "()Ljava/util/Iterator;".equals(descriptor))
            || ("listIterator".equals(method) && "()Ljava/util/ListIterator;".equals(descriptor));
        boolean element = ("next".equals(method) || "previous".equals(method)) && "()Ljava/lang/Object;".equals(descriptor);
        boolean indexed = "get".equals(method) && "(I)Ljava/lang/Object;".equals(descriptor);
        if ((op != Opcodes.INVOKEVIRTUAL && op != Opcodes.INVOKEINTERFACE) || !(iterator || element || indexed)) {
          super.visitMethodInsn(op, owner, method, descriptor, itf);
          return;
        }
        changed = true;
        // Preserve the receiver for the receipt. No extra get, next, equals or iterator call.
        mv.visitInsn(indexed ? Opcodes.DUP2 : Opcodes.DUP);
        super.visitMethodInsn(op, owner, method, descriptor, itf);
        if (indexed) { mv.visitInsn(Opcodes.SWAP); mv.visitInsn(Opcodes.POP); }
        mv.visitInsn(Opcodes.DUP_X1);
        mv.visitInsn(iterator ? Opcodes.ICONST_1 : Opcodes.ICONST_0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "afterMultipartAccess", "(Ljava/lang/Object;Ljava/lang/Object;Z)V", false);
      }
    };
    boolean parts = "getParts".equals(name) && "()Ljava/util/Collection;".equals(desc);
    if ((!parts && !desc.endsWith(")Z") && !desc.endsWith(")Ljava/lang/String;"))
        || (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return accesses;
    return new MethodNode(Opcodes.ASM9, access, name, desc, sig, exceptions) {
      @Override public void visitEnd() {
        accept(parts ? collectionPresence(this, accesses) : projection(this, accesses));
      }
    };
  }

  private static boolean submittedName(AbstractInsnNode call) {
    String desc = "()Ljava/lang/String;";
    return call != null && call.getOpcode() == Opcodes.INVOKEINTERFACE
        && (calls(call, "jakarta/servlet/http/Part", "getSubmittedFileName", desc)
            || calls(call, "javax/servlet/http/Part", "getSubmittedFileName", desc));
  }

  private static boolean nullTest(AbstractInsnNode use) {
    return use != null && (use.getOpcode() == Opcodes.IFNULL || use.getOpcode() == Opcodes.IFNONNULL);
  }

  /** A multipart parser distinguishes fields from files inside a loop. The null
   *  branch consumes the entire result. A later read of the same Part is independent. */
  private MethodVisitor collectionPresence(MethodNode method, MethodVisitor next) {
    boolean found = false;
    for (AbstractInsnNode call : method.instructions.toArray()) {
      if (!submittedName(call) || !nullTest(code(call.getNext()))) continue;
      bind(method, call);
      found = true;
    }
    if (!found) return next;
    // An uninstrumented getter can throw without consuming the receiver. Clear
    // it before the handler has a chance to issue a different read.
    for (TryCatchBlockNode handler : method.tryCatchBlocks) {
      AbstractInsnNode start = code(handler.handler);
      if (start != null) method.instructions.insertBefore(start, clearReceiver());
    }
    return scope(method, next, true);
  }

  private static AbstractInsnNode code(AbstractInsnNode n) {
    while (n != null && n.getOpcode() < 0) n = n.getNext();
    return n;
  }

  private static AbstractInsnNode after(AbstractInsnNode n, int opcode) {
    return n != null && n.getOpcode() == opcode ? code(n.getNext()) : null;
  }

  private static boolean calls(AbstractInsnNode n, String owner, String name, String descriptor) {
    if (!(n instanceof MethodInsnNode)) return false;
    MethodInsnNode invoke = (MethodInsnNode) n;
    return invoke.owner.equals(owner) && invoke.name.equals(name) && invoke.desc.equals(descriptor);
  }

  /** A literal separator and the default fallback (the same string), with no store or other consumer. */
  private static AbstractInsnNode lastSegment(AbstractInsnNode n, char separator) {
    if (!(n instanceof IntInsnNode) || n.getOpcode() != Opcodes.BIPUSH || ((IntInsnNode) n).operand != separator) return null;
    n = after(after(after(code(n.getNext()), Opcodes.ACONST_NULL), Opcodes.ICONST_2), Opcodes.ACONST_NULL);
    return calls(n, "kotlin/text/StringsKt", "substringAfterLast$default",
        "(Ljava/lang/String;CLjava/lang/String;ILjava/lang/Object;)Ljava/lang/String;")
        && n.getOpcode() == Opcodes.INVOKESTATIC ? n : null;
  }

  /** Match the operand flow, not the name of the application method or its implementing class. */
  private MethodVisitor projection(MethodNode method, MethodVisitor next) {
    if (!method.tryCatchBlocks.isEmpty()) return next;
    AbstractInsnNode call = after(code(method.instructions.getFirst()), Opcodes.ALOAD);
    if (call != null && call.getOpcode() == Opcodes.GETFIELD) call = code(call.getNext());
    if (!submittedName(call)) return next;
    AbstractInsnNode use = code(call.getNext());
    if (use == null) return next;
    final boolean presence = nullTest(use);
    final Type scope = Type.getType(MultipartFilename.class);
    if (!presence) {
      if (use.getOpcode() == Opcodes.DUP) {
        AbstractInsnNode literal = code(use.getNext());
        if (!(literal instanceof LdcInsnNode) || !(((LdcInsnNode) literal).cst instanceof String)) return next;
        AbstractInsnNode guard = code(literal.getNext());
        if (!calls(guard, "kotlin/jvm/internal/Intrinsics", "checkNotNullExpressionValue",
            "(Ljava/lang/Object;Ljava/lang/String;)V") || guard.getOpcode() != Opcodes.INVOKESTATIC) return next;
        use = code(guard.getNext());
      }
      AbstractInsnNode first = lastSegment(use, '/');
      if (first == null) return next;
      AbstractInsnNode second = lastSegment(code(first.getNext()), '\\');
      if (second == null) return next;
      // Inspect a duplicate of the actual projection before it can be stored, returned or forwarded.
      InsnList verify = new InsnList();
      verify.add(new InsnNode(Opcodes.DUP));
      verify.add(new MethodInsnNode(Opcodes.INVOKESTATIC, scope.getInternalName(), "unresolvedProjection",
          "(Ljava/lang/String;)Ljava/lang/String;", false));
      verify.add(new MethodInsnNode(Opcodes.INVOKESTATIC, hooks, "beforeFileUpload", "(Ljava/lang/String;)V", false));
      method.instructions.insert(second, verify);
    }
    bind(method, call);
    return scope(method, next, presence);
  }

  private static void bind(MethodNode method, AbstractInsnNode call) {
    Type scope = Type.getType(MultipartFilename.class);
    InsnList bind = new InsnList();
    bind.add(new InsnNode(Opcodes.DUP));
    bind.add(new MethodInsnNode(Opcodes.INVOKESTATIC, scope.getInternalName(), "expectPart", "(Ljava/lang/Object;)V", false));
    method.instructions.insertBefore(call, bind);
    // An implementation not instrumented at the getter must not authorize a later read.
    method.instructions.insert(call, clearReceiver());
  }

  private static InsnList clearReceiver() {
    InsnList clear = new InsnList();
    clear.add(new InsnNode(Opcodes.ACONST_NULL));
    clear.add(new MethodInsnNode(Opcodes.INVOKESTATIC, Type.getInternalName(MultipartFilename.class),
        "expectPart", "(Ljava/lang/Object;)V", false));
    return clear;
  }

  private MethodVisitor scope(MethodNode method, MethodVisitor next, final boolean presence) {
    final Type scope = Type.getType(MultipartFilename.class);
    changed = true;
    return new ScopedMethodAdvice(Opcodes.ASM9, next, method.access, method.name, method.desc, true) {
      @Override protected void enterDispatch() {
        push(presence);
        invokeStatic(scope, Method.getMethod("Object enterUse(boolean)"));
      }
      @Override protected void exitDispatch() {
        loadToken();
        invokeStatic(scope, Method.getMethod("void exit(Object)"));
      }
    };
  }
}
