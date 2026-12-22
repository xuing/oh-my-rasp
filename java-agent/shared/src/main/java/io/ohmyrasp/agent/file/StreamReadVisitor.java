package io.ohmyrasp.agent.file;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.AdviceAdapter;

/** Both FileInputStream constructors and every valid RandomAccessFile mode reach a single path open. */
public final class StreamReadVisitor {
  private static final String RANDOM = "java/io/RandomAccessFile";
  private StreamReadVisitor() {}

  public static boolean matches(String owner) {
    return RANDOM.equals(owner) || "java/io/FileInputStream".equals(owner);
  }

  /** A delegating constructor reaches its own onMethodEnter only after the other
   *  constructor has opened the file. Decide once, in the constructor that calls super. */
  public static MethodVisitor outputConstructor(MethodVisitor visitor, int access, String desc,
      final String hooks, final boolean backport) {
    final boolean string = desc.startsWith("(Ljava/lang/String;");
    if (!string && !desc.startsWith("(Ljava/io/File;")) return visitor;
    return new AdviceAdapter(Opcodes.ASM9, visitor, access, "<init>", desc) {
      private boolean delegated;

      @Override public void visitMethodInsn(int op, String owner, String name, String descriptor, boolean itf) {
        delegated = op == INVOKESPECIAL && "java/io/FileOutputStream".equals(owner) && "<init>".equals(name)
            && (descriptor.startsWith("(Ljava/io/File;") || descriptor.startsWith("(Ljava/lang/String;"));
        super.visitMethodInsn(op, owner, name, descriptor, itf);
        delegated = false;
      }

      @Override protected void onMethodEnter() {
        if (delegated) return;
        loadArg(0);
        mv.visitMethodInsn(INVOKESTATIC, hooks, backport || string ? "beforeFileWrite" : "beforeFileWriteObject",
            !backport && string ? "(Ljava/lang/String;)V" : "(Ljava/lang/Object;)V", false);
      }
    };
  }

  public static MethodVisitor outputOpen(MethodVisitor visitor, String name, String descriptor, final String hooks) {
    if (!"open".equals(name) || !"(Ljava/lang/String;Z)V".equals(descriptor)) return visitor;
    return new MethodVisitor(Opcodes.ASM9, visitor) {
      @Override public void visitCode() {
        super.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "beforeJmxStreamWrite", "(Ljava/lang/String;I)V", false);
      }
    };
  }

  public static MethodVisitor wrap(String owner, MethodVisitor visitor, String name, String descriptor,
      final String hooks, final boolean inspectWrites) {
    final boolean random = RANDOM.equals(owner);
    if (!"open".equals(name) || !(random ? "(Ljava/lang/String;I)V" : "(Ljava/lang/String;)V").equals(descriptor)) return visitor;
    return new MethodVisitor(Opcodes.ASM9, visitor) {
      @Override public void visitCode() {
        super.visitCode();
        if (random) {
          mv.visitVarInsn(Opcodes.ALOAD, 1);
          mv.visitVarInsn(Opcodes.ILOAD, 2);
          mv.visitFieldInsn(Opcodes.GETSTATIC, RANDOM, "O_RDWR", "I");
          mv.visitInsn(Opcodes.IAND);
          mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "beforeJmxStreamWrite", "(Ljava/lang/String;I)V", false);
        }
        if (random && inspectWrites) {
          mv.visitVarInsn(Opcodes.ALOAD, 1);
          mv.visitVarInsn(Opcodes.ILOAD, 2);
          mv.visitFieldInsn(Opcodes.GETSTATIC, RANDOM, "O_RDWR", "I");
          mv.visitInsn(Opcodes.IAND);
          mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "beforeRandomFileWrite", "(Ljava/lang/String;I)V", false);
        }
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitLdcInsn(random ? "RandomAccessFile.open" : "FileInputStream.open");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "beforeStreamFileRead", "(Ljava/lang/String;Ljava/lang/String;)V", false);
      }
    };
  }
}
