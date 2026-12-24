package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.platform.Platform;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

final class ObjectInputStreamHookModule implements HookModule {
  @Override
  public boolean matchesClass(String className) {
    return className.equals("java/io/ObjectInputStream");
  }

  @Override
  public MethodVisitor visitMethod(
      String className,
      MethodVisitor methodVisitor,
      int access,
      String methodName,
      String descriptor) {
    // Where the stream checks a class differs between JDKs; the platform weaves that part.
    MethodVisitor classCheck = Platform.get().serialClassCheck(methodVisitor, methodName, descriptor);
    if (classCheck != methodVisitor) return classCheck;
    if (methodName.equals("<init>") && descriptor.equals("(Ljava/io/InputStream;)V")) {
      return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override protected void onMethodEnter() {}
        @Override protected void onMethodExit(int opcode) {
          if (opcode == RETURN) {
            loadThis();
            loadArg(0);
            invokeHook("afterObjectInputStreamConstruction", "(Ljava/io/ObjectInputStream;Ljava/lang/Object;)V");
          }
        }
      };
    }
    if (!methodName.equals("readObject") && !methodName.equals("readUnshared")) return methodVisitor;
    return new MethodVisitor(Opcodes.ASM9, methodVisitor) {
      @Override public void visitMethodInsn(int op, String owner, String name, String desc, boolean itf) {
        if (className.equals(owner) && "readObject0".equals(name)
            && "(Ljava/lang/Class;Z)Ljava/lang/Object;".equals(desc)) {
          mv.visitVarInsn(Opcodes.ALOAD, 0);
          mv.visitMethodInsn(Opcodes.INVOKESTATIC, "io/ohmyrasp/agent/hook/OhMyRaspHooks",
              "beforeServletObjectRead", "(Ljava/io/ObjectInputStream;)V", false);
        }
        super.visitMethodInsn(op, owner, name, desc, itf);
      }
    };
  }
}
