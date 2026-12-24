package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * A program hands a request on to another page of its own, or includes one, by asking for it by its path. Every server
 * answers the same standard method, and only there is the path still as the program wrote it.
 */
final class IncludeHookModule implements HookModule {
  @Override
  public boolean matchesClass(String className) {
    return false;
  }

  @Override
  public boolean matchesMethod(MethodMatchContext context) {
    return asksForPage(context.methodName(), context.descriptor());
  }

  private static boolean asksForPage(String name, String descriptor) {
    return name.equals("getRequestDispatcher")
        && (descriptor.equals("(Ljava/lang/String;)Ljakarta/servlet/RequestDispatcher;") || descriptor.equals("(Ljava/lang/String;)Ljavax/servlet/RequestDispatcher;"));
  }

  @Override
  public MethodVisitor visitMethod(String className, MethodVisitor methodVisitor, int access, String methodName, String descriptor) {
    if ((access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != 0) return methodVisitor;
    return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
      @Override
      protected void onMethodEnter() {
        loadArg(0);
        invokeHook("beforeForward", "(Ljava/lang/String;)V");
      }
    };
  }
}
