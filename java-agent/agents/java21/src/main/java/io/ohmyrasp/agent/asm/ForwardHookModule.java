package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;

/**
 * A program hands a request on to another page of its own, or includes one, by asking for it by its path. Every server
 * answers the same standard method, and only there is the path still as the program wrote it.
 */
final class ForwardHookModule implements HookModule {
  private static final String ASK = "getRequestDispatcher(Ljava/lang/String;)Ljavax/servlet/RequestDispatcher;";
  private static final String ASK_JAKARTA = "getRequestDispatcher(Ljava/lang/String;)Ljakarta/servlet/RequestDispatcher;";

  @Override
  public boolean concerns(ClassShape type) {
    return type.declares(ASK) || type.declares(ASK_JAKARTA);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.hasCode() || method.isStatic() || !method.signature().equals(ASK) && !method.signature().equals(ASK_JAKARTA)) return visitor;
    return new EntryAdvice(method, visitor) {
      @Override
      protected void onMethodEnter() {
        loadArg(0);
        invokeHook("beforeForward(Ljava/lang/String;)V");
      }
    };
  }
}
