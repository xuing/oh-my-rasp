package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Spring without servlets. It returns the work for a request and does it later, in other threads. */
final class WebFluxHookModule implements HookModule {
  private static final Type MONO = Type.getObjectType("reactor/core/publisher/Mono");
  private static final String HANDLE = "handle(Lorg/springframework/http/server/reactive/ServerHttpRequest;"
      + "Lorg/springframework/http/server/reactive/ServerHttpResponse;)Lreactor/core/publisher/Mono;";

  @Override
  public boolean names(String className) {
    return className.equals("org/springframework/web/server/adapter/HttpWebHandlerAdapter");
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.signature().equals(HANDLE)) return visitor;
    return new EntryAdvice(method, visitor) {
      @Override
      protected void onMethodExit(int opcode) {
        if (opcode == ATHROW) return;
        invokeHook("afterHandle(Ljava/lang/Object;)Ljava/lang/Object;");
        checkCast(MONO);
      }
    };
  }
}
