package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Spring without servlets. The request is bound while its handler is put together, and goes along with the subscription. */
final class WebFluxHookModule implements HookModule {
  private static final Type SCOPE = Type.getObjectType("io/ohmyrasp/agent/hook/WebFluxRequestScope");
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
    return new ScopedMethodAdvice(OhMyRaspTransformer.api(), visitor, method.access(), method.name(), method.descriptor(), true) {
      @Override
      protected void enterDispatch() {
        loadArg(0);
        invokeStatic(SCOPE, new Method("enter", "(Ljava/lang/Object;)Ljava/lang/Object;"));
      }

      @Override
      public void visitInsn(int opcode) {
        if (opcode == ARETURN) {
          loadToken();
          invokeStatic(SCOPE, new Method("attach", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"));
          checkCast(MONO);
        }
        super.visitInsn(opcode);
      }

      @Override
      protected void exitDispatch() {
        loadToken();
        invokeStatic(SCOPE, new Method("exit", "(Ljava/lang/Object;)V"));
      }
    };
  }
}
