package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Bind synchronous handler assembly, then carry the snapshot on the returned subscription. */
final class WebFluxHookModule implements HookModule {
  private static final Type SCOPE = Type.getObjectType("io/ohmyrasp/agent/hook/WebFluxRequestScope");
  private static final Type MONO = Type.getObjectType("reactor/core/publisher/Mono");
  private static final String HANDLE = "(Lorg/springframework/http/server/reactive/ServerHttpRequest;"
      + "Lorg/springframework/http/server/reactive/ServerHttpResponse;)Lreactor/core/publisher/Mono;";

  @Override public boolean matchesClass(String name) {
    return "org/springframework/web/server/adapter/HttpWebHandlerAdapter".equals(name);
  }

  @Override public MethodVisitor visitMethod(String owner, MethodVisitor visitor, int access, String name, String descriptor) {
    if (!"handle".equals(name) || !HANDLE.equals(descriptor)) return visitor;
    return new ScopedMethodAdvice(OhMyRaspTransformer.api(), visitor, access, name, descriptor, true) {
      @Override protected void enterDispatch() {
        loadArg(0);
        invokeStatic(SCOPE, new Method("enter", "(Ljava/lang/Object;)Ljava/lang/Object;"));
      }

      @Override public void visitInsn(int opcode) {
        if (opcode == ARETURN) {
          loadToken();
          invokeStatic(SCOPE, new Method("attach", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"));
          checkCast(MONO);
        }
        super.visitInsn(opcode);
      }

      @Override protected void exitDispatch() {
        loadToken();
        invokeStatic(SCOPE, new Method("exit", "(Ljava/lang/Object;)V"));
      }
    };
  }
}
