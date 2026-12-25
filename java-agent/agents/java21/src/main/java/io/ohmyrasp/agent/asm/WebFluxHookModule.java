package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Spring without servlets. It returns the work for a request and does it later, in other threads. */
final class WebFluxHookModule implements HookModule {
  private static final Type OBJECT = Type.getType(Object.class);
  private static final Type MONO = Type.getObjectType("reactor/core/publisher/Mono");
  private static final String HANDLER = "org/springframework/web/server/adapter/HttpWebHandlerAdapter";
  private static final String HANDLE = "handle(Lorg/springframework/http/server/reactive/ServerHttpRequest;"
      + "Lorg/springframework/http/server/reactive/ServerHttpResponse;)Lreactor/core/publisher/Mono;";
  /** Where Spring Security looks up who sent a request, and where it keeps that once it has checked it. */
  private static final String LOGINS = "org/springframework/security/web/server/context/ServerSecurityContextRepository";
  private static final String LOAD = "load(Lorg/springframework/web/server/ServerWebExchange;)Lreactor/core/publisher/Mono;";
  private static final String SAVE = "save(Lorg/springframework/web/server/ServerWebExchange;"
      + "Lorg/springframework/security/core/context/SecurityContext;)Lreactor/core/publisher/Mono;";

  @Override
  public boolean names(String className) {
    return className.equals(HANDLER);
  }

  @Override
  public boolean concerns(ClassShape type) {
    return names(type.name()) || type.isA(LOGINS);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.hasCode()) return visitor;
    return switch (method.signature()) {
      case HANDLE -> new EntryAdvice(method, visitor) {
        @Override
        protected void onReturn() {
          invokeHook("afterHandle(Ljava/lang/Object;)Ljava/lang/Object;");
          checkCast(MONO);
        }
      };
      case LOAD -> new EntryAdvice(method, visitor) {
        private int exchange;

        @Override
        protected void onMethodEnter() {
          loadArg(0);
          exchange = keep(OBJECT);
        }

        @Override
        protected void onReturn() {
          loadLocal(exchange);
          invokeHook("afterLoginLoad(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
          checkCast(MONO);
        }
      };
      case SAVE -> new EntryAdvice(method, visitor) {
        @Override
        protected void onMethodEnter() {
          loadArg(0);
          loadArg(1);
          invokeHook("beforeLoginSave(Ljava/lang/Object;Ljava/lang/Object;)V");
        }
      };
      default -> visitor;
    };
  }
}
