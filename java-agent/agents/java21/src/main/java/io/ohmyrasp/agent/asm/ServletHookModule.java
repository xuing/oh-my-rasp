package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

final class ServletHookModule implements HookModule {
  private static final String JAKARTA_SERVICE =
      "(Ljakarta/servlet/http/HttpServletRequest;Ljakarta/servlet/http/HttpServletResponse;)V";
  private static final String JAVAX_SERVICE =
      "(Ljavax/servlet/http/HttpServletRequest;Ljavax/servlet/http/HttpServletResponse;)V";
  private static final String JAKARTA_GENERIC_SERVICE =
      "(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;)V";
  private static final String JAVAX_GENERIC_SERVICE =
      "(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;)V";

  private static final String JAKARTA_FILTER =
      "(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;Ljakarta/servlet/FilterChain;)V";
  private static final String JAVAX_FILTER =
      "(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;Ljavax/servlet/FilterChain;)V";
  /** Where Tomcat picks the application. Its login and its sessions come after this and before the first filter. */
  private static final String TOMCAT_HOST = "org/apache/catalina/core/StandardHostValve";
  private static final String TOMCAT_VALVE = "(Lorg/apache/catalina/connector/Request;Lorg/apache/catalina/connector/Response;)V";

  @Override
  public boolean matchesClass(String className) {
    return className.equals(TOMCAT_HOST) || TomcatDispatchUriAdvice.target(className) || JettyMappedDispatchAdvice.target(className)
        || className.equals("jakarta/servlet/http/HttpServlet")
        || className.equals("javax/servlet/http/HttpServlet");
  }

  /** Whatever a server calls with a request is found by the shape of the method. That needs no list of products. */
  @Override
  public boolean matchesMethod(MethodMatchContext context) {
    return matchesClass(context.className()) || isEntrance(context.methodName(), context.descriptor());
  }

  private static boolean isEntrance(String name, String descriptor) {
    return switch (name) {
      case "doFilter" -> descriptor.equals(JAKARTA_FILTER) || descriptor.equals(JAVAX_FILTER);
      case "service" -> descriptor.equals(JAKARTA_GENERIC_SERVICE) || descriptor.equals(JAVAX_GENERIC_SERVICE);
      default -> false;
    };
  }

  @Override
  public MethodVisitor visitMethod(
      String className,
      MethodVisitor methodVisitor,
      int access,
      String methodName,
      String descriptor) {
    boolean hasBody = (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) == 0;
    boolean valve = className.equals(TOMCAT_HOST) && methodName.equals("invoke") && descriptor.equals(TOMCAT_VALVE);
    if (hasBody && (valve || !className.endsWith("/servlet/http/HttpServlet") && isEntrance(methodName, descriptor))) {
      return new EntranceAdvice(className, methodVisitor, access, methodName, descriptor);
    }
    if (JettyMappedDispatchAdvice.target(className)) {
      return JettyMappedDispatchAdvice.wrap(className, methodVisitor, access, methodName, descriptor);
    }
    if (TomcatDispatchUriAdvice.target(className)) {
      return TomcatDispatchUriAdvice.wrap(className, methodVisitor, access, methodName, descriptor);
    }
    if (methodName.equals("service")
        && (descriptor.equals(JAKARTA_SERVICE)
            || descriptor.equals(JAVAX_SERVICE)
            || descriptor.equals(JAKARTA_GENERIC_SERVICE)
            || descriptor.equals(JAVAX_GENERIC_SERVICE))) {
      return new ServletDispatchAdvice(OhMyRaspTransformer.api(), methodVisitor, access, methodName, descriptor) {
        @Override
        protected void enterDispatch() {
          loadArg(0);
          loadArg(1);
          push(descriptor.equals(JAKARTA_GENERIC_SERVICE) || descriptor.equals(JAVAX_GENERIC_SERVICE));
          invokeStatic(Type.getType(OhMyRaspHooks.class),
              new Method("admitServletRequest", "(Ljava/lang/Object;Ljava/lang/Object;Z)Z"));
          var admitted = newLabel();
          ifZCmp(NE, admitted);
          // Denied entry already restored the parent dispatch. Skip normal method-exit cleanup.
          mv.visitInsn(RETURN);
          mark(admitted);
          Type[] args = Type.getArgumentTypes(descriptor);
          mv.visitFrame(F_NEW, 3, new Object[]{className, args[0].getInternalName(), args[1].getInternalName()}, 0, null);
        }

        @Override
        protected void exitDispatch() {
          invokeStatic(Type.getType(OhMyRaspHooks.class), new Method("exitHttpRequest", "()V"));
        }
      };
    }
    return methodVisitor;
  }

  /** The first of these calls on a thread is where the request comes in. The others change nothing. */
  private static final class EntranceAdvice extends ScopedMethodAdvice {
    private static final Type HOOKS = Type.getType(OhMyRaspHooks.class);
    private final Object[] locals;

    EntranceAdvice(String owner, MethodVisitor visitor, int access, String name, String descriptor) {
      super(OhMyRaspTransformer.api(), visitor, access, name, descriptor, true);
      Type[] arguments = Type.getArgumentTypes(descriptor);
      locals = new Object[arguments.length + 1];
      locals[0] = owner;
      for (int i = 0; i < arguments.length; i++) locals[i + 1] = arguments[i].getInternalName();
    }

    @Override
    protected void enterDispatch() {
      loadArg(0);
      loadArg(1);
      invokeStatic(HOOKS, new Method("enterRequest", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"));
      dup();
      invokeStatic(HOOKS, new Method("isRefused", "(Ljava/lang/Object;)Z"));
      var admitted = newLabel();
      ifZCmp(EQ, admitted);
      pop();
      // Past the advice of the method's exit: there is nothing to leave.
      mv.visitInsn(RETURN);
      mark(admitted);
      mv.visitFrame(F_NEW, locals.length, locals, 1, new Object[] {"java/lang/Object"});
    }

    @Override
    protected void exitDispatch() {
      loadToken();
      invokeStatic(HOOKS, new Method("exitRequest", "(Ljava/lang/Object;)V"));
    }
  }
}
