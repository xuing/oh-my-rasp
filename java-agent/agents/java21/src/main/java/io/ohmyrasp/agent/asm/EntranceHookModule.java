package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.util.List;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/**
 * Where a server hands a request to the program. Whatever it calls is found by the shape of the method, so no list of
 * products is needed. The first of these calls on a thread is where the request comes in, and the others change nothing.
 */
final class EntranceHookModule implements HookModule {
  private static final List<String> ENTRANCES = List.of(
      "doFilter(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;Ljavax/servlet/FilterChain;)V",
      "doFilter(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;Ljakarta/servlet/FilterChain;)V",
      "service(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;)V",
      "service(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;)V");

  /** Where Tomcat picks the application. Its login and its sessions come after this and before the first filter. */
  private static final String TOMCAT = "org/apache/catalina/core/StandardHostValve";
  private static final String TOMCAT_ENTRANCE = "invoke(Lorg/apache/catalina/connector/Request;Lorg/apache/catalina/connector/Response;)V";

  @Override
  public boolean names(String className) {
    return className.equals(TOMCAT);
  }

  @Override
  public boolean concerns(ClassShape type) {
    for (String each : ENTRANCES) if (type.declares(each)) return true;
    return names(type.name());
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    boolean entrance = ENTRANCES.contains(method.signature()) || method.type().name().equals(TOMCAT) && method.signature().equals(TOMCAT_ENTRANCE);
    return entrance && method.hasCode() && !method.isStatic() ? new Entrance(method, visitor) : visitor;
  }

  private static final class Entrance extends ScopedMethodAdvice {
    private static final Type HOOKS = Type.getType(OhMyRaspHooks.class);
    private final boolean isServlet;
    private final Object[] locals;

    Entrance(Target method, MethodVisitor visitor) {
      super(OhMyRaspTransformer.api(), visitor, method.access(), method.name(), method.descriptor(), true);
      isServlet = method.name().equals("service");
      Type[] arguments = Type.getArgumentTypes(method.descriptor());
      locals = new Object[arguments.length + 1];
      locals[0] = method.type().name();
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
      if (isServlet) invokeStatic(HOOKS, new Method("beforeServlet", "()V"));
    }

    @Override
    protected void exitDispatch() {
      loadToken();
      invokeStatic(HOOKS, new Method("exitRequest", "(Ljava/lang/Object;)V"));
    }
  }
}
