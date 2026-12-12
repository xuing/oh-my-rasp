package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.http.TomcatDispatchUri;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Observe the connector request and the dispatcher's own target before application filters run. */
public final class TomcatDispatchUriAdvice {
  private static final String VALVE = "org/apache/catalina/core/StandardWrapperValve";
  private static final String DISPATCHER = "org/apache/catalina/core/ApplicationDispatcher";
  private static final String STATE = "Lorg/apache/catalina/core/ApplicationDispatcher$State;)V";
  private static final Type SCOPE = Type.getType(TomcatDispatchUri.class);

  private TomcatDispatchUriAdvice() {}

  public static boolean target(String owner) {
    return VALVE.equals(owner) || DISPATCHER.equals(owner);
  }

  public static MethodVisitor wrap(String owner, MethodVisitor visitor, int access, String name, String descriptor) {
    if (!"invoke".equals(name) || (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_STATIC | Opcodes.ACC_NATIVE)) != 0) return visitor;
    final boolean valve = VALVE.equals(owner);
    if (valve) {
      if (!"(Lorg/apache/catalina/connector/Request;Lorg/apache/catalina/connector/Response;)V".equals(descriptor)) return visitor;
    } else if (!DISPATCHER.equals(owner)
        || !("(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;" + STATE).equals(descriptor)
        && !("(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;" + STATE).equals(descriptor)) {
      return visitor;
    }
    return new DispatchScope(visitor, access, name, descriptor, valve);
  }

  private static final class DispatchScope extends ScopedMethodAdvice {
    private final boolean valve;

    DispatchScope(MethodVisitor visitor, int access, String name, String descriptor, boolean valve) {
      super(Opcodes.ASM9, visitor, access, name, descriptor, true);
      this.valve = valve;
    }

    @Override protected void enterDispatch() {
      if (!valve) loadThis();
      loadArg(0);
      invokeStatic(SCOPE, valve ? new Method("enterValve", "(Ljava/lang/Object;)Ljava/lang/Object;")
          : new Method("enterDispatcher", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"));
    }

    @Override protected void exitDispatch() {
      loadToken();
      invokeStatic(SCOPE, new Method("leave", "(Ljava/lang/Object;)V"));
    }
  }
}
