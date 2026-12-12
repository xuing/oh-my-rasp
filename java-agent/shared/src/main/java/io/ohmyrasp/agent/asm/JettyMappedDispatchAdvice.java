package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.http.JettyMappedDispatch;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Observe the exact servlet request supplied at a Jetty EE mapping, before its filters. */
public final class JettyMappedDispatchAdvice extends ScopedMethodAdvice {
  private static final String EE10 = "org/eclipse/jetty/ee10/servlet/ServletHandler";
  private static final String EE11 = "org/eclipse/jetty/ee11/servlet/ServletHandler";
  private static final String ARGS = ";Ljava/lang/String;Ljakarta/servlet/http/HttpServletRequest;Ljakarta/servlet/http/HttpServletResponse;)V";
  private static final Type STATE = Type.getType(JettyMappedDispatch.class);

  private final boolean channel;
  private JettyMappedDispatchAdvice(MethodVisitor visitor, int access, String name, String descriptor, boolean channel) {
    super(Opcodes.ASM9, visitor, access, name, descriptor, true);
    this.channel = channel;
  }

  public static boolean target(String owner) {
    return (EE10 + "$MappedServlet").equals(owner) || (EE11 + "$MappedServlet").equals(owner) || channel(owner);
  }

  private static boolean channel(String owner) {
    return "org/eclipse/jetty/ee10/servlet/ServletChannel".equals(owner)
        || "org/eclipse/jetty/ee11/servlet/ServletChannel".equals(owner);
  }

  public static MethodVisitor wrap(String owner, MethodVisitor visitor, int access, String name, String descriptor) {
    if ((access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_STATIC | Opcodes.ACC_NATIVE)) != 0) return visitor;
    if (channel(owner) && "dispatch".equals(name) && "()V".equals(descriptor) && (access & Opcodes.ACC_PRIVATE) != 0) {
      return new JettyMappedDispatchAdvice(visitor, access, name, descriptor, true);
    }
    if (!"handle".equals(name)) return visitor;
    if (((EE10 + "$MappedServlet").equals(owner) && ("(L" + EE10 + ARGS).equals(descriptor))
        || ((EE11 + "$MappedServlet").equals(owner) && ("(L" + EE11 + ARGS).equals(descriptor))) {
      return new JettyMappedDispatchAdvice(visitor, access, name, descriptor, false);
    }
    return visitor;
  }

  @Override protected void enterDispatch() {
    loadThis();
    if (channel) {
      invokeStatic(STATE, new Method("enterChannel", "(Ljava/lang/Object;)Ljava/lang/Object;"));
    } else {
      loadArg(2);
      invokeStatic(STATE, new Method("enter", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"));
    }
  }

  @Override protected void exitDispatch() {
    loadToken();
    invokeStatic(STATE, new Method("leave", "(Ljava/lang/Object;)V"));
  }
}
