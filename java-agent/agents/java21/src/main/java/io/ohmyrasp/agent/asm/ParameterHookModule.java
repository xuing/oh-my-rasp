package io.ohmyrasp.agent.asm;

import java.util.List;
import java.util.Set;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/**
 * The program asks a request for its parameters, and we see what it gets. We never ask ourselves, because asking makes the
 * server read the body, with whatever settings it has by then.
 */
final class ParameterHookModule implements HookModule {
  private static final List<String> REQUESTS = List.of("javax/servlet/http/HttpServletRequest", "jakarta/servlet/http/HttpServletRequest");
  private static final List<String> PARTS = List.of("javax/servlet/http/Part", "jakarta/servlet/http/Part");
  private static final Set<String> ONE = Set.of("getParameter(Ljava/lang/String;)Ljava/lang/String;", "getParameterValues(Ljava/lang/String;)[Ljava/lang/String;");

  @Override
  public boolean concerns(ClassShape type) {
    for (String each : REQUESTS) if (type.isA(each) || (each + "Wrapper").equals(type.parent())) return true;
    return isPart(type);
  }

  private static boolean isPart(ClassShape type) {
    return type.isA(PARTS.get(0)) || type.isA(PARTS.get(1));
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    boolean one = ONE.contains(method.signature());
    // A server may return a map of a type of its own.
    boolean all = method.signature().startsWith("getParameterMap()L");
    // Jetty 12 reads an upload before any stream that we see. The name of the file is what a program uses of it.
    if (method.signature().equals("getSubmittedFileName()Ljava/lang/String;") && isPart(method.type())) {
      return new EntryAdvice(method, visitor) {
        @Override
        protected void onReturn() {
          dup();
          invokeHook("afterUploadName(Ljava/lang/String;)V");
        }
      };
    }
    if (!one && !all || !method.hasCode() || method.isStatic()) return visitor;
    return new EntryAdvice(method, visitor) {
      private int name;

      @Override
      protected void onMethodEnter() {
        if (!one) return;
        loadArg(0);
        name = keep(Type.getType(String.class));
      }

      @Override
      protected void onReturn() {
        dup();
        loadThis();
        if (one) loadLocal(name);
        else visitInsn(ACONST_NULL);
        invokeHook("afterParameterAccess(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V");
      }
    };
  }
}
