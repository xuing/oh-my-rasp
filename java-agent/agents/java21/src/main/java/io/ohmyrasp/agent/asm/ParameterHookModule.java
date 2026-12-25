package io.ohmyrasp.agent.asm;

import java.util.List;
import java.util.Set;
import org.objectweb.asm.MethodVisitor;

/**
 * The program asks a request for its parameters, and we see what it gets. We never ask ourselves, because asking makes the
 * server read the body, with whatever settings it has by then.
 */
final class ParameterHookModule implements HookModule {
  private static final List<String> REQUESTS = List.of("javax/servlet/http/HttpServletRequest", "jakarta/servlet/http/HttpServletRequest");
  private static final Set<String> ONE = Set.of("getParameter(Ljava/lang/String;)Ljava/lang/String;", "getParameterValues(Ljava/lang/String;)[Ljava/lang/String;");

  @Override
  public boolean concerns(ClassShape type) {
    for (String each : REQUESTS) if (type.isA(each) || (each + "Wrapper").equals(type.parent())) return true;
    return false;
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    boolean one = ONE.contains(method.signature());
    // A server may return a map of a type of its own.
    boolean all = method.signature().startsWith("getParameterMap()L");
    if (!one && !all || !method.hasCode() || method.isStatic()) return visitor;
    return new EntryAdvice(method, visitor) {
      @Override
      protected void onMethodExit(int opcode) {
        if (opcode == ATHROW) return;
        dup();
        loadThis();
        if (one) loadArg(0);
        else visitInsn(ACONST_NULL);
        invokeHook("afterParameterAccess(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V");
      }
    };
  }
}
