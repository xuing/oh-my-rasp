package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/**
 * Lets the agent do its own work in a program that guards its files against classes which it does not know. The agent could
 * write no event there, and would never hear that somebody switched it to another mode. So this has to work while it is off, too.
 */
final class OwnRightsHookModule implements HookModule {
  private static final Type REACH = Type.getObjectType("io/ohmyrasp/agent/hook/AgentReach");
  /** Elasticsearch asks this first, whatever a class is about to do. It has had that since 8.18, where Java has no security manager. */
  private static final String GUARD = "org/elasticsearch/entitlement/runtime/policy/PolicyManager";
  private static final String ASK = "isTriviallyAllowed(Ljava/lang/Class;)Z";

  @Override
  public boolean concerns(ClassShape type) {
    return type.name().equals(GUARD) && type.declares(ASK);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.hasCode() || !method.signature().equals(ASK)) return visitor;
    return new EntryAdvice(method, visitor) {
      private int isOurs;

      @Override
      protected void onMethodEnter() {
        loadArg(0);
        invokeStatic(REACH, new Method("isOurs", "(Ljava/lang/Class;)Z"));
        isOurs = keep(Type.BOOLEAN_TYPE);
      }

      @Override
      protected void onReturn() {
        loadLocal(isOurs);
        math(OR, Type.BOOLEAN_TYPE);
      }
    };
  }
}
