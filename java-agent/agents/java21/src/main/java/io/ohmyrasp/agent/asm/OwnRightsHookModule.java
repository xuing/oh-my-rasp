package io.ohmyrasp.agent.asm;

/**
 * Lets the agent do its own work in a program that guards its files against classes which it does not know. The agent could
 * write no event there, and would never hear that somebody switched it to another mode.
 */
final class OwnRightsHookModule extends HookTable {
  OwnRightsHookModule() {
    // Elasticsearch asks this first, whatever a class is about to do. It has had that since 8.18, where Java has no security manager.
    after("org/elasticsearch/entitlement/runtime/policy/PolicyManager.isTriviallyAllowed(Ljava/lang/Class;)Z", "afterTrust(ZLjava/lang/Class;)Z", CHANGED, 0);
  }
}
