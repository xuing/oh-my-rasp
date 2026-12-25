package io.ohmyrasp.agent.asm;

/** Every way to start a program ends in one method of the platform. */
final class ProcessHookModule extends HookTable {
  private static final String START = "java/lang/ProcessImpl.start"
      + "([Ljava/lang/String;Ljava/util/Map;Ljava/lang/String;[Ljava/lang/ProcessBuilder$Redirect;Z)Ljava/lang/Process;";

  ProcessHookModule() {
    before(START, "beforeStart([Ljava/lang/String;)V", 0);
    before(START, "beforeStart(Ljava/util/Map;)V", 1);
  }
}
