package io.ohmyrasp.agent.asm;

import java.util.List;

/** Every way of the platform to start a program ends in one method. A few libraries have a way of their own. */
final class ProcessHookModule extends HookTable {
  private static final String START = "java/lang/ProcessImpl.start"
      + "([Ljava/lang/String;Ljava/util/Map;Ljava/lang/String;[Ljava/lang/ProcessBuilder$Redirect;Z)Ljava/lang/Process;";

  ProcessHookModule() {
    before(START, "beforeStart([Ljava/lang/String;)V", 0);
    before(START, "beforeStart(Ljava/util/Map;)V", 1);

    for (String factory : List.of("linux/Lin", "osx/Osx", "windows/Win")) {
      for (String method : List.of("createProcess", "runProcess")) {
        before("com/zaxxer/nuprocess/" + factory + "ProcessFactory." + method, "beforeStart(Ljava/util/List;[Ljava/lang/String;)V",
            new Argument("List", false), new Argument("String[]", false));
      }
    }
    // What a script in Ruby starts, and a program that wants to look like a terminal.
    String below = "beforeStart(Ljava/lang/String;[Ljava/lang/CharSequence;[Ljava/lang/CharSequence;)V";
    before("jnr/posix/BaseNativePOSIX.posix_spawnp", below, 0, new Argument("CharSequence[]", false), new Argument("CharSequence[]", true));
    before("com/pty4j/unix/UnixPtyProcess.exec", below, "", new Argument("String[]", false), new Argument("String[]", true));
  }
}
