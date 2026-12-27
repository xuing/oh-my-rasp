package io.ohmyrasp.agent;

import java.io.File;
import java.lang.instrument.Instrumentation;

/**
 * Test stand-in for the agent's entry class, which lives in agents/java21 and is not on this
 * module's classpath. LauncherEntriesTest starts it through a generated entry and AgentLauncher, which
 * load the agent by this name through the system class loader.
 */
public final class OhMyRaspAgent {
  public static int starts;
  public static int ends;

  private OhMyRaspAgent() {}

  public static void premain(String agentArgs, Instrumentation instrumentation) {
    starts++;
  }

  public static void agentmain(String agentArgs, Instrumentation instrumentation) {
    starts++;
  }

  /** Fails without a JAR, as the agent does. */
  public static AutoCloseable startShield(Instrumentation instrumentation, File agentJar) {
    if (agentJar == null) throw new IllegalStateException("no JAR");
    starts++;
    return new AutoCloseable() {
      @Override public void close() {
        ends++;
      }
    };
  }
}
