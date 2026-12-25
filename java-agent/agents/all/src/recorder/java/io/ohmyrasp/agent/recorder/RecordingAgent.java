package io.ohmyrasp.agent.recorder;

import io.ohmyrasp.agent.launch.AgentEntry;
import java.io.File;
import java.lang.instrument.Instrumentation;

/**
 * The agent with a recorder, for tests. It is started like the agent and does what the agent does. It writes down every
 * operation to the file that the property {@code ohmyrasp.record} names, or else next to the agent's own log.
 */
public final class RecordingAgent {
  private RecordingAgent() {}

  public static void premain(String arguments, Instrumentation instrumentation) throws Exception {
    AgentEntry.premain(arguments, instrumentation);
    String file = System.getProperty("ohmyrasp.record");
    String log = System.getProperty("ohmyrasp.log");
    if (file == null && log != null) file = new File(new File(log).getAbsoluteFile().getParentFile(), "operations-%p.jsonl.gz").getPath();
    if (file == null || !"installed".equals(System.getProperty("ohmyrasp.agent.state"))) return;
    // The agent put this JAR on the bootstrap search. Its classes there are the ones that the hooks call.
    Class.forName("io.ohmyrasp.agent.recorder.Recorder", true, null).getMethod("start", String.class, Instrumentation.class).invoke(null, file, instrumentation);
  }
}
