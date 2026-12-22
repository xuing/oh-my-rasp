package io.ohmyrasp.agent.backport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.file.ModuleCache;
import io.ohmyrasp.agent.hookmiss.HookExpectations;
import io.ohmyrasp.agent.hookmiss.HookMissSink;
import io.ohmyrasp.agent.hookmiss.HookMissWatch;
import io.ohmyrasp.agent.hookmiss.HookMisses;
import io.ohmyrasp.agent.java8.Java8JdbcTransformer;
import io.ohmyrasp.agent.java8.Java8RaspBlockException;
import io.ohmyrasp.agent.java8.Java8RaspHooks;
import io.ohmyrasp.agent.java8.Java8RaspLine;
import io.ohmyrasp.agent.java8.OhMyRaspJava8Agent;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The event lines of the backport agents, built by the real hooks and written by the real
 * {@code RaspRuntime}, against {@code contracts/agent-daemon/events/backport/}. The daemon parses
 * the same files ({@code model.rs}). One test, run on all three backport lines: a line that wrote
 * anything but the shared golden line, apart from its own token, fails here.
 */
final class Java8EventContractTest {
  @TempDir Path dir;

  /**
   * The hooks log a monitored command once per thread until another is logged, a memory cleared
   * only at request entry and exit. JUnit runs every test class on one thread, and the scenario
   * outside a request has no request around it, so another class may have logged its command last.
   * A different command, written nowhere, makes each scenario's event its own.
   */
  @BeforeEach
  void forgetTheLastLoggedCommand() {
    System.setProperty("ohmyrasp.java8.log", "none");
    Java8RaspHooks.beforeProcessBuilderStart(new ProcessBuilder("sh", "-c", "cat /proc/self/environ"));
    System.clearProperty("ohmyrasp.java8.log");
  }

  @AfterEach
  void clearProperties() {
    System.clearProperty("ohmyrasp.java8.log");
    System.clearProperty("ohmyrasp.java8.block");
  }

  @Test
  void aBlockedDetectionInsideAnHttpRequest() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());
    System.setProperty("ohmyrasp.java8.block", "true");
    try {
      Java8RaspHooks.beforeHttpRequest(new ContractRequest("script", "ok; printf"));
      assertThrows(Java8RaspBlockException.class, () -> Java8RaspHooks.beforeProcessBuilderStart(
          new ProcessBuilder("/bin/sh", "-c", "printf ok; printf done")));
    } finally {
      Java8RaspHooks.afterHttpRequest();
    }

    Java8ContractFiles.assertGolden("events/backport/detection-block-request.json", only(log, true));
  }

  @Test
  void aVerifiedModuleCacheWriteIsAudited() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());
    String member = "org/example/extension/html/Report.class";
    String path = "/tmp/module-check/.example-lib-cache/reports/" + member;
    Finding finding = new Finding(BackportEventWriter.rule("file_script_write"), 90, ModuleCache.MESSAGE,
        "path", path, "deployment_artifact", null, new String[] {"member", member}, null);
    BackportEventWriter.writeDetection(finding, "FileOutputStream.open", "log", null, -1);
    Java8ContractFiles.assertGolden("events/backport/observation-module-cache.json", only(log, true));
  }

  @Test
  void aTemporaryModuleArchiveKeepsItsBackgroundDetection() throws Exception {
    Path log = dir.resolve("events.jsonl");
    String member = "org/example/extension/html/Report.class";
    String path = "/tmp/module-check/.example-lib-cache/reports/" + member;
    System.setProperty("ohmyrasp.java8.log", log.toString());
    Finding finding = new Finding(BackportEventWriter.rule("file_script_write"), 90, ModuleCache.LOCAL_MESSAGE,
        "path", path, "deployment_artifact", null,
        new String[] {"member", member, "file_operation", ModuleCache.LOCAL_OPERATION}, null);
    BackportEventWriter.writeDetection(finding, "FileOutputStream.open", "log", null, -1);
    String line = only(log, true);
    assertTrue(line.contains("\"event\":\"ohmyrasp-detection\""), line);
    assertTrue(line.contains("\"action\":\"log\""), line);
    assertTrue(line.contains("\"file_operation\":\"JarFile.getInputStream\""), line);
    assertTrue(line.contains("\"evidence_scope\":\"background\""), line);
  }

  @Test
  void aPlainHtmlNameIsRecordedSeparately() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());
    Java8RaspHooks.beforeFileUpload("report.html");
    Java8ContractFiles.assertGolden("events/backport/observation-html.json", only(log, true));
  }

  @Test
  void aBackgroundDeploymentKeepsItsDetection() throws Exception {
    Java8RaspHooks.beforeHttpRequest(new ContractRequest("folder", "reports"));
    Java8RaspHooks.afterHttpRequest();
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());
    System.setProperty("ohmyrasp.java8.block", "true");
    Java8RaspHooks.beforeFileWrite("/srv/webapps/reports/Report.class");
    Java8ContractFiles.assertGolden("events/backport/detection-background.json", only(log, true));
  }

  @Test
  void aMonitoredDetectionOutsideARequest() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());

    Java8RaspHooks.beforeProcessBuilderStart(new ProcessBuilder("sh", "-c", "cat /etc/shadow"));

    Java8ContractFiles.assertGolden("events/backport/detection-monitor-no-request.json", only(log, true));
  }

  /**
   * The strings the daemon reads at the top level of a line to tell a diagnostic from a detection can appear in a
   * detection's data (here the command the application started). The writer escapes them, so they are inside a
   * string, and the line stays a detection: {@code daemon/src/contract_tests.rs} reads the same file.
   */
  @Test
  void aDetectionWhoseDataHoldsTheStringsThatMarkADiagnosticIsStillADetection() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());

    Java8RaspHooks.beforeProcessBuilderStart(new ProcessBuilder("sh", "-c",
        "cat /etc/shadow \"kind\":\"diagnostic\",\"event\":\"ohmyrasp-hook-miss\",\"diagnostic\":\"hook_miss\""));

    Java8ContractFiles.assertGolden("events/backport/detection-reserved-strings.json", only(log, true));
  }

  @Test
  void theAgentStartLine() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());

    // No Instrumentation, as in the other start-up tests: the line then says "missing".
    OhMyRaspJava8Agent.premain("", null);

    // The start lines of the three lines list their hooks in different orders, so each has its own file.
    Java8ContractFiles.assertGolden("events/backport/agent-start-" + Java8ContractFiles.lineToken() + ".json",
        only(log, false));
  }

  /** A transformer that did not instrument a class it was meant for, written by the real {@code BackportHookMisses}. */
  @Test
  void aHookThatDidNotApply() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());
    Path jar = Java8HookMissTest.jar(dir.resolve("mybatis-9.9.9.jar"), "9.9.9");
    HookMisses.start(HookExpectations.parse(Java8HookMissTest.TABLE), new BackportHookMisses(), true);
    try {
      HookMissWatch.wrap(new Java8JdbcTransformer()).transform(Java8HookMissTest.APPLICATION, Java8HookMissTest.HANDLER,
          null, Java8HookMissTest.domain(jar.toUri().toURL()),
          Java8HookMissTest.classWith(Java8HookMissTest.HANDLER, Java8HookMissTest.CHANGED));
    } finally {
      HookMisses.stop();
    }

    Java8ContractFiles.assertGolden("events/backport/hook-miss.json", only(log, true));
  }

  /** The line after the limit; the lines before it, of the other file's kind, are not written to this log. */
  @Test
  void theHookMissLineAfterTheLimit() throws Exception {
    Path log = dir.resolve("events.jsonl");
    System.setProperty("ohmyrasp.java8.log", log.toString());
    StringBuilder table = new StringBuilder();
    for (int i = 0; i <= HookMisses.LIMIT; i++) {
      table.append("Java{N}JdbcTransformer org/h2/jdbc/Missing").append(i).append(" report execute(Ljava/lang/String;)Z\n");
    }
    final BackportHookMisses real = new BackportHookMisses();
    HookMisses.start(HookExpectations.parse(table.toString()), new HookMissSink() {
      @Override public void write(String diagnostic, String fields) {
        if (diagnostic.equals("hook_miss_suppressed")) {
          real.write(diagnostic, fields);
        }
      }

      @Override public boolean enterOwnIo() {
        return real.enterOwnIo();
      }

      @Override public void exitOwnIo(boolean entered) {
        real.exitOwnIo(entered);
      }
    }, true);
    try {
      java.lang.instrument.ClassFileTransformer jdbc = HookMissWatch.wrap(new Java8JdbcTransformer());
      for (int i = 0; i <= HookMisses.LIMIT; i++) {
        String name = "org/h2/jdbc/Missing" + i;
        jdbc.transform(Java8HookMissTest.APPLICATION, name, null, null, Java8HookMissTest.classWith(name, "close()V"));
      }
    } finally {
      HookMisses.stop();
    }

    Java8ContractFiles.assertGolden("events/backport/hook-miss-suppressed.json", only(log, true));
  }

  /**
   * The telemetry line is written only when the agent is not in synchronous mode, which the test
   * JVM is: a child JVM runs the production path with the writer thread, as an application would.
   */
  @Test
  void aSampledRequestLatencyIsATelemetryLine() throws Exception {
    Path log = dir.resolve("events.jsonl");
    List<String> command = new ArrayList<String>();
    command.add(Paths.get(System.getProperty("java.home"), "bin", "java").toString());
    command.add("-cp");
    command.add(codeLocation(RaspRuntime.class) + File.pathSeparator + codeLocation(Java8RaspLine.class)
        + File.pathSeparator + codeLocation(Java8EventContractTest.class));
    command.add("-Dohmyrasp.java8.log=" + log);
    command.add("-Dohmyrasp.latency_sample=1");
    command.add("-Dohmyrasp.log.sync=false");
    command.add("-Dohmyrasp.control=none");
    command.add(TelemetryChild.class.getName());
    Process child = new ProcessBuilder(command).redirectErrorStream(true)
        .redirectOutput(dir.resolve("child.out").toFile()).start();
    assertTrue(child.waitFor(60, TimeUnit.SECONDS), "the child JVM finished");
    String output = new String(Files.readAllBytes(dir.resolve("child.out")), StandardCharsets.UTF_8);
    assertEquals(0, child.exitValue(), output);

    Java8ContractFiles.assertGolden("events/backport/telemetry.json", only(log, true));
  }

  @Test
  void ruleTimingTelemetryMatchesGoldenContract() {
    RuleTimer timer = new RuleTimer();
    timer.recordSample("sql_userinput", true, 10000L);
    timer.recordSample("sql_userinput", false, 5000L);
    List<String> lines = timer.drainLines(30000L, Java8ContractFiles.FIXED_TIMESTAMP_MILLIS);
    Java8ContractFiles.assertGolden("events/backport/telemetry-rule-timing.json", lines.get(0));
  }

  /**
   * Runs in the child JVM of the telemetry test: starts the line as its entry class does, then one sampled
   * request latency.
   */
  public static final class TelemetryChild {
    public static void main(String[] args) {
      Java8RaspLine.start();
      RaspRuntime.sampleLatency(321);
    }
  }

  private static String codeLocation(Class<?> type) throws Exception {
    return new File(type.getProtectionDomain().getCodeSource().getLocation().toURI()).getPath();
  }

  /** The one line the agent wrote, normalised; see {@link Java8ContractFiles#normalizeEvent}. */
  private static String only(Path log, boolean sharedAcrossLines) throws Exception {
    return Java8ContractFiles.normalizeEvent(Java8ContractFiles.onlyLine(log), sharedAcrossLines);
  }

  /** A servlet request, read by the agent through reflection like a container's. */
  public static final class ContractRequest {
    private final Map<String, String[]> parameters = new HashMap<String, String[]>();

    ContractRequest(String name, String value) {
      parameters.put(name, new String[] {value});
    }

    public String getMethod() {
      return "POST";
    }

    public String getRequestURI() {
      return "/app/format";
    }

    public String getRemoteAddr() {
      return "203.0.113.7";
    }

    public String getQueryString() {
      return "";
    }

    public Map<String, String[]> getParameterMap() {
      return parameters;
    }

    public String getHeader(String name) {
      return null;
    }

    public Object[] getCookies() {
      return new Object[0];
    }
  }
}
