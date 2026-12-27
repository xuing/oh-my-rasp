package io.ohmyrasp.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The agent's start with the JVM's real Instrumentation, in a JVM of its own ({@link RealJvmStartMain}):
 * classes the transformer really rewrote keep the injected calls when the start then fails, and those calls must do
 * nothing; and a start during JVM shutdown fails without leaving anything behind.
 */
final class BootstrapAgentRealJvmTest {
  private static final String LISTED = "io.ohmyrasp.agent.hook.HookActivation";

  private static final String TABLE = "META-INF/ohmyrasp/hook-expectations/primary.txt";

  @TempDir Path work;

  @Test
  void bannerDefaultsToOnAndIgnoresMalformedOverrides() {
    assertTrue(BootstrapAgent.bannerEnabled(null, null, null));
    assertTrue(BootstrapAgent.bannerEnabled("banner=invalid", "bad", "unknown"));
    assertTrue(BootstrapAgent.bannerEnabled("mode=block,banner=on", "false", "no"));
    assertEquals(false, BootstrapAgent.bannerEnabled("banner=off", "true", "yes"));
    assertEquals(false, BootstrapAgent.bannerEnabled("banner=bad", "false", "1"));
    assertEquals(false, BootstrapAgent.bannerEnabled(null, "bad", "0"));
  }

  @Test
  void suppressingTheBannerPreservesTheStartupRecordAndEnforcement() throws Exception {
    Result result = run("quiet-start");
    assertEquals("started", result.ended);
    assertEquals("-", result.loadedBefore, "the application received an unexpected banner");
    assertEquals("true", result.hooksOn);
    assertEquals("blocked", result.lookup);
    String events = Files.readString(work.resolve("quiet-start-events.jsonl"));
    assertEquals(1, events.lines().filter(line -> line.contains("\"event\":\"ohmyrasp-java21-agent-start\"")).count());
    assertTrue(events.contains("\"kind\":\"detection\""), "the detection must still reach the file");
  }

  @Test
  void anUnavailableLogAfterCommitDoesNotUndoAQuietStart() throws Exception {
    Result result = run("quiet-log-failure");
    assertEquals("started", result.ended);
    assertEquals("-", result.loadedBefore);
    assertEquals("true", result.hooksOn);
    assertEquals(1, result.transformers);
    assertEquals("blocked", result.lookup);
  }

  /** The control: the classes loaded during the start are rewritten, and once the start commits the hook blocks. */
  @Test
  void aJndiClassRewrittenDuringAStartThatCommitsBlocksTheRemoteLookup() throws Exception {
    Result result = run("starts");
    assertEquals("started", result.ended);
    assertEquals("false", result.loadedBefore, "InitialContext was loaded before the start: it was not rewritten on load");
    assertEquals("blocked", result.lookup, "the hook injected during the start does not act after the commit");
    assertEquals("true", result.hooksOn);
    assertEquals(1, result.transformers);
  }

  /**
   * The same classes, rewritten while the start ran, after a start that then fails: the injected calls stay in them
   * (removing a transformer does not take code out), and they do nothing: the lookup fails as it does without the
   * agent, no thread of ours is left, and no transformer is registered.
   */
  @Test
  void aStartThatFailsAfterAClassWasRewrittenLeavesThatClassInert() throws Exception {
    Result result = run("fails-after-rewrite");
    assertTrue(result.ended.startsWith("threw IllegalStateException: the application's standard error refuses"),
        result.ended);
    assertEquals("false", result.loadedBefore, "InitialContext was loaded before the start: it was not rewritten on load");
    assertTrue(result.lookup.startsWith("naming javax.naming."), "the rewritten lookup acted: " + result.lookup);
    assertEquals("false", result.hooksOn);
    assertEquals("", result.threads, "threads of ours are still alive after the failed start");
    assertEquals(0, result.transformers, "a transformer is still registered after the failed start");
  }

  /**
   * Whoever made the start ends it: the hooks do nothing, the transformer and the threads are gone, and what was found is in
   * the file. Then the JVM takes a start again.
   */
  @Test
  void aStartThatIsEndedLeavesNothingAndCanBeMadeAgain() throws Exception {
    Result result = run("ends");
    String in = "blocked 1 true [ohmyrasp-control-poller, ohmyrasp-event-writer, ohmyrasp-hook-miss]";
    String out = "naming javax.naming.CommunicationException 0 false []";
    assertEquals(String.join(" | ", in, out, in, out), result.lookup);
    String events = Files.readString(work.resolve("ends-events.jsonl"));
    assertEquals(2, events.lines().filter(line -> line.contains("\"kind\":\"detection\"")).count(), "a finding was lost: " + events);
  }

  /** Java asks for the filter of a stream several times during one check, and has to get the same answer each time. */
  @Test
  void theProgramReadsItsObjectsWhileTheAgentComesAndGoes() throws Exception {
    assertEquals("every object was read", run("comes-and-goes").lookup);
  }

  /** A start from a shutdown hook fails before it starts anything, and the event logger stays usable. */
  @Test
  void aStartDuringJvmShutdownFailsAndLeavesNothing() throws Exception {
    Result result = run("during-shutdown");
    assertTrue(result.ended.startsWith("threw IllegalStateException: the JVM is shutting down"), result.ended);
    assertTrue(result.ended.endsWith("| logger refused IllegalStateException"),
        "the event logger could not be used or started its writer during shutdown: " + result.ended);
    assertEquals("false", result.hooksOn);
    assertEquals("", result.threads);
    assertEquals(0, result.transformers);
  }

  /**
   * Preloading what deals with addresses must not initialise {@code InetAddress}, which reads {@code jdk.net.hosts.file}
   * once: an application that sets it after the agent started gets its own hosts file, as without the agent.
   */
  @Test
  void aStartLeavesTheHostsFileSettingToTheApplication() throws Exception {
    Result result = run("hosts-file-after-start", "io.ohmyrasp.agent.core.Address", "io.ohmyrasp.agent.observe.Arrivals", "io.ohmyrasp.agent.observe.OwnConnections");
    assertEquals("started", result.ended);
    assertEquals("10.11.12.13", result.lookup, "the application's hosts file was ignored: InetAddress initialised early");
  }

  private record Result(String ended, String lookup, String threads, String hooksOn, int transformers,
      String loadedBefore) {}

  private Result run(String scenario, String... listed) throws Exception {
    Path java = Path.of(System.getProperty("java.home"), "bin", "java");
    File holder = holderJar();
    Process process =
        new ProcessBuilder(
                java.toString(),
                "-Xbootclasspath/a:" + System.getProperty("java.class.path"),
                "-javaagent:" + holder,
                "-cp", holder.toString(),
                "-Dohmyrasp.mode=block",
                "-Dohmyrasp.log=" + work.resolve(scenario + "-events.jsonl"),
                "-Dohmyrasp.control=" + work.resolve(scenario + "-control.json"),
                RealJvmStartMain.class.getName(),
                scenario,
                agentJar(listed).getPath())
            .redirectErrorStream(true)
            .start();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    process.getInputStream().transferTo(output);
    assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the JVM did not finish");
    String text = output.toString(StandardCharsets.UTF_8);
    for (String line : text.split("\n")) {
      if (line.startsWith("RESULT\t")) {
        String[] parts = line.split("\t", -1);
        return new Result(parts[1], parts[2], parts[3], parts[4], Integer.parseInt(parts[5]), parts[6].trim());
      }
    }
    throw new AssertionError("no RESULT line from the JVM: " + text);
  }

  /** A JAR that holds no class: its manifest names RealJvmStartMain, which the JVM finds on the bootstrap search. */
  private File holderJar() throws IOException {
    File jar = work.resolve("holder.jar").toFile();
    if (!jar.isFile()) {
      Manifest manifest = new Manifest();
      manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
      manifest.getMainAttributes().putValue("Premain-Class", RealJvmStartMain.class.getName());
      manifest.getMainAttributes().putValue("Can-Retransform-Classes", "true");
      try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar.toPath()), manifest)) {
        out.flush();
      }
    }
    return jar;
  }

  /** The JAR the start reads its preload list from: the listed classes, and their class files. */
  private File agentJar(String... more) throws IOException {
    java.util.List<String> listed = new java.util.ArrayList<>(java.util.List.of(LISTED));
    listed.addAll(java.util.List.of(more));
    File jar = work.resolve("agent-" + listed.size() + ".jar").toFile();
    if (!jar.isFile()) {
      try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar.toPath()))) {
        out.putNextEntry(new JarEntry(TABLE));
        try (InputStream in = BootstrapAgentRealJvmTest.class.getClassLoader().getResourceAsStream(TABLE)) {
          out.write(in.readAllBytes());
        }
        out.closeEntry();
        out.putNextEntry(new JarEntry("META-INF/ohmyrasp/preload/" + BootstrapAgent.MODULE + ".txt"));
        out.write((String.join("\n", listed) + "\n").getBytes(StandardCharsets.UTF_8));
        out.closeEntry();
        for (String name : listed) {
          String path = name.replace('.', '/') + ".class";
          try (InputStream in = BootstrapAgentRealJvmTest.class.getClassLoader().getResourceAsStream(path)) {
            out.putNextEntry(new JarEntry(path));
            out.write(in.readAllBytes());
            out.closeEntry();
          }
        }
      }
    }
    return jar;
  }
}
