package io.ohmyrasp.corpus;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.TestPlan;

/** Records the platform's test IDs without selecting tests or changing their outcomes. */
public final class PlatformIdentityListener implements TestExecutionListener {
  private BufferedWriter writer;
  private int records;

  private static String field(String value) {
    return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
  }

  @Override
  public synchronized void testPlanExecutionStarted(TestPlan plan) {
    String output = System.getenv("OHMYRASP_CORPUS_JUNIT_IDS");
    if (output == null) return;
    String task = System.getProperty("ohmyrasp.corpus.gradleTask");
    String xml = task == null ? null : System.getProperty("ohmyrasp.corpus.gradleXmlDirectory");
    if (task == null) task = System.getProperty("basedir", System.getProperty("user.dir"));
    String arm = System.getProperty("ohmyrasp.corpus.arm", "");
    try {
      Path file = Files.createTempFile(Paths.get(output), "platform-", ".tsv");
      writer = Files.newBufferedWriter(file, StandardCharsets.UTF_8);
      String identity = field(arm) + "\t" + field(task);
      writer.write(xml == null ? "plan\t1\t" + identity + "\n"
          : "plan\t2\t" + identity + "\t" + field(xml) + "\n");
      writer.flush();
      records = 0;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public void executionSkipped(TestIdentifier id, String reason) {
    record(id, "SKIPPED");
  }

  @Override
  public void executionFinished(TestIdentifier id, TestExecutionResult outcome) {
    record(id, outcome.getStatus().name());
  }

  private synchronized void record(TestIdentifier id, String outcome) {
    if (writer == null) return;
    try {
      writer.write("event\t" + field(id.getUniqueId()) + "\t" + (id.isTest() ? "test" : "container")
          + "\t" + outcome + "\t" + field(id.getDisplayName()) + "\n");
      records++;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public synchronized void testPlanExecutionFinished(TestPlan plan) {
    if (writer == null) return;
    try (BufferedWriter file = writer) {
      file.write("end\t" + records + "\n");
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } finally {
      writer = null;
    }
  }
}
