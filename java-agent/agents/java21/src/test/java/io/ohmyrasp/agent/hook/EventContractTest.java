package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.contract.ContractFiles;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.runtime.Installation;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The events as {@code contracts/agent-daemon/events/primary/} has them, where the daemon reads the same files. */
class EventContractTest extends ProgramTest {
  @TempDir Path directory;

  @BeforeEach
  void writeToAFile() {
    var console = new PrintStream(OutputStream.nullOutputStream());
    // Each line is in the file when the hook returns.
    OhMyRaspHooks.reportTo(JsonEventLogger.newForTesting(null, directory.resolve("events.jsonl").toString(), 0, true, console, console));
  }

  private void isAsIn(String file) {
    ContractFiles.assertGolden("events/primary/" + file, ContractFiles.normalizeEvent(ContractFiles.onlyLine(directory.resolve("events.jsonl"))));
  }

  @Test
  void whatWasStoppedForARequest() {
    var request = FakeRequest.get("/app/files?folder=reports&password=hunter2").from("203.0.113.7", 1)
        .header("User-Agent", "contract-test/1.0").header("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.contract.signature")
        .header("Cookie", "JSESSIONID=0123456789ABCDEF").header("X-File", "/etc/passwd").header("X-Label", "b \"quoted\"");
    serve(request, () -> refused(() -> OhMyRaspHooks.beforeRead("/etc/passwd")));
    isAsIn("detection-block-request.json");
  }

  @Test
  void whatWasOnlySeenWithoutARequest() throws Exception {
    Installation.is("{\"mode\":\"monitor\"}");
    allowed(() -> OhMyRaspHooks.beforeEntity(URI.create("file:/etc/passwd").toURL(), "a", null));
    isAsIn("detection-monitor-no-request.json");
  }

  /** An event can quote the words by which the daemon tells a diagnostic from a finding. */
  @Test
  void wordsThatMarkADiagnosticInWhatAnEventQuotes() {
    Installation.is("{\"mode\":\"monitor\"}");
    allowed(() -> OhMyRaspHooks.beforeLookup("ldap://a1.dnslog.cn/\"kind\":\"diagnostic\",\"event\":\"ohmyrasp-hook-miss\",\"diagnostic\":\"hook_miss\""));
    isAsIn("detection-reserved-strings.json");
  }
}
