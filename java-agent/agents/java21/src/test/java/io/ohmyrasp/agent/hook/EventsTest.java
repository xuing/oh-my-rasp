package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.runtime.Installation;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** What becomes of a finding: the operation stops or goes on, and an event says what happened and nothing that is secret. */
class EventsTest extends ProgramTest {
  private static final String FILE = "/etc/passwd";

  @AfterEach
  void reset() {
    OhMyRaspHooks.scrubberForTesting = null;
  }

  private static FakeRequest asksFor(String file) {
    return FakeRequest.get("/show?file=" + file);
  }

  private void read() {
    OhMyRaspHooks.beforeRead(FILE);
  }

  private void told(String part) {
    assertTrue(log().contains(part), log());
  }

  private void notTold(String part) {
    assertFalse(log().contains(part), log());
  }

  @Test
  void whatIsRefusedDoesNotHappenAndTheClientIsSentToAPageThatSaysSo() {
    serve(asksFor(FILE), () -> assertTrue(refused(this::read).redirected()));
    assertEquals(List.of("read_private block"), events());
    assertTrue(response.redirectedTo.startsWith("/rasp/blocked?hook=readfile&algorithm=read_private&message="), response.redirectedTo);
    told("\"decision_basis\":\"request\"");
    told("\"path\":\"/etc/passwd\"");
    told("\"uri\":\"/show\"");
    told("The request (parameter file) decided");
  }

  /** Jenkins sends what stopped a call back to the JVM that asked for it, which waited ten minutes when that failed. */
  @Test
  void aRefusalCanBeSentToAJvmWithoutTheAgent() throws Exception {
    var refusal = new OhMyRaspBlockException[1];
    serve(asksFor(FILE), () -> refusal[0] = refused(this::read));
    var sent = new ByteArrayOutputStream();
    try (var out = new ObjectOutputStream(sent)) {
      out.writeObject(refusal[0]);
    }
    try (var in = new ObjectInputStream(new ByteArrayInputStream(sent.toByteArray()))) {
      var received = (Throwable) in.readObject();
      assertEquals(SecurityException.class, received.getClass());
      assertEquals(refusal[0].getMessage(), received.getMessage());
    }
  }

  @Test
  void withoutBlockingEverythingGoesOnAndIsWrittenDown() {
    Installation.is("{\"mode\":\"monitor\"}");
    serve(asksFor(FILE), () -> allowed(this::read));
    assertEquals(List.of("read_private monitor"), events());
    assertNull(response.redirectedTo);
    Installation.is("{\"mode\":\"off\"}");
    serve(asksFor(FILE), () -> allowed(this::read));
    assertEquals(1, events().size());
  }

  @ParameterizedTest
  @ValueSource(strings = {"read_private", "readFile_unwanted", "file_sensitive_read"})
  void aPolicyKnowsARuleByItsNameAndByThoseItHadBefore(String rule) {
    Installation.hasPolicy("block", "{\"algorithm\":\"" + rule + "\",\"action\":\"ignore\"}");
    serve(asksFor(FILE), () -> allowed(this::read));
    assertEquals(List.of(), events());
    Installation.hasPolicy("block", "{\"algorithm\":\"" + rule + "\",\"action\":\"log\"}");
    serve(asksFor(FILE), () -> allowed(this::read));
    assertEquals(List.of("read_private log"), events());
    Installation.is("{\"mode\":\"block\",\"algorithms\":{\"" + rule + "\":false}}");
    serve(asksFor(FILE), () -> allowed(this::read));
    assertEquals(1, events().size());
    // Every other rule is as it was.
    refused(() -> OhMyRaspHooks.beforeDnsLookup("a1.dnslog.cn"));
  }

  @Test
  void theSameThingIsToldOnceForEachRequest() {
    Installation.is("{\"mode\":\"monitor\"}");
    for (int request = 1; request <= 2; request++) {
      serve(asksFor(FILE), () -> {
        for (int i = 0; i < 3; i++) allowed(this::read);
      });
      assertEquals(request, events().size());
    }
    Installation.is("{\"mode\":\"block\"}");
    serve(asksFor(FILE), () -> {
      refused(this::read);
      refused(this::read);
    });
    assertEquals(4, events().size(), "each time that something was stopped");
  }

  @ParameterizedTest
  @ValueSource(strings = {"application/json", "application/x-www-form-urlencoded", "text/plain"})
  void whatStandsInABodyStaysOutOfTheEvent(String type) {
    String body = switch (type) {
      case "application/json" -> "{\"file\":\"/etc/passwd\",\"card\":\"canary-17\"}";
      case "text/plain" -> "/etc/passwd\ncanary-17";
      default -> "file=/etc/passwd&card=canary-17";
    };
    var request = FakeRequest.post("/show", type, body);
    serve(request, () -> {
      request.readBody(4096);
      refused(this::read);
    });
    assertEquals(List.of("read_private block"), events());
    notTold("canary-17");
    assertFalse(response.redirectedTo.contains("canary-17"));
  }

  @Test
  void whatTheContainerReadFromAFormStaysOutToo() {
    var request = FakeRequest.form("/show").with("card", "canary-17").with("file", FILE);
    serve(request, () -> {
      request.getParameterMap();
      refused(this::read);
    });
    told("\"input_field\":\"file\"");
    notTold("canary-17");
  }

  @Test
  void passwordsStayOutOfTheEvent() {
    var request = FakeRequest.get("/fetch?password=canary-1&next=x").header("Authorization", "Bearer canary-2").header("Cookie", "id=canary-3")
        .with("place", "http://alice:canary-4@10.0.0.5/status");
    serve(request, () -> {
      var place = URI.create(request.getParameter("place")).toURL();
      refused(() -> OhMyRaspHooks.beforeUrlOpen(place));
    });
    assertEquals(List.of("connect_private block"), events());
    told("10.0.0.5");
    notTold("canary-");
    assertFalse(response.redirectedTo.contains("canary-"), response.redirectedTo);
  }

  @Test
  void noFailureOfOursLetsAnOperationHappen() {
    OhMyRaspHooks.scrubberForTesting = event -> {
      throw new IllegalStateException("canary-17");
    };
    serve(asksFor(FILE), () -> assertFalse(String.valueOf(refused(this::read).detection()).contains(FILE), "what could not be cleaned is not told"));
    OhMyRaspHooks.scrubberForTesting = null;

    var closed = new java.io.PrintStream(new java.io.OutputStream() {
      @Override
      public void write(int b) throws java.io.IOException {
        throw new java.io.IOException("no space left on the disk");
      }
    });
    OhMyRaspHooks.reportTo(io.ohmyrasp.agent.log.JsonEventLogger.newForTesting(null, "/nonexistent/events.jsonl", 0, true, closed, closed));
    serve(asksFor(FILE), () -> refused(this::read));
  }
}
