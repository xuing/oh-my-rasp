package io.ohmyrasp.agent.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.http.RequestBodySnapshot;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The body state a request context holds: one generation, dropped whole, and the provenance it leaves behind. */
final class RequestContextBodyTest {
  private static RequestContext context() {
    return new RequestContext("POST", "/app/ping", "lang=en", Map.of("lang", List.of("en")), Map.of());
  }

  /**
   * A worker that read the body state before the dispatch ended and made the merged inputs after forgetBody must
   * not publish them: the context keeps no body-derived cache past the dispatch.
   */
  @Test
  void inputsMadeFromAStateThatForgetBodyDroppedAreNotPublished() {
    RequestContext context = context();
    context.observeBody(RequestBodySnapshot.of("{\"cmd\":\"hunter2-Secret\"}", "application/json"));
    RequestContext.Recorded before = context.recordedState(); // what the worker read
    context.forgetBody();                                      // the dispatch ended
    Map<String, List<String>> merged = context.inputsOf(before); // the worker goes on with what it read
    assertEquals(List.of("hunter2-Secret"), merged.get("cmd"), "the worker gets its own result");
    assertNull(context.recordedState(), "nothing was published back into the context");
    assertNull(context.bodySnapshot());
    assertEquals(Map.of("lang", List.of("en")), context.inputParameters(), "the context's inputs hold no body field");
  }

  /**
   * An event is built from a copy of the request. Whichever copy it is, it names the peer the request came from and
   * the dispatch it was made in, and it says that the request had a body: parsed by the container, read by the
   * application, or a form nobody has asked for yet, which only the live context can still ask.
   */
  @Test
  void everyCopyOfARequestKeepsWhatIsTrueOfTheRequest() {
    RequestContext live = context().withRemoteAddr("203.0.113.7").withDispatch("FORWARD", false)
        .withServletUris("/container", "/wrapper", 7);
    RequestContext read = live.withServletUris("/container", "/wrapper", 7);
    read.observeBody(RequestBodySnapshot.of("{\"cmd\":\"id\"}", "application/json"));
    read.forgetBody(); // the dispatch ended; another thread goes on with the request
    for (RequestContext request : List.of(live.withFormBody(), read, live.withBodyParametersPending(new Object()))) {
      for (RequestContext copy : List.of(request.withoutBody(), request.publicEnvelope(),
          request.withBodyParameters(), request.withOnlyBodyParameters(), request.withUri("/redacted"),
          request.rewritten("", Map.of(), Map.of()))) {
        assertKeeps(request, copy);
        assertTrue(copy.bodyDerived());
        assertFalse(copy.bodyParametersPending());
      }
      assertKeeps(request, request.withParameters(Map.of(), false));
    }
  }

  /** A form is a request with a body until the application asks for it; then it depends on where its fields were. */
  @Test
  void aFormThatWasAskedForHasABodyWhenItsFieldsCameFromIt() {
    RequestContext pending = context().withBodyParametersPending(new Object());
    assertTrue(pending.bodyDerived());
    assertTrue(pending.withParameters(Map.of("cmd", List.of("id")), true).bodyDerived());
    assertFalse(pending.withParameters(Map.of("lang", List.of("en")), false).bodyDerived());
  }

  private static void assertKeeps(RequestContext request, RequestContext copy) {
    assertEquals("203.0.113.7", copy.remoteAddr());
    assertEquals("FORWARD", copy.dispatcherType());
    assertFalse(copy.outermostDispatch());
    assertTrue(copy.sharesServletUris(request));
  }

  @Test
  void inputsMadeFromTheCurrentStateAreCachedWithIt() {
    RequestContext context = context();
    context.observeBody(RequestBodySnapshot.of("{\"cmd\":\"id\"}", "application/json"));
    Map<String, List<String>> first = context.inputParameters();
    assertSame(first, context.inputParameters(), "made once per state");
    context.observeBody(RequestBodySnapshot.of("{\"cmd\":\"id\",\"x\":\"y\"}", "application/json"));
    assertNotSame(first, context.inputParameters(), "a new state, new inputs");
  }

  @Test
  void aContextThatSawABodyStillSaysSoAfterTheDispatch() {
    RequestContext context = context();
    assertTrue(!context.bodyDerived());
    context.observeBody(RequestBodySnapshot.of("a=b", "application/x-www-form-urlencoded"));
    context.forgetBody();
    assertTrue(context.bodyDerived(), "an operation carried from this request reports as one with a body");
    assertTrue(context.withFormBody().bodyDerived());
    assertNotSame(context, context.withoutBody(), "an event never holds the live context");
    assertEquals(Map.of(), context.publicEnvelope().parameters());
  }
}
