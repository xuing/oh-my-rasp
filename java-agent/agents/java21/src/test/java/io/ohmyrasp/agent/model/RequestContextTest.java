package io.ohmyrasp.agent.model;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What is kept of a body that a program reads bit by bit. */
class RequestContextTest {
  /** The pieces of one body, each behind the last one. */
  private static List<RequestBodySnapshot> pieces(int count) {
    RequestBodyCapture.begin(FakeRequest.get("/a"));
    var pieces = new ArrayList<RequestBodySnapshot>();
    try {
      for (int i = 0; i < count; i++) {
        byte[] line = ("line " + i + "\n").getBytes(StandardCharsets.UTF_8);
        Object[] token = RequestBodyCapture.enter(pieces);
        RequestBodyCapture.exitBytes(line.length, token, line, 0);
        pieces.add(RequestBodyCapture.current().next());
      }
    } finally {
      RequestBodyCapture.end();
    }
    return pieces;
  }

  private static List<String> texts(RequestContext context) {
    return context.bodyPieces().stream().map(RequestBodySnapshot::text).toList();
  }

  @Test
  void aBodyGoesOnBehindWhatWasKnownOfIt() {
    var context = new RequestContext("POST", "/a", "", Map.of(), Map.of(), "known");
    context.observeBody(pieces(2).get(1));
    assertEquals(2, context.bodyPieces().size());
    assertEquals("known", context.bodyPieces().get(0).text());
  }

  /** A server hands out the same request again under another type, and the program may go on to read either. */
  @Test
  void twoWhoGoOnFromTheSamePlaceDoNotReadWhatIsOfTheOther() {
    List<RequestBodySnapshot> pieces = pieces(40);
    var context = new RequestContext("POST", "/a", "", Map.of(), Map.of());
    for (RequestBodySnapshot piece : pieces.subList(0, 9)) context.observeBody(piece);
    RequestContext other = context.withDispatcherType("ASYNC");
    for (RequestBodySnapshot piece : pieces.subList(9, 15)) context.observeBody(piece);
    for (RequestBodySnapshot piece : pieces.subList(20, 40)) other.observeBody(piece);
    var expected = new ArrayList<>(pieces.subList(0, 9));
    expected.addAll(pieces.subList(20, 40));
    assertEquals(expected.stream().map(RequestBodySnapshot::text).toList(), texts(other));
    assertEquals(pieces.subList(0, 15).stream().map(RequestBodySnapshot::text).toList(), texts(context));
  }
}
