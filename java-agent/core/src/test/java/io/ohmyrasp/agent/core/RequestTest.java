package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** What is known of the client counts for or against it. */
class RequestTest {

  /** Somebody of whom we know who he is, where he is and what he sent, and nothing else. */
  private record Client(Index index, Caller caller, From from) implements Request {}

  private static Verdict judge(Operation operation, Request.Caller caller, String sent) {
    var client = new Client(new Written(sent).all(), caller, Request.From.NEAR);
    return Judge.judge(new Observation.Known(operation, List.of(), Set.of(), client, null, List.of(), List.of(), false));
  }

  @Test
  void whatIsNotKnownOfARequestIsNoExcuseAndNoCharge() {
    var program = new Start(List.of("id"), List.of(), null);
    // It is being served. Had it been answered, the word would be a setting that it made.
    assertEquals(Action.BLOCK, judge(program, Request.Caller.LET_IN, "id").action());
    // Nothing of it is missing. Otherwise it could hide the word in the rest.
    assertEquals(Action.RECORD, judge(program, Request.Caller.STRANGER, "7").action());
    // Nobody knows which port it came through, so no port is one that it could have used itself.
    for (int port : new int[] {1, 80, 8080}) {
      String url = "http://localhost:" + port + "/x";
      assertEquals(Action.BLOCK, judge(new Connect(url, null, false), Request.Caller.STRANGER, url).action(), url);
    }
  }
}
