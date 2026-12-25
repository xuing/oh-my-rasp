package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.core.Request.From;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Many servers take a request in one thread and do its work in another. Then nothing but what was sent tells whose work it is.
 * So the agent asks about each client that came lately whether it decided something in what is about to happen.
 */
class AskedTest {
  private final Written written = new Written();

  private AskedTest sent(String place, String text) {
    written.add(place, text);
    return this;
  }

  private Choice in(Operation operation) {
    return Judge.asked(new Request.Known(written.all(), Caller.NOT_KNOWN, From.FAR, false, false, 0, Request.Cause.NOT_KNOWN), operation).choice();
  }

  private static Operation start(String... argv) {
    return new Start(List.of(argv), List.of(), null);
  }

  @Test
  void aCommandIsTheWorkOfWhoeverSentIt() {
    assertEquals(Choice.START_PROGRAM, new AskedTest().sent("form command", "id").in(start("id")));
    assertEquals(Choice.COMMAND_GRAMMAR, new AskedTest().sent("form file", "report.txt; id").in(start("sh", "-c", "wc report.txt; id")));
    assertNull(new AskedTest().sent("form name", "Kim").in(start("id")));
    assertNull(new AskedTest().sent("form file", "report.txt").in(start("sh", "-c", "wc report.txt; id")));
  }

  /** Every request names a server and a page. Whoever says the same in another place chose it. */
  @Test
  void anAddressIsTheWorkOfWhoeverNamedItOutsideOfHisReturnAddress() {
    var fetches = new Connect("http://localhost:9200/_cat/indices", null, false);
    for (String url : List.of(fetches.url(), fetches.url() + "?v", "http://localhost:9200/_cat/nodes")) {
      assertEquals(Choice.CONNECT_INSIDE, new AskedTest().sent("header referer", url).sent("query url", url).in(fetches), url);
      assertEquals(Choice.CONNECT_INSIDE, new AskedTest().sent("query url", url).sent("header referer", url).in(fetches), url);
      assertNull(new AskedTest().sent("header referer", url).in(fetches), url);
    }
  }

  @Test
  void aCommandInAReturnAddressIsTheWorkOfWhoeverWroteIt() {
    Operation counts = start("sh", "-c", "echo https://shop.example.com/$(id) >> visits");
    assertEquals(Choice.COMMAND_GRAMMAR, new AskedTest().sent("header referer", "https://shop.example.com/$(id)?page=2").in(counts));
  }

  @Test
  void aProgramIsTheWorkOfWhoeverSentALineOfIt() {
    var runs = new Evaluate("total = 0\nfor (item in items) total += item.price\nload(it) run(them)", Language.SCRIPT);
    String list = "1, 2, 3, 4, 5, 6, 7, load(it) run(them)";
    assertNull(new AskedTest().sent("query list", list).in(runs));
    assertEquals(Choice.WRITE_CODE, new AskedTest().sent("query list", list).sent("body", "{\"code\":\"load(it)\"}").in(runs));
  }
}
