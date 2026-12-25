package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Operation.Look;
import io.ohmyrasp.agent.core.Request.Input;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class IndexTest {
  private final Index index = new Index();

  /** What of {@code text} was sent, each stretch after its place. */
  private List<String> found(String text, Look look) {
    var found = new ArrayList<String>();
    index.ready().find(text, look, (source, from, to) -> found.add(source.place() + ": " + text.substring(from, to)));
    return found;
  }

  @Test
  void aValueIsFoundInWhateverCaseTheProgramUsesIt() {
    index.add("q", "1 uNiOn SeLeCt x");
    index.add("f", "C:\\Data\\Plan.TXT");
    // A letter that becomes an ordinary one when it is made large.
    index.add("s", "a \u017Felect b");
    assertEquals(List.of("q: 1 UNION SELECT X"), found("where id = 1 UNION SELECT X", Look.PIECES));
    assertEquals(List.of("f: c:/data/plan.txt"), found("c:/data/plan.txt", Look.PIECES));
    assertEquals(List.of("s: A SELECT B"), found("(A SELECT B)", Look.PIECES));
  }

  /** Most requests are like these, and then nobody looks at the page. {@link Seen} checks the others. */
  @Test
  void whatOnlySaysSomethingRunsNothingInAPage() {
    for (String sent : new String[] {"red shoes", "size=42&color=red&on_sale&sort=-price", "user-id=7&x-token=YWJj/w==", "/shop/items/7.html", "2026-12-26T10:15:30+01:00", "bob@shop.example", "Zo\u00eb Fran\u00e7ois-No\u00ebl"}) {
      index.add("query", sent);
      assertFalse(index.ready().mayRun(), sent);
    }
    index.add("header referer", "<script>");
    assertFalse(index.ready().mayRun());
  }

  @Test
  void theLongestValueExplainsWhatTheOthersDo() {
    String beginning = "x".repeat(70);
    index.add("a", beginning + " and");
    index.add("b", beginning + " and more");
    index.add("c", beginning + " and more of the same");
    index.add("d", "and more");
    assertEquals(List.of("b: " + beginning + " and more", "d: and more"), found(beginning + " and more, and another thing", Look.PIECES));
  }

  @Test
  void aPieceIsAValueOnlyWhenSomebodySaysSo() {
    int number = index.add("body", "[7, 1 or 11=11, 9, 12, 14, 15]");
    assertEquals(List.of(), found("where id = 1 or 11=11", Look.PIECES));
    index.add(number, 4, 14, false);
    assertEquals(List.of("body: 1 or 11=11"), found("where id = 1 or 11=11", Look.PIECES));
    assertEquals(List.of(), found("select * from shop where id = 1 or 11=11", Look.VALUES));
    // The program cut something off.
    assertEquals(List.of("body:  or 11=11"), found("where id = 2 or 11=11", Look.STRETCHES));
  }

  @Test
  void aPlaceThatTheClientChoseTellsMoreThanItsReturnAddress() {
    index.add("header referer", "http://shop.example/a");
    assertEquals(List.of("header referer: http://shop.example/a"), found("GET http://shop.example/a", Look.PIECES));
    assertFalse(index.holds("://shop.example", true));
    index.add("parameter url", "http://shop.example/a");
    assertEquals(List.of("parameter url: http://shop.example/a"), found("GET http://shop.example/a", Look.PIECES));
    assertTrue(index.holds("://SHOP.example", true));
  }

  @Test
  void everythingIsThereOnce() {
    int number = index.add("a", "one, two");
    assertEquals(-1, index.add("b", "ONE, two"));
    assertTrue(index.add(number, 5, 8, false));
    assertFalse(index.add(number, 5, 8, false));
    // That somebody sent it as such is news, but only once.
    assertEquals(1, index.add("c", "two"));
    assertEquals(-1, index.add("d", "two"));
    for (int i = 0; i < 1000; i++) index.add("n", "value " + i);
    assertEquals(List.of(new Input("a", "one, two"), new Input("a", "two")), index.inputs().subList(0, 2));
    assertEquals(1002, index.inputs().size());
    assertEquals(List.of("n: value 999"), found("(value 999)", Look.PIECES));
  }

  @Test
  void valuesThatBeginAlikeCostNoMoreThanOthers() {
    assertTimeout(Duration.ofSeconds(3), () -> {
      for (int i = 0; i < 30_000; i++) index.add("a", "x".repeat(64) + i);
      assertEquals(List.of("a: " + "x".repeat(64) + "29999"), found("(" + "x".repeat(64) + "29999)", Look.PIECES));
      found(("x".repeat(500) + ' ').repeat(400), Look.STRETCHES);
    });
  }
}
