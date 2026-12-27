package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Operation.Look;
import io.ohmyrasp.agent.core.Request.Input;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import org.junit.jupiter.api.Test;

class IndexTest {
  private final Index index = new Index();

  /** What of {@code text} was sent, each stretch after its place. */
  private List<String> found(String text, Look look) {
    var found = new ArrayList<String>();
    index.ready().find(text, look, (one, source, from, to) -> true, (source, from, to) -> found.add(source.place() + ": " + text.substring(from, to)));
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
    index.add("p", "Quick brown FOX jumps over THE LAZY dog");
    assertEquals(List.of("p: QUICK BROWN fox JUMPS OVER the lazy DOG"), found("QUICK BROWN fox JUMPS OVER the lazy DOG", Look.PIECES));
  }

  /** Somebody else may fill in a place that he left open, and say there what he said in another place. */
  @Test
  void whoeverWroteAScriptAlsoWroteWhatStandsBesideEachPieceOfIt() {
    index.add("body", "steps:\n    cd /srv/shop; id\n    ping -c 1 ${host}\n    date\n");
    index.ready();
    String script = "cd /srv/shop; id\nping -c 1 10.0.0.7; id\ndate\n";
    int first = script.indexOf("; id");
    int second = script.lastIndexOf("; id");
    int date = script.indexOf("date");
    assertTrue(index.explains(script, first, first + 4));
    assertTrue(index.explains(script, 0, first + 4));
    assertTrue(index.explains(script, date, date + 4));
    assertFalse(index.explains(script, second, second + 4));
    assertFalse(index.explains(script, 0, script.length()));
    // However his text begins and ends.
    for (String said : List.of("a -x", "a -x now", "date; a -x")) {
      var other = new Index();
      other.add("body", said);
      other.ready();
      for (String text : List.of("a -x", "a -x\n", "a -x now", "date; a -x")) assertTrue(other.explains(text, text.indexOf("-x"), text.indexOf("-x") + 2), said + " and " + text);
      assertFalse(other.explains("b -x 7", 2, 4), said);
      assertTrue(other.explains("\na -x\n", 0, 6), said);
    }
    // Nobody compares so many lines with everything that he sent.
    String many = "date\n".repeat(2_000);
    assertTrue(index.explains(many, 0, 5_000));
    assertFalse(index.explains(many, 0, 10_000));
  }

  @Test
  void aValueOfAnyLengthIsFound() {
    String longest = "z" + "7 or 2=2 ".repeat(20);
    for (int length = 2; length <= longest.length(); length++) index.add("q", longest.substring(0, length));
    for (int length = 2; length <= longest.length(); length++) {
      String value = longest.substring(0, length);
      assertEquals(List.of("q: " + value), found("(" + value + ")", Look.PIECES));
      assertEquals(List.of("q: " + value), found("(" + value, Look.PIECES));
      assertEquals(List.of("q: " + value), found(value, Look.PIECES));
      assertTrue(index.knows(value));
    }
  }

  @Test
  void aLongValueThatOnlyBeginsLikeTheTextHidesNoShortOne() {
    String query = "1 or 1=1 and price < 100 and name like '%tea%' and color = 'green' order by name";
    index.add("a", "1 or 1=1");
    index.add("b", query + ", price");
    assertEquals(List.of("a: 1 or 1=1"), found("where id = " + query, Look.PIECES));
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
    // One that does not count does not hide a shorter one that does.
    index.add("q", "1 or 11");
    assertEquals(List.of("q: 1 or 11"), found("select * from shop where id = 1 or 11=11", Look.VALUES));
  }

  @Test
  void aPlaceThatTheClientChoseTellsMoreThanItsReturnAddress() {
    index.add("header referer", "http://shop.example/a");
    assertEquals(List.of("header referer: http://shop.example/a"), found("GET http://shop.example/a", Look.PIECES));
    assertFalse(index.holds("://shop.example", true));
    index.add("parameter url", "http://shop.example/a");
    assertEquals(List.of("parameter url: http://shop.example/a"), found("GET http://shop.example/a", Look.PIECES));
    assertEquals(List.of("parameter url: http://shop.example/"), found("GET http://shop.example/b", Look.STRETCHES));
    assertTrue(index.holds("://SHOP.example", true));
  }

  /** Whoever only mentions {@code ../conf} names no file there. Whoever sends it as a value does, and the place that tells the most is named. */
  @Test
  void aClimbCountsWhenSomebodySentItAsSuch() {
    for (String sent : List.of("../conf", "../src")) {
      for (boolean isFirst : new boolean[] {true, false}) {
        var written = new Written();
        if (isFirst) written.addHeader("X-Original-URL", sent);
        written.addParameter("", List.of("see ../conf for more"));
        if (!isFirst) written.addHeader("X-Original-URL", sent);
        var found = new ArrayList<Input>();
        written.all().findEach("conf/shop.xml", Look.PIECES, (text, source, from, to) -> true, (source, from, to) -> found.add(source));
        assertEquals(sent.equals("../conf") ? List.of(new Input("body", sent)) : List.of(), found);
      }
    }
  }

  @Test
  void aFewLettersAreNothingInCommon() {
    index.add("q", "red shoes");
    assertTrue(index.ready().mayShare("<p>Red shoes</p>"));
    assertFalse(index.mayShare("shoes"));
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

  /** Every request names the page from which it comes, and that tells less than a parameter that says the same. Somebody may have searched in between. */
  @Test
  void theMostTellingPlaceCountsWheneverItIsSeen() {
    String sent = "red shoes and blue shoes";
    index.add("header referer", sent);
    assertEquals(List.of("header referer:  blue shoes"), found("the blue shoes!", Look.STRETCHES));
    index.add("parameter q", sent);
    assertEquals("parameter q:  blue shoes", found("the blue shoes!", Look.STRETCHES).get(0));
  }

  /** A recording keeps this, so that somebody can judge again what happened. */
  @Test
  void whatWasSentIsKeptLetterByLetter() {
    index.add("query q", "C:\\Data%20\u00C4");
    index.add(0, 0, 12, "c:/data \u00e4", true);
    assertEquals(List.of(new Input("query q", "C:\\Data%20\u00C4")), List.copyOf(index.sent()));
  }

  @Test
  void aTextIsHeldOnlyWhereSomebodySentIt() {
    index.add("body", "name=report.txt&size=20");
    index.ready();
    for (String sent : List.of("name=report.txt&size=20", "REPORT", "txt", "=")) assertTrue(index.holds(sent, false), sent);
    for (String other : List.of("report.pdf", "name=report.txt&size=200", "xls")) assertFalse(index.holds(other, false), other);
  }

  /** A program writes a file that begins with lines of its own. What it was sent is in there when it is long enough to tell. */
  @Test
  void aLongTextIsFoundInAFileThatHoldsMore() {
    String sent = "Dear Kim, ".repeat(3);
    index.add("body", "Dear");
    index.add("body", sent);
    assertTrue(index.isIn("<p>" + sent + "</p>", 30));
    assertFalse(index.isIn("<p>" + sent + "</p>", 31));
    assertFalse(index.isIn("<p>Dear Lee</p>", 30));
  }

  /** Programs open files all the time. Only somebody who sent a path can have chosen one, and most requests hold none. */
  @Test
  void aTextWithSlashesOrDotsIsNotAlwaysAPath() {
    for (String text : new String[] {"//srv/report.txt", "/srv/report.txt", "C:\\shop\\report.txt", "file=C:/shop/report.txt", "copy /srv/report.txt", "yes/no /srv/report.txt"}) {
      assertTrue(new Written(text).all().namesFiles(), text);
    }
    for (String text : new String[] {
        "my_/srv/report.txt", "/report.txt", "// see below", "yes/no/maybe", "yes / no / maybe", "24/12/2024", "http://example.com/a/b", "https://example.com/a/b", "ws://example.com/a/b", "wss://example.com/a/b",
        "./srv/report.txt", "../srv/report.txt", "~/srv/report.txt", "12:/30/x", "${shop}/srv/report.txt", "$(shop)/srv/report.txt", "my-/srv/report.txt", "{\"page\":\"/help\",\"or\":\"tea/milk\"}",
        "{'page':'/help','or':'tea/milk'}", "/help<br/>", "</b>tea/milk", "/help|tea/milk", "a///"}) {
      assertFalse(new Written(text).all().namesFiles(), text);
    }
    // Every page has an address, and it does not mean this disk.
    var page = new Written();
    page.addPath("/srv/report.txt");
    assertFalse(page.all().namesFiles());
    for (String text : new String[] {"..", "../a", "a/..", "a\\..\\b", "v1..v2 ../a"}) assertTrue(new Written(text).all().goesUp(), text);
    for (String text : new String[] {"v1..v2", "a../b", "Well...", "a.b"}) assertFalse(new Written(text).all().goesUp(), text);
  }

  /** Nobody can fill the memory with values, and what came first is still there. */
  @Test
  void whatThereIsNoRoomForIsLeftOut() {
    for (int i = 0; i < 1 << 20; i++) index.add("n", "" + (char) (i >> 10 | 0x4000) + (char) (i & 1023 | 0x4000));
    assertEquals(-1, index.add("n", "one more"));
    assertTrue(index.knows("\u4000\u4000"));
    assertFalse(index.knows("one more"));
  }

  /** One letter tells nothing. However often somebody sends one, what comes behind it is found. */
  @Test
  void aSingleLetterTakesNoRoom() {
    for (int i = 0; i < 1 << 20; i++) index.add("n", "7");
    index.add("q", "1 or 1=1");
    assertTrue(index.knows("1 or 1=1"));
  }

  @Test
  void aPieceIsFoundWhereverItStandsInWhatWasSent() {
    for (String text : List.of("b = 5", "b = 5 and c = 6", "a = 4 and b = 5", "b = 6", "a = 4 and b = 6")) index.add("a", text);
    assertEquals(List.of("b = 5", "b = 5 and c = 6", "a = 4 and b = 5"), index.around("b = 5").stream().map(Input::text).toList());
  }

  @Test
  void valuesThatBeginAlikeCostNoMoreThanOthers() {
    assertQuick("values that begin alike", () -> {
      for (int i = 0; i < 30_000; i++) index.add("a", "x".repeat(64) + i);
      assertEquals(List.of("a: " + "x".repeat(64) + "29999"), found("(" + "x".repeat(64) + "29999)", Look.PIECES));
      found(("x".repeat(500) + ' ').repeat(400), Look.STRETCHES);
    });
  }

  /** Two quotes stand in a thousand quotes at 999 places. Not all of them are looked at, but nothing they cover may be left out. */
  @Test
  void aValueThatOverlapsItselfExplainsAllThatItCovers() {
    for (String value : List.of("==", "=-=", "==-==-==", "=".repeat(9), "=-".repeat(40))) {
      var index = new Index();
      index.add("q", value);
      for (String begin : List.of("=", "=-", "==-", value)) {
        for (String end : List.of("=", "=-", "==-", value)) {
          for (String middle : List.of("==-", "=-", "-", "===-")) {
            String text = begin.repeat(90) + middle + end.repeat(90);
            var covered = new BitSet();
            var all = new ArrayList<Integer>();
            for (int at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
              covered.set(at, at + value.length());
              all.add(at);
            }
            var explained = new BitSet();
            var places = new ArrayList<Integer>();
            index.ready().find(text, Look.PIECES, (folded, source, from, to) -> true, (source, from, to) -> {
              explained.set(from, to);
              places.add(from);
            });
            assertEquals(covered, explained, value + " in " + text);
            // At both ends of a row something else is near, so none of those may be left out.
            for (int i = 0; i < all.size(); i++) {
              int at = all.get(i);
              int step = i == 0 ? 0 : at - all.get(i - 1);
              boolean isInside = i >= 4 && i + 4 < all.size() && all.get(i - 4) == at - 4 * step && all.get(i + 4) == at + 4 * step;
              if (!isInside) assertTrue(places.contains(at), value + " at " + at + " in " + text);
            }
          }
        }
      }
    }
  }

  @Test
  void aSignThatIsRepeatedCostsNoMoreThanOthers() {
    for (int length : new int[] {40, 63, 64, 500_000}) {
      var index = new Index();
      index.add("q", "=".repeat(length));
      var places = new ArrayList<Integer>();
      assertQuick(length + " signs", () -> index.ready().find("=".repeat(1_000_000), Look.PIECES, (text, source, from, to) -> true, (source, from, to) -> places.add(from)));
      assertTrue(places.size() < 10 + 1_100_000 / length, places.size() + " places for " + length + " signs");
    }
  }

  /**
   * Fails when this thread works on it for more than three seconds. While the machine is busy with something else, it only waits. A
   * copy that can be broken asks for each place whether it is ({@link Broken}). That takes longer, and has a limit of its own.
   */
  static void assertQuick(String what, Runnable work) {
    ThreadMXBean thread = ManagementFactory.getThreadMXBean();
    long before = thread.getCurrentThreadCpuTime();
    work.run();
    long millis = (thread.getCurrentThreadCpuTime() - before) / 1_000_000;
    assertTrue(millis < 3000 || Broken.asked > 0, () -> what + " took " + millis + " ms");
  }
}
