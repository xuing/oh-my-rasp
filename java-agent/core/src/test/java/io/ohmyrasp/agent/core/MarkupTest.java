package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** What the reader of pages finds, however the program writes them. What the judge makes of it is in {@link JudgeTest}. */
class MarkupTest {
  private static final String PAGE = "<!doctype html><title>a <b> c</title><!-- <script>no()</script> --><body onload = \"start(&quot;x&quot;)\">\n"
      + "<a href='javascript:open(%27x%27)'>x</a><a href=/y onclick=go()>y</a><script src=/a.js></script><script>\nvar a = 1 < 2;\n</script><svg><title><p onclick=f()></title></svg>";

  private static List<Show> read(String... pieces) {
    var places = new ArrayList<Show>();
    var page = new Markup(places::add);
    for (String piece : pieces) page.read(piece);
    return places;
  }

  @Test
  void namesWhatABrowserRuns() {
    var texts = read(PAGE).stream().map(Show::text).toList();
    assertEquals(List.of("<body onload = \"start(&quot;x&quot;)\">", "start(\"x\")\"", "javascript:open(%27x%27)", "open('x')'", "<a href=/y onclick=go()>", "go()>",
        "<script src=/a.js>", "<script>\nvar a = 1 < 2;\n</script>", "\nvar a = 1 < 2;\n</script>", "<title><p onclick=f()>"), texts);
  }

  @Test
  void aPageMayComeInAnyPieces() {
    List<Show> whole = read(PAGE);
    for (int cut = 1; cut < PAGE.length(); cut++) assertEquals(whole, read(PAGE.substring(0, cut), PAGE.substring(cut)), PAGE.substring(0, cut));
    assertEquals(whole, read(PAGE.split("")));
  }

  @Test
  void aPlaceIsNamedWhenABrowserActsOnIt() {
    assertTrue(read("<img src=x onerror=f(1)").isEmpty());
    assertTrue(read("<script>f(1)</scrip").isEmpty());
    assertFalse(read("<script>f(1)</script>").isEmpty());
  }

  /** A browser finds a tag only where a letter from a to z follows. */
  @Test
  void aHeartIsNoTag() {
    for (String text : List.of("3", " a", "\u00e9", "\u0080", "=")) {
      assertTrue(read("<" + text + " onclick=f(1)>").isEmpty(), text);
      assertTrue(read("<svg><style>a <" + text + "> b</style>").isEmpty(), text);
    }
    for (String name : List.of("a", "z", "A", "Z", "x-shop")) assertEquals("f(1)>", read("<" + name + " onclick=f(1)>").getLast().text(), name);
  }

  /** Whoever writes much before what matters does not hide it, and nothing fills the memory. */
  @Test
  void nothingIsTooLong() {
    for (int size : new int[] {1 << 20, 5 << 20}) {
      String much = "x".repeat(size);
      for (String before : new String[] {"<img alt='" + much, "<img alt=" + much, "<img " + much, "<" + much, "<!--" + much + "-->", "<title>" + much + "</title>", "<script>" + much + "</script>"}) {
        if (size == 1 << 20 && before.startsWith("<img alt='")) assertEquals("f(1)>", read(before + "' onerror=f(1)>").getLast().text());
        assertEquals("f(1)>", read(before + "'\"><a onclick=f(1)>").getLast().text());
      }
      assertEquals("f(1)>", read("<script>" + much + " a=\"b</script><a onclick=f(1)>").getLast().text());
    }
    assertEquals("f(1)>", read("<a href=\u0001 onclick=f(1)>").getLast().text());
  }
}
