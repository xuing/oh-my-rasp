package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
    return Judge.asked(new Request.Known(written.all(), Caller.NOT_KNOWN, From.FAR, false, false, 0, Request.Cause.NOT_KNOWN), operation, true).choice();
  }

  /** What the client decides when the thread is not at work for him, as far as it knows. */
  private Choice elsewhereIn(Operation operation, boolean bringsFile) {
    return Judge.asked(new Request() {
      @Override
      public Index index() {
        return written.all();
      }

      @Override
      public Caller caller() {
        return Caller.NOT_KNOWN;
      }

      @Override
      public From from() {
        return From.FAR;
      }

      @Override
      public boolean bringsFile() {
        return bringsFile;
      }
    }, operation, false).choice();
  }

  private static Operation start(String... argv) {
    return new Start(List.of(argv), List.of(), null);
  }

  /** Every machine calls itself localhost. Whoever says no more has not sent another thread there, and whoever is served is asked all the same. */
  @Test
  void theNameOfTheMachineAloneSendsNobodyThere() {
    var database = new Connect("tcp://localhost:5432", "127.0.0.1", false);
    assertNull(new AskedTest().sent("query q", "localhost").elsewhereIn(database, false));
    assertNull(new AskedTest().sent("query q", "127.0.0.1").elsewhereIn(new Connect("tcp://127.0.0.1:5432", "127.0.0.1", false), false));
    assertEquals(Choice.CONNECT_INSIDE, new AskedTest().sent("query q", "localhost").in(database));
    assertEquals(Choice.CONNECT_INSIDE, new AskedTest().sent("query q", "localhost:5432").elsewhereIn(database, false));
    assertEquals(Choice.CONNECT_PRIVATE, new AskedTest().sent("query q", "10.0.0.7").elsewhereIn(new Connect("tcp://10.0.0.7:5432", "10.0.0.7", false), false));
  }

  /** Whoever is being served gets it, whatever he wrote. Of the others nobody asked for it. */
  @Test
  void theMemoryIsWrittenDownForWhoeverIsServed() {
    var dump = new UseFile("/tmp/heapdump7431.hprof", UseFile.Use.DUMP, UseFile.Kept.NOT_KNOWN);
    assertEquals(Choice.READ_MEMORY, new AskedTest().sent("path", "/actuator/heapdump").in(dump));
    assertNull(new AskedTest().sent("path", "/actuator/heapdump").elsewhereIn(dump, true));
  }

  @Test
  void aCommandIsTheWorkOfWhoeverSentIt() {
    assertEquals(Choice.START_PROGRAM, new AskedTest().sent("form command", "id").in(start("id")));
    assertEquals(Choice.START_PROGRAM, new AskedTest().sent("form command", "id").elsewhereIn(start("id"), false));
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

  /** The longer text explains the start of the address best, and decides nothing. */
  @Test
  void nobodyHidesWhatHeAsksForBehindMore() {
    var fetches = new Connect("tcp://10.0.0.52:8080", "10.0.0.52", false);
    assertEquals(Choice.CONNECT_PRIVATE, new AskedTest().sent("query host", "10.0.0.52").in(fetches));
    assertNull(new AskedTest().sent("query url", "http://10.0.0.53:8080/run").in(fetches));
    assertEquals(Choice.CONNECT_PRIVATE, new AskedTest().sent("query url", "http://10.0.0.53:8080/run").sent("query host", "10.0.0.52").in(fetches));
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

  private static UseFile writes(String path, String content) {
    return new UseFile(path, UseFile.Use.WRITE, UseFile.Kept.TO_RUN, content);
  }

  /** Visitors name the pages that they look at. Just then somebody puts a new version of the program in its place. */
  @Test
  void whoeverOnlyNamesAPageDoesNotWriteIt() {
    var page = writes("/srv/apps/shop/index.jsp", "<h1><%= 1 + 1 %></h1>");
    for (List<String> names : List.of(List.of("path", "/shop/index.jsp"), List.of("query to", "/shop/index.jsp"), List.of("form text", "where is about.jsp?"))) {
      assertNull(new AskedTest().sent(names.get(0), names.get(1)).elsewhereIn(page, false), names.get(1));
      assertEquals(names.get(1).contains("index") ? Choice.WRITE_RUNNABLE : null, new AskedTest().sent(names.get(0), names.get(1)).elsewhereIn(page, true), names.get(1));
      assertNull(new AskedTest().sent(names.get(0), "/shop/WEB-INF/web.xml").elsewhereIn(writes("/srv/apps/shop/WEB-INF/web.xml", null), false));
    }
    for (List<String> says : List.of(List.of("form text", "<%= 1 + 1 %>"), List.of("query to", "/srv/apps/shop/index.jsp"))) {
      assertNotNull(new AskedTest().sent(says.get(0), says.get(1)).elsewhereIn(page, false), says.get(1));
    }
    assertEquals(Choice.WRITE_RUNNABLE, new AskedTest().sent("query to", "../shop/index.jsp").elsewhereIn(writes("/srv/files/../shop/index.jsp", null), false));
    assertEquals(Choice.WRITE_RUNNABLE, new AskedTest().sent("query name", ".ssh/authorized_keys").elsewhereIn(writes("/root/.ssh/authorized_keys", null), false));
  }

  /** An archive says what to write. The files of an old version, which a server deletes, have the same names. */
  @Test
  void nobodyAsksForADeletionWithAnArchive() {
    var file = new UseFile("/srv/apps/shop/WEB-INF/web.xml", UseFile.Use.DELETE, UseFile.Kept.TO_RUN);
    assertNull(new AskedTest().sent("body", "WEB-INF/web.xml").elsewhereIn(file, true));
    assertEquals(Choice.WRITE_ELSEWHERE, new AskedTest().sent("query file", "/srv/apps/shop/WEB-INF/web.xml").elsewhereIn(file, true));
    var climbed = new UseFile("/srv/files/../apps/shop/WEB-INF/web.xml", UseFile.Use.DELETE, UseFile.Kept.TO_RUN);
    assertEquals(Choice.WRITE_ELSEWHERE, new AskedTest().sent("query file", "../apps/shop/WEB-INF/web.xml").elsewhereIn(climbed, true));
  }

  /** Two people name two of them, and a scanner asks for any that somebody may have forgotten. */
  @Test
  void anApplicationIsTheWorkOfWhoeverNamedIt() {
    var application = writes("/srv/apps/plum.war", null);
    assertEquals(Choice.DEPLOY, new AskedTest().sent("query url", "http://203.0.113.9/plum.war").elsewhereIn(application, false));
    assertEquals(Choice.DEPLOY, new AskedTest().sent("query files", "plum.war,pear.war").elsewhereIn(application, false));
    assertNull(new AskedTest().sent("query url", "/tmp/pear.war").elsewhereIn(application, false));
    assertNull(new AskedTest().sent("path", "/plum.war").elsewhereIn(application, false));
    assertEquals(Choice.DEPLOY, new AskedTest().sent("path", "/files/plum.war").elsewhereIn(application, true));
  }
}
