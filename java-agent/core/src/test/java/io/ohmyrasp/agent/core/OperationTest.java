package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.UseFile.Kept;
import io.ohmyrasp.agent.core.UseFile.Use;
import java.util.List;
import org.junit.jupiter.api.Test;

/** What the agent has to know of an operation before it looks for somebody who asked for it. */
class OperationTest {

  private static UseFile file(String path, Use use) {
    return new UseFile(path, use, Kept.NOT_KNOWN);
  }

  /**
   * People type a command, an address or the name of a file into the settings. It is used when somebody else asks for a page,
   * so that the one who is served then is not the only one who may have chosen it.
   */
  @Test
  void whatStandsInTheSettingsMayComeFromAnEarlierRequest() {
    assertTrue(new Start(List.of("id"), List.of(), null).isKept());
    assertTrue(new Connect("http://example.com/", null, false).isKept());
    assertTrue(new Database("jdbc:h2:mem:t").isKept());
    assertTrue(new Load("/srv/shop/lib/a.jar", false).isKept());
    assertTrue(file("/etc/passwd", Use.READ).isKept());
    assertTrue(file("shop/../../report.txt", Use.READ).isKept());
  }

  /** People write scripts and templates once, and a program runs them for others from then on. */
  @Test
  void whatPeopleKeepInAProductMayComeFromAnEarlierRequest() {
    for (Language language : List.of(Language.TEMPLATE, Language.TEMPLATE_DOUBLED, Language.SCRIPT, Language.JAVA)) assertTrue(new Evaluate("Hello ${user.name}", language).isKept(), language.toString());
  }

  /** A program makes a query or a condition for the one it serves. Without this, everybody who sent the same word would be suspected. */
  @Test
  void whatAProgramMakesForARequestBelongsToThatRequest() {
    assertFalse(new Query("select 1", Language.SQL).isKept());
    assertFalse(new Evaluate("user.name", Language.EXPRESSION).isKept());
    assertFalse(new Create("java.util.Date").isKept());
    assertFalse(file("/srv/shop/report.txt", Use.READ).isKept());
  }

  /** Many servers do their work in another thread, and there nobody is served. Of a file that says nothing it is not worth asking. */
  @Test
  void whatMattersIsComparedWithEverythingThatCameInLately() {
    assertTrue(new Query("select 1", Language.SQL).isTelling());
    assertTrue(new Evaluate("Hello ${user.name}", Language.TEMPLATE).isTelling());
    for (String path : List.of("/etc/passwd", "shop/../../report.txt")) assertTrue(file(path, Use.READ).isTelling(), path);
    for (String path : List.of("/srv/shop/a.jsp", "/home/kim/.bashrc", "/srv/shop/lib/a.jar")) assertTrue(file(path, Use.WRITE).isTelling(), path);
    // Where a server sets an application up as the file says. Elsewhere it is a file like any other.
    for (String path : List.of("shop/a.jsp", "shop/WEB-INF/web.xml")) {
      assertTrue(new UseFile(path, Use.WRITE, Kept.TO_RUN).isTelling(), path);
      assertFalse(file(path, Use.WRITE).isTelling(), path);
    }
    for (String path : List.of("/srv/shop/WEB-INF/web.xml", "/home/kim/.bashrc", "/srv/shop/a.jsp")) assertFalse(file(path, Use.READ).isTelling(), path);
    assertFalse(file("/srv/shop/report.txt", Use.WRITE).isTelling());
  }

  /** When a program did something for nobody, it may do the same again. Of what differs in a value only, that is enough to know. */
  @Test
  void operationsThatDifferInAValueAreAlike() {
    assertEquals(new Query("select a from t where id = 7", Language.SQL).shape(), new Query("select a from t where id = 8", Language.SQL).shape());
    assertNotEquals(new Query("select a from t where id = 7", Language.SQL).shape(), new Query("select a from t where id = 7 or 1", Language.SQL).shape());
    assertEquals(new Connect("http://example.com/a", null, false).shape(), new Connect("http://example.com/a", "93.184.215.14", false).shape());
    assertNotEquals(new Connect("http://example.com/a", null, false).shape(), new Connect("http://example.com/b", null, false).shape());
    // Where a server sends the program on to is for that server to say, each time again.
    assertNotEquals(new Connect("http://example.com/a", "10.0.0.5", true).shape(), new Connect("http://example.com/a", "10.0.0.6", true).shape());
    assertEquals(new Create("java.util.Date").shape(), new Create("java.util.Date").shape());
    assertNotEquals(new Create("java.util.Date").shape(), new Create("java.util.Locale").shape());
  }

  /** A build server writes its script into a new file each time. What is in there is still the same. */
  @Test
  void aScriptIsKnownByWhatIsInIt() {
    String script = "npm ci\nnpm test";
    Object known = new Start(List.of("sh", "-xe", "/tmp/build17.sh"), List.of(), script).shape();
    assertEquals(known, new Start(List.of("sh", "-xe", "/tmp/build18.sh"), List.of(), script).shape());
    assertNotEquals(known, new Start(List.of("sh", "-xe", "/tmp/build17.sh"), List.of(), script + "\nid").shape());
    assertNotEquals(known, new Start(List.of("sh", "/tmp/build17.sh"), List.of(), script).shape());
    assertNotEquals(known, new Start(List.of("sh", "-xe", "/tmp/build17.sh"), List.of("PATH=/tmp"), script).shape());
    // Of two files we read one.
    assertNotEquals(new Start(List.of("sh", "-c", "./a17.sh; ./b.sh"), List.of(), script).shape(), new Start(List.of("sh", "-c", "./a18.sh; ./b.sh"), List.of(), script).shape());
    // Nobody read these.
    assertNotEquals(new Start(List.of("sh", "/tmp/build17.sh"), List.of(), null).shape(), new Start(List.of("sh", "/tmp/build18.sh"), List.of(), null).shape());
    assertEquals(written("/tmp/build17.sh", script), written("/tmp/more/build18.sh", script));
    assertNotEquals(written("/tmp/build17.sh", script), written("/tmp/build17.sh", script + "\nid"));
    for (String place : List.of("/etc/cron.daily/a.sh", "/home/kim/.bashrc", "shop/../../a.sh")) assertNotEquals(written(place, script), written("/tmp/build17.sh", script), place);
    assertNotEquals(written("/srv/shop/a.jsp", "<%= 1 %>"), written("/srv/shop/b.jsp", "<%= 1 %>"));
  }

  private static Object written(String path, String text) {
    return new UseFile(path, Use.WRITE, path.endsWith(".jsp") ? Kept.TO_RUN : Kept.NOT_KNOWN, text).shape();
  }

  /** A word is in the code of most programs, so it is the program's own only where the running method holds it. A whole query is not. */
  @Test
  void aProgramMayKeepItsQueriesAndCommandsInAnotherPlace() {
    String query = "select name from goods";
    sql(query).sends("query sql", query).holds(query).isAllowed();
    start("/usr/bin/report").sends("query command", "/usr/bin/report").holds("/usr/bin/report").isAllowed();
    start("git", "status").sends("query command", "git status").holds("git", "status").isAllowed();
    start("whoami").sends("query command", "whoami").holds("whoami").isBlocked(Choice.START_PROGRAM);
    start("whoami").sends("query command", "whoami").writes("whoami").isAllowed();
  }
}
