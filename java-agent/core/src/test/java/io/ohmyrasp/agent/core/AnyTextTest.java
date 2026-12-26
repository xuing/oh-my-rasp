package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.IndexTest.assertQuick;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** When the judgement fails, the agent lets the program go on. So nothing that somebody sends may make it fail. */
class AnyTextTest {

  /** Every operation in which {@code text} stands alone, begins something or ends it. */
  private static List<Seen> operations(String text) {
    var operations = new ArrayList<Seen>(List.of(Seen.start(text), Seen.start("env", text, "id"), Seen.start("sh", "-c", text), Seen.start("sh", "-c", "'" + text + "' \"" + text + '"'), Seen.startWith("PATH=" + text, "id"), Seen.startScript(text, "sh", "/tmp/a.sh"),
        Seen.read(text), Seen.write(text), Seen.write("/srv/webapps/shop/a.jsp", text), Seen.include(text, text), Seen.serve(text), Seen.forward(text),
        Seen.connect(text), Seen.redirect("http://example.com/", text), Seen.resolve(text), Seen.load(text), Seen.loadLibrary(text), Seen.database(text), Seen.assign(text), Seen.create(text)));
    for (Language language : new Language[] {Language.SQL, Language.SQL_BACKSLASH, Language.LDAP, Language.XPATH}) operations.add(Seen.query(language, text));
    operations.addAll(List.of(Seen.evaluate(text), Seen.template(text), Seen.script(text), Seen.path(text), Seen.compile(text)));
    return operations;
  }

  @Test
  void everyTextHasAVerdict() {
    var texts = new ArrayList<String>(List.of(""));
    for (char sign = 0; sign < 128; sign++) texts.addAll(List.of("" + sign, "" + sign + sign, sign + "id", "id" + sign, sign + " id " + sign));
    for (String text : texts) {
      for (Seen seen : operations(text)) assertNotNull(seen.sends("query text", text).judged(), text);
      for (Seen seen : operations(text)) assertNotNull(seen.sends("body", "a report" + text + "id").holds("a report ").interprets(Content.Kind.DOCUMENT, "a report").judged(), text);
    }
  }

  /** What takes minutes helps an attacker as much as what fails. */
  @Test
  void aSignMayBeRepeatedAsOftenAsSomebodyLikes() {
    for (String unit : List.of("'", "\"", "\"\"", "=", "style=\"", "(", "\\", "&", "|", ";", ">", "`", "$(", "\n")) {
      String text = unit.repeat((1 << 12) / unit.length());
      assertQuick("Only " + unit, () -> {
        for (Seen seen : operations("id " + text + " id")) assertNotNull(seen.sends("query text", text).judged());
      });
    }
  }

  /** A shell makes one word of all that touches, however many quotes there are. */
  @Test
  void aWordMayHaveManyPieces() {
    String word = "-" + "'x'".repeat(150_000);
    assertQuick("150,000 pieces", () -> assertNotNull(Seen.start("sh", "-c", "tar cf a.tar " + word).sends("query name", word).judged()));
  }

  /** Each size is asked only when the one before took no time. */
  @Test
  void aStepUpMayBeRepeatedAsOftenAsSomebodyLikes() {
    for (int length : new int[] {1 << 12, 1 << 14}) {
      for (String unit : List.of("../a/", "/../", "..\\a\\", "%2e%2e/a/", "a/../", "../a,")) {
        String sent = unit.repeat(length / unit.length());
        String text = sent.replace("%2e", ".");
        assertQuick(length + " characters of " + unit, () -> {
          for (Seen seen : List.of(Seen.sql("select * from files where name = '" + text + "'"), Seen.read("/srv/files/" + text), Seen.write("/srv/files/" + text), Seen.start("echo", text),
              Seen.start("sh", "-c", "echo '" + text + "'"), Seen.connect("http://example.com/" + text), Seen.read("/srv/a/a/a.txt"))) assertNotNull(seen.sends("query name", sent).judged());
        });
      }
    }
    String many = "../a/".repeat(1 << 14);
    assertQuick("80 KB of ../a/", () -> assertNotNull(Seen.sql("select * from files where name = '" + many + "'").sends("query name", many).judged()));
  }
}
