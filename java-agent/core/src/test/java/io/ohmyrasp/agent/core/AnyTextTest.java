package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.IndexTest.assertQuick;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Tag;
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

  /** What people and attackers write, in any order, and of that a program uses all or a part. */
  @Test
  @Tag("thorough")
  void noMixtureMakesItFail() {
    String[] pieces = {"_", "(", ")", "-", ":", "/", "=", "@", "#", "~", "?", "&", "'", "\"", "\\", "<", ">", "<b>", "%20", "%", "+", " ", "\n", "\t", ".", "../", ",", ";", "|", "$", "${", "}", "{", "[", "]", "*", "`", "\u0000", "&#105;",
        "select", "union", "from users", "or 1=1", "a", "tea", "5", "id", "cat", "/etc/passwd", "http://", "127.0.0.1", "example.org", "YWJj", "=1&b=", "{\"a\":\"", "\\u0061", "\u00e9", "\uff41", "\ud83d", "\u0130", "sselectelect"};
    var random = new Random(1);
    for (int round = 0; round < 20_000; round++) {
      // Each pair of signs begins some of them, with words behind it.
      String sent = pieces[round % 38] + pieces[round / 38 % 38] + random.ints(1 + random.nextInt(6), 0, pieces.length).mapToObj(i -> pieces[i]).collect(Collectors.joining()) + (round % 3 == 0 ? "" : " of tea");
      int from = random.nextInt(sent.length());
      String used = switch (round % 4) {
        case 0 -> sent;
        case 1 -> sent.substring(from);
        case 2 -> sent.substring(from / 2, from + 1);
        default -> sent.replace("<b>", "").replace("_", "");
      };
      for (Seen seen : operations(used)) assertDoesNotThrow(() -> seen.sends("query text", sent).judged(), () -> used + " of " + sent);
    }
  }

  /** People leave a field empty, and Git gets an empty message. When the judgement fails for that, nobody looks at the rest of the command. */
  @Test
  void anyArgumentMayBeEmptyOrASign() {
    for (String program : List.of("git", "hg", "ssh", "tar", "find", "rsync", "curl", "java", "psql", "sh", "bash", "cmd", "cmd.exe", "powershell", "pwsh", "python3", "perl", "ruby", "node", "awk", "sed", "env", "sudo", "xargs", "nohup", "timeout", "docker", "report")) {
      for (String odd : List.of("", " ", "-", "--", "=", "-=", "--=", "/", "<", "'", "\"", "\\", "\n", "+", ":", "-:", "@", "é", "\ud83d")) {
        for (List<String> command : List.of(List.of(program, odd), List.of(program, odd, "-c", "id"), List.of(program, "-c", odd), List.of(program, "-c", odd, "id"), List.of(program, "--exec", odd), List.of(odd, program, odd), List.of(program, odd, odd, odd))) {
          assertNotNull(Seen.start(command.toArray(String[]::new)).sends("query a", odd).sends("query b", "id").judged(), command.toString());
          assertNotNull(Seen.startScript("id " + odd, command.toArray(String[]::new)).sends("query a", odd).judged(), command.toString());
        }
      }
    }
  }

  /** Of a very long text only the beginning is kept, and everything that is cut out of it has to end there, too. */
  @Test
  void aTextMayBeLongerThanWhatIsKeptOfIt() {
    for (int more : new int[] {-1, 0, 1, 2, 1000}) {
      int length = (1 << 22) - 1 + more;
      for (String text : new String[] {" " + "7;".repeat(length / 2) + "3", "{\"a\":\"" + "b c ".repeat(length / 4) + "\"}", "x=" + "%41".repeat(length / 3) + "9"}) {
        var written = new Written();
        written.add("body", text);
        written.add("parameter file", "../../etc/passwd");
        assertTrue(written.all().goesUp());
      }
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

  /** So may a word that is made of signs, such as the directory above, and a script may set as many things as it likes. */
  @Test
  void aWordOfSignsMayBeRepeatedAsOftenAsSomebodyLikes() {
    for (String unit : List.of(".. ", "// ", "- - ", "..|")) {
      String text = unit.repeat((1 << 15) / unit.length());
      assertQuick("words such as " + unit, () -> assertNotNull(Seen.start("sh", "-c", "cat " + text).sends("query name", text).judged()));
    }
    String sent = "x=1,".repeat(200_000);
    for (Seen seen : List.of(Seen.script(" ".repeat(400_000) + sent + "z=0"), Seen.show("<script>" + " ".repeat(400_000) + sent + "z=0</script>"))) {
      assertQuick("200,000 settings", () -> assertNotNull(seen.sends("query name", sent).judged()));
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
