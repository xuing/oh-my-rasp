package io.ohmyrasp.agent.core;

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
}
