package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class WrittenTest {

  private static Set<String> texts(Written written) {
    return written.all().stream().map(Input::text).collect(Collectors.toSet());
  }

  private static Set<String> parameter(String value) {
    var written = new Written();
    written.addParameter("p", List.of(value));
    return texts(written);
  }

  @Test
  void aValueIsThereAsTheProgramMayTakeItUp() {
    assertTrue(parameter("%2e%2e%2fetc%2fpasswd").contains("../etc/passwd"));
    assertTrue(parameter(" 1 OR 1=1 ").containsAll(Set.of("1 OR 1=1", "1 or 1=1")));
    assertTrue(parameter("1 or 1=1 '").contains("1 or 1=1 "));
    assertTrue(parameter("1,2,3) or (1=1").contains("3) or (1=1"));
    assertTrue(parameter("Evil.JSP").contains("evil.jsp"));
    assertTrue(parameter("http://①②⑦.⓪.⓪.①:9200/x").contains("http://127.0.0.1:9200/x"));
    assertTrue(parameter("[::ffff:7f00:1]").contains("127.0.0.1"));
  }

  @Test
  void aValueInsideADocumentInsideAParameterIsThere() {
    // ColdFusion reads a file that is named in a document in the parameter _variables.
    assertTrue(parameter("{\"_metadata\":{\"classname\":\"i/../../proc/self/environ\"}}").contains("i/../../proc/self/environ"));
    assertTrue(parameter("<a href=\"file:///etc/passwd\"><![CDATA[id; ls]]></a>").containsAll(Set.of("file:///etc/passwd", "id; ls")));
    // GeoServer turns the literal of a filter into a literal of its query, and forgets the quote.
    assertTrue(parameter("strStartsWith(name,'x'') = true and 1=(SELECT 1) -- ') = true").contains("x') = true and 1=(SELECT 1) -- "));
    assertTrue(parameter("{\"a\":\"{\\\"b\\\":\\\"cat /etc/shadow\\\"}\"}").contains("cat /etc/shadow"));
  }

  @Test
  void ordinaryTextIsNotTakenApart() {
    assertEquals(Set.of("p", "alice"), withNames("alice"));
    assertEquals(Set.of("p", "2026-12-25"), withNames("2026-12-25"));
    assertEquals(Set.of("p", "john.smith@example.org"), withNames("john.smith@example.org"));
  }

  private static Set<String> withNames(String value) {
    var written = new Written();
    written.add("name", "p2");
    written.addParameter("p2", List.of(value));
    return texts(written).stream().map(text -> text.equals("p2") ? "p" : text).collect(Collectors.toSet());
  }

  @Test
  void cookiesAndTokensAreTakenApart() {
    var written = new Written();
    written.addHeader("cookie", "a=1; lang=../../etc/passwd; t=\"x y\"");
    // {"sub":"id; ls"} as the second piece of a token, and a name with its password.
    written.addHeader("authorization", "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJpZDsgbHMifQ.");
    written.addHeader("authorization", "Basic YWRtaW46eCBvciAxPTE=");
    assertTrue(texts(written).containsAll(Set.of("../../etc/passwd", "x y", "id; ls", "admin", "x or 1=1")), texts(written).toString());
    assertTrue(written.all().contains(new Input("cookie lang", "../../etc/passwd")));
  }

  @Test
  void theLastOfManyValuesIsNotOverlooked() {
    var written = new Written();
    for (int i = 0; i < 20_000; i++) written.addParameter("field" + i, List.of("value" + i));
    written.addParameter("last", List.of("1 or 1=1"));
    assertTrue(texts(written).contains("1 or 1=1"));
  }
}
