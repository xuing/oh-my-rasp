package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Request.Input;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class WrittenTest {

  /** Every value in what was written, in one case. */
  private static Set<String> texts(Written written) {
    return written.all().inputs().stream().map(Input::text).collect(Collectors.toSet());
  }

  private static Set<String> parameter(String value) {
    var written = new Written();
    written.addParameter("p", List.of(value));
    return texts(written);
  }

  private static Set<String> body(String text) {
    var written = new Written();
    written.add("body", text);
    return texts(written);
  }

  @Test
  void aValueIsThereAsTheProgramMayTakeItUp() {
    assertTrue(parameter("%2e%2e%2fetc%2fpasswd").contains("../etc/passwd"));
    assertTrue(parameter("%252e%252e%252fetc").contains("../etc"));
    assertTrue(parameter(" 1 OR 1=1 ").contains("1 or 1=1"));
    assertTrue(parameter("1 or 1=1 '").contains("1 or 1=1 "));
    assertTrue(parameter("1,2,3) or (1=1").contains("3) or (1=1"));
    assertTrue(parameter("http://①②⑦.⓪.⓪.①:9200/x").contains("http://127.0.0.1:9200/x"));
    assertTrue(parameter("[::ffff:7f00:1]").contains("127.0.0.1"));
  }

  @Test
  void textInBase64IsThereToo() {
    for (String text : List.of("id; ls", "x' or 1=1 --", "x' or 1=1 -- 日本", "x' or 1=1 -- and more \0")) {
      byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
      assertTrue(parameter(Base64.getEncoder().encodeToString(bytes)).contains(text), text);
      assertTrue(parameter(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)).contains(text), text);
    }
  }

  @Test
  void aValueInsideADocumentInsideAParameterIsThere() {
    // ColdFusion reads a file that is named in a document in the parameter _variables.
    assertTrue(parameter("{\"_metadata\":{\"classname\":\"i/../../proc/self/environ\"}}").contains("i/../../proc/self/environ"));
    assertTrue(parameter("<a href=\"file:///etc/passwd\"><![CDATA[id; ls]]></a>").containsAll(Set.of("file:///etc/passwd", "id; ls")));
    // GeoServer turns the literal of a filter into a literal of its query, and forgets the quote.
    assertTrue(parameter("strStartsWith(name,'x'') = true and 1=(SELECT 1) -- ') = true").contains("x') = true and 1=(select 1) -- "));
    assertTrue(parameter("{\"a\":\"{\\\"b\\\":\\\"cat /etc/shadow\\\"}\"}").contains("cat /etc/shadow"));
    assertTrue(body("{\"q\":\"1\\u0027 or 1=1\\n--\"}").contains("1' or 1=1\n--"));
    assertTrue(body("name = x\r\nhome = /srv/a b\r\n").contains("/srv/a b"));
  }

  @Test
  void ordinaryTextIsNotTakenApart() {
    assertEquals(Set.of("p2", "alice"), withName("alice"));
    assertEquals(Set.of("p2", "2026-12-25"), withName("2026-12-25"));
    assertEquals(Set.of("p2", "john.smith@example.org"), withName("john.smith@example.org"));
    // What only separates others says nothing.
    assertEquals(Set.of("<a>\n    <b>", "<a>", "<b>", "p2"), withName("<a>\n    <b>"));
  }

  private static Set<String> withName(String value) {
    var written = new Written();
    written.addParameter("p2", List.of(value));
    return texts(written);
  }

  @Test
  void cookiesAndTokensAreTakenApart() {
    var written = new Written();
    written.addHeader("cookie", "a=1; lang=../../etc/passwd; t=\"x y\"");
    // {"sub":"id; ls"} as the second piece of a token, and a name with its password.
    written.addHeader("authorization", "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJpZDsgbHMifQ.");
    written.addHeader("authorization", "Basic YWRtaW46eCBvciAxPTE=");
    assertTrue(texts(written).containsAll(Set.of("../../etc/passwd", "x y", "id; ls", "admin", "x or 1=1")), texts(written).toString());
    assertTrue(written.all().inputs().contains(new Input("cookie lang", "../../etc/passwd")));
  }

  @Test
  void nothingHidesBehindManyOthers() {
    var many = new Written();
    for (int i = 0; i < 20_000; i++) many.addParameter("field" + i, List.of("value" + i));
    many.addParameter("last", List.of("com.example.Evil"));
    assertTrue(texts(many).contains("com.example.evil"));

    // Values that take a lot of room when they are decoded do not take it from the last one.
    for (String filler : List.of("\"a%d\",", "\"-- %d\",", "\"\\u0027%%2527&#39;%d\",")) {
      var body = new StringBuilder("[");
      for (int i = 0; body.length() < 900_000; i++) body.append(String.format(filler, i));
      assertTrue(body(body + "\"1\\u0027 or 1=1\"]").contains("1' or 1=1"), filler);
    }
  }

  @Test
  void nobodyCanMakeUsReadTheSameOverAndOver() {
    int size = 1 << 20;
    for (String text : List.of("'" + "\\'".repeat(size / 2), "\n".repeat(size) + "=", "[" + "\"<![CDATA[=\",".repeat(size / 20) + "x".repeat(size / 2), "'\"".repeat(size / 2),
        "%25".repeat(size / 3), "<".repeat(size), "a=\n".repeat(size / 3), "\"\"".repeat(size / 2), "../".repeat(size / 3), "&#39;".repeat(size / 5))) {
      assertTimeout(Duration.ofSeconds(3), () -> body(text), () -> text.substring(0, 12));
    }
  }
}
