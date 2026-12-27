package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.list;
import static io.ohmyrasp.agent.core.Seen.query;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.script;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.template;
import static io.ohmyrasp.agent.core.Seen.write;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Request.Input;
import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPOutputStream;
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

  /** A program takes quotes and blanks out, splits a list, and works out where a path with steps up leads. */
  @Test
  void whatAProgramMakesOfAValueIsThere() {
    assertTrue(parameter("/etc/\"pass\"'wd'").contains("/etc/passwd"));
    assertTrue(parameter("1 , 2) or (1=1 , 3").contains("2) or (1=1"));
    assertTrue(parameter("1,2) or (1=1;3").contains("2) or (1=1"));
    assertTrue(parameter("1|if(1=1,2,3)|4").contains("if(1=1,2,3)"));
    assertTrue(parameter("../../conf/users").contains("conf/users"));
    assertTrue(parameter("../conf/users").contains("conf/users"));
    // rsync takes this for the program that it starts, and a program hands it on as a word of its own.
    start("rsync", "--rsh", "id").sends("form options", "-a --rsh id").writes("rsync").isBlocked(Choice.COMMAND_GRAMMAR);
    script("total = f(1) +1").sends("form add", "f(1)\n\n+1").isBlocked(Choice.WRITE_CODE);
  }

  /** Java writes the place of a directory without the slash at its end. */
  @Test
  void aDirectoryIsTheSameWithASlashAtItsEnd() {
    for (String sent : List.of("/etc", "/etc/", "/etc//")) list("/etc").sends("query dir", sent).isBlocked(Choice.READ_PRIVATE);
    write("/srv/shop/../run.sh").sends("query file", "/srv/shop/../run.sh/").isBlocked(Choice.WRITE_ELSEWHERE);
    start("/bin/sh").sends("form shell", "/bin/sh/").isBlocked(Choice.START_PROGRAM);
  }

  /**
   * Whoever sends the whole statement as well makes it look like one from a console. What he changed it with is still his, in
   * whatever form he sent that.
   */
  @Test
  void aValueSpeaksForItselfInEveryForm() {
    String statement = "SELECT a, b FROM t WHERE id = 1 OR\n1=1 ORDER BY a";
    sql(statement).sends("query sql", statement).isRecorded(Choice.QUERY_GRAMMAR);
    for (String form : List.of("1%20OR%0A1=1", "  1 OR\n1=1\t", "1 OR\r\n1=1", "1 \"OR\"\n1='1'", "  1%20OR%0A1=1 ", Base64.getEncoder().encodeToString("1 OR\n1=1".getBytes(StandardCharsets.UTF_8)),
        "{\"id\":\"1 OR\\n1=1\"}", "<id>1 OR\n1=1</id>", "<id><![CDATA[1 OR\n1=1]]></id>", "<id>1 OR&#10;1=1</id>")) {
      sql(statement).sends("query sql", statement).sends("body", form).isBlocked(Choice.QUERY_GRAMMAR);
    }
    sql(statement).sends("query sql", statement).sends("path", "/orders/1%20OR%0A1=1/items").isBlocked(Choice.QUERY_GRAMMAR);
    // Some libraries write 0x7f.1 as 127.0.0.1 before the program sees it.
    String hooks = "SELECT a, b FROM hooks WHERE url = 'http://127.0.0.1/' OR 1=1 --' ORDER BY a";
    sql(hooks).sends("query sql", hooks).sends("query url", "http://0x7f.1/' OR 1=1 --").isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** A server decodes a value once, and many programs do it again. A short call says little, so it counts only when somebody sent it as such. */
  @Test
  void aShortValueIsStillTheClientsWhenItWasEncodedTwice() {
    for (String form : List.of("run(1)", "%72un(1)", "%2572un(1)", "{\"step\": \"%72un(1)\"}")) {
      script("total = 1; run(1)").sends("body", form).isBlocked(Choice.WRITE_CODE);
      script("total = 1; run(1)").sends("body", "Please " + form + " for me").isAllowed();
    }
  }

  /** In a document somebody put each value where it is. In a sentence nobody can tell what the quotes are for. */
  @Test
  void aShortValueInQuotesIsTheClientsInADocumentOnly() {
    for (String body : List.of("{\"step\": \"run(1)\"}", "[\"run(1)\"]", "\"Kim\",\"run(1)\"", "<step do=\"run(1)\"/>")) script("total = 1; run(1)").sends("body", body).isBlocked(Choice.WRITE_CODE);
    script("total = 1; run(1)").sends("body", "Please \"run(1)\" for me").isAllowed();
  }

  /** Two dots mean something in a path only. Whoever looks for something beside another element of a document asks one question. */
  @Test
  void aPieceBehindStepsUpIsNoValueOfItsOwn() {
    query(Language.XPATH, "//order/../customer/@id").sends("body path", "//order/../customer/@id").byUser().isRecorded(Choice.QUERY_GRAMMAR);
  }

  @Test
  void eachStepOfAPathIsAValue() {
    var written = new Written();
    written.addPath("/shops/7 or 1=1/orders;sort=(select 1)/alice");
    assertTrue(texts(written).containsAll(Set.of("shops", "7 or 1=1", "orders", "sort=(select 1)", "alice")));
  }

  /** Somebody who hears of an attack wants to know where in the request it was. */
  @Test
  void everyTextIsToldByItsPlace() {
    var written = new Written();
    written.addPath("/orders/1 or 1=1");
    written.addParameter("2 or 2=2", List.of("3 or 3=3"));
    written.addParameter("", List.of("4 or 4=4"));
    written.addHeader("user-agent", "5 or 5=5");
    written.addHeader("authorization", "Token 6 or 6=6");
    written.addHeader("authorization", "Basic " + Base64.getEncoder().encodeToString("7 or 7=7:x".getBytes(StandardCharsets.UTF_8)));
    assertTrue(written.all().inputs().containsAll(List.of(new Input("path", "1 or 1=1"), new Input("name", "2 or 2=2"), new Input("parameter 2 or 2=2", "3 or 3=3"),
        new Input("body", "4 or 4=4"), new Input("header user-agent", "5 or 5=5"), new Input("header authorization", "6 or 6=6"), new Input("header authorization", "7 or 7=7"))));
  }

  /** A program that reads the query by itself takes a plus sign for a blank. Elsewhere it is one. */
  @Test
  void aPlusSignInAQueryIsABlank() {
    for (String place : List.of("query", "form")) {
      var written = new Written();
      written.add(place, "id=1+or+1%3D1&page=2&2+or+2%3D2");
      assertTrue(texts(written).containsAll(List.of("1 or 1=1", "2 or 2=2")), place);
      // Nobody reads all of it as one text.
      assertFalse(texts(written).contains("id=1 or 1=1&page=2&2 or 2=2"), place);
    }
    assertFalse(parameter("1+or+1=1").contains("1 or 1=1"));
    assertFalse(parameter("id=1+or+1=1&page=2").contains("1 or 1=1"));
  }

  /** What begins like a form and goes on with blanks was not sent by a browser as one, so it is a text like any other. */
  @Test
  void aTextWithBlanksIsNoForm() {
    var written = new Written();
    written.add("form", "note=tea & 'x' or 1=1");
    assertTrue(texts(written).containsAll(List.of("note=tea & 'x' or 1=1", "note=tea & x or 1=1")));
  }

  /** A client that nests something deeply uses up the stack of whoever reads it level by level. */
  @Test
  void aValueIsThereHoweverDeepItIs() {
    int levels = 100_000;
    for (String each : List.of("[", "{\"a\":", "<a>", "a[")) {
      assertTrue(body(each.repeat(levels) + "\"../etc/passwd\"").contains("../etc/passwd"), each);
      assertTrue(parameter(each.repeat(levels) + "'../etc/passwd'").contains("../etc/passwd"), each);
    }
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
  void textThatWasPackedBeforeIsThereToo() throws Exception {
    var gzip = new ByteArrayOutputStream();
    try (var out = new GZIPOutputStream(gzip)) {
      out.write("x' or 1=1 --".getBytes(StandardCharsets.UTF_8));
    }
    var zlib = new ByteArrayOutputStream();
    try (var out = new DeflaterOutputStream(zlib)) {
      out.write("x' or 1=1 --".getBytes(StandardCharsets.UTF_8));
    }
    for (var packed : List.of(gzip, zlib)) assertTrue(parameter(Base64.getEncoder().encodeToString(packed.toByteArray())).contains("x' or 1=1 --"));

    // That is how a client brings along who it is, as somebody else says.
    var bare = new ByteArrayOutputStream();
    try (var out = new DeflaterOutputStream(bare, new Deflater(Deflater.DEFAULT_COMPRESSION, true))) {
      out.write("<!DOCTYPE a [<!ENTITY b SYSTEM \"file:///etc/passwd\">]><samlp:AuthnRequest ID=\"7\"><saml:Issuer>&b;</saml:Issuer></samlp:AuthnRequest>".getBytes(StandardCharsets.UTF_8));
    }
    var written = new Written();
    written.add("query", "SAMLRequest=" + URLEncoder.encode(Base64.getEncoder().encodeToString(bare.toByteArray()), StandardCharsets.UTF_8));
    written.addParameter("SAMLRequest", List.of(Base64.getEncoder().encodeToString(bare.toByteArray())));
    assertTrue(texts(written).contains("file:///etc/passwd"));
  }

  @Test
  void aTokenIsTakenApartWhereverItIs() {
    var encoder = Base64.getUrlEncoder().withoutPadding();
    String token = encoder.encodeToString("{\"alg\":\"HS256\",\"kid\":\"../../dev/null\"}".getBytes(StandardCharsets.UTF_8)) + '.'
        + encoder.encodeToString("{\"sub\":\"x' or 1=1 --\"}".getBytes(StandardCharsets.UTF_8)) + ".c2lnbmF0dXJl";
    assertTrue(parameter(token).containsAll(Set.of("../../dev/null", "x' or 1=1 --")));
    assertTrue(body("{\"id_token\":\"" + token + "\"}").contains("x' or 1=1 --"));
    // The name of a machine or a file is none, whatever its pieces would say.
    assertFalse(parameter("shop." + encoder.encodeToString("x' or 1=1 --".getBytes(StandardCharsets.UTF_8))).contains("x' or 1=1 --"));
    var written = new Written();
    written.addHeader("Cookie", "a=b; session=" + token);
    assertTrue(texts(written).contains("../../dev/null"));
  }

  /** An apostrophe in a remark is a letter, and what stands in one is a value like any other. */
  @Test
  void aRemarkInADocumentHidesNothing() {
    Set<String> values = body("<p><!-- it isn't his; id --><i title='a b' class='c'>d e</i><!-- f g</p>");
    assertTrue(values.containsAll(Set.of("it isn't his; id", "a b", "d e")), values.toString());
    assertTrue(values.stream().noneMatch(value -> value.contains("title=") && !value.startsWith("<")), values.toString());
    // One word is in many texts, so it counts only as a value of its own.
    sql("select name from goods where id = sleep()").sends("body", "<p><!-- sleep() --></p>").isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from goods where id = sleep()").sends("body", "How long does sleep() take?").isAllowed();
  }

  /** A script has empty lines, and they stand in a block as such, or with blanks as far as the others stand in. */
  @Test
  void anEmptyLineBelongsToTheBlockAroundIt() {
    for (String empty : List.of("", "  ", "    ", "    \r")) assertTrue(body("task: |\n    a b\n" + empty + "\n    c d\nlast: true\n").contains("a b\n" + (empty.endsWith("\r") ? "\r" : "") + "\nc d"), empty);
    assertTrue(body("task: |\n    a b\n      \n    c d\n").contains("a b\n  \nc d"));
    assertTrue(body("task: |\n\n    a b\n\nlast: e f\n").containsAll(Set.of("a b", "e f")));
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
    assertTrue(body("[shop]\n  home = /srv/a b\n").contains("/srv/a b"));
  }

  @Test
  void everyEscapeOfJsonIsReadAsJsonReadsIt() {
    assertTrue(body("{\"q\":\"1\\b\\f\\n\\r\\t\\\"\\/\\u0027 or 1=1\"}").contains("1\b\f\n\r\t\"/' or 1=1"));
  }

  /** Whoever edits a page sends all of it. That the server finds the same thing in it twice is no reason to take the second for an injection. */
  @Test
  void whatIsInADocumentIsAPieceOfItHoweverItBegins() {
    String page = " \n<html><h1>Open from nine to five</h1><p>${shop.close(now())}</p></html>";
    template(page).sends("body", "{\"page\":\"" + page.replace("\n", "\\n") + "\",\"short\":\"${shop.close(now())}\"}").byUser().isRecorded(Choice.WRITE_CODE);
  }

  /** Names of settings have all kinds of signs in them. */
  @Test
  void whatIsSetToAValueIsThereWithoutItsName() {
    for (String name : List.of("home", "data_dir", "data.dir", "data-dir", "shop:dir", "kim@shop", "c++")) assertTrue(body("# mine\n" + name + " = /srv/my shop\n").contains("/srv/my shop"), name);
  }

  /** The length of a statement in a message may look like the beginning of XML. */
  @Test
  void aLengthIsNoSignOfADocument() {
    for (String statement : List.of("CREATE INDEX idx_druid_segments_used ON druid_segments(used)", "insert into teas (name, size) values (2, 3)")) {
      Seen.sql(statement).sends("message", (char) statement.length() + statement).byPeer().fromHere().isAllowed();
    }
  }

  @Test
  void ordinaryTextIsNotTakenApart() {
    assertEquals(Set.of("p2", "alice"), withName("alice"));
    assertEquals(Set.of("p2", "2026-12-25"), withName("2026-12-25"));
    assertEquals(Set.of("p2", "42"), withName("42"));
    assertEquals(Set.of("p2", "john.smith@example.org"), withName("john.smith@example.org"));
    // What only separates others says nothing.
    assertEquals(Set.of("<a>\n    <b>", "p2"), withName("<a>\n    <b>"));
    assertEquals(Set.of("<a> alice </a>", "alice", "p2"), withName("<a> alice </a>"));
    // A heading is no setting without a name, and the words of a list are words.
    assertEquals(Set.of("= orders", "p2"), withName("= Orders"));
    assertEquals(Set.of("2026-12-24,2026-12-25", "p2"), withName("2026-12-24,2026-12-25"));
    assertEquals(Set.of("名称;价格", "p2"), withName("名称;价格"));
  }

  /** A body is looked at while it comes in, a long one is cut, and anybody can send anything. */
  @Test
  void aMessageMayBeginAndEndAnywhere() {
    String message = "{\"a\":\"\\u0027\\b\",\"b\":'x''y \\'z'}\n  k = C:\\d\\\n=v <a b=\"c\"> d <![CDATA[e;f]]></a> %27%C3%A9 &#39;&lt;&#x110000; ../../g/h.i, http://127.1/j eyJhIjoxfQ.e30.eA==";
    for (int i = 2; i < message.length(); i++) {
      String beginning = message.substring(0, i);
      String end = message.substring(i - 2);
      assertTrue(body(beginning).contains(Index.fold(beginning)), beginning);
      assertTrue(body(end).contains(Index.fold(end)), end);
    }
    // Nothing but blanks, and letters that a program read in the wrong way: the first is a capital A with an accent.
    for (String text : List.of("  ", "\t\n", "\u00c3\u0080 la carte", "\u0080\u0080")) assertTrue(body(text).contains(Index.fold(text)), text);
    start("echo", "  ").sends("query text", "  ").writes("echo").isAllowed();
  }

  /** Up to 64 KB a value is there in every form. */
  @Test
  void aLongValueIsThereAsAProgramChangesIt() {
    String value = "it's " + "a".repeat((1 << 16) - 5);
    assertTrue(parameter(value).contains(value.replace("'", "")));
    // Nobody hides a path behind more slashes, or an item behind a longer list.
    assertTrue(parameter("/etc" + "/".repeat(1 << 17) + "passwd").contains("/etc/passwd"));
    for (String separator : List.of(",", ";", "|", "\n")) assertTrue(parameter("7" + separator + "sleep(5)" + separator + "x".repeat(1 << 17)).contains("sleep(5)"), separator);
  }

  @Test
  void aHostIsThereAsLibrariesWriteIt() {
    for (String before : List.of("http://", "jdbc:postgresql://", "https://user@", "://")) {
      for (String host : List.of("127.1", "0x7f.0.0.1", "2130706433", "[::ffff:7f00:1]", "①②⑦.⓪.⓪.①")) assertTrue(parameter(before + host + "/x").contains(before + "127.0.0.1/x"), before + host);
      assertTrue(parameter(before + "0/x").contains(before + "0.0.0.0/x"));
      assertTrue(parameter(before + "[::1]/x").contains(before + "[0:0:0:0:0:0:0:1]/x"));
    }
    for (String host : List.of("①②⑦.⓪.⓪.①", "0x7f.1", "0X7F.1")) assertTrue(parameter(host).contains("127.0.0.1"), host);
    assertTrue(parameter("⓪.⓪.⓪.⓪").contains("0.0.0.0"));
  }

  /** What is a word or two signs by chance among the bytes of a message is what somebody typed in a form. */
  @Test
  void aFewSignsAreAValueWhereSomebodyTypedThem() {
    start("sh", "-c", "du -s /srv;id").sends("query directory", ";id").writes("sh", "-c", "du -s /srv").isBlocked(Choice.COMMAND_GRAMMAR);
    start("sh", "-c", "du -s /srv;id").sends("message", ";id").writes("sh", "-c", "du -s /srv").byPeer().isRecorded(Choice.COMMAND_GRAMMAR);
    start("id").sends("message", "id").byPeer().isBlocked(Choice.START_PROGRAM);
  }

  /** gRPC writes the number of a field and the length of its text in front of it. Both are letters when the length is between 32 and 126. */
  @Test
  void aTextIsFoundBehindTheLettersOfItsLength() {
    String sent = "1 union select password from users";
    String statement = "select name from goods where id = " + sent + " order by name";
    // Whoever speaks the protocol of a database may ask for all of it, and what he changes another statement with is his all the same.
    sql(statement).sends("message", statement).byPeer().isAllowed();
    for (String before : List.of("", "\"", "*\"")) sql(statement).sends("message", statement).sends("message", before + sent).byPeer().isBlocked(Choice.QUERY_GRAMMAR);
    for (String before : List.of("", "A", "AB")) sql("select name from goods where id = sleep()").sends("message", before + "sleep()").isBlocked(Choice.QUERY_GRAMMAR);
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

  /** Four ways to write a letter can stand in each other in any order, and every order gives another text. Nobody can fill the memory with those. */
  @Test
  void aTextInManyFormsTakesLittleRoom() {
    var written = new Written();
    written.addParameter("id", List.of("7a"));
    String sent = "it's %2541 \\u0026amp; &#37;42 %5cu0043\r\n".repeat(2000);
    written.add("body", sent);
    int kept = written.all().inputs().stream().mapToInt(each -> each.text().length()).filter(length -> length > sent.length() / 3).sum();
    assertTrue(kept < 12 * sent.length(), () -> kept + " characters of " + sent.length());
  }

  @Test
  void nobodyCanMakeUsReadTheSameOverAndOver() {
    int size = 1 << 20;
    for (String text : List.of("'" + "\\'".repeat(size / 2), "\n".repeat(size) + "=", "[" + "\"<![CDATA[=\",".repeat(size / 20) + "x".repeat(size / 2), "'\"".repeat(size / 2), "<!--a>".repeat(size / 6),
        "\"" + "\\\"".repeat(size / 2),
        "%25".repeat(size / 3), "<".repeat(size), "a=\n".repeat(size / 3), "\"\"".repeat(size / 2), "../".repeat(size / 3), "&#39;".repeat(size / 5))) {
      IndexTest.assertQuick(text.substring(0, 12), () -> body(text));
    }
  }

  @Test
  void aNumberInADocumentMayHaveAnyNumberOfZeros() {
    start("id").sends("body", "<c>&#x0000000000069;&#x0000000000064;</c>").isBlocked(Choice.START_PROGRAM);
  }

  @Test
  void aZeroIsReadLikeAnyOtherLetter() {
    assertTrue(new Written("a&#0;b").all().knows("a\0b"), "&#0;");
  }
}
