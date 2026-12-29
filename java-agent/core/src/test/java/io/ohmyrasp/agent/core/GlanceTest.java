package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** A glance may see too much, but never less than the whole reading does. */
class GlanceTest {
  private static final Pattern NAME = Pattern.compile("[a-z0-9]+(?:[._-]+[a-z0-9]+)*");
  /** Where a client writes something. */
  private static final List<String> PLACES = List.of("parameter url", "query", "form", "path", "body", "header x-shop", "cookie shop", "message", "member url");
  private static final List<String> SAID = List.of("http://stock.internal:8080/a", "stock.internal", "10.0.0.7", "HTTP://10.0.0.7/x?y=1", "select name from goods", "../../conf/shop.xml",
      "/srv/shop/conf/a.xml", "<img src=x onerror=alert(1)>", "a 'stock.internal' b", "10.0.0.5-10.0.0.9", "user:word@stock.internal", "javascript:alert(1)", "1;select 1");
  /** In what else it may stand. */
  private static final List<String> AROUND = List.of("§", "x=1&url=§&y=2", "{\"id\":7,\"url\":\"§\",\"n\":[1,\"b\"]}", "<job id='3'><url>§</url></job>", "url: §\nid: 3\n", "a, §, b", "the shop at § is open",
      "{'url': '§'}", "/jobs/§/start", "[\"§\"]", "url = §\nid = 3", "a=b;c=§;d=e", "<a href=\"§\">it's</a>", "- §\n- b\n");

  private static final Map<String, UnaryOperator<String>> WAYS = new LinkedHashMap<>();

  static {
    WAYS.put("as it is", text -> text);
    WAYS.put("in an address", text -> URLEncoder.encode(text, StandardCharsets.UTF_8));
    WAYS.put("each byte in an address", text -> each(text, c -> String.format("%%%02x", (int) c)));
    WAYS.put("large digits", text -> each(text, c -> String.format("%%%02X", (int) c)));
    WAYS.put("digits that are none", text -> each(text, c -> ".".indexOf(c) < 0 ? String.valueOf(c) : "%2>"));
    WAYS.put("for JSON", text -> text.replace("\\", "\\\\").replace("\"", "\\\"").replace("/", "\\/").replace("\n", "\\n"));
    WAYS.put("each letter for JSON", text -> each(text, c -> String.format("\\u%04x", (int) c)));
    WAYS.put("as Java allows", text -> each(text, c -> String.format("\\uuu%04X", (int) c)));
    WAYS.put("with a sign before each letter", text -> each(text, c -> "bfnrtu".indexOf(c) >= 0 ? String.valueOf(c) : "\\" + c));
    WAYS.put("by numbers", text -> each(text, c -> "&#" + (int) c + ';'));
    WAYS.put("by numbers without an end", text -> each(text, c -> "&#x" + Integer.toHexString((int) c) + (Character.digit(c, 16) >= 0 ? ";" : "")));
    WAYS.put("for XML", text -> text.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;").replace("'", "&apos;"));
    WAYS.put("Base64", text -> Base64.getEncoder().encodeToString(bytes(text)));
    WAYS.put("Base64 for an address", text -> Base64.getUrlEncoder().withoutPadding().encodeToString(bytes(text + "?>")));
    WAYS.put("Base64 in lines", text -> Base64.getMimeEncoder(8, new byte[] {'\r', '\n'}).encodeToString(bytes(text)));
    WAYS.put("Base64 behind bytes that no text has", text -> Base64.getEncoder().encodeToString(bytes("\1" + text + " and more of it")));
    WAYS.put("packed", text -> Base64.getEncoder().encodeToString(packed(text, 0)));
    WAYS.put("packed without a head", text -> Base64.getEncoder().encodeToString(packed(text, 1)));
    WAYS.put("packed in another way", text -> Base64.getEncoder().encodeToString(packed(text, 2)));
    WAYS.put("quotes in the middle", text -> each(text, c -> c == 'o' || c == '0' ? c + "\"\"" : String.valueOf(c)));
    WAYS.put("one quote in the middle", text -> text.replaceFirst("o", "o'"));
    WAYS.put("large", text -> text.toUpperCase());
    WAYS.put("with letters that become ordinary ones", text -> text.replace('k', '\u212A').replace('s', '\u017F').replace('i', '\u0131'));
    WAYS.put("wide", text -> each(text, c -> c > ' ' && c < 127 ? String.valueOf((char) (c + 0xFEE0)) : String.valueOf(c)));
    WAYS.put("other digits and dots", text -> each(text, c -> c >= '1' && c <= '9' ? String.valueOf((char) ('①' + c - '1')) : c == '.' ? "。" : String.valueOf(c)));
    WAYS.put("in two parts", text -> "<![CDATA[" + text.substring(0, text.length() / 2) + "]]><![CDATA[" + text.substring(text.length() / 2) + "]]>");
    WAYS.put("one number", text -> text.replace("10.0.0.7", "167772167"));
    WAYS.put("another number", text -> text.replace("10.0.0.7", "0x0A.7"));
    WAYS.put("in groups", text -> text.replace("10.0.0.7", "[::ffff:a00:7]"));
    WAYS.put("in all eight groups", text -> text.replace("10.0.0.7", "[0:0:0:0:0:FFFF:A00:7]"));
  }

  private static String each(String text, Function<Character, String> way) {
    return text.chars().mapToObj(c -> way.apply((char) c)).collect(Collectors.joining());
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }

  private static byte[] packed(String text, int way) {
    var packed = new ByteArrayOutputStream();
    String longer = text + " " + "and so on ".repeat(3) + new Random(3).ints(60, 'a', 'z').mapToObj(c -> String.valueOf((char) c)).collect(Collectors.joining());
    try (OutputStream out = way == 0 ? new GZIPOutputStream(packed) : new DeflaterOutputStream(packed, new Deflater(9, way == 1))) {
      out.write(bytes(longer));
    } catch (IOException impossible) {
      throw new UncheckedIOException(impossible);
    }
    return packed.toByteArray();
  }

  /** The names in {@code said} that the whole reading finds in {@code text} and the glance does not, and what else it finds. */
  private static List<String> missed(String said, String place, String text) {
    var written = new Written();
    var glance = new Glance(Glance.For.WORDS);
    written.add(place, text);
    glance.add(place, text);
    Index index = written.all();
    var found = index.inputs().stream().flatMap(input -> NAME.matcher(input.text()).results()).map(MatchResult::group).collect(Collectors.toSet());
    var missed = new ArrayList<String>();
    // A quick look at the text gives the first answers, and all of its words the others.
    for (boolean isRead : new boolean[] {false, true}) {
      if (isRead) glance.isHidden();
      NAME.matcher(Index.fold(said)).results().map(MatchResult::group).filter(name -> found.contains(name) && !glance.mayName(name)).forEach(missed::add);
    }
    // An address in numbers is a name, and may be written in another way there.
    if (!said.contains("10.0.0.") && index.inputs().stream().anyMatch(input -> input.text().contains(Index.fold(said))) && !glance.mayHold(said)) missed.add("all of it");
    if (index.goesUp() && !index.glance(Glance.For.PATHS).mayGoUp()) missed.add("a step up");
    if (index.namesFiles() && !index.glance(Glance.For.PATHS).mayNameFiles()) missed.add("a path");
    if (index.mayRun() && !index.glance(Glance.For.SCRIPTS).mayRun()) missed.add("a script");
    return missed;
  }

  /** Goes through each way to write each text in each place, and looks at one in {@code step} of them. */
  private static void lookAtEachWay(int step) {
    int at = 0;
    for (String said : SAID) {
      for (Map.Entry<String, UnaryOperator<String>> way : WAYS.entrySet()) {
        String text = way.getValue().apply(said);
        for (String around : AROUND) {
          for (String place : PLACES) if (at++ % step == 0) assertEquals(List.of(), missed(said, place, around.replace("§", text)), way.getKey() + " in " + place + ": " + around.replace("§", text));
        }
      }
    }
    for (String said : List.of("http://stock.internal:8080/a", "10.0.0.7", "../../conf/shop.xml", "select name from goods")) {
      for (UnaryOperator<String> inner : WAYS.values()) {
        for (UnaryOperator<String> outer : WAYS.values()) {
          for (String around : AROUND.subList(0, 5)) {
            for (String text : List.of(around.replace("§", outer.apply(inner.apply(said))), outer.apply(around.replace("§", inner.apply(said))))) {
              for (String place : List.of("parameter url", "body")) if (at++ % step == 0) assertEquals(List.of(), missed(said, place, text), text);
            }
          }
        }
      }
    }
  }

  @Test
  void everyWordIsSeenHoweverItIsWritten() {
    for (String said : SAID) WAYS.forEach((way, inner) -> assertEquals(List.of(), missed(said, "parameter url", inner.apply(said)), way));
    lookAtEachWay(23);
  }

  /** A glance that was asked one question, and then for all of its words. */
  private static Glance read(Glance.For sought, String place, String text) {
    var glance = new Glance(sought);
    glance.add(place, text);
    glance.mayName("merge");
    glance.isHidden();
    return glance;
  }

  private static void isSeenByBoth(String name, String place, String text) {
    var written = new Written();
    written.add(place, text);
    assertTrue(written.all().inputs().stream().anyMatch(input -> NAME.matcher(input.text()).results().anyMatch(found -> found.group().equals(name))), "the whole reading of " + text);
    assertEquals(List.of(), missed(name, place, text), text);
  }

  /** Each of these is read in a way of its own. */
  @Test
  void whatIsHardToReadIsSeenByBoth() {
    String name = "stock.internal";
    // The first letter or two of a text between programs may say how long it is.
    for (String length : List.of("", "\u000e", "x", "xy")) isSeenByBoth(name, "message", length + "stock.internal/a b");
    // A semicolon ends the number of a letter, or a step of the path.
    isSeenByBoth("shop.xml", "path", "a=b;c=&#x2e&#x2e&#x2f&#x63;&#x6f&#x6e&#x66;&#x2f&#x73&#x68&#x6f&#x70&#x2e&#x78&#x6d&#x6c;d=e");
    // Quotes stand within a name.
    isSeenByBoth(name, "parameter q", "a sto\"'\"ck.internal b");
    // A blank or a sign stands within or before a text in Base64, and one that ends with a sign may be short.
    isSeenByBoth(name, "parameter q", "c3RvY2su aW50ZXJu YWw=");
    isSeenByBoth(name, "query", "+c3RvY2suaW50ZXJuYWw=");
    isSeenByBoth("ab", "parameter q", "YWI=");
    // One byte in eight may be none that a text has, and a letter may take four.
    isSeenByBoth(name, "parameter q", Base64.getEncoder().encodeToString(bytes("\0\0" + name)));
    isSeenByBoth(name, "parameter q", Base64.getEncoder().encodeToString(bytes("\ud83d\ude00".repeat(30) + ' ' + name)));
    isSeenByBoth(name, "parameter q", Base64.getEncoder().encodeToString(bytes(name + " and so on".repeat(60))));
  }

  /** Any character may stand anywhere, those included that are the first ones of another alphabet. */
  @Test
  void noCharacterIsTooMuchForIt() {
    for (char c = 0; c < 0x300; c++) {
      for (String text : List.of("" + c, "ab" + c, c + "ab", "YWJj" + c + "YWJj", "a'" + c + "b", "http://a" + c + "b/")) {
        for (Glance.For sought : Glance.For.values()) assertFalse(read(sought, "body", text).isHidden());
        for (String place : List.of("parameter q", "path", "message")) assertEquals(List.of(), missed("ab", place, text), (int) c + " in " + place);
      }
    }
  }

  /** The mutation check leaves out what takes this long. */
  @Test
  @Tag("thorough")
  void everyWordIsSeenHoweverItIsWrittenAndWherever() {
    lookAtEachWay(1);
  }

  /** What a client shows to log in stands behind a word that says how, and may be a text in Base64. */
  @Test
  void aHeaderIsSeenAsItIs() {
    String said = "stock.internal";
    var headers = Map.of("Authorization", "Basic " + Base64.getEncoder().encodeToString(bytes(said + ":a")), "cookie", "a=1; b=" + said, "X-Shop", said, "Host", said, "x-long", "a".repeat(2000) + ' ' + said, "X-Forwarded-Host", said, "Referer", "http://" + said + '/' + "a".repeat(2000));
    headers.forEach((name, value) -> {
      for (int again = 0; again < 2; again++) {
        var glance = new Glance(Glance.For.WORDS);
        glance.addHeader(name, value);
        assertTrue(glance.mayName(said), name);
        assertFalse(glance.mayName("goods.internal"), name);
        assertEquals(!Request.Input.isOfReturn(name), glance.mayChoose(said), name);
      }
    });
    // There is room for so many, and another one may have been in that place before.
    String first = "goods.internal";
    String second = IntStream.range(0, 100_000).mapToObj(i -> "stock" + i + ".internal").filter(value -> place(value) == place(first)).findFirst().orElseThrow();
    for (String value : List.of(first, second, first)) {
      var glance = new Glance(Glance.For.WORDS);
      glance.addHeader("x-shop", value);
      for (String asked : List.of(first, second)) assertEquals(asked.equals(value), glance.mayName(asked), asked);
    }
    // One that comes again is not read again, and what it says is known at once.
    for (int again = 0; again < 3; again++) {
      var glance = new Glance(Glance.For.WORDS);
      glance.addHeader("x-again", "red shoes for the shop");
      assertEquals(again == 0, !glance.unread.isEmpty());
      assertTrue(glance.mayName("shoes"));
      assertFalse(glance.mayName("10.0.0.7") || glance.mayName("goods"));
    }
    var paths = new Glance(Glance.For.PATHS);
    paths.addHeader("x-file", "../a");
    paths.addHeader("x-file", null);
    assertTrue(paths.mayGoUp());
    var scripts = new Glance(Glance.For.SCRIPTS);
    scripts.addHeader("x-page", "<script>alert(1)</script>");
    assertFalse(scripts.mayRun());
  }

  private static int place(String value) {
    return Hash.mark(Hash.certain(value)) & Glance.HEADERS.length - 1;
  }

  /** For which places it is enough to know the words of a request. */
  @Test
  void aPlaceIsNobodysWhenNobodyNamesIt() {
    var written = new Written();
    written.addHeader("host", "shop.example.org");
    written.add("parameter from", "goods.internal");
    Request typed = new Request.Known(written.all(), Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
    for (String named : List.of("http://goods.internal/a", "gopher://goods.internal/a", "gopher://shop.example.org/a", "goods.internal:7")) assertTrue(new Connect(named, null, false).mayBeDecidedBy(typed), named);
    for (String other : List.of("http://shop.example.org/a", "tcp://shop.example.org:80", "https://stock.internal/goods", "gopher://stock.internal/a")) assertFalse(new Connect(other, null, false).mayBeDecidedBy(typed), other);
    assertTrue(new Load("ldap://goods.internal/a", false).mayBeDecidedBy(typed));
    assertFalse(new Load("ldap://stock.internal/a", false).mayBeDecidedBy(typed));
    // Only of a place can a glance tell that.
    assertTrue(new Connect("http://a", null, false).showsAtAGlance() && new Load("ldap://a/b", false).showsAtAGlance());
    for (Operation other : List.of(new Load("/srv/a.jar", false), new Load("http:///a.jar", false), new Load("http://a/b.so", true), new UseFile("/srv/a", UseFile.Use.READ, UseFile.Kept.NOT_KNOWN), new Query("select 1", Language.SQL))) {
      assertFalse(other.showsAtAGlance(), other.toString());
      assertTrue(other.mayBeDecidedBy(typed), other.toString());
    }
    assertTrue(new Create("a.B").mayBeRepeatedBy(typed));
    assertTrue(new UseFile("/srv/a", UseFile.Use.READ, UseFile.Kept.NOT_KNOWN).isHarmless(null));
    // It is a glance that looks into a text, and nobody has to take the values out of it first.
    assertTrue(new Glance(Glance.For.WORDS).looksInside());
    assertFalse(new Written().looksInside());
    assertTrue(new Written().takes("body") && new Glance(Glance.For.PATHS).takes("body") && !new Glance(Glance.For.SCRIPTS).takes("body"));
  }

  /** So the judge need not ask about both before he passes over a place that nobody names. */
  @Test
  void whatDataMayDecideNobodyHasToExplain() {
    for (Choice choice : Choice.values()) if (choice.when(Author.CONTENT) == Action.ALLOW) assertEquals(Action.ALLOW, choice.when(Author.UNKNOWN), choice.name());
  }

  /** What an engine runs is made of words, and signs between them. The first and the last word may be pieces of longer ones. */
  @Test
  void aTextIsThereWhenAllOfItsWordsAre() {
    var glance = new Glance(Glance.For.WORDS);
    glance.add("body", "Do shop.open(7) or close(it) now!");
    for (String there : List.of("", "x", "xyz", "op.open(7) or clo", "open(7)", "7)", "(it", "...", "(7", " or close(")) assertTrue(glance.mayHold(there), there);
    for (String other : List.of("shop.open(8)", "a b open(7)", "x closed(it)", "(open) sesame (7)")) assertFalse(glance.mayHold(other), other);
  }

  /** An address in numbers may be written in many ways, and each is one of the words. */
  @Test
  void anAddressInNumbersIsAWord() {
    var ways = Map.of("9.1", "9.0.0.1", "0x7f000001", "127.0.0.1", "16777217", "1.0.0.1", "0", "0.0.0.0", "0177.1", "127.0.0.1", "9.9.9.9", "9.9.9.9");
    ways.forEach((written, plain) -> {
      var glance = new Glance(Glance.For.WORDS);
      glance.add("query", "to=" + written + "&n=1");
      assertTrue(glance.mayName(plain) && !glance.mayName("10.0.0.7"), written);
      assertEquals(plain, Address.inNumbers(written));
    });
    for (String other : List.of("stock.internal", "1.2.3.4.5", ".1", "a.1", "")) assertEquals(null, Address.inNumbers(other), other);
    // The number of an article leads nowhere: up to seven digits are an address that begins with a zero.
    for (String number : List.of("7", "81231", "9999999")) {
      var glance = new Glance(Glance.For.WORDS);
      glance.add("query", "id=" + number);
      assertTrue(glance.mayName(number) && !glance.mayName(Address.inNumbers(number)), number);
    }
  }

  /** What was asked before more came in says nothing about that. */
  @Test
  void whatWasReadLaterIsSeenToo() {
    var written = new Written();
    written.add("query", "a=1");
    Index index = written.all();
    assertFalse(index.glance(Glance.For.WORDS).mayName("stock.internal"));
    written.add("body", "stock.internal");
    assertTrue(written.all().glance(Glance.For.WORDS).mayName("stock.internal"));
  }

  /** The bytes of a letter follow each other in every language, and a few strange ones do not make another thing of a text. */
  @Test
  void aTextInBase64MayBeInAnyLanguage() {
    for (String word : List.of("stock.internal", "\u00e9t\u00e9 stock.internal", "\u0905\u0906\u0907\u0908\u0909\u090a stock.internal", "\u9867\u5ba2\u756a\u53f7 stock.internal", "\ud83d\ude00\ud83d\ude01\ud83d\ude02 stock.internal", "\1abcdefg stock.internal", "\1abcdef stock.internal")) {
      for (Base64.Encoder encoder : List.of(Base64.getEncoder(), Base64.getEncoder().withoutPadding())) assertEquals(List.of(), missed("stock.internal", "query", encoder.encodeToString(bytes(word))), word);
    }
    // Two letters are a text when a sign shows that it ends there, and six are one without that.
    for (String[] pair : new String[][] {{"ab", "YWI="}, {"abc.de", "YWJjLmRl"}, {"goods7", "Z29vZHM3"}}) assertEquals(List.of(), missed(pair[0], "query", pair[1]), pair[1]);
    var glance = new Glance(Glance.For.WORDS);
    glance.add("query", "Z29vZHM3 c3RvY2s1x");
    assertTrue(glance.mayName("goods7"));
    assertFalse(glance.mayName("stock5"));
  }

  /** To unpack every word would take much longer than to look at it. */
  @Test
  void anOrdinaryWordSaysNothingInBase64() {
    for (String word : List.of("goods", "session", "Mozilla", "81231", "6f1c2b1e", "2026", "description", "AppleWebKit")) assertFalse(new InBase64(word + " and", 0, word.length() + 4).mayBeText(), word);
    var packed = new InBase64("to c3RvY2s= and", 3, InBase64.end("to c3RvY2s= and", 3));
    assertTrue(packed.mayBeText());
    assertEquals("c3RvY2s".length(), packed.size());
    assertEquals(List.of("stock"), packed.texts());
  }

  /** What a browser and a program send with every request. */
  private static Glance ordinary(Glance.For sought) {
    var glance = new Glance(sought);
    glance.addPath("/shop/goods/81231");
    glance.add("query", "page=7&sort=price&q=red+shoes%2C+large&back=%2Fshop%2Flist");
    for (String[] each : new String[][] {{"page", "7"}, {"sort", "price"}, {"q", "red shoes, large"}, {"mail", "kim@example.org"}, {"note", "It's a gift, please don't write the price"}}) glance.addParameter(each[0], List.of(each[1]));
    glance.addHeader("host", "shop.example.org");
    glance.addHeader("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36");
    glance.addHeader("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7");
    glance.addHeader("referer", "https://shop.example.org/shop/goods/7711?page=3");
    glance.addHeader("cookie", "session=6f1c2b1e-7d6a-4a3e-9b1e-3f0a2b7c9d11; cart=9ac8e1f2b37a; theme=dark");
    glance.addHeader("authorization", "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4MTIiLCJuYW1lIjoiS2ltIiwiaWF0IjoxNzM1Mjc4MzAxfQ.h8Zk3V0qJm2w7Yt5n1RrXc9Lb4Ee6Uu0Aa2Ss8Dd1Ff3Gg5Hh7Jj9Kk1Ll3Zz5Xx7Cc9Vv1Bb3Nn5Mm");
    glance.add("body", "{\"id\":81231,\"name\":\"red shoes\",\"sizes\":[38,39.5],\"note\":\"two pairs\\nas a gift\",\"time\":\"2026-12-27T08:15:30Z\"}");
    return glance;
  }

  @Test
  void anOrdinaryRequestNamesNothingElse() {
    Glance glance = ordinary(Glance.For.WORDS);
    for (String other : List.of("stock.internal", "stock", "10.0.0.7", "192.168.3.4", "localhost", "select", "insert", "example.com", "169.254.169.254")) assertFalse(glance.mayName(other), other);
    assertFalse(ordinary(Glance.For.PATHS).mayGoUp());
    Glance all = Glance.ofAll();
    all.add(glance);
    for (String said : List.of("shop.example.org", "example.org", "kim", "gift")) assertTrue(glance.mayName(said) && all.mayName(said), said);
    // The page from which a request came says nothing about where it goes.
    assertFalse(glance.mayChoose("7711") || all.mayChoose("7711"));
    assertTrue(glance.mayName("7711") && all.mayName("7711"));
    // Another machine may have a longer name that begins like this one.
    assertFalse(glance.mayName("shop.example"));
    // Without the apostrophe there is nothing in it that a browser could run.
    var search = new Glance(Glance.For.SCRIPTS);
    search.add("query", "page=7&sort=price&q=red+shoes%2C+large");
    assertFalse(search.mayRun());
  }

  /**
   * A program does the same for every request, at most with other values. To take each request apart for that would take longer than
   * the work itself.
   */
  @Test
  void anOrdinaryRequestIsNotTakenApartForOrdinaryWork() {
    List<Operation> work = List.of(new Serve("/shop/goods/81231", Serve.By.CLIENT), new Connect("http://stock.internal/api/v1/goods/81231/stock?shop=17", "10.0.0.7", false),
        new Connect("tcp://db.internal:5432", "10.0.0.8", false), new UseFile("/srv/shop/pages/goods.html", UseFile.Use.READ, UseFile.Kept.NOT_KNOWN));
    for (Operation each : work) assertEquals(Verdict.NOTHING, Judge.judge(new Observation.Known(each, List.of(), Set.of(), new Closed(), null, List.of(), List.of(), false)), each.toString());
    for (Operation each : List.of(new Query("select name from goods where id = 81231", Language.SQL), new Evaluate("${goods.name}", Language.TEMPLATE))) assertEquals(Verdict.NOTHING, Judge.judge(new Repeated(each, new Closed())));
  }

  /** What only looks at a request that nobody may take apart. */
  private record Closed() implements Request {
    @Override
    public Index index() {
      throw new AssertionError("the request was taken apart");
    }

    @Override
    public Glance glance(Glance.For sought) {
      var glance = new Glance(sought);
      glance.addPath("/shop/goods/81231");
      glance.add("query", "page=7&sort=price&q=red+shoes%2C+large");
      glance.addHeader("referer", "https://shop.example.org/shop/goods/7711?page=3");
      return glance;
    }

    @Override
    public Caller caller() {
      return Caller.STRANGER;
    }

    @Override
    public From from() {
      return From.FAR;
    }
  }

  /** Something that the program did before when nobody had decided anything. */
  private record Repeated(Operation operation, Request request) implements Observation {
    @Override
    public List<Frame> stack() {
      return List.of();
    }

    @Override
    public boolean holdsNameOf(Frame called, Frame caller) {
      return true;
    }

    @Override
    public Content content() {
      return null;
    }

    @Override
    public List<String> literals() {
      return List.of();
    }

    @Override
    public List<String> runningLiterals() {
      return List.of();
    }

    @Override
    public boolean isUsual() {
      return true;
    }

    @Override
    public boolean isRoutine() {
      return true;
    }

    @Override
    public boolean isBrought() {
      return false;
    }
  }

  /** What was routine for the program is no excuse for somebody who sends all of it, or for code that a database runs. */
  @Test
  void routineExcusesNobody() {
    Request typed = new Request.Known(new Written("SELECT * FROM users").all(), Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
    assertTrue(new Query("SELECT * FROM users", Language.SQL).mayBeRepeatedBy(typed));
    assertTrue(new Query("/* list */ (SELECT * FROM users)", Language.SQL).mayBeRepeatedBy(typed));
    assertFalse(new Query("insert into users values (?)", Language.SQL).mayBeRepeatedBy(typed));
    assertEquals(Choice.KNOWN_ATTACK, Judge.judge(new Repeated(new Query("RUNSCRIPT FROM 'http://192.0.2.9/a.sql'", Language.SQL), typed)).choice());
    assertTrue(new Query("copy goods from program 'id'", Language.SQL).runsCode());
    Request script = new Request.Known(new Written("System.exit(2)").all(), Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
    assertEquals(Choice.WRITE_CODE, Judge.judge(new Repeated(new Evaluate("System.exit(2)", Language.SCRIPT), script)).choice());
    assertEquals(Verdict.NOTHING, Judge.judge(new Repeated(new Evaluate("System.exit(3)", Language.SCRIPT), script)));
  }

  /** Where a glance at the request itself is not enough, its words are taken from what was read. */
  @Test
  void whatWasTakenApartHasTheSameWords() {
    var written = new Written();
    written.add("parameter host", "I");
    written.add("query", "http://stock.internal/a");
    written.addHeader("host", "shop.example.org");
    Glance words = Glance.of(written.all());
    for (String said : List.of("i", "stock.internal", "shop.example.org")) assertTrue(words.mayName(said), said);
    assertTrue(words.mayChoose("stock.internal"));
    assertFalse(words.mayChoose("shop.example.org"));
    assertFalse(words.mayName("j"));
  }

  /** Somebody may send nothing but words, and no two of them the same. */
  @Test
  void theWordsTakeNoMoreRoomThanSomeMegabytes() {
    var all = Glance.ofAll();
    assertFalse(all.mayName("stock.internal"));
    for (int i = 0; i < 8; i++) {
      var one = new Glance(Glance.For.WORDS);
      int from = i * 100_000;
      one.add("body", IntStream.range(from, from + 100_000).mapToObj(number -> Integer.toString(number, 36)).collect(Collectors.joining(" ")));
      assertFalse(one.isHidden());
      assertTrue(one.mayName(Integer.toString(from + 7, 36)));
      assertFalse(one.mayName("stock.internal"));
      all.add(one);
    }
    assertTrue(all.isHidden() && all.mayName("stock.internal"));
    var most = new Glance(Glance.For.WORDS);
    most.add("body", IntStream.range(0, 600_000).mapToObj(number -> Integer.toString(number, 36)).collect(Collectors.joining(" ")));
    assertTrue(most.isHidden() && most.mayName("stock.internal"));
  }

  /** What people write says at a quick look that a name is not there, and each other way to write the name says that it may be. */
  @Test
  void mostQuestionsNeedNoWords() {
    for (String text : List.of("page=7&sort=price&q=red+shoes%2C+large&note=it%27s+a+gift", "50% off, 100%", "Please don't write the price on it, and call +81 761 51 1111 (Kim) <3",
        "{\"customer\":\"Kim O'Hara\",\"items\":[{\"id\":81231,\"name\":\"shoes & socks (large)\",\"picture\":\"/img/goods/red-shoes.jpg\"}],\"note\":\"two\\nlines\\r\\n\\tand\\bmore\\f\",\"back\":\"https:\\/\\/example.org\\/a?b=1&\"}",
        "\u9867\u5ba2\u756a\u53f7 caf\u00e9 \u041f\u0440\u0438\u0432\u0435\u0442")) {
      for (String name : List.of("select", "merge", "stock.internal")) assertFalse(quickly(text, name), name + " in " + text);
    }
    for (String text : List.of("a merge b", "MERGE", "m'er\"\"ge", "m\\\"erge", "mer\\u0067e", "\\merge", "bWVyZ2U=", "x-bWVyZ2UgYQ==", "%6derge", "%256derge", "%25256derge", "\\\\u006derge", "bWVy%5A2U=", "&#109;erge", "mer&amp;ge", "\uFF4Derge", "mer<![CDATA[ge", "a-".repeat(10_000) + "bWVyZ2U=", "%" + "25".repeat(30) + "6derge")) assertTrue(quickly(text, "merge"), text);
  }

  private static boolean quickly(String text, String name) {
    return new Skim(text, new Budget(8L * text.length())).mayHave(name);
  }

  /** The first questions get their answer from the texts. Whoever asks more gets it from the words. */
  @Test
  void textsAreReadWhenMuchIsAsked() {
    Glance glance = ordinary(Glance.For.WORDS);
    for (int i = 0; i < 32; i++) assertFalse(glance.mayName("merge") || glance.unread.isEmpty());
    assertFalse(glance.mayName("delete"));
    assertTrue(glance.unread.isEmpty());
    // Where the text may say so, it is read at once. So it is for an address in numbers.
    for (String asked : List.of("shoes", "10.0.0.7")) {
      var one = new Glance(Glance.For.WORDS);
      one.add("body", "{\"name\":\"red shoes\"}");
      assertEquals(asked.equals("shoes"), one.mayName(asked));
      assertTrue(one.unread.isEmpty());
    }
  }

  /** In Base64 a text begins behind a sign, and a blank is none. */
  @Test
  void aTextInBase64BeginsBehindASign() {
    for (String[] each : new String[][] {{"ab", "0"}, {"a b", "0"}, {" ab", "1"}, {"a-b", "02"}, {"a- b", "03"}, {"-", ""}}) {
      for (int at = 0; at < each[0].length(); at++) assertEquals(each[1].indexOf('0' + at) >= 0, InBase64.begins(each[0], at), each[0] + at);
    }
  }

  /** Of other alphabets only some signs may mean one of our letters. */
  @Test
  void aQuickLookKnowsWhichSignsMayMeanAnother() {
    for (int c = 128; c < 0x10000; c++) {
      String plain = Normalizer.normalize(String.valueOf((char) c), Normalizer.Form.NFKC);
      assertFalse(Glance.mayBeLetter((char) c) && "\u00C0\u00FF\u0386\u1CFF\u3041\u318F\u3400\u9FFF\uAC00\uD7A3".indexOf(c) >= 0);
      if (!Glance.mayBeLetter((char) c)) assertTrue(Index.fold((char) c) >= 128 && plain.chars().allMatch(each -> each >= 128 || each == ' '), Integer.toHexString(c));
    }
  }

  /** Nobody can keep the program waiting with a text that is long or strange. */
  @Test
  @Tag("thorough")
  void itTakesNoLongerThanTheTextIsLong() {
    for (String again : List.of("a/", "a-", "%25", "\\\\", "&#38;", "'a", "YWJj", "YWJj-", "ax=1", "x=1or", "eyJ.", "1.", "::", "\uFF0E\u3002", "a b", "<a>", "http://a.b/", "{\"a\":", "eyJ- ", "fn5-", "Zv-a")) {
      String text = again.repeat(1_000_000 / again.length());
      for (String place : List.of("body", "query", "message", "path")) {
        for (Glance.For sought : Glance.For.values()) assertTimeoutPreemptively(Duration.ofSeconds(4), () -> read(sought, place, text), again + " in " + place + " for " + sought);
      }
    }
  }

  /** Nor is one that is shorter, or that has the same letters elsewhere. Nothing is a letter, too. */
  @Test
  void eachTextHasANumberOfItsOwn() {
    List<String> texts = List.of("", "\0", "\0\0", "\0\0\0\0", "\0\0\0\0\0", "a", "a\0", "\0a", "a\0\0\0", "abcd", "bacd", "acbd", "abdc", "abcde", "abcdef", "abcdefgh", "efghabcd", "abcdefgi");
    assertEquals(texts.size(), texts.stream().map(Hash::certain).distinct().count());
    for (String text : texts) assertEquals(Hash.certain(text), Hash.certain(new StringBuilder(text).toString()));
  }

  /** Of two long texts the sums can be the same whatever the base is, as with this sequence and its mirror image. The headers are not taken for each other. */
  @Test
  void aHeaderIsNotTakenForAnotherOne() {
    String one = "i" + sequence("\u2064", "d");
    String other = "i" + sequence("d", "\u2064");
    assertEquals(Hash.of(one, 0, one.length()), Hash.of(other, 0, other.length()));
    for (String header : List.of(one, other)) {
      var glance = new Glance(Glance.For.WORDS);
      glance.addHeader("x-note", header);
      assertEquals(header.equals(other), glance.mayHold("(id)"));
    }
  }

  /** The sequence of Thue and Morse: what stands there so far, and then the same with the two letters changed over. */
  private static String sequence(String first, String second) {
    return IntStream.range(0, 512).mapToObj(i -> Integer.bitCount(i) % 2 == 0 ? first : second).collect(Collectors.joining());
  }
}
