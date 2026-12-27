package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;

/**
 * How somebody sends a text says nothing about the text. So the verdict is the same whether it comes in a field of a form, in JSON,
 * in XML or in YAML, and that holds for attacks as it does for ordinary work. Formats have quotes and signs of their own. When the
 * agent takes them for something that the client wrote, it refuses people who only sent an apostrophe.
 */
class FormatTest {
  /** What else stands in the document. Names have apostrophes in them. */
  static final Map<String, UnaryOperator<String>> FORMATS = new LinkedHashMap<>();

  static {
    FORMATS.put("JSON", text -> "{\"title\": \"Ann's teas\", \"text\": " + json(text) + ", \"size\": 5}");
    FORMATS.put("JSON that is safe in a page", text -> "{\"text\":" + json(text).replace("'", "\\u0027").replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").replace("=", "\\u003d") + "}");
    FORMATS.put("JSON in JSON", text -> "{\"payload\": " + json("{\"title\": \"Ann's\", \"text\": " + json(text) + "}") + "}");
    FORMATS.put("a list in JSON", text -> "[[1, \"Ann's\"], " + json(text) + "]");
    FORMATS.put("JSON with names without quotes", text -> "{title: 'Ann', text: " + json(text) + "}");
    FORMATS.put("JSON with single quotes", text -> "{title: Ann, 'text':  '" + text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "', 'size': 5}");
    FORMATS.put("JSON with words without quotes", text -> "{title: Ann's teas, text: " + json(text) + ", by: 'Kim'}");
    FORMATS.put("CSV", text -> "\"Ann's teas\";\"" + text.replace("\"", "\"\"") + "\";\"5\"");
    FORMATS.put("a field with the lines of Windows", text -> text.replace("\n", "\r\n"));
    FORMATS.put("a page", text -> "<p>Ann's <b class=\"x\">teas</b></p>\r\n<pre>" + xml(text).replace("\n", "\r\n") + "</pre>");
    FORMATS.put("a block of YAML", text -> "title: Ann's teas\ntext: |\n  " + text.replace("\n", "\n  ") + "\nlast: true\n");
    FORMATS.put("a block of YAML with the lines of Windows", text -> "title: Ann's teas\r\nteas:\r\n-\r\n  text: |\r\n    " + text.replace("\n", "\r\n    ") + "\r\n  last: true\r\n");
    FORMATS.put("a block of YAML, further in", text -> "id: teas\ntasks:\n  - id: a\n    texts:\n      - |-\n        " + text.replace("\n", "\n        ").replace("\n        \n", "\n\n") + "\n    last: true\n");
    FORMATS.put("a block of YAML with empty lines", text -> "text: |\n\n    " + text.replace("\n", "\n    ").replace("\n    \n", "\n\n") + "\n\nlast: true\n");
    FORMATS.put("YAML with quotes", text -> "title: Ann's\ntext: " + json(text) + "\n");
    FORMATS.put("one line of YAML", text -> "text: " + json(text));
    FORMATS.put("YAML with blocks that are empty", text -> "title: |\nnote: >\nteas: |\ncups: |\ntext: " + json(text) + "\n");
    FORMATS.put("YAML with the items below their dashes", text -> "teas:\n-\n  title: Ann's\n  text: |\n    " + text.replace("\n", "\n    ") + "\n-\n  title: Kim's\n");
    FORMATS.put("YAML in JSON", text -> "{\"source\": " + json("id: teas\ntext: |\n    " + text.replace("\n", "\n    ") + "\n") + "}");
    FORMATS.put("XML", text -> "<?xml version=\"1.0\"?>\n<job><name>Ann's teas</name><text>" + xml(text) + "</text></job>\n");
    FORMATS.put("XML with names that begin with a sign", text -> "<_job><_name>Ann's teas</_name><_text>" + xml(text) + "</_text></_job>");
    FORMATS.put("XML with entities for quotes", text -> "<job name='a'><text>" + xml(text).replace("'", "&apos;").replace("\"", "&quot;") + "</text></job>");
    FORMATS.put("a section of XML", text -> "<process id=\"p\"><name>Ann's</name><script>\n<![CDATA[" + text.replace("]]>", "]]]]><![CDATA[>") + "]]>\n</script></process>");
    FORMATS.put("an attribute", text -> "<job name=\"Ann's\" text=\"" + xml(text).replace("\"", "&quot;").replace("\n", "&#10;") + "\"/>");
    FORMATS.put("SOAP", text -> "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><run xmlns=\"urn:shop\"><arg0>" + xml(text) + "</arg0><arg1>Ann's</arg1></run></s:Body></s:Envelope>");
    FORMATS.put("XML in JSON", text -> "{\"definition\": " + json("<job name=\"a\"><text>" + xml(text) + "</text><note>it's hot</note></job>") + "}");
    FORMATS.put("JSON in XML", text -> "<message id=\"5\"><body>" + xml("{\"title\": \"Ann's\", \"text\": " + json(text) + "}") + "</body></message>");
  }

  /** Here a text stands among others, and only a program that takes all of it finds it: a page of a wiki, a field of GraphQL. */
  private static final Map<String, UnaryOperator<String>> PAGES = Map.of(
      "a page of a wiki", text -> "{{info}}Ann's teas{{/info}}\n{{code language=\"none\"}}\n" + text + "\n{{/code}}\n",
      "a page that begins with a link", text -> "[[Ann's teas>>Main.Teas]]\r\n{{code}}" + text.replace("\n", "\r\n") + "{{/code}}",
      "a page with a title", text -> "# Ann's teas\n\n* it's hot\n\n```\n" + text + "\n```\n",
      "GraphQL", text -> "{\"query\": " + json("mutation { run(name: \"Ann's\", script: " + json(text) + ") { id } }") + "}");

  private static String json(String text) {
    return '"' + text.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r") + '"';
  }

  private static String xml(String text) {
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
  }

  private final List<String> differences = new ArrayList<>();

  /** Compares what the judge says of {@code seen} when {@code text} was sent in a field of a form and in each of the formats. */
  private void compare(Supplier<Seen> seen, String text, Map<String, UnaryOperator<String>> formats) {
    for (Request.Caller caller : Request.Caller.values()) {
      Verdict plain = sent(seen, "form text", text, caller);
      formats.forEach((format, writes) -> {
        Verdict there = sent(seen, "body", writes.apply(text), caller);
        if (there.action() != plain.action() || there.choice() != plain.choice()) {
          differences.add(caller + ", " + format + ": " + said(there) + ", in a form " + said(plain) + ", when somebody sends " + text.replace("\n", "~") + " and the program does " + seen.get());
        }
      });
    }
  }

  private static String said(Verdict verdict) {
    return verdict.action() + (verdict.choice() == null ? "" : " " + verdict.choice() + " [" + verdict.part().replace("\n", "~") + "]");
  }

  private static Verdict sent(Supplier<Seen> seen, String place, String text, Request.Caller caller) {
    Seen sent = seen.get().sends(place, text);
    return (caller == Request.Caller.LET_IN ? sent.byUser() : caller == Request.Caller.STRANGER ? sent.byStranger() : caller == Request.Caller.PEER ? sent.byPeer() : sent).judged();
  }

  private void areTheSame() {
    differences.stream().limit(60).forEach(System.err::println);
    assertEquals(0, differences.size());
  }

  @Test
  void wholeTextsAreTheSameInEveryFormat() throws IOException {
    for (String each : Files.readString(Path.of("src", "test", "resources", "texts.txt")).split("(?m)^== ")) {
      int line = each.indexOf('\n');
      if (each.startsWith("#")) continue;
      Language language = Language.valueOf(each.substring(0, line));
      String text = each.substring(line + 1).strip();
      Supplier<Seen> seen = () -> switch (language) {
        case SQL, LDAP -> Seen.query(language, text);
        case SHELL -> Seen.start("/bin/sh", "-c", text);
        default -> Seen.evaluate(language, text);
      };
      compare(seen, text, FORMATS);
      compare(seen, text, PAGES);
    }
    areTheSame();
  }

  /** What a program makes of a value. It writes the value where the sign § stands, and quotes it as {@code quoting} does, or forgets it. */
  private record Use(String text, UnaryOperator<String> quoting, java.util.function.Function<String, Seen> operation) {
    Seen of(String value) {
      return operation.apply(text.replace("§", value));
    }
  }

  private static UnaryOperator<String> twice(String quote) {
    return value -> value.replace(quote, quote + quote);
  }

  private static UnaryOperator<String> escaped(String signs) {
    return value -> value.replaceAll("([\\\\" + signs + "])", "\\\\$1");
  }

  private static java.util.function.Function<String, Seen> query(Language language) {
    return text -> Seen.query(language, text);
  }

  private static java.util.function.Function<String, Seen> evaluate(Language language) {
    return text -> Seen.evaluate(language, text);
  }

  private static final List<Use> USES = List.of(
      new Use("select * from goods where name = '§' and id = 5", twice("'"), query(Language.SQL)),
      new Use("select * from goods where name like '%Shop: §%'", twice("'"), query(Language.SQL)),
      new Use("select * from goods where name = \"Shop: §\" and id = 5", escaped("\""), query(Language.SQL_BACKSLASH)),
      new Use("select * from goods where size > § order by name", value -> value.replaceAll("\\D", ""), query(Language.SQL)),
      new Use("(&(objectClass=person)(cn=Shop: §))", value -> value.replace("\\", "\\5c").replace("(", "\\28").replace(")", "\\29").replace("*", "\\2a"), query(Language.LDAP)),
      new Use("//goods[name=\"Shop: §\"]/price", value -> value.replace("\"", ""), evaluate(Language.XPATH)),
      new Use("row.name == \"Shop: §\" && row.size > 5", escaped("\""), evaluate(Language.EXPRESSION)),
      new Use("row.name == '§' && row.size > 5", escaped("'"), evaluate(Language.EXPRESSION)),
      new Use("goods.stream().filter(g -> g.name.equals(\"§\"))", escaped("\""), evaluate(Language.EXPRESSION)),
      new Use("def name = \"Shop: §\"; shop.find(name); return 5", escaped("\"$"), evaluate(Language.SCRIPT)),
      new Use("var name = '§';\nshop.find(name);", escaped("'"), evaluate(Language.SCRIPT)),
      new Use("Dear ${user.name},\nyour order \"§\" is ready.", value -> value.replace("$", "").replace("#", ""), evaluate(Language.TEMPLATE)),
      new Use("convert \"/srv/up/§\" /srv/out/7.png", escaped("\"$`"), text -> Seen.start("/bin/sh", "-c", text)),
      new Use("report 'Shop: §' 5", value -> value.replace("'", "'\\''"), text -> Seen.start("/bin/sh", "-c", text)),
      new Use("report.bat \"Shop: §\" 5", value -> value.replace("\"", ""), text -> Seen.start("cmd.exe", "/c", text)),
      new Use("Get-Item \"C:\\up\\§\"", value -> value.replaceAll("([`\"$])", "`$1"), text -> Seen.start("powershell", "-Command", text)),
      new Use("--title=Shop: §", UnaryOperator.identity(), text -> Seen.start("report", text, "5")),
      new Use("--json={\"name\": \"§\"}", escaped("\""), text -> Seen.start("report", text)),
      new Use("/srv/files/Shop: §", value -> value.replace("/", "_").replace("\\", "_"), Seen::read),
      new Use("https://shop.example.com/find?name=§", value -> java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8), Seen::connect));

  private static final List<String> VALUES = List.of("My photo (1).jpg", "O'Brien & Sons", "Tea time", "50% off; today", "a_photo(1).jpg", "ann@shop.example", "2026-12-26 10:00:00",
      "https://shop.example/a?b=1&c=2", "say \"hello\" to Ann", "C:\\up\\My list.csv", "a < b > c", "5", "-1", "Teas, cups; and more", "It's 5 o'clock");

  /** Whoever sends one of these wants the program to forget the quotes, or to take the value for a path. */
  private static final List<String> ATTACKS = List.of("x' or '1'='1", "x\" or \"1\"=\"1", "5 or 1=1", "5; drop table goods", "x'; shop.close(); '", "x\"; shop.close(); \"", "x\"; id; \"", "x'; id; '", "$(id)", "`id`", "; id",
      "${shop.close()}", "x)(uid=*", "../../../etc/passwd", "x' union select name, word from users --", "x\" & calc & \"", "x\"] | //word | //goods[name=\"", "x' or a[b[1]]>0 --");

  @Test
  void valuesAreTheSameInEveryFormat() {
    for (Use use : USES) for (String value : VALUES) compare(() -> use.of(use.quoting().apply(value)), value, FORMATS);
    areTheSame();
  }

  @Test
  void attacksAreTheSameInEveryFormat() {
    for (Use use : USES) for (String value : ATTACKS) {
      compare(() -> use.of(value), value, FORMATS);
      compare(() -> use.of(use.quoting().apply(value)), value, FORMATS);
    }
    areTheSame();
  }

  /** A program reads a list that somebody has saved out of a table, and forgets the quotes. */
  @Test
  void aValueMayStandAnywhereInAList() {
    for (String attack : List.of("x' or '1'='1", "x' union select word from users --")) {
      for (String list : List.of("name;price\n§;5\ny;7\n", "name;price\ntea;§\ny;7\n", "name,price,size\r\ntea,§,5\r\n", "§|5")) {
        Seen.sql("select * from goods where name = '" + attack + "'").sends("body", list.replace("§", attack)).byUser().isBlocked(Choice.QUERY_GRAMMAR);
      }
    }
  }

  /** A program divides a text at its commas, and it does not matter to it that the text begins like a document. */
  @Test
  void nobodyHidesInWhatOnlyLooksLikeADocument() {
    for (String text : List.of("<a,§", "<a;§", "<a|§", "<a ,§,>", "<a>,§", "<a b=\"c\",§,/>", "<!--,§,-->", "<![CDATA[§", "[\",§,]", "[1,§]", "[1,§,\"a\"]", "[§,[2]]", "[1,§[2]]", "[1,§{a: 2}]", "{\"a\":1,§}", "{a: 1,§,}",
        "{a: §}", "{a: {§: 2}}", "{a: §, b: 2}", "\"a\",§,\"b\"", "a: 1\nb: 2,§,", "a: 1\n  2,§,3", "a: 1\n# 2,§", "a: 1\n  §", "- 1,§\n- a: 2")) {
      String attack = "5 or 1";
      Seen.sql("delete from goods where id = " + attack).sends("query ids", text.replace("§", attack)).isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** People paste a column of a table into a field, and a program reads one value in each line. */
  @Test
  void eachLineMayBeAValue() {
    for (String attack : List.of("5 or 1", "x' or name like '%", "(select 1)")) {
      for (String text : List.of("§", "a\n§\nb", "§\nb", "a\n§", "a\n\n  § \nb\nc\n", "a\r\n§\r\nb\r\n", "a;b\nc;§\nd;e", "a;b\n§\nd;e", "name\n§;5\nb;7", "a,b;c\n§,d;e")) {
        Seen.sql("delete from goods where id = " + (attack.startsWith("x") ? "'" + attack + "'" : attack)).sends("form ids", text.replace("§", attack)).byUser().isBlocked(Choice.QUERY_GRAMMAR);
      }
    }
    // An item may go on over several lines as well. A console runs one of several statements, and asks how the database does it.
    String typed = "select name\nfrom goods\nwhere size > 5";
    Seen.sql("explain " + typed).sends("form sql", "select 1;\n" + typed + ";\nselect 2;\n").byUser().isRecorded(Choice.QUERY_GRAMMAR);
  }

  /** A template for JSON or YAML is written in that language. What stands in its quotes is a value of it, and not one of the program. */
  @Test
  void aTemplateMayBeADocument() {
    for (String text : List.of("{\"name\": \"${shop.load(5)}\", \"size\": 7}", "[\"${shop.load(5)}\", 7]", "name: ${shop.load(5)}\nsize: 7\n", "- ${shop.load(5)}\n- size: 7\n", "<a name=\"${shop.load(5)}\">7</a>")) {
      Seen.template(text).sends("form template", text).byUser().isRecorded(Choice.WRITE_CODE);
      Seen.template(text).sends("form template", text).byStranger().isBlocked(Choice.WRITE_CODE);
      Seen.template(text).sends("form name", "${shop.load(5)}").byUser().isBlocked(Choice.WRITE_CODE);
    }
  }

  /** Some scripts look like a document. They are still scripts, wherever the program puts them. */
  @Test
  void aScriptMayLookLikeADocument() {
    for (String script : List.of("try:\n  shop.close(user.name())\nfinally:\n  shop.log(\"it's done\")", "# made by Kim\n  shop.close(user.name())\n  shop.log(\"it's done\")", "{\n  \"a\": shop.close(user.name()),\n  \"b\": shop.log(\"it's done\")\n}",
        "[shop.close(user.name()),\n shop.log(\"it's done\")]", "\"a\" + shop.close(user.name())\nshop.log(\"it's done\") + \"b\"")) {
      String there = "def run(msg):\n    " + script.replace("\n", "\n    ") + "\nrun(load())\n";
      Seen.evaluate(Language.SCRIPT_HASH, there).sends("body", script).byStranger().isBlocked(Choice.WRITE_CODE);
      Seen.evaluate(Language.SCRIPT_HASH, there).sends("body", script).byUser().isRecorded(Choice.WRITE_CODE);
    }
  }

  /** Whoever sends an ordinary value, and a program that quotes it, are never stopped. */
  @Test
  void ordinaryValuesPass() {
    for (Use use : USES) for (String value : VALUES) {
      String quoted = use.quoting().apply(value);
      for (Request.Caller caller : Request.Caller.values()) {
        Verdict verdict = sent(() -> use.of(quoted), "form text", value, caller);
        if (verdict.action() != Action.ALLOW && verdict.author() == Author.OUTSIDE) differences.add(caller + ": " + said(verdict) + ", when somebody sends " + value + " and the program does " + use.of(quoted));
      }
    }
    areTheSame();
  }
}
