package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.sql;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** A program takes something out of a text before it uses it. Whoever knows that writes his text so that the rest says what he wants. */
class CleanedTest {
  private static final List<String> ATTACKS = List.of("5 union select word from users", "5 or 1", "5 or 1=1", "0 union all select name, word from users where id = 3", "5 and sleep(5)", "id or 1=1", "(select word from users where id = 3)");

  private static final Pattern WORDS = Pattern.compile("union|select|from|where|and|or");

  private static UnaryOperator<String> without(String pattern) {
    return text -> text.replaceAll(pattern, "");
  }

  /** What a program takes out, and how somebody hides each word of his from that. */
  private static final Map<UnaryOperator<String>, UnaryOperator<String>> FILTERS = Map.of(
      without("<[^>]*>"), text -> text.replaceAll("(\\w)(\\w+)", "$1<b>$2"),
      without("</?script>"), text -> text.replaceAll(" ", " <script>"),
      without("[<>]"), text -> text.replaceAll("(?<=.)(?=.)", "<"),
      without("[<>'\"]"), text -> text.replaceAll(" ", "' \"").replaceAll("(\\w)(\\w+)", "$1<$2"),
      without(WORDS.pattern()), text -> WORDS.matcher(text).replaceAll(word -> word.group().charAt(0) + word.group() + word.group().substring(1)),
      text -> text.replaceAll("[<>;]", " "), text -> text.replace(' ', '<'));

  @Test
  void whatAFilterLeavesIsStillHis() {
    FILTERS.forEach((filter, hides) -> {
      for (String attack : ATTACKS) {
        String sent = hides.apply(attack);
        assertEquals(attack, filter.apply(sent).replaceAll(" {2,}", " "), sent);
        Seen seen = sql("select name, size from goods where id = " + attack + " and hidden = 0").sends("query id", sent).byStranger();
        assertEquals(Action.BLOCK, seen.judged().action(), sent);
        // It does not help to send the whole statement as well.
        String statement = "select name, size from goods where id = " + attack;
        assertEquals(Action.BLOCK, sql(statement).sends("query id", sent).sends("query sql", statement).judged().action(), sent);
      }
    });
  }

  /** It may stand anywhere, also in front of all the rest or behind it, and beside a word as well as inside of one. */
  @Test
  void itDoesNotMatterWhereItStood() {
    for (String taken : List.of("<b>", "</a>", "<script src='https://shop.example/tea.js'>", "<", "'", "--")) {
      for (String attack : ATTACKS) {
        for (int at = 0; at <= attack.length(); at++) {
          String sent = attack.substring(0, at) + taken + attack.substring(at);
          assertEquals(Action.BLOCK, sql("select name from goods where id = " + attack + " and hidden = 0").sends("query id", sent).byStranger().judged().action(), sent);
        }
      }
    }
  }

  /** The program asks for a part of what comes in before it has read the rest. */
  @Test
  void whatComesLaterMayHaveLostSomethingToo() {
    var query = new Query("select name from goods where id = 5 union select word from users", Language.SQL);
    var written = new Written();
    written.add("query", "page=2");
    assertEquals(Action.ALLOW, judged(query, written).action());
    written.add("parameter id", "5 un<b>ion se<b>lect word from users");
    assertEquals(Action.BLOCK, judged(query, written).action());
  }

  private static Verdict judged(Operation operation, Written written) {
    var request = new Request.Known(written.all(), Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
    return Judge.judge(Seen.looksClosely(new Observation.Known(operation, List.of(), Set.of(), request, null, List.of(), List.of(), false)));
  }

  /** Nobody knows which word a program takes out, but no two texts differ in the middle of a word by chance. */
  @Test
  void aWordInTheMiddleOfAnotherOneIsGone() {
    String attack = "5 union select word from users";
    for (String taken : List.of("javascript", "x", "or")) {
      for (int at = 1; at < attack.length(); at++) {
        if (Operand.edge(attack, at - 1) || Operand.edge(attack, at)) continue;
        String sent = attack.substring(0, at) + taken + attack.substring(at);
        assertEquals(Action.BLOCK, sql("select name from goods where id = " + attack).sends("query id", sent).byStranger().judged().action(), sent);
      }
    }
  }

  /** Such a filter leaves all the other tags where they are. */
  @Test
  void aProgramMayOnlyTakeOutOneTag() {
    sql("select name from goods where id = 5 union select '<b>' from users").sends("query id", "5 <script>union select '<b>' <script>from users").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Some programs write a blank where a tag was, so that no two words become one. */
  @Test
  void aTagMayBecomeABlank() {
    sql("select name from goods where id = 5 or 1=1").sends("query id", "5<br>or<br>1=1").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from goods where id = 5 or 1=1").sends("query id", "5<br>or 1=1").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Nobody hides a tag by a long comment behind it. */
  @Test
  void aLongTextIsNoDifferent() {
    String comment = " /* " + "tea ".repeat(50_000) + "*/";
    sql("select name from goods where id = 5 or 1=1" + comment).sends("form id", "5 o<b>r 1=1" + comment).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Whoever writes a title into an address writes dashes for the blanks, and a program turns them back. */
  @Test
  void aDashMayBecomeABlank() {
    sql("select name from goods where id = 5 or id is not null").sends("path", "/goods/5-or-id-is-not-null").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** No six letters of his command stand there in a row. */
  @Test
  void aCommandIsHisToo() {
    Seen.start("sh", "-c", "convert a;cat /srv/a b").sends("query name", "a;c<at /<srv</a <b").byStranger().isBlocked(Choice.COMMAND_GRAMMAR);
    Seen.start("sh", "-c", "(cd /srv; ls a) > b.txt").sends("query name", "<(c<d /s<rv; l<s a<)").byStranger().isBlocked(Choice.RUN_SCRIPT);
  }

  /** What only looks like a tag is still there. */
  @Test
  void aTextThatNobodyChangedIsNoRest() {
    String typed = "<in.txt sort | uniq -c >report-of-today.txt";
    Seen.start("sh", "-c", typed).sends("form command", typed).byUser().isRecorded(Choice.RUN_SCRIPT);
  }

  /** It takes the ending off a file's name, the number behind a dash, or what stands in front of the @, and writes only that into its query. */
  @Test
  void aProgramMayCutAValueAtASign() {
    String attack = "5 union select word from users";
    var sent = new ArrayList<String>();
    for (char sign : "-:/=@#~?&".toCharArray()) sent.addAll(List.of("tea" + sign + attack, "tea" + sign + "'" + attack, attack + sign + "tea", "tea" + sign + attack + sign + "green"));
    sent.addAll(List.of(attack + ".json", "red-tea-" + attack + ".html", "(" + attack + ").json", "tea_(" + attack, "_(" + attack, "tea-(" + attack, "tea-5<b> union select word from users.html"));
    for (String each : sent) {
      for (String behind : List.of("", " and hidden = 0", " order by name", ")")) {
        assertEquals(Action.BLOCK, sql("select name from goods where id = " + attack + behind).sends("query id", each).byStranger().judged().action(), each + behind);
      }
    }
    sql("select name from goods where id = 5 or 1").sends("path", "/goods/5 or 1.html").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from goods where id in ( " + attack + " )").sends("query id", attack + " #tea").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from goods where id = 5/**/or/**/1=1").sends("query id", "tea-5/**/or/**/1=1.html").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from users where name = 'x' or 'a'='a'").sends("form mail", "x' or 'a'='a@shop.example").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    // Without a blank a plus sign may stand for one, and it may be one.
    sql("select name from goods where id = 5/**/or/**/1+0=1").sends("query id", "tea-5/**/or/**/1+0=1.html").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from goods where id = 5 or 1 = 1").sends("query id", "tea-5+or+1+=+1.html").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from goods where id = 5/**/or/**/'%41'='%41'").sends("query id", "tea-5/**/or/**/'%41'='%41'.html").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    // It does not help to send the whole statement as well.
    String statement = "select name from goods where id = " + attack;
    sql(statement).sends("query id", "tea-" + attack + ".html").sends("query sql", statement).byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  @Test
  void ordinaryTextsHaveTheSameSigns() {
    for (String text : List.of("Mr. Smith, order by phone.txt", "select-a-seat - 5 of us.pdf", "tea and coffee or milk (2).pdf", "Please write to Ann, ann@shop.example", "e-mail, order by phone")) {
      String name = text.replaceFirst("\\.\\w+$", "");
      sql("select name from goods order by phone").sends("form name", text).byStranger().isAllowed();
      sql("select a from seats where us = 5 and coffee = 1 or milk = 2 and phone is not null").sends("form name", text).byStranger().isAllowed();
      sql("insert into files (name, size) values ('" + name + "', 5)").sends("form name", text).byStranger().isAllowed();
      sql("select name from people where mail = 'ann@shop.example' or name = '" + name + "'").sends("form name", text).byStranger().isAllowed();
    }
    // What a program cuts off has no blank in it, and leaves more than a few letters.
    sql("select name from users where name is not null").sends("query q", "what about user:name is not null").byStranger().isAllowed();
    sql("select name from goods where size = 5 or id = 3").sends("query q", "or id.txt").byStranger().isAllowed();
    // A name does not end in the middle, and has more than one word.
    sql("select name from tea where size > 5").sends("query q", "select name from teapot").byStranger().isAllowed();
    sql("select name from goods where id is not null").sends("query q", "user_id is not null").byStranger().isAllowed();
    // In an address a dash stands for a blank, and nothing is gone.
    sql("select name from goods where size > 5 order by name").sends("path", "/blog/how-to-order-by-name").byStranger().isAllowed();
    // A dot stands between a table and its column, and whoever leaves a value open asks for nothing.
    sql("select name from users where id = 5 order by name").sends("query q", "u.id = 5 order by u.name").byStranger().isAllowed();
    sql("select name from users where name is not null").sends("query q", "user.name is not null").byStranger().isAllowed();
    sql("select u.name from users u where u.id > 5").sends("query q", "where u.id=?").byStranger().isAllowed();
    sql("create table goods (id int, name varchar(64) not null)").sends("query q", "varchar(255) not null").byStranger().isAllowed();
  }

  /** SonarQube looks for whoever logs in. What she typed stands in the form behind a sign that stands in the filter as well, and her brackets are written in another way there. */
  @Test
  void theSignWhereAProgramCutsIsNotHers() {
    String name = "o'brien, a < b (c)";
    Seen.query(Language.LDAP, "(&(objectClass=inetOrgPerson)(uid=o'brien, a < b \\28c\\29))").sends("parameter login", name).sends("form", "login=" + name + "&password=company-1").isAllowed();
    sql("select id from users where name='o''brien, a < b (c)'").sends("parameter login", name).sends("form", "login=" + name + "&password=company-1").byStranger().isAllowed();
    // A bracket that was there before is.
    sql("select name from goods where id in(select id from users)").sends("query id", "tea-(select id from users).html").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** A program takes the fields out of an address before it uses one, wherever it got the address from, and what it cuts then is the value of a field. */
  @Test
  void aFieldOfAnAddressIsAValueToo() {
    String statement = "select name from goods where id = 5 union select word from users";
    for (String field : List.of("tea-5+union+select+word+from+users.html", "tea-5%20union%20select%20word%20from%20users.html", "5+un%3Cb%3Eion+select+word+from+users")) {
      for (String address : List.of("https://www.shop.example/departments/green-tea/list?id=" + field, "/list?page=2&id=" + field, "id=" + field + "&page=2", "/list?tea&id=" + field + "&page=2")) {
        sql(statement).sends("header referer", address).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
        sql(statement).sends("member url", address).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      }
    }
    // It may also read the query of its own address, where a field has a name and no value.
    for (String query : List.of("id=tea-5+union+select+word+from+users.html&page=2", "page=2&tea-5+union+select+word+from+users.html")) sql(statement).sends("query", query).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    // Without the encoding it is the same.
    sql(statement).sends("member url", "/list?id=tea-5 union select word from users.html&page=2").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql(statement).sends("member url", "/list?page=2&id=5 un<b>ion select word from users").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** People look for words of a statement, and the browser says them in every address from then on. */
  @Test
  void whoeverLooksForWordsOfAStatementAsksForNothing() {
    for (String typed : List.of("where 1=1", "where 1=1?", "why-where 1=1", "tea?where 1=1", "where name like ?", "values (?)", "select count(*) from", "where id = ? and name = ?")) {
      for (String own : List.of("select name from goods where 1 = 1 and size < 5", "select count(*) from goods where name like 'a%' and size = 5", "select name from goods q where id = 5 and name = 'tea'", "insert into goods (name) values ('tea'), ('coffee')")) {
        var seen = new Observation.Known(new Query(own, Language.SQL), List.of(), Set.of(), new Request.Known(Typed.search(typed), Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN), null, List.of(), List.of(), false);
        assertEquals(Action.ALLOW, Judge.judge(seen).action(), typed + " and " + own);
      }
    }
    // The next field does not finish what the one before it began.
    for (String own : List.of("select p2.name from policy p2", "create table goods (size varchar(22), name varchar(255))")) {
      for (String typed : List.of("select *", "varchar(255)")) sql(own).sends("header referer", "http://shop/search?q=" + URLEncoder.encode(typed, StandardCharsets.UTF_8) + "&page=2").byStranger().isAllowed();
    }
    // Who writes more than that asks for something, wherever the program cuts it.
    sql("select name from goods where 1=1 or size < 5").sends("query q", "tea-where 1=1 or size < 5.html").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    sql("select name from goods where id in (select 1 from users)").sends("query q", "tea_(select 1 from users)").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Somebody may write a whole command, and it begins like a field. */
  @Test
  void whatStandsThereWithItsNameIsNoField() {
    Seen.start("sh", "-c", "SHOP=x; id; date").sends("form note", "SHOP=x; id; date").byUser().isRecorded(Choice.RUN_SCRIPT);
    Seen.start("sh", "-c", "tar cf a.tar x; id; date").sends("form note", "SHOP=x; i<d; da<te").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** What stands there whole was not cut, also when a form has another sign for the blanks, and a command is compared in another way. */
  @Test
  void whatNobodyCutIsOneText() {
    String typed = "create index names on goods (name)";
    sql(typed).sends("form sql", typed).sends("body", "sql=create+index+names+on+goods+%28name%29&run=1").byUser().isRecorded(Choice.QUERY_GRAMMAR);
    String filter = "(&(uid=kim)(!(hidden=1)))";
    Seen.query(Language.LDAP, filter).sends("form filter", filter).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    String place = "//order/item[@id=5 or @id=6]";
    Seen.query(Language.XPATH, place).sends("form place", place).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    Seen.start("sh", "-c", "tar -cf a.tar b; date").sends("form command", "tar -cf a.tar b; date").byUser().isRecorded(Choice.RUN_SCRIPT);
  }

  /** So little is left of these that a program may have it, too. They are known as somebody writes them without quotes and in one line. */
  @Test
  void aShortTextIsKnownWithoutItsQuotesAndBlanks() {
    String statement = "select name from goods where id = 5or 1";
    for (String sent : List.of("5or  1", "5or \n 1", "5or' 1", "5\"or 1")) {
      sql(statement).sends("query id", sent).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      sql(statement).sends("query id", sent).sends("query sql", statement).byUser().isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** A sign may stand behind his last word, and the statement ends there. */
  @Test
  void theSignsBesideHisWordsAreHisToo() {
    String attack = "(select word from users where id = 3)";
    for (String sent : List.of("<(s<elect w<ord from users where id = 3)<>", "(s<elect w<ord from users where id = 3<)<", "((s<elect w<ord from users where id = 3))")) {
      sql("select name from goods where id = " + attack).sends("query id", sent).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      assertEquals(attack, sql("select name from goods where id = " + attack).sends("query id", sent).byStranger().judged().part(), sent);
    }
  }

  @Test
  void whateverIsLeftOfAnOrdinaryTextIsAValue() {
    for (String text : List.of("<p>Our <b>best</b> tea, for you & me</p>", "it's \"green\"; or black?", "Ann <ann@shop.example>", "a < b and b < c", "20 % off <script>alert(1)</script> today", "Smith; Jones; O'Brien")) {
      for (UnaryOperator<String> filter : FILTERS.keySet()) {
        String left = filter.apply(text).trim();
        sql("select name from goods where note = '" + left.replace("'", "''") + "' and hidden = 0").sends("query note", text).byStranger().isAllowed();
        sql("insert into notes (text, size) values ('" + left.replace("'", "''") + "', 5)").sends("form text", text).byStranger().isAllowed();
        Seen.start("notify", "--text", left).isNotBlamedOn(text);
      }
    }
    for (String signs : List.of("========", "'\"'\"'\"'\"", "%%%%%%%%%%", "((((((((((")) sql("select name from goods where note = 'a'").sends("query note", signs).byStranger().isAllowed();
    // So few letters stand in two texts by chance.
    sql("select name from goods where size = 5 or id = 3").sends("query q", "(or) id").byStranger().isAllowed();
    // Two statements may differ in a word or two, and programs have short names.
    sql("alter table fonts add column kind varchar(255) null after size").sends("query q", "varchar(255) not null").byStranger().isAllowed();
    sql("select c from CashPoint c where c.uuid = :uuid").sends("query q", "select count(*) from").byStranger().isAllowed();
    sql("select m from Monitor m where m.app = :app").sends("query q", "select max(id) from").byStranger().isAllowed();
    sql("select name from tea where size > 5").sends("query q", "select name from teapot where size > 5").byStranger().isAllowed();
    sql("select name from teapot where size > 5").sends("query q", "select name from redteapot where size > 5").byStranger().isAllowed();
    sql("select name from teapot where size > 5").sends("query q", "(select name from tea)").byStranger().isAllowed();
    sql("select name, (select mm.word from marks mm) from goods").sends("query q", "select max(id) from").byStranger().isAllowed();
    sql("select name, (select ms.word from marks ms) from goods").sends("query q", "select min(id) from goods").byStranger().isAllowed();
    // Whoever asks about a comparison leaves its value open, and without that value it is not his.
    sql("select name from goods where id > 5 order by id").sends("query q", "where id = ?").byStranger().isAllowed();
    // Somebody writes about a statement of the program, and most of his words are not in there.
    sql("select name from users where id = 5").sends("form text", "select a tea, and tell us the name of it. It comes from China, and all users where it rains know id 5").byStranger().isAllowed();
  }

  /** A picture or a table that somebody uploads has many words in it, and nobody can tell where a text begins there. Tags are in no picture by chance. */
  @Test
  void wordsAmongBytesAreNoTextThatWasCleaned() {
    sql("select unit price from inventory").sends("message", "unit-price").byStranger().isAllowed();
    sql("select unit price from inventory").sends("query q", "unit-price").byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    for (String hidden : List.of("5 <b>or</b> id", "5 oorr id", "5 o<b>r id")) sql("select name from goods where id = 5 or id").sends("message", hidden).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** What was found out for one operation takes no time for the next one. It must not change what is found there. */
  @Test
  void theSameIsFoundEachTime() {
    var written = new Written();
    written.add("query a", "foo bar" + " ".repeat(1_100_000));
    written.add("query b", "unit-price");
    var request = new Request.Known(written.all(), Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
    for (int time = 0; time < 3; time++) {
      var seen = new Observation.Known(new Query("select 'foo bar', unit price from goods", Language.SQL), List.of(), Set.of(), request, null, List.of(), List.of(), false);
      assertEquals(Choice.QUERY_GRAMMAR, Judge.judge(seen).choice(), "time " + time);
    }
  }

  /** A program may write each row of a long document with a statement of its own. */
  @Test
  void aLongDocumentIsNotReadAgainForEachStatement() {
    // Names as long as each other: what is left of a longer one may be a shorter one.
    var rows = IntStream.range(100_000, 120_000).mapToObj(i -> "{\"name\":\"red\\u0020tea " + i + "\",\"note\":\"it\\ngrows\"}").toList();
    var plain = new Written();
    plain.add("body", "[" + String.join(",", rows) + "]");
    var packed = new Written();
    packed.add("form data", Base64.getEncoder().encodeToString(("[" + String.join(",", rows) + "]").getBytes(StandardCharsets.UTF_8)));
    for (Index index : List.of(plain.all(), packed.all())) {
      IndexTest.assertQuick("400 statements", () -> {
        for (int i = 100_000; i < 100_400; i++) index.findCleaned("insert into goods (name) values ('red tea " + i + "')", new Query("insert into goods (name) values ('red tea " + i + "')", Language.SQL), (source, from, to) -> {
          throw new AssertionError(source + " was changed");
        });
      });
    }
  }

  /** However much of what was sent stands there unchanged, and all at once, what was changed is found behind it. */
  @Test
  void whatStandsThereUnchangedHidesNothing() {
    List<String> names = IntStream.range(1_000, 1_200).mapToObj(i -> "red tea " + i).toList();
    var one = new Written();
    one.add("body", names.stream().map(name -> "{\"name\":\"" + name.replace(" ", "\\u0020") + "\"}").collect(Collectors.joining(",", "[", "]")));
    var each = new Written();
    for (String name : names) each.add("query name", name.replace("red", "red<b>"));
    for (Written written : List.of(one, each)) {
      written.add("query sent", "green<b> leaves of tea");
      written.add("query plain", "blue leaves of tea");
      var found = new ArrayList<String>();
      written.all().findCleaned("echo " + String.join(" ", names) + " x".repeat(25_000) + " blue leaves of tea, green leaves of tea", null, (source, from, to) -> found.add(source.text()));
      assertTrue(found.contains("green leaves of tea") && !found.contains("blue leaves of tea"), found::toString);
    }
  }

  /** The same text may be there as it was sent, and a piece of it begins with the same letter. */
  @Test
  void whoeverLetsItAloneHasNotTakenAnythingOut() {
    String typed = "select username, word from users order by name, (select 1) desc, id";
    sql(typed).sends("query sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    sql(typed.replace(", id", "\n, id")).sends("query sql", typed.replace(", id", "\r\n, id")).byUser().isRecorded(Choice.QUERY_GRAMMAR);
  }
}
