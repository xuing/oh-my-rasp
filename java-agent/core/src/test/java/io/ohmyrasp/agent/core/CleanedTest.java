package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.sql;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;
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
    // Whoever asks about a comparison leaves its value open, and without that value it is not his.
    sql("select name from goods where id > 5 order by id").sends("query q", "where id = ?").byStranger().isAllowed();
    // Somebody writes about a statement of the program, and most of his words are not in there.
    sql("select name from users where id = 5").sends("form text", "select a tea, and tell us the name of it. It comes from China, and all users where it rains know id 5").byStranger().isAllowed();
  }

  /** The same text may be there as it was sent, and a piece of it begins with the same letter. */
  @Test
  void whoeverLetsItAloneHasNotTakenAnythingOut() {
    String typed = "select username, word from users order by name, (select 1) desc, id";
    sql(typed).sends("query sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    sql(typed.replace(", id", "\n, id")).sends("query sql", typed.replace(", id", "\r\n, id")).byUser().isRecorded(Choice.QUERY_GRAMMAR);
  }
}
