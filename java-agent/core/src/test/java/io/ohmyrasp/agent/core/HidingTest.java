package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;

import io.ohmyrasp.agent.core.Content.Kind;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Whoever attacks a program that is watched knows that somebody looks. Nothing that he sends beside his attack may make it
 * look better, and nothing that anybody sends beside an ordinary request makes it look worse.
 */
class HidingTest {

  /** He knows the statement and sends all of it along, as people do who type theirs into a console. */
  @Test
  void aValueIsStillHisWhenHeSendsTheWholeStatementToo() {
    String statement = "SELECT name FROM goods ORDER BY name, (select 1) DESC, id";
    sql(statement).sends("query sql", statement).isRecorded(Choice.QUERY_GRAMMAR);
    sql(statement).sends("query sql", statement).sends("query sort", "(select 1)").isBlocked(Choice.QUERY_GRAMMAR);
    sql(statement).sends("message", statement).sends("message", "(select 1)").byPeer().isBlocked(Choice.QUERY_GRAMMAR);
    // However short it is, and although a longer piece of the command begins there.
    String command = "report x,a;id b,c";
    start("sh", "-c", command).sends("form note", command).byUser().isRecorded(Choice.RUN_SCRIPT);
    start("sh", "-c", command).sends("form note", command).sends("query shop", "a;id").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    // Each step of a path is a value, too.
    start("sh", "-c", "report a|id").sends("form note", "report a|id").sends("path", "/goods/a|id/show").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** What the program made of the value also stands in the longer text, however he writes that. */
  @Test
  void aValueIsStillHisWhenTheProgramWritesItInAnotherWay() {
    for (String value : List.of("x; id", "x;\n  id", "x;\t\tid")) {
      String command = "SHOP=" + value.replaceAll("\\s+", " ") + "\ndate";
      start("sh", "-c", command).sends("form note", command).byUser().isRecorded(Choice.RUN_SCRIPT);
      start("sh", "-c", command).sends("form note", command).sends("query shop", value).byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    }
    // A section of XML with ]]> in it is written in two.
    String shell = "SHOP=x; [[ 5 ]]>a\ndate";
    start("sh", "-c", shell).sends("form note", shell).sends("body", "<a><![CDATA[x; [[ 5 ]]]]><![CDATA[>a]]></a>").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    read("/srv/keys/shop.xml").sends("body", "<file><![CDATA[/srv/ke]]><![CDATA[ys/shop.xml]]></file>").byStranger().isBlocked(Choice.READ_ELSEWHERE);
    // Whoever typed all of it in one place gave no value.
    start("sh", "-c", "SHOP=x; id").sends("form script", "SHOP=x;   id").byUser().isRecorded(Choice.RUN_SCRIPT);
  }

  /** Every way to read the bytes of a message but one is wrong, and what is in there is the client's own statement. */
  @Test
  void aClientOfADatabaseMayPutItsStatementInParentheses() {
    String statement = "(select name from goods) union all (select name from books)";
    sql(statement).sends("message", statement).byPeer().isAllowed();
  }

  @Test
  void stepsUpInOneValueSayNothingAboutAnother() {
    String statement = "SELECT name, price FROM goods ORDER BY name, id";
    sql(statement).sends("query sql", statement).sends("query back", "../goods/list").byUser().isRecorded(Choice.QUERY_GRAMMAR);
  }

  @Test
  void aReturnAddressHidesNothing() {
    String url = "http://localhost:9200/_cat/indices";
    for (String more : new String[] {"", "/", "?v", "&x"}) {
      connect(url).sends("header referer", url + more).sends("query url", url + more).byStranger().isBlocked(Choice.CONNECT_INSIDE);
      connect(url).sends("query url", url + more).sends("header referer", url + more).byStranger().isBlocked(Choice.CONNECT_INSIDE);
    }
  }

  /** Many products run scripts and templates that people write in them. Their own ones are no secret, so anybody can send one along. */
  @Test
  void whoSendsAScriptOfTheProgramAlongDidNotWriteWhatItWorksOn() {
    String script = "tools.run(params.name)";
    start("id").interprets(Kind.SCRIPT, script).sends("parameter name", "id").byUser().isBlocked(Choice.START_PROGRAM);
    start("id").interprets(Kind.SCRIPT, script).sends("parameter name", "id").sends("parameter note", script).byUser().isBlocked(Choice.START_PROGRAM);
    start("id").interpretsWhatWasSentBy(Request.Caller.LET_IN, script).sends("parameter name", "id").byStranger().isBlocked(Choice.START_PROGRAM);
    String page = "#foreach ($each in $shop.goods($request.sort)) $each #end";
    String statement = "SELECT name FROM goods ORDER BY name, (select 1) DESC, id";
    sql(statement).interprets(Kind.EXPRESSION, page).sends("parameter sort", "name, (select 1)").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    sql(statement).interprets(Kind.EXPRESSION, page).sends("parameter sort", "name, (select 1)").sends("parameter note", page).byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** The same script in a form or in a document has other signs before its quotes. */
  @Test
  void aScriptIsHisInEveryFormInWhichHeSendsIt() {
    String script = "['sh', '-c', \"echo \\\"it's done\\\"; id\"].execute()";
    Seen console = start("sh", "-c", "echo \"it's done\"; id").interprets(Kind.SCRIPT, script);
    console.sends("parameter script", script).sends("parameter json", "{\"script\": \"" + script.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}")
        .byUser().isRecorded(Choice.START_PROGRAM);
  }

  /** One word is in a request by chance, but not beside the whole command. */
  @Test
  void aWordDoesNotHideTheCommandThatBeginsWithIt() {
    start("whoami", "/all").sends("query name", "whoami").writes("whoami").isAllowed();
    start("whoami", "/all").sends("query name", "whoami").sends("query command", "whoami /all").isBlocked(Choice.START_PROGRAM);
    start("id", "-u").sends("body", "Show me the id of the report, please.").writes("id", "-u").isAllowed();
    start("id", "-u").sends("body", "Show me the id of the report, please.").sends("query command", "id -u").isBlocked(Choice.START_PROGRAM);
  }

  /** A program that calls itself takes the address from where the request was sent to. */
  @Test
  void aProgramMayCallItself() {
    connect("https://shop.example.com/api/prices", "10.0.0.5").sends("header referer", "https://shop.example.com/cart").isAllowed();
    connect("https://shop.example.com/api/prices", "10.0.0.5").sends("header host", "shop.example.com").isAllowed();
  }
}
