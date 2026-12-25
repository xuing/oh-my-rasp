package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;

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

  /** One word is in a request by chance, but not beside the whole command. */
  @Test
  void aWordDoesNotHideTheCommandThatBeginsWithIt() {
    start("whoami", "/all").sends("query name", "whoami").isAllowed();
    start("whoami", "/all").sends("query name", "whoami").sends("query command", "whoami /all").isBlocked(Choice.START_PROGRAM);
    start("id", "-u").sends("body", "Show me the id of the report, please.").isAllowed();
    start("id", "-u").sends("body", "Show me the id of the report, please.").sends("query command", "id -u").isBlocked(Choice.START_PROGRAM);
  }

  /** A program that calls itself takes the address from where the request was sent to. */
  @Test
  void aProgramMayCallItself() {
    connect("https://shop.example.com/api/prices", "10.0.0.5").sends("header referer", "https://shop.example.com/cart").isAllowed();
    connect("https://shop.example.com/api/prices", "10.0.0.5").sends("header host", "shop.example.com").isAllowed();
  }
}
