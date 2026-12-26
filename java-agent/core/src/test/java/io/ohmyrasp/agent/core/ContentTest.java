package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.forward;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.startScript;
import static io.ohmyrasp.agent.core.Seen.write;

import io.ohmyrasp.agent.core.Content.Kind;
import org.junit.jupiter.api.Test;

/** What a program works through, such as a document, a script or a template, says things that the program does. */
class ContentTest {

  /** An expression rarely holds the whole command. It puts one together, and what it said itself is still in there. */
  @Test
  void anExpressionMayNotPutACommandTogether() {
    start("sh", "-c", "tar -cf report.tar /srv; curl example.com").interprets(Kind.EXPRESSION, "run('tar -cf report.tar ' + directory + '; curl example.com')").serving()
        .isBlocked(Choice.START_PROGRAM);
  }

  /** It writes a path as it is, with capital letters. */
  @Test
  void aDocumentMayNotSayWhereAProgramIs() {
    start("/opt/Tools/bin/report").interprets(Kind.DOCUMENT, "/opt/Tools/").isBlocked(Choice.START_PROGRAM);
  }

  /** A feed comes from the server next door, and a page shows another one that no client may ask for. That is what documents are for. */
  @Test
  void aDocumentMaySayWhatItReadsAndShows() {
    connect("http://feeds.intranet.example/news.xml", "10.0.0.5").interprets(Kind.DOCUMENT, "<feed from=\"http://feeds.intranet.example/news.xml\"/>").serving().isAllowed();
    forward("/WEB-INF/parts/menu.jsp").interprets(Kind.EXPRESSION, "include('/WEB-INF/parts/menu.jsp')").serving().isAllowed();
  }

  /** A server runs an application as soon as it is there. When nobody can tell who put it there, somebody should look. */
  @Test
  void anExpressionMayNotInstallAnApplication() {
    write("/srv/webapps/shop.war").interprets(Kind.EXPRESSION, "save('shop.war')").serving().isBlocked(Choice.DEPLOY);
    write("/srv/webapps/shop.war").serving().isRecorded(Choice.DEPLOY);
  }

  /** As in XWiki: a page asks the wiki something, and the program writes the beginning of the question. */
  @Test
  void whoeverMayWriteATemplateMayAskTheDatabaseInIt() {
    String typed = "where doc.space = :space order by doc.date desc";
    String page = "#foreach ($each in $services.query.xwql(\"" + typed + "\").execute()) $each #end";
    String question = " select doc.fullName from XWikiDocument as doc " + typed + " ";
    sql(question).interpretsWhatItSent(Kind.EXPRESSION, page).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    sql(question).interpretsWhatItSent(Kind.EXPRESSION, page).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
    // The text is only shown there, and he reached the question in another way.
    sql(question).interprets(Kind.EXPRESSION, "$title").sends("parameter text", typed + " limit 1").sends("parameter order", typed).byUser().isBlocked(Choice.QUERY_GRAMMAR);
    // To start a program is not what a template is for, whoever wrote it.
    start("id").interpretsWhatItSent(Kind.EXPRESSION, "$tools.run('id')").byUser().isBlocked(Choice.START_PROGRAM);
  }

  /** Scripts begin alike, whoever wrote them. */
  @Test
  void aScriptIsNotWrittenByATemplateThatBeginsLikeIt() {
    String beginning = "#!/bin/sh\nset -e\nexport PATH=/usr/bin:/bin\n";
    startScript(beginning + "tar -cf report.tar /srv\n", "sh", "/srv/jobs/daily.sh").interprets(Kind.EXPRESSION, beginning + "echo ${name}\n").serving()
        .writes("sh", "/srv/jobs/daily.sh").isAllowed();
  }

  /** Nobody from outside is there while a program starts. What its configuration holds, somebody put there who may. */
  @Test
  void theConfigurationMayHoldAScriptThatRunsWhenTheProgramStarts() {
    startScript("tar -cf report.tar /srv", "sh", "/srv/jobs/daily.sh").interprets(Kind.EXPRESSION, "tar -cf report.tar /srv").isRecorded(Choice.RUN_SCRIPT);
  }

  @Test
  void aScriptOfOneWordIsTheProgramsOwn() {
    startScript("backup", "sh", "/srv/jobs/daily.sh").writes("backup", "sh", "/srv/jobs/daily.sh").sends("body", "name=report.txt").isCut().isAllowed();
  }

  /** The help of a program shows a command. That does not make it the program's own when somebody sends the end of it. */
  @Test
  void anExampleInAProgramIsNoCommandThatItGives() {
    start("sh", "-c", "tar -cf report.tar /srv; id > log").sends("form directory", "/srv; id").writes("sh", "-c", "tar -cf report.tar ", " > log", "Try: tar -cf report.tar /srv; id -u")
        .isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** Two programs of one product on one machine share their work. One writes the beginning of a query and the other its end. */
  @Test
  void aPartOfTheProductMayFinishAQuery() {
    String statement = "select name from goods where id = 1 or id = 2";
    sql(statement).sends("message", "1 or id = 2").byPeer().fromHere().isRecorded(Choice.QUERY_GRAMMAR);
    sql(statement).sends("message", "1 or id = 2").byPeer().fromNearby().isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Zeppelin runs a program of its own for each language, and sends it what somebody wrote. That may start others, as a shell may that gets a script in the same way. */
  @Test
  void aPartOfTheProductMayRunWhatTheOtherSends() {
    String script = "println 'date +%Y'.execute().text";
    start("date", "+%Y").interpretsWhatWasSentBy(Request.Caller.PEER, script).sends("message", script).byPeer().fromHere().isRecorded(Choice.START_PROGRAM);
    start("sh", "-c", script).sends("message", script).byPeer().fromHere().isRecorded(Choice.RUN_SCRIPT);
    start("date", "+%Y").interpretsWhatWasSentBy(Request.Caller.PEER, script).sends("message", script).byPeer().fromNearby().isBlocked(Choice.START_PROGRAM);
    // That holds only for what the script does. Whoever comes through a tunnel may say anything to a program that runs none.
    start("date", "+%Y").sends("message", "date +%Y").byPeer().fromHere().isBlocked(Choice.START_PROGRAM);
  }

  /** Products put a line or two above what somebody typed into their console. */
  @Test
  void aConsoleMayAddALineToAScript() {
    startScript("set -e\nid\necho done\n", "sh", "/tmp/console.sh").sends("form script", "id\necho done").byUser().isRecorded(Choice.RUN_SCRIPT);
    startScript("set -e\nid\necho done\n", "sh", "/tmp/console.sh").sends("form script", "id\necho done").byStranger().isBlocked(Choice.RUN_SCRIPT);
  }
}
