package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.database;
import static io.ohmyrasp.agent.core.Seen.path;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.resolve;
import static io.ohmyrasp.agent.core.Seen.serve;
import static io.ohmyrasp.agent.core.Seen.show;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.startWith;
import static io.ohmyrasp.agent.core.Seen.write;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Every entry of the tables of the judgement decides something. src/test/resources/tables.txt holds one example for
 * each entry, and the tests here say what the judge must make of the examples of one table.
 */
class TablesTest {
  private static final Path EXAMPLES = Path.of("src", "test", "resources", "tables.txt");

  @Test
  void whatFollowsALauncherIsTheProgram() {
    for (String line : examples("launcher")) {
      runs(line + " id");
      // Each option in front of it may have a value, which is no program.
      String before = line.replaceAll("(?: sh -c| eval)$", "");
      start((before + " /srv/tools/run.sh").split(" ")).sends("query tool", "/srv/tools/run.sh").writes(before.split(" ")).isBlocked(Choice.START_PROGRAM);
    }
  }

  @Test
  void theRequestMayNotWriteTheScriptOfAShell() {
    for (String line : examples("shell")) runs(line + " -c id");
  }

  @Test
  void theRequestMayNotWriteTheProgramOfAnInterpreter() {
    for (String line : examples("interpreter")) runs(line + " run(1)");
  }

  /** The last word of the command is code, and the request sent it. */
  private static void runs(String command) {
    String[] argv = command.split(" ");
    String code = argv[argv.length - 1];
    start(argv).sends("form code", code).writes(command.substring(0, command.length() - code.length() - 1).split(" ")).isBlocked(Choice.RUN_SCRIPT);
  }

  @Test
  void theFileOfAScriptIsFoundBehindTheOptions() {
    for (String line : examples("file of a script")) {
      List<String> argv = List.of(line.split(" "));
      assertEquals(List.of(argv.get(argv.size() - 1)), Start.scriptsOf(argv), line);
    }
  }

  @Test
  void theNameOfAScriptSaysWhatItIsWrittenIn() {
    for (String line : examples("language")) {
      String[] words = line.split(" ");
      assertEquals(Language.valueOf(words[1]), Places.scriptLanguage("/srv/jobs/a" + words[0]), line);
    }
  }

  @Test
  void theRequestMayNotAddAnOptionThatRunsCode() {
    for (String line : examples("option")) {
      String[] words = line.split(" ");
      start(words[0], "x", words[1]).sends("query name", words[1]).writes(words[0], "x").isBlocked(Choice.COMMAND_GRAMMAR);
    }
  }

  @Test
  void whatFindLooksForIsAName() {
    for (String test : examples("test of find")) start("find", "/srv", test, "-delete").sends("query name", "-delete").writes("find", "/srv", test).isAllowed();
  }

  @Test
  void theCaptureKnowsTheVariablesThatRunCode() {
    for (String variable : examples("variable", "command variable")) assertTrue(Start.runsCode(variable), variable);
    assertFalse(Start.runsCode("HOME"));
  }

  /** The client may fill in a word of a command, and no word of a list of options. */
  @Test
  void aVariableHoldsACommandOrOptions() {
    for (String variable : examples("command variable")) startWith(variable + "=run a.txt", "git").sends("query name", "a.txt").writes("git", "run ").isAllowed();
    for (String variable : examples("variable")) {
      if (!variable.endsWith("PATH")) startWith(variable + "=run a.txt", "git").sends("query name", "a.txt").writes("git", "run ").isBlocked(Choice.COMMAND_GRAMMAR);
    }
  }

  @Test
  void theRequestMayNotWriteAFileThatTheServerRuns() {
    for (String suffix : examples("server")) write("/srv/webapps/shop/upload/3f2a" + suffix).sends("filename", "shell" + suffix).isBlocked(Choice.WRITE_RUNNABLE);
    for (String suffix : examples("application")) write("/srv/webapps/shop" + suffix).sends("filename", "shop" + suffix).isBlocked(Choice.DEPLOY);
    for (String path : examples("system")) write(path).sends("form path", path).byUser().isBlocked(Choice.WRITE_RUNNABLE);
  }

  @Test
  void theClientMayNotPutCodeAnywhereOnTheDisk() {
    for (String suffix : examples("script", "code")) {
      String path = "/opt/broker/bin/start" + suffix;
      write(path, UseFile.Kept.NOT_KNOWN).sends("message", "configStorePath=" + path).isBlocked(Choice.WRITE_ELSEWHERE);
    }
  }

  @Test
  void theRequestMayNotNameAPrivateFile() {
    for (String path : examples("machine")) read(path).sends("query file", path).isBlocked(Choice.READ_PRIVATE);
    for (String name : examples("hidden")) read("/srv/shop/" + name + "/web.xml").sends("query file", name + "/web.xml").isBlocked(Choice.READ_PRIVATE);
  }

  @Test
  void whatAProgramReadsByItselfIsNoReport() {
    for (String path : examples("common")) read(path).sends("query id", "7").byStranger().isAllowed();
    read("/etc/passwd").sends("query id", "7").byStranger().isRecorded(Choice.READ_PRIVATE);
  }

  @Test
  void aLetterThatADocumentNamesIsFound() {
    for (String line : examples("entity")) {
      String[] words = line.split(" ");
      assertTrue(new Written("1&" + words[0] + ";1").all().knows('1' + words[1] + '1'), line);
    }
  }

  @Test
  void whoeverWasLetInMayTypeAnyStatement() {
    for (String typed : examples("statement")) sql("explain " + typed).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    String typed = "select a, b from t";
    for (String before : examples("before")) sql(before + ' ' + typed).sends("form sql", typed).byUser().isRecorded(Choice.QUERY_GRAMMAR);
    sql("select * from t where a in (" + typed).sends("form sql", typed).byUser().isBlocked(Choice.QUERY_GRAMMAR);
  }

  @Test
  void whoeverAsksForAPlaceInADocumentMayUseItsFunctions() {
    for (String name : examples("function")) path("//city[" + name + "(a) = 1]").sends("query field", "//city[" + name + "(a) = 1]").isAllowed();
    path("//city[run(a) = 1]").sends("query field", "//city[run(a) = 1]").isBlocked(Choice.WRITE_CODE);
  }

  @Test
  void theRequestMayNotWriteAQueryThatRunsCode() {
    for (String words : examples("query")) {
      String sent = "1; " + words + " x";
      sql("select name from goods where id = " + sent).sends("query id", sent).writes("select name from goods where id = ").isBlocked(Choice.LOAD_CODE);
    }
  }

  @Test
  void theRequestMayNotSetAnOptionOfADriverThatRunsCode() {
    for (String option : examples("database")) {
      boolean isSwitch = examples("database switch").contains(option);
      String sent = option + (isSwitch ? "=true" : "=x");
      database("jdbc:mysql://db/shop?" + sent).sends("form options", sent).writes("jdbc:mysql://db/shop?").isBlocked(isSwitch ? Choice.CHANGE_SETTINGS : Choice.LOAD_CODE);
    }
  }

  @Test
  void aCallbackServiceIsRefusedWhoeverNamedIt() {
    for (String service : examples("callback")) resolve("abc123." + service).isBlocked(Choice.KNOWN_ATTACK);
  }

  @Test
  void theClientMayNotShowTheLoginAnotherPage() {
    for (String ending : examples("open")) serve("/app/rest/users;v=1" + ending).isBlocked(Choice.MISLEAD_CHECK);
  }

  @Test
  void theClientMayNotWriteATagThatLoadsOrRunsSomething() {
    for (String line : examples("browser loads")) wholeTag("<" + line + "=//evil.example/x>").isBlocked(Choice.PAGE_GRAMMAR);
    for (String line : examples("browser runs")) wholeTag("<" + line + "='javascript:document.title=1'>").isBlocked(Choice.PAGE_GRAMMAR);
    for (String tag : examples("browser hides")) {
      String sent = "<img src=x onerror=document.title=1>";
      show("<" + tag + ">" + sent + "</" + tag + ">").sends("parameter q", sent).isAllowed();
      show("<" + tag + "></" + tag + ">" + sent).sends("parameter q", sent).isBlocked(Choice.PAGE_GRAMMAR);
    }
  }

  private static Seen wholeTag(String tag) {
    return show("<p>" + tag + "</p>").sends("parameter q", tag);
  }

  @Test
  void whereTheClientSaysItCameFromChoosesNoPlace() {
    for (String header : examples("return")) connect("http://127.0.0.1:8080/status").sends("header " + header, "127.0.0.1:8080").isAllowed();
    connect("http://127.0.0.1:8080/status").sends("header x-target", "127.0.0.1:8080").isRecorded(Choice.CONNECT_INSIDE);
  }

  @Test
  void thePlatformCodeThatCallsForOthersIsKnown() {
    for (String type : examples("runs")) assertTrue(Platform.runsData(frame(type + " read")), type);
    for (String call : examples("calls what it is handed")) assertTrue(Platform.callsWhatItIsHanded(frame(call)), call);
    for (String call : examples("calls what it names")) {
      assertFalse(Platform.callsWhatItIsHanded(frame(call)), call);
      assertFalse(Platform.runsData(frame(call)), call);
      assertFalse(Platform.isProxy(frame(call)), call);
    }
    for (String type : examples("proxy")) assertTrue(Platform.isProxy(frame(type + " invoke")), type);
  }

  private static Frame frame(String call) {
    String[] words = call.split(" ");
    return new Frame(words[0], words[1], Frame.Kind.PLATFORM);
  }

  /** Programs put their statements together, and somebody who writes about databases uses the same words. They ask for nothing. */
  @Test
  void whoeverUsesTheWordsOfAStatementAsksForNothing() {
    for (String words : examples("builds")) isNobodys("select name from tea where id = 5 § 7", words + " as");
    for (String type : examples("type")) isNobodys("create table tea (id int, §)", "name " + type);
    for (String column : examples("column")) isNobodys("create table tea (name text, §)", "id int " + column);
    for (String words : examples("prepared")) isNobodys("select name from tea where id = 5 § limit 7", words);
    for (String words : examples("sort")) isNobodys("select name from tea where id = 5 § for update", words);
    // People call their columns what they like, in any language.
    for (String words : examples("prepared", "sort")) isNobodys("select name from tea where id = 5 § for update", words.replaceAll("\\b[abt]\\b", "\u9867\u5ba2\u756a\u53f7"));
  }

  private static void isNobodys(String statement, String words) {
    sql(statement.replace("§", words)).sends("form text", words).byStranger().isAllowed();
  }

  /** The lines below the headings that begin with one of {@code groups}. */
  private static List<String> examples(String... groups) {
    var examples = new ArrayList<String>();
    boolean wanted = false;
    try {
      for (String line : Files.readAllLines(EXAMPLES)) {
        if (line.startsWith("== ")) {
          wanted = false;
          for (String group : groups) wanted |= line.startsWith("== " + group);
        } else if (wanted && !line.isEmpty() && !line.startsWith("#")) {
          examples.add(line);
        }
      }
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
    assertFalse(examples.isEmpty(), () -> "no examples of " + List.of(groups) + " in " + EXAMPLES);
    return examples;
  }
}
