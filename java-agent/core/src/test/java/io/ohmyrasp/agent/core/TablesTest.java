package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.database;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.resolve;
import static io.ohmyrasp.agent.core.Seen.serve;
import static io.ohmyrasp.agent.core.Seen.show;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.write;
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
      String[] argv = (line + " id").split(" ");
      start(argv).sends("form command", "id").writes(line.split(" ")).isBlocked(Choice.RUN_SCRIPT);
    }
  }

  @Test
  void theRequestMayNotWriteTheScriptOfAShell() {
    for (String shell : examples("shell")) start(shell, "-c", "id").sends("form command", "id").writes(shell, "-c").isBlocked(Choice.RUN_SCRIPT);
  }

  @Test
  void theRequestMayNotWriteTheProgramOfAnInterpreter() {
    for (String line : examples("interpreter")) {
      String[] words = line.split(" ");
      start(words[0], words[1], "run(1)").sends("form code", "run(1)").writes(words).isBlocked(Choice.RUN_SCRIPT);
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
  void theCaptureKnowsTheVariablesThatRunCode() {
    for (String variable : examples("variable")) assertTrue(Start.runsCode(variable), variable);
    assertFalse(Start.runsCode("HOME"));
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
    for (String ending : examples("open")) serve("/app/rest/users;" + ending).isBlocked(Choice.MISLEAD_CHECK);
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
