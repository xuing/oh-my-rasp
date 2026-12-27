package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.start;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Which words of a command run something. The client sends the end of it, and the program wrote the rest. */
class CommandTest {
  private static final String PING = "ping -c 1 8.8.8.8; id";

  /** The command of these words, separated by blanks, and one more that ends with what was sent. */
  private static Seen command(String words, String last, String sent) {
    var argv = new ArrayList<>(List.of(words.split(" ")));
    var own = new ArrayList<>(argv);
    if (last.length() > sent.length()) own.add(last.substring(0, last.length() - sent.length()));
    argv.add(last);
    return start(argv.toArray(String[]::new)).sends("query name", sent).writes(own.toArray(String[]::new));
  }

  /** Some options of a shell need a value, and their letters may stand together. */
  @Test
  void aShellMayHaveManyOptions() {
    for (String options : List.of("-c", "-lc", "-cx", "+x -c", "-c -x", "-o pipefail -c", "-eo pipefail -c", "-co pipefail", "-oc pipefail", "-O extglob -c", "--rcfile /srv/rc -c")) {
      command("bash " + options, PING, "8.8.8.8; id").isBlocked(Choice.COMMAND_GRAMMAR);
    }
  }

  @Test
  void aProgramMayStartTheShell() {
    for (String before : List.of("timeout 10 sh -c", "busybox sh -c", "su app -c", "su -c", "ssh db.example.com", "xargs sh -c", "flock /tmp/lock sh -c", "chroot /srv sh -c", "docker exec db sh -c", "env A=1 sh -c")) {
      command(before, PING, "8.8.8.8; id").isBlocked(Choice.COMMAND_GRAMMAR);
    }
  }

  /** Zeppelin starts an interpreter with a script of its own, and {@code -c} says where Zeppelin is. The directory of the interpreter is called like a shell. */
  @Test
  void aDirectoryMayBeCalledLikeAShell() {
    String[] own = {"/opt/zeppelin/bin/interpreter.sh", "-d", "/opt/zeppelin/interpreter/sh", "-c"};
    start(own[0], own[1], own[2], own[3], "203.0.113.2").sends("host", "203.0.113.2:8080").writes(own).isAllowed();
    start("report", "--home", "C:\\Tools\\python", "-c", "kim").sends("query name", "kim").writes("report", "--home", "C:\\Tools\\python", "-c").isAllowed();
    for (String shell : List.of("/usr/local/bin/python3", "sbin/python", "C:\\Python\\python.exe", "python")) {
      command("docker exec web " + shell + " -c", "show('kim'); run('id')", "kim'); run('id')").isBlocked(Choice.COMMAND_GRAMMAR);
    }
    // Whatever stands in front is started, wherever it lies.
    command("/srv/tools/sh -c", "id", "id").isBlocked(Choice.RUN_SCRIPT);
  }

  /** PowerShell takes the beginning of an option for the option, and a command without any. */
  @Test
  void powerShellNeedsNoOption() {
    for (String before : List.of("powershell", "powershell -Comm", "pwsh -NoProfile -ex Bypass -Command")) command(before, PING, "8.8.8.8; id").isBlocked(Choice.COMMAND_GRAMMAR);
    command("powershell -File", "/srv/run.ps1", "run.ps1").isAllowed();
    // Behind another program it does need one.
    for (String option : List.of("-Command", "-c", "-ec", "-EncodedCommand", "-e")) command("docker exec web powershell " + option, "show(1)", "show(1)").isBlocked(Choice.RUN_SCRIPT);
    command("docker exec web powershell", "show(1)", "show(1)").isAllowed();
  }

  /** The program puts the name into a small program for one of these. */
  @Test
  void everyInterpreterReadsItsProgram() {
    for (String before : List.of("perl -Mextra -e", "perl -ne", "ruby -ne", "python3 -Ic", "python3.12 -W ignore -c", "Rscript -e", "awk", "awk -F :", "node --eval")) command(before, "show('kim'); run('id')", "kim'); run('id')").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** In a script the name of the program is not always the first word. */
  @Test
  void aProgramIsStartedBehindTheseWordsToo() {
    for (String before : List.of("LANG=C ", "sudo ", "sudo -u app ", "nohup ", "exec ", "time ", "env A=1 ", "command ", "ls | xargs ", "if true; then ", "! ", "{ ", "2>&1 ", "< a.txt ")) {
      start("sh", "-c", before + "/tmp/a -u kim").sends("query name", "/tmp/a").writes("sh", "-c", before, " -u kim").isBlocked(Choice.START_PROGRAM);
      command("sh -c", before + "id", "id").isBlocked(Choice.RUN_SCRIPT);
    }
    start("sh", "-c", "/tmp/a 7").sends("query name", "/tmp/a").writes("sh", "-c", " 7").isBlocked(Choice.START_PROGRAM);
    start("sh", "-c", "< /srv/in/kim.txt wc -l").sends("query file", "/srv/in/kim.txt").writes("sh", "-c", "< ", " wc -l").isAllowed();
  }

  @Test
  void anOptionCountsForTheProgramItStandsBehind() {
    for (String before : List.of("cd /srv && ", "LANG=C ", "sudo ")) command("sh -c", before + "tar cf a.tar --checkpoint-action=exec=id", "--checkpoint-action=exec=id").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** GNU programs take the beginning of an option for the option, as long as it is no other's. */
  @Test
  void anOptionMayBeCutShort() {
    command("tar cf a.tar", "--checkpoint-act=exec=id", "--checkpoint-act=exec=id").isBlocked(Choice.COMMAND_GRAMMAR);
    command("tar xf a.tar", "--to-comm=id", "--to-comm=id").isBlocked(Choice.COMMAND_GRAMMAR);
    command("wget", "--output-doc=/tmp/x", "--output-doc=/tmp/x").isBlocked(Choice.COMMAND_GRAMMAR);
    command("curl", "-so/tmp/x", "-so/tmp/x").isBlocked(Choice.COMMAND_GRAMMAR);
    command("su app", "--comm=id", "--comm=id").isBlocked(Choice.COMMAND_GRAMMAR);
    command("sort a.txt", "--o=/tmp/x", "--o=/tmp/x").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** Behind two dashes there are only names, and some words want another one behind them, whatever that looks like. */
  @Test
  void aNameMayBeginWithADash() {
    for (String[] words : new String[][] {{"git log --", "-changelog.md"}, {"git log --", "--output=a"}, {"git grep -e", "-cache"}, {"git log --grep", "-cleanup"}, {"grep -F -e git -e", "-cache"}, {"sort --", "-o"},
        {"find /srv/files -name", "-delete"}, {"find /srv/files -type f -iname", "-exec"}, {"find /srv/files -path", "-ok"}}) {
      start((words[0] + ' ' + words[1]).split(" ")).sends("form name", words[1]).writes(words[0].split(" ")).isAllowed();
    }
    for (String[] words : new String[][] {{"git", "-c core.pager=id"}, {"git clone", "-ccore.pager=id"}, {"git", "-c"}, {"git log", "--output=a"}, {"find /srv/files -name", "-name -delete"}, {"find --", "-delete"}, {"find -- /srv -name a", "-delete"},
        {"find /srv/files -name a", "-delete"}, {"find", "-delete"}, {"sudo -- git", "-c core.pager=id"}}) {
      Seen started = start((words[0] + ' ' + words[1]).split(" "));
      for (String each : words[1].split(" ")) started.sends("form name", each);
      started.writes(words[0].split(" ")).isBlocked(Choice.COMMAND_GRAMMAR);
    }
  }

  /** What people write may begin with a dash as well, or have the letters of an option in it. */
  @Test
  void notEveryWordWithADashIsAnOption() {
    command("curl example.com -d", "-5 to 10", "-5 to 10").isAllowed();
    command("java -cp a.jar", "cap", "cap").isAllowed();
    command("java -cp a.jar", "-javaagent:/tmp/x.jar", "-javaagent:/tmp/x.jar").isBlocked(Choice.COMMAND_GRAMMAR);
    start("sh", "-c", "date --exec; git log").sends("query name", "--exec").writes("sh", "-c", "date ", "; git log").isAllowed();
    command("tar cf a.tar --", "R&D", "R&D").isAllowed();
    command("sort a.txt", "-o=/tmp/x", "-o=/tmp/x").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** The program wrote the option, and the client what it runs. */
  @Test
  void theCommandBehindAnOptionIsACommand() {
    start("rsync", "-e", "sh -c id", "a", "b:c").sends("query name", "sh -c id").writes("rsync", "-e", "a", "b:c").isBlocked(Choice.RUN_SCRIPT);
    start("zip", "a.zip", "a", "-T", "-TT", "sh -c id").sends("query name", "sh -c id").writes("zip", "a.zip", "a", "-T", "-TT").isBlocked(Choice.RUN_SCRIPT);
  }

  /** The code may follow in the same word as the option that announces it. */
  @Test
  void anOptionAndItsCodeMayBeOneWord() {
    for (String option : List.of("--command=", "-c", "-lc")) {
      command("su app", option + PING, "8.8.8.8; id").isBlocked(Choice.COMMAND_GRAMMAR);
      command("su app", option + "ping kim.example", "kim.example").isAllowed();
      command("su app", option + "whoami --version", "whoami --version").isBlocked(Choice.RUN_SCRIPT);
    }
    start("su", "app", "--command=date").sends("query name", "command").writes("su", "app", "date").isAllowed();
    for (String quote : List.of("", "'", "\"")) {
      start("sh", "-c", "su app --command=" + quote + "id" + quote).sends("query name", "id").writes("sh", "-c", "su app --command=" + quote, quote).isBlocked(Choice.RUN_SCRIPT);
    }
    for (String quote : List.of("\"", "'")) {
      String before = "su app --command=" + quote + "ping ";
      start("sh", "-c", before + "8.8.8.8; id" + quote + " > a.txt").sends("query name", "8.8.8.8; id").writes("sh", "-c", before, quote + " > a.txt").isBlocked(Choice.COMMAND_GRAMMAR);
      start("sh", "-c", before + "kim.example" + quote + " > a.txt").sends("query name", "kim.example").writes("sh", "-c", before, quote + " > a.txt").isAllowed();
    }
    // The first letter counts that says something, although the next one could, too.
    start("perl", "-eMail->show('kim'); run('id')").sends("query name", "kim'); run('id").writes("perl", "-eMail->show('", "')").isBlocked(Choice.COMMAND_GRAMMAR);
    start("cmd", "/cdir", "kim.txt&whoami").sends("query name", "kim.txt&whoami").writes("cmd", "/cdir").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** The program meant a word for a value. Whoever turns it into a program did not hand in a script, whatever he may do otherwise. */
  @Test
  void whoeverWritesTheOptionAsWellHandsInNoScript() {
    command("python3", "-cimport os", "-cimport os").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    command("su app", "--command=id", "--command=id").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    command("rsync -e ssh a", "--rsh=id", "--rsh=id").byUser().isBlocked(Choice.COMMAND_GRAMMAR);
    // Here he typed all of it, and the program knows these words too.
    for (String typed : List.of("bash -c id", "su app --command=id", "awk run(1)", "[\"bash\", \"-c\", \"id\"]")) {
      start(typed.replaceAll("[\\[\\],\"]", "").split(" ")).sends("form command", typed).writes("bash", "-c", "su", "app", "awk").byUser().isRecorded(Choice.RUN_SCRIPT);
    }
  }

  /** What stands behind the file of a script is for the script. */
  @Test
  void theOptionsOfAScriptAreItsOwn() {
    command("python3 /srv/run.py", "-cx", "-cx").isAllowed();
    command("bash /srv/run.sh -c", "a; b", "a; b").isAllowed();
    command("bash -c /srv/run.sh", "a; b", "a; b").isAllowed();
  }

  /** Some programs make one script of all the words that follow. */
  @Test
  void aWordOfAScriptIsAValue() {
    for (String before : List.of("cmd /c dir", "ssh db.example.com ls", "powershell -Command dir", "pwsh -Command dir", "eval ls", "watch ls")) {
      command(before, "kim.txt", "kim.txt").isAllowed();
      command(before, "kim.txt|sort", "kim.txt|sort").isBlocked(Choice.COMMAND_GRAMMAR);
    }
    command("watch sudo -u app", "/tmp/a", "/tmp/a").isBlocked(Choice.RUN_SCRIPT);
    // He named the program, and the program its option.
    start("ssh", "db", "/tmp/a", "-l").sends("query name", "/tmp/a").writes("ssh", "db", "-l").byUser().isBlocked(Choice.START_PROGRAM);
  }

  /** The names of some programs are words like any other. */
  @Test
  void aWordNamesAProgramOnlyWhereOneMayStand() {
    command("grep script -c", "kim (new)", "kim (new)").isAllowed();
    command("script -c", "kim (new)", "kim (new)").isBlocked(Choice.RUN_SCRIPT);
  }

  @Test
  void aVariableInFrontOfAProgramIsSetForIt() {
    for (String sign : List.of("{x}", "(x)", "@", "*", "#", "?", "$", "!", "-", "'x'", "\"x\"")) start("sh", "-c", "echo tea$" + sign + " 5").sends("query name", "tea$" + sign).writes("sh", "-c", "echo ", " 5").isBlocked(Choice.COMMAND_GRAMMAR);
    for (String sent : List.of("LD_PRELOAD=/tmp/a.so", "PATH=/tmp/x:$PATH", "GIT_SSH_COMMAND='sh -c id'")) start("sh", "-c", sent + " git pull").sends("query name", sent).writes("sh", "-c", " git pull").isBlocked(Choice.COMMAND_GRAMMAR);
    start("env", "LD_PRELOAD=/tmp/a.so", "ls").sends("query name", "/tmp/a.so").writes("env", "LD_PRELOAD=", "ls").isBlocked(Choice.COMMAND_GRAMMAR);
    start("sh", "-c", "PATH=\"/tmp/x\" ls").sends("query name", "/tmp/x").writes("sh", "-c", "PATH=\"", "\" ls").isBlocked(Choice.COMMAND_GRAMMAR);
    start("sh", "-c", "LANG=de ls").sends("query name", "LANG=de").writes("sh", "-c", " ls").isAllowed();
  }

  /** The shell takes quotes and backslashes away, and makes several words of a list in braces. */
  @Test
  void anOptionIsOneHoweverTheShellIsToldOfIt() {
    for (String sent : List.of("-o/tmp/x", "\\-o/tmp/x", "\"-o\"/tmp/x", "'-o'/tmp/x", "{-o,/tmp/x}")) command("sh -c", "curl " + sent, sent).isBlocked(Choice.COMMAND_GRAMMAR);
    command("sh -c", "curl {a,b}.txt", "{a,b}.txt").isAllowed();
  }
}
