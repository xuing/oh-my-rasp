package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.observe.Login;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.context.SecurityContextHolder;

/** Somebody sends a program or writes about one, and the server runs something later, in another thread or for somebody else. */
class LaterTest extends ProgramTest {
  @TempDir Path directory;
  private int files;

  /** Every program that a test sends is another one, because the agent remembers those before. */
  private static final List<String> FRUITS = List.of("medlar", "quince", "damson", "sloe", "cherry", "apricot", "currant");
  private static int programs;

  /** A message comes in. The login of the program lets {@code user} in, knows that a stranger is none, and says nothing of somebody. */
  private void sends(String user, String page, String type, byte[] body) throws Exception {
    InetSocketAddress client = DeploymentsTest.arrives("192.0.2.1", "POST " + page + " HTTP/1.1\nHost: shop\nContent-Type: " + type + "\nContent-Length: " + body.length + "\n\n", body);
    var request = FakeRequest.form(page).from(client.getHostString(), client.getPort());
    if ("ann".equals(user)) request.user(user);
    if ("stranger".equals(user)) {
      Login.defined(SecurityContextHolder.class.getClassLoader(), SecurityContextHolder.class.getName().replace('.', '/'));
      SecurityContextHolder.login = new SecurityContextHolder.AnonymousAuthenticationToken(true);
    }
    try {
      serve(request, () -> {});
    } finally {
      SecurityContextHolder.login = null;
    }
  }

  /** Somebody uploads {@code file} with a form. */
  private void uploads(String user, byte[] file) throws Exception {
    var body = new ByteArrayOutputStream();
    body.write("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"goods\"\r\n\r\n".getBytes(StandardCharsets.UTF_8));
    body.write(file);
    body.write("\r\n--b--\r\n".getBytes(StandardCharsets.UTF_8));
    sends(user, "/processes", "multipart/form-data; boundary=b", body.toByteArray());
  }

  private static byte[] archive(String name, byte[] content) throws IOException {
    var bytes = new ByteArrayOutputStream();
    try (var out = new ZipOutputStream(bytes)) {
      for (String each : List.of("a.png", name, "readme.txt")) {
        out.putNextEntry(new ZipEntry(each));
        out.write(each.equals(name) ? content : each.endsWith("png") ? new byte[] {1, 2, 3, 0, 0, 5} : "All about plums".getBytes(StandardCharsets.UTF_8));
        out.closeEntry();
      }
    }
    return bytes.toByteArray();
  }

  /** The process of an engine, with a script in it. */
  private static byte[] process(String script) {
    return ("<process id=\"plums\"><scriptTask id=\"sum\" scriptFormat=\"groovy\"><script><![CDATA[" + script + "]]></script></scriptTask></process>").getBytes(StandardCharsets.UTF_8);
  }

  /** Somebody starts something whose program came before. */
  private void asksForIt(Executable work) {
    serve(FakeRequest.get("/start?process=plums").from("192.0.2.77", 40_000 + programs), work);
  }

  private static void isAllowedOrRefused(boolean isAllowed, Executable work) {
    if (isAllowed) allowed(work);
    else refused(work);
  }

  /** The server that has the code tells of a change, of what people wrote about it and of the files. */
  private void tells(String message, String... files) throws Exception {
    String author = "{\"name\": \"Kim\", \"email\": \"kim@shop.example\", \"username\": \"kim\"}";
    String commit = "{\"id\": \"1f0c77aa1f0c77aa1f0c77aa\", \"message\": \"" + message + "\", \"timestamp\": \"2026-12-26T09:00:00+09:00\", \"url\": \"http://git.shop.example/shop/commit/1f0c77aa\", "
        + "\"author\": " + author + ", \"committer\": " + author + ", \"added\": [], \"removed\": [], \"modified\": [\"" + String.join("\", \"", files) + "\"]}";
    String push = "{\"ref\": \"refs/heads/main\", \"repository\": {\"clone_url\": \"http://git.shop.example/shop.git\", \"default_branch\": \"main\"}, \"sender\": {\"login\": \"kim\"}, "
        + "\"commits\": [" + commit + "], \"head_commit\": " + commit + "}";
    sends(null, "/github-webhook/", "application/json", push.getBytes(StandardCharsets.UTF_8));
  }

  /** A build server writes the script of a job into a new file each time, and has a shell run that. */
  private void builds(String script) throws Exception {
    Path file = directory.resolve("jenkins" + files++ + ".sh");
    writes(file, script);
    start("/bin/sh", "-xe", file.toString());
  }

  /** For a step of a pipeline it makes a new directory, and the shell runs a copy that it makes first. */
  private void runsStep(String script) throws Exception {
    String name = String.format("%08x", 0x7046f9e1 + files++);
    Path place = Files.createDirectories(directory.resolve("shop@tmp/durable-" + name));
    writes(place.resolve("script.sh"), script);
    start("nohup", "sh", "-c", "cp '" + place + "/script.sh' '" + place + "/script.sh.copy'; { while [ -d '" + place + "' -a \\! -f '" + place + "/jenkins-result.txt' ]; do touch '" + place + "/jenkins-log.txt'; sleep 3; done } & "
        + "jsc=durable-" + name + name + "; JENKINS_SERVER_COOKIE=$jsc sh -xe  '" + place + "/script.sh.copy' > '" + place + "/jenkins-log.txt' 2>&1; echo $? > '" + place + "/jenkins-result.txt.tmp'; "
        + "mv '" + place + "/jenkins-result.txt.tmp' '" + place + "/jenkins-result.txt'; wait");
  }

  private static void writes(Path file, String script) throws IOException {
    byte[] text = script.getBytes(StandardCharsets.UTF_8);
    OhMyRaspHooks.beforeWrite(file.toString());
    OhMyRaspHooks.beforeContent(file.toString(), text);
    Files.write(file, text);
  }

  /** Whoever changes how a program is built names the command, and right after that it runs. */
  @Test
  void whoeverWritesAboutTheCommandsOfABuildDoesNotStopIt() throws Exception {
    String known = "npm ci\nnpm test\n";
    DeploymentsTest.elsewhere(() -> builds(known));
    tells("npm ci");
    DeploymentsTest.elsewhere(() -> builds(known));
    tells("Run cargo update before the tests");
    DeploymentsTest.elsewhere(() -> builds("cargo update\ncargo test\n"));
    assertEquals(List.of(), events());
    // This is all that he sent, and nobody has run it before.
    tells("bundle update; bundle clean");
    DeploymentsTest.elsewhere(() -> refused(() -> builds("bundle update; bundle clean\nbundle exec rake\n")));
    assertEquals(List.of("write_code block"), events());
  }

  /** A push names what somebody changed, and right after it these files are used, although nobody has seen the build run yet. */
  @Test
  void whoeverPushesDoesNotStopTheBuild() throws Exception {
    record Push(String message, List<String> files, String script) {}
    for (Push push : List.of(
        new Push("Add git clean -fdx to the build", List.of("greeting.txt"), "git clean -fdx\ngit gc --auto\ncat greeting.txt\n"),
        new Push("Run ./gradlew clean build before the deployment", List.of("deploy.sh"), "./gradlew clean build\n./deploy.sh staging\n"),
        new Push("publish.sh: call mvn -B clean verify first", List.of("scripts/publish.sh"), "mvn -B clean verify\n./scripts/publish.sh\n"),
        new Push("Fix the port", List.of("config/prod.yml", "restart.sh"), "cp config/prod.yml config.yml\n./restart.sh\n"))) {
      tells(push.message, push.files.toArray(new String[0]));
      DeploymentsTest.elsewhere(() -> builds(push.script));
      DeploymentsTest.elsewhere(() -> runsStep(push.script + "date\n"));
    }
    DeploymentsTest.elsewhere(() -> start("./deploy.sh", "production"));
    assertEquals(List.of(), events());
  }

  /** The commands of these scripts are not the product's. */
  @Test
  void whoeverSendsTheCommandsOfABuildIsRefused() throws Exception {
    tells("count-medlars; count-quinces -a");
    DeploymentsTest.elsewhere(() -> refused(() -> runsStep("echo start\ncount-medlars; count-quinces -a\necho end\n")));
    tells("count-damsons -u && ls -la /srv/damsons");
    DeploymentsTest.elsewhere(() -> refused(() -> runsStep("count-damsons -u && ls -la /srv/damsons")));
    assertEquals(List.of("write_code block", "run_script block"), events());
  }

  /** A person may write a script that a timer starts again and again. That is one thing to hear of. */
  @Test
  void aJobIsToldOnce() throws Exception {
    String script = "tar -czf /backup/plums.tgz /srv/plums\ndate\n";
    sends("ann", "/job/plums", "text/plain", script.getBytes(StandardCharsets.UTF_8));
    for (int i = 0; i < 3; i++) DeploymentsTest.elsewhere(() -> builds(script));
    assertEquals(List.of("run_script log"), events());
    String step = "tar -czf /backup/sloes.tgz /srv/sloes\ncount-sloes\n";
    sends("ann", "/job/sloes", "text/plain", step.getBytes(StandardCharsets.UTF_8));
    for (int i = 0; i < 3; i++) DeploymentsTest.elsewhere(() -> runsStep(step));
    assertEquals(List.of("run_script log", "run_script log"), events());
  }

  /**
   * ThingsBoard has a script compiled by a thread of a pool, and the one that serves ann waits for that. Only this one can ask the
   * login, and by then it is too late.
   */
  @ParameterizedTest
  @CsvSource({"ann, true", "stranger, false", "somebody, false"})
  void aHelperKnowsForWhomTheOtherWaits(String user, boolean isAllowed) throws Exception {
    String expression = "msg.temperature > " + 80 + programs++ + " && kinds.get(meta.name).size() != 5";
    byte[] body = ("{\"script\": \"" + expression + "\"}").getBytes(StandardCharsets.UTF_8);
    String page = "/api/testScript/" + user;
    InetSocketAddress client = DeploymentsTest.arrives("192.0.2.1", "POST " + page + " HTTP/1.1\nHost: shop\nContent-Type: application/json\nContent-Length: " + body.length + "\n\n", body);
    var request = FakeRequest.post(page, "application/json", new String(body, StandardCharsets.UTF_8)).from(client.getHostString(), client.getPort());
    if (user.equals("ann")) request.user(user);
    if (user.equals("stranger")) {
      Login.defined(SecurityContextHolder.class.getClassLoader(), SecurityContextHolder.class.getName().replace('.', '/'));
      SecurityContextHolder.login = new SecurityContextHolder.AnonymousAuthenticationToken(true);
    }
    try {
      serve(request, () -> {
        request.readBody(4096);
        DeploymentsTest.elsewhere(() -> isAllowedOrRefused(isAllowed, () -> OhMyRaspHooks.beforeEvaluate("mvel", expression)));
      });
    } finally {
      SecurityContextHolder.login = null;
    }
    assertEquals(List.of(isAllowed ? "write_code log" : "write_code block"), events());
  }

  /** Ann uploads a module, and a thread of the product moves it to its place. Meanwhile somebody writes an article with a link in it. */
  @ParameterizedTest
  @CsvSource({"ann, true", "somebody, false"})
  void whoeverNamesAFileExcusesAWordOfItsName(String user, boolean isAllowed) throws Exception {
    String name = FRUITS.get(programs++ % FRUITS.size()) + "-tours" + programs;
    sends("somebody", "/articles", "application/json", ("{\"text\": \"<a href=\\\"../" + name + "\\\">there</a>\"}").getBytes(StandardCharsets.UTF_8));
    sends(user, "/modules", "multipart/form-data; boundary=b", ("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + ".jar\"\r\n\r\nhours\r\n--b--\r\n").getBytes(StandardCharsets.UTF_8));
    DeploymentsTest.elsewhere(() -> isAllowedOrRefused(isAllowed, () -> OhMyRaspHooks.beforeWrite("/opt/modules/" + name + ".jar")));
  }

  /** Among so many bytes any two letters stand somewhere as if they were a word. */
  @ParameterizedTest
  @ValueSource(strings = {"", "application/octet-stream", "multipart/form-data; boundary=b"})
  void aPictureNamesNoProgram(String type) throws Exception {
    byte[] picture = new byte[12_000];
    new Random(7).nextBytes(picture);
    String tool = "q" + (char) ('a' + programs++ % 26);
    String other = "z" + (char) ('a' + programs++ % 26);
    int at = 3_000;
    for (String word : List.of(tool, "-w", other)) {
      picture[at] = 3;
      for (int i = 0; i < word.length(); i++) picture[at + 1 + i] = (byte) word.charAt(i);
      picture[at + 1 + word.length()] = 4;
      at += 2_000;
    }
    if (type.startsWith("multipart")) uploads("somebody", picture);
    else sends("somebody", "/albums", type, picture);
    DeploymentsTest.elsewhere(() -> allowed(() -> {
      start(tool, "-w", "/srv/albums");
      start(other);
    }));
    var request = FakeRequest.post("/albums", type, picture);
    serve(request, () -> {
      request.readBody(4096);
      allowed(() -> start(tool + other, "-w"));
      allowed(() -> start(other, "-w", "/srv"));
    });
    assertEquals(List.of(), events().stream().filter(event -> event.endsWith("block")).toList());
  }

  private static byte[] program() {
    var program = new byte[300];
    for (int i = 16; i < program.length; i++) program[i] = (byte) (i * 31 + ++programs);
    System.arraycopy(new byte[] {0x7f, 'E', 'L', 'F', 2, 1, 1}, 0, program, 0, 7);
    return program;
  }

  /** The program keeps what people send under names of its own. When it starts such a file, that is their code. */
  @ParameterizedTest
  @CsvSource({"ann, log", "somebody, log", "stranger, block"})
  void aProgramThatSomebodySentIsHisCode(String user, String action) throws Exception {
    byte[] program = program();
    uploads(user, program);
    Path file = Files.write(directory.resolve("goods-7"), program);
    for (String[] command : new String[][] {{file.toString(), "-v"}, {"sh", "-c", "cd " + directory + " && chmod +x goods-7; ./goods-7 -v"}}) {
      DeploymentsTest.elsewhere(() -> isAllowedOrRefused(action.equals("log"), () -> start(command)));
    }
    // This one was there before, or came from somewhere else.
    Path other = Files.write(directory.resolve("tool"), program());
    DeploymentsTest.elsewhere(() -> allowed(() -> start(other.toString(), "-v")));
    // That he sent it is one thing to hear of.
    assertEquals(action.equals("log") ? List.of("run_script log") : List.of("run_script block", "run_script block"), events());
  }

  /** People send the processes of an engine, and the scripts in there run when somebody starts one. */
  @ParameterizedTest
  @CsvSource({
      "plain, ann, log, log", "plain, somebody, log, block", "plain, stranger, block, ",
      "form, ann, log, log", "form, somebody, log, block", "form, stranger, block, ",
      "archive, ann, log, log", "archive, somebody, log, block", "archive, stranger, block, ",
      "archive in one, ann, log, log", "archive in one, somebody, log, block", "archive in one, stranger, block, "})
  void aScriptBelongsToWhoeverSentItBefore(String how, String user, String evaluated, String started) throws Exception {
    for (boolean isServed : new boolean[] {true, false}) {
      String fruit = FRUITS.get(programs % FRUITS.size()) + ++programs;
      String command = "count-" + fruit;
      String script = "def " + fruit + " = " + fruit + "Box.size() * " + programs + "\n" + fruit + "Sum.add('" + fruit + "', " + fruit + ")\n'" + command + "'.execute()";
      switch (how) {
        case "plain" -> sends(user, "/processes", "application/xml", process(script));
        case "form" -> uploads(user, process(script));
        case "archive" -> uploads(user, archive("plums.bpmn", process(script)));
        default -> uploads(user, archive("plums.bar", archive("plums.bpmn", process(script))));
      }
      int before = events().size();
      Executable work = () -> isAllowedOrRefused(evaluated.equals("log"), () -> ScriptsTest.runs("groovy", script, () -> isAllowedOrRefused("log".equals(started), () -> start(command))));
      if (isServed) asksForIt(work);
      else DeploymentsTest.elsewhere(work);
      List<String> expected = started == null ? List.of("write_code " + evaluated) : List.of("write_code " + evaluated, "start_program " + started);
      assertEquals(expected, events().subList(before, events().size()), "served: " + isServed);
    }
  }

  /** Ann wrote the script, and says in another line of it what somebody fills in here. */
  @Test
  void whoeverFillsInAPlaceInAScriptAnswersForThat() throws Exception {
    String place = "pears; count-pears";
    String script = "echo all the " + place + "\ntar -c ";
    sends("ann", "/jobs", "text/plain", (script + "${goods}\n").getBytes(StandardCharsets.UTF_8));
    sends("somebody", "/jobs/run", "text/plain", place.getBytes(StandardCharsets.UTF_8));
    DeploymentsTest.elsewhere(() -> refused(() -> start("/bin/sh", "-c", script + place + "\n")));
    // Now she says all of it herself.
    sends("ann", "/jobs", "text/plain", (script + place + "\n").getBytes(StandardCharsets.UTF_8));
    DeploymentsTest.elsewhere(() -> allowed(() -> start("/bin/sh", "-c", script + place + "\n")));
    assertEquals(List.of("command_grammar block", "run_script log"), events());
  }

  /** Two scripts of one person may begin alike. The one that runs says who wrote it. */
  @Test
  void anOlderScriptDoesNotSpeakAgainstThisOne() throws Exception {
    sends("ann", "/files?path=/scripts/hello.sh", "text/plain", "#!/bin/sh\n# It's ours\necho \"hello $1 of $SHOP\"\n".getBytes(StandardCharsets.UTF_8));
    String flow = "tasks:\n  - id: pots\n    script: |\n      # It's the count of {{ inputs.size }}\n      for i in 1 2 3; do\n        echo \"pot $i of {{ inputs.size }}\"\n      done\n"
        + "      ls -la | head -3 && echo 'done; 50% off'\n";
    sends("ann", "/flows", "application/x-yaml", flow.getBytes(StandardCharsets.UTF_8));
    String script = "# It's the count of 4\nfor i in 1 2 3; do\n  echo \"pot $i of 4\"\ndone\nls -la | head -3 && echo 'done; 50% off'";
    DeploymentsTest.elsewhere(() -> allowed(() -> start("/bin/sh", "-c", "set -e\n" + script)));
    assertEquals(List.of("run_script log"), events());
  }

  /** One request may bring a program in an archive and run it at once. */
  @Test
  void aScriptMayComeInAnArchiveAndRunAtOnce() throws Exception {
    String script = "def pears = price * " + ++programs;
    byte[] body = archive("pears.bpmn", process(script));
    InetSocketAddress client = DeploymentsTest.arrives("192.0.2.1", "POST /run HTTP/1.1\nHost: shop\nContent-Type: application/zip\nContent-Length: " + body.length + "\n\n", body);
    serve(FakeRequest.form("/run").from(client.getHostString(), client.getPort()).user("ann"), () -> allowed(() -> ScriptsTest.runs("groovy", script, () -> {})));
    assertEquals(List.of("write_code log"), events());
  }

  /** Whoever sends the pages of a site sends one thing, however many of them hold something that runs. */
  @Test
  void anArchiveIsToldOnce() throws Exception {
    String first = "#set($sum = $order.add(" + ++programs + "))";
    String second = "#set($tax = $order.tax(" + programs + "))";
    uploads("ann", archive("site.zip", archive("pages.xml", ("<pages><page>" + first + "</page><page>" + second + "</page></pages>").getBytes(StandardCharsets.UTF_8))));
    for (int i = 0; i < 2; i++) for (String page : List.of(first, second)) asksForIt(() -> allowed(() -> ScriptsTest.runs("velocity", page, () -> {})));
    assertEquals(List.of("write_code log"), events());
  }

  /** Products keep what people write for a letter or a page, put something of their own around it and fill it in for others. */
  @ParameterizedTest
  @CsvSource({"ann, log", "somebody, log", "stranger, block"})
  void aTemplateMayBeKeptForOthers(String user, String action) throws Exception {
    String text = "Dear $user.name, #set($sum = $order.add(" + ++programs + ")) you owe us $sum";
    sends(user, "/letters", "text/plain", text.getBytes(StandardCharsets.UTF_8));
    String letter = "#set($now = $dates.today())\n" + text + "\nPlums and more";
    for (int i = 0; i < 2; i++) asksForIt(() -> isAllowedOrRefused(action.equals("log"), () -> ScriptsTest.runs("velocity", letter, () -> {})));
    assertEquals(action.equals("log") ? List.of("write_code log") : List.of("write_code block", "write_code block"), events());
  }

  /** What such a template may do is another question. */
  @Test
  void aTemplateStartsNoProgram() throws Exception {
    String text = "#set($sum = $order.add(" + ++programs + ")) $tools.run('count-letters')";
    sends("ann", "/letters", "text/plain", text.getBytes(StandardCharsets.UTF_8));
    asksForIt(() -> allowed(() -> ScriptsTest.runs("velocity", text, () -> refused(() -> start("count-letters")))));
    assertEquals(List.of("write_code log", "start_program block"), events());
  }
}
