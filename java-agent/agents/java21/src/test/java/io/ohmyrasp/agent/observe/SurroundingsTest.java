package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import example.Tools;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.fake.FakeApplication;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ProgramTest;
import java.lang.ref.Reference;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

/** What the agent knows of a program beside its code: its database, its disk, its server and its configuration. */
class SurroundingsTest extends ProgramTest {
  @TempDir Path directory;

  // The name of its class tells which database a statement is for.
  private record mysql() {}

  @Test
  void aBackslashOnlyEndsNoTextInMysql() {
    String name = "\\' or 1=1 -- ";
    var request = FakeRequest.get("/find").with("name", name);
    serve(request, () -> {
      request.getParameter("name");
      // The program doubles the quotes in what it is sent, which is enough for other databases.
      String query = "select * from t where name = '" + name.replace("'", "''") + "'";
      allowed(() -> OhMyRaspHooks.beforeSql(new Object(), query));
      refused(() -> OhMyRaspHooks.beforeSql(new mysql(), query));
    });
  }

  @Test
  void lookingAtTheDateOfAFileIsNotReadingIt() {
    serve(FakeRequest.get("/show?file=/etc/passwd"), () -> {
      allowed(() -> OhMyRaspHooks.beforeWindowsChannel("/etc/passwd", 0x80));
      refused(() -> OhMyRaspHooks.beforeWindowsChannel("/etc/passwd", 0x80000000));
    });
  }

  @Test
  void aPathInsideAnArchiveIsNoFileOfThisMachine() throws Exception {
    try (var archive = FileSystems.newFileSystem(directory.resolve("a.zip"), Map.of("create", "true"))) {
      serve(FakeRequest.get("/show?file=/etc/passwd"), () -> {
        allowed(() -> OhMyRaspHooks.beforeRead(archive.getPath("/etc/passwd")));
        refused(() -> OhMyRaspHooks.beforeRead(Path.of("/etc/passwd")));
      });
    }
  }

  /** A program may read an answer bit by bit and do something for each. We keep some times as much as the server said, and not all of it again for each bit. */
  @Test
  void aLongAnswerTakesNoMoreRoomThanSomeTimesItsLength() throws Exception {
    var connection = new URLConnection(URI.create("http://192.0.2.9/jobs").toURL()) {
      @Override
      public void connect() {}
    };
    var answer = new StringBuilder();
    for (int i = 0; answer.length() < 250_000; i++) answer.append("line ").append(i).append(" of the plan\n");
    String script = "import os\n" + "os.remove('/srv/a')\n".repeat(150);
    answer.append(script);
    byte[] bytes = answer.toString().getBytes(StandardCharsets.UTF_8);
    serve(FakeRequest.get("/fetch?from=http://192.0.2.9/jobs"), () -> {
      var stream = new Object();
      OhMyRaspHooks.afterAnswer(stream, connection);
      for (int at = 0; at < bytes.length; at += 64) {
        OhMyRaspHooks.afterAnswerRead(Math.min(64, bytes.length - at), stream, bytes, at);
        allowed(() -> OhMyRaspHooks.beforeRead("/srv/plans/a.txt"));
      }
      Index kept = Inputs.of(OhMyRaspHooks.currentRequest()).index();
      long size = kept.sent().stream().mapToLong(input -> input.text().length()).sum();
      assertTrue(size < 40L * bytes.length, size + " letters for " + bytes.length);
      assertTrue(kept.holds("line 7 of the plan", false) && kept.holds("os.remove('/srv/a')", false));
      OhMyRaspHooks.afterAnswerRead(-1, stream, bytes, 0);
      assertTrue(Inputs.of(OhMyRaspHooks.currentRequest()).index().holds(script, false), "all of it is there at the end");
    });
  }

  // ---- Its files ----

  @Test
  void aClientMayNameFilesWhereTheProgramPutsThemForItsClients() {
    var request = FakeRequest.get("/show?file=/srv/reports/2024/12/a.pdf");
    serve(request, () -> allowed(() -> OhMyRaspHooks.beforeRead("/srv/reports/2024/12/a.pdf")));
    assertEquals(List.of("read_elsewhere log"), events());
    serve(FakeRequest.get("/upload"), () -> allowed(() -> OhMyRaspHooks.beforeWrite("/srv/reports/2025/01/b.pdf")));
    serve(request, () -> allowed(() -> OhMyRaspHooks.beforeRead("/srv/reports/2024/12/a.pdf")));
    assertEquals(1, events().size());
  }

  @Test
  void whereAClientHasAFilePutIsNoPlaceForClients() {
    serve(FakeRequest.get("/save?to=/srv/shop/keys/new.txt"), () -> allowed(() -> OhMyRaspHooks.beforeWrite("/srv/shop/keys/new.txt")));
    serve(FakeRequest.get("/show?file=/srv/shop/keys/old.txt"), () -> allowed(() -> OhMyRaspHooks.beforeRead("/srv/shop/keys/old.txt")));
    assertEquals(List.of("write_elsewhere log", "read_elsewhere log"), events());
  }

  @Test
  void whatTheProgramReadForItselfIsNotForClients() {
    allowed(() -> OhMyRaspHooks.beforeRead("/srv/shop/conf/app.properties"));
    serve(FakeRequest.get("/show?file=/srv/shop/conf/app.properties"), () -> refused(() -> OhMyRaspHooks.beforeRead("/srv/shop/conf/app.properties")));
    assertEquals(List.of("read_private block"), events());
  }

  // ---- Its commands ----

  @Test
  void oneWordNamesAProgramWhereTheRunningCodeSaysIt() {
    serve(FakeRequest.get("/run?exePath=hostname"), () -> {
      refused(() -> Tools.run("hostname", OhMyRaspHooks::beforeStart));
      allowed(() -> Tools.hostname(OhMyRaspHooks::beforeStart));
    });
    assertEquals(List.of("start_program block"), events());
  }

  /** The platform refuses a zero in a command. A library that starts programs without it does not. */
  @Test
  void belowJavaATextEndsAtAZero() {
    serve(FakeRequest.get("/archive?prefix=a%00--exec=touch&user=anna%00GIT_EXTERNAL_DIFF=touch"), () -> {
      refused(() -> OhMyRaspHooks.beforeStart(List.of("git", "archive", "--prefix=a\0--exec=touch"), new String[0]));
      refused(() -> OhMyRaspHooks.beforeStart("/usr/bin/git", new String[] {"git", "archive", "--prefix=a\0--exec=touch"}, null));
      refused(() -> OhMyRaspHooks.beforeStart(List.of("git", "archive"), new String[] {"GIT_AUTHOR_NAME=anna\0GIT_EXTERNAL_DIFF=touch"}));
      allowed(() -> OhMyRaspHooks.beforeStart(List.of("git", "archive", "--prefix=a"), new String[] {"GIT_AUTHOR_NAME=anna"}));
    });
  }

  @Test
  void whatNobodyCanExplainIsToldOnceForEachPlace() {
    for (String render : List.of("render-7", "render-8")) serve(FakeRequest.get("/run"), () -> allowed(() -> Tools.run(render, OhMyRaspHooks::beforeStart)));
    assertEquals(List.of("start_program log"), events());
    assertTrue(log().contains("\"decision_basis\":\"unexplained\""), log());
    System.setProperty("demo.tool", "/opt/demo/plot");
    try {
      serve(FakeRequest.get("/run"), () -> allowed(() -> OhMyRaspHooks.beforeStart(new String[] {"plot", "7.csv"})));
      assertEquals(1, events().size());
    } finally {
      System.clearProperty("demo.tool");
    }
  }

  // ---- The server ----

  /** Uploads a page to {@code file} under a name that the client chose. */
  private void upload(Path file, Path root, boolean runs) {
    var request = FakeRequest.get("/upload?name=" + file.getFileName()).in(new FakeApplication(root));
    serve(request, () -> {
      if (runs) refused(() -> OhMyRaspHooks.beforeWrite(file.toString()));
      else allowed(() -> OhMyRaspHooks.beforeWrite(file.toString()));
    });
  }

  @Test
  void aPageOnlyRunsWhereAServerLooksForIt() throws Exception {
    Path root = Path.of("/srv/apps/shop");
    upload(root.resolve("a.jsp"), root, true);
    // It starts what appears beside the applications that it has.
    upload(Path.of("/srv/apps/other/a.jsp"), root, true);
    upload(Path.of("/srv/uploads/a.jsp"), root, false);
    // Any directory that looks like an application may be one.
    Files.createDirectories(directory.resolve("deployed/WEB-INF"));
    upload(directory.resolve("deployed/a.jsp"), root, true);
  }

  /** As Tomcat's manager does it: the archive is written first, and unpacked beside that. */
  @Test
  void whoeverMayBringAnApplicationBringsItsPages() {
    var manager = new FakeApplication(Path.of("/srv/apps/manager"));
    List<String> parts = List.of("index.jsp", "more/prices.jsp", "WEB-INF/docs/tea.txt");
    String names = "&a=index.jsp&b=more/prices.jsp&c=WEB-INF/docs/tea.txt";
    serve(FakeRequest.get("/upload?file=tea%20shop.war" + names).in(manager).user("admin"), () -> {
      allowed(() -> OhMyRaspHooks.beforeWrite("/srv/apps/tea shop.war"));
      for (String part : parts) allowed(() -> OhMyRaspHooks.beforeWrite("/srv/apps/tea shop/" + part));
      for (String part : parts) allowed(() -> OhMyRaspHooks.beforeDelete("/srv/apps/tea shop/" + part));
      refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/shop/index.jsp"));
      refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/tea shop/../shop/index.jsp"));
    });
    assertEquals(List.of("deploy log", "write_runnable block", "write_runnable block"), events());
    // The program may also give it its name.
    serve(FakeRequest.get("/deploy?path=/garden" + names).in(manager).user("admin"), () -> {
      allowed(() -> OhMyRaspHooks.beforeWrite("/srv/apps/garden.war"));
      for (String part : parts) allowed(() -> OhMyRaspHooks.beforeWrite("/srv/apps/garden/" + part));
    });
    // Later the same directory is an application like any other.
    List<String> pages = parts.subList(0, 2);
    serve(FakeRequest.get("/save?" + names).in(manager).user("admin"), () -> {
      for (String page : pages) refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/garden/" + page));
    });
    // Nobody knows whether this one may do that.
    serve(FakeRequest.get("/deploy?path=/garden" + names).in(manager), () -> {
      allowed(() -> OhMyRaspHooks.beforeWrite("/srv/apps/garden.war"));
      for (String page : pages) refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/garden/" + page));
    });
  }

  /** Every archive of Java code has a directory META-INF, and to unpack one beside the data of a program sets nothing up. */
  @Test
  void whatAnApplicationHidesMattersWhereAServerRunsIt() throws Exception {
    Path shop = Files.createDirectories(directory.resolve("shop/WEB-INF")).getParent();
    Path data = Files.createDirectories(directory.resolve("data/META-INF")).getParent();
    for (String file : List.of("WEB-INF/web.xml", "META-INF/context.xml", "deeper/WEB-INF/web.xml")) {
      serve(FakeRequest.get("/save?file=" + file), () -> {
        refused(() -> OhMyRaspHooks.beforeWrite(shop.resolve(file).toString()));
        refused(() -> OhMyRaspHooks.beforeDelete(shop.resolve(file).toString()));
        allowed(() -> OhMyRaspHooks.beforeWrite(data.resolve(file).toString()));
        allowed(() -> OhMyRaspHooks.beforeDelete(data.resolve(file).toString()));
      });
    }
    // To read them is another matter: a program hides nothing without a reason.
    serve(FakeRequest.get("/show?file=WEB-INF/web.xml"), () -> refused(() -> OhMyRaspHooks.beforeRead(data.resolve("WEB-INF/web.xml").toString())));
  }

  /** A server does not start an archive that lies among uploads. So it allows nothing. */
  @Test
  void anArchiveThatNobodyStartsBringsNothing() throws Exception {
    Path shop = Files.createDirectories(directory.resolve("shop/WEB-INF")).getParent();
    for (Path uploads : List.of(shop, shop.resolve("uploads"))) {
      serve(FakeRequest.get("/upload?a=x.war&b=x/index.jsp").in(new FakeApplication(shop)).user("ann"), () -> {
        allowed(() -> OhMyRaspHooks.beforeWrite(uploads.resolve("x.war").toString()));
        refused(() -> OhMyRaspHooks.beforeWrite(uploads.resolve("x/index.jsp").toString()));
      });
    }
  }

  /** Among packed bytes there is always something that reads like code. */
  @Test
  void anArchiveIsNoScript() {
    var request = FakeRequest.get("/deploy").with("note", "x`; ls; `y").user("admin");
    serve(request, () -> {
      byte[] piece = ("PK\u0003\u0004 1 " + request.getParameter("note") + " 2").getBytes(StandardCharsets.UTF_8);
      allowed(() -> OhMyRaspHooks.beforeContent("/srv/work/shop.war", piece));
      refused(() -> OhMyRaspHooks.beforeContent("/srv/work/shop.sh", piece));
    });
  }

  @Test
  void whatLiesBesideAnApplicationInATemporaryDirectoryIsNotServed() {
    Path root = directory.resolve("unpacked");
    upload(root.resolve("a.jsp"), root, true);
    upload(directory.resolve("report.jsp"), root, false);
  }

  // ---- The configuration ----

  private void fetch(String address, boolean configured) {
    serve(FakeRequest.get("/login?iss=" + address), () -> {
      if (configured) allowed(() -> OhMyRaspHooks.beforeUrlOpen(URI.create(address).toURL()));
      else refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create(address).toURL()));
    });
  }

  private Path configuration(String name, String address) throws Exception {
    Path file = Files.writeString(directory.resolve(name), "issuer=" + address + "\n");
    // A program reads it when it starts, on a thread that has nothing to do with any request.
    CompletableFuture.runAsync(() -> allowed(() -> OhMyRaspHooks.beforeRead(file.toString()))).join();
    return file;
  }

  @Test
  void aRequestMayRepeatAnAddressThatStandsInTheConfiguration() throws Exception {
    Files.setLastModifiedTime(configuration("app.properties", "http://10.0.0.5/issuer"), FileTime.fromMillis(0));
    fetch("http://10.0.0.5/issuer", true);
    fetch("http://10.0.0.6/issuer", false);
    // Whoever can write files must not be able to allow himself anything by that.
    configuration("late.properties", "http://10.0.0.7/issuer");
    fetch("http://10.0.0.7/issuer", false);
  }

  /** The environment of Spring, which knows settings from anywhere. */
  public static final class Environment {
    private static final Map<String, String> SETTINGS = Map.of("issuer", "http://10.0.0.8/issuer", "xxl.job.accessToken", "4f9c1e7a-8b02-4d6e-93a5",
        "reindex.remote.allowlist", "10.0.0.21:80,search.example:9200", "REDIS_PORT_6379_TCP", "tcp://10.0.0.23:6379");

    public Object getPropertySources() { return List.of(this); }
    public String[] getPropertyNames() { return SETTINGS.keySet().toArray(new String[0]); }
    public String getProperty(String name) { return SETTINGS.get(name); }
  }

  @Test
  void aRequestMayRepeatAnAddressThatSpringWasTold() {
    fetch("http://10.0.0.8/issuer", false);
    var environment = new Environment();
    OhMyRaspHooks.afterSettings(environment);
    fetch("http://10.0.0.8/issuer", true);
    Reference.reachabilityFence(environment);
  }

  /** OpenSearch copies from another machine only when its own settings name that one. */
  @Test
  void aRequestMayChooseAServerThatTheSettingsName() {
    var environment = new Environment();
    connects("10.0.0.21", 80, false);
    OhMyRaspHooks.afterSettings(environment);
    connects("10.0.0.21", 80, true);
    connects("10.0.0.8", 80, true);
    // Another service of that machine is another matter, and so is what is asked there.
    connects("10.0.0.21", 9200, false);
    fetch("http://10.0.0.21/_cluster/settings", false);
    // Kubernetes names every service in the neighbourhood like this. Nobody chose it for the program.
    connects("10.0.0.23", 6379, false);
    Reference.reachabilityFence(environment);
  }

  private void connects(String host, int port, boolean isNamed) {
    serve(FakeRequest.get("/copy?from=http://" + host + ':' + port), () -> {
      Executable connects = () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress(host, port));
      if (isNamed) allowed(connects);
      else refused(connects);
    });
  }

  /** A scheduler hands a machine the script that it wants to run there. */
  private Executable runs(String token, String script) {
    Path file = directory.resolve("7_" + token + ".sh");
    var request = FakeRequest.post("/run", "application/json", "{\"glueSource\":\"" + script + "\"}").header("XXL-JOB-ACCESS-TOKEN", token);
    return () -> serve(request, () -> {
      request.readBody(4096);
      Files.writeString(file, script);
      OhMyRaspHooks.beforeStart(new String[] {"bash", file.toString()});
    });
  }

  @Test
  void whoeverShowsASecretOfTheConfigurationIsLetIn() {
    var environment = new Environment();
    OhMyRaspHooks.afterSettings(environment);
    allowed(runs("4f9c1e7a-8b02-4d6e-93a5", "tar -czf /backup/orders.tgz /srv/orders"));
    assertEquals(List.of("run_script log"), events());
    refused(runs("default_token", "tar -czf /backup/orders.tgz /srv/orders"));
    Reference.reachabilityFence(environment);
  }
}
