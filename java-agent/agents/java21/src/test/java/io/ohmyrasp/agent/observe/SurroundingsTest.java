package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import example.Tools;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ProgramTest;
import java.lang.ref.Reference;
import java.net.URI;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

/** What the agent knows of a program beside its code: its database, its disk, its server and its configuration. */
class SurroundingsTest extends ProgramTest {
  @TempDir Path directory;

  @AfterEach
  void forget() {
    WebRoots.SEEN.clear();
  }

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

  /** What a server tells its programs about themselves. */
  public static final class Application {
    private final Path root;

    Application(Path root) {
      this.root = root;
    }

    public String getRealPath(String path) {
      return root == null ? null : root.toString();
    }
  }

  /** Uploads a page to {@code file} under a name that the client chose. */
  private void upload(Path file, Path root, boolean runs) {
    var request = FakeRequest.get("/upload?name=" + file.getFileName()).in(new Application(root));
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
    public Object getPropertySources() { return List.of(this); }
    public String[] getPropertyNames() { return new String[] {"issuer", "xxl.job.accessToken"}; }
    public String getProperty(String name) { return name.equals("issuer") ? "http://10.0.0.8/issuer" : "4f9c1e7a-8b02-4d6e-93a5"; }
  }

  @Test
  void aRequestMayRepeatAnAddressThatSpringWasTold() {
    fetch("http://10.0.0.8/issuer", false);
    var environment = new Environment();
    OhMyRaspHooks.afterSettings(environment);
    fetch("http://10.0.0.8/issuer", true);
    Reference.reachabilityFence(environment);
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
