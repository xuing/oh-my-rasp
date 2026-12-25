package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ProgramTest;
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

  // ---- The server ----

  /** What a server tells its programs about themselves. */
  public static final class Application {
    private final Path root;
    private final Object spring;

    Application(Path root, Object spring) {
      this.root = root;
      this.spring = spring;
    }

    public String getRealPath(String path) {
      return root == null ? null : root.toString();
    }

    public Object getAttribute(String name) {
      return name.equals("org.springframework.web.context.WebApplicationContext.ROOT") ? spring : null;
    }
  }

  /** Uploads a page to {@code file} under a name that the client chose. */
  private void upload(Path file, Path root, boolean runs) {
    var request = FakeRequest.get("/upload?name=" + file.getFileName()).in(new Application(root, null));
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

  private void fetch(String address, Object spring, boolean configured) {
    var request = FakeRequest.get("/login?iss=" + address).in(new Application(null, spring));
    serve(request, () -> {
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
    fetch("http://10.0.0.5/issuer", null, true);
    fetch("http://10.0.0.6/issuer", null, false);
    // Whoever can write files must not be able to allow himself anything by that.
    configuration("late.properties", "http://10.0.0.7/issuer");
    fetch("http://10.0.0.7/issuer", null, false);
  }

  /** The environment of Spring, which knows settings from anywhere. */
  public static final class Environment {
    public Object getEnvironment() { return this; }
    public Object getPropertySources() { return List.of(this); }
    public String[] getPropertyNames() { return new String[] {"issuer"}; }
    public String getProperty(String name) { return "http://10.0.0.8/issuer"; }
  }

  @Test
  void aRequestMayRepeatAnAddressThatSpringWasTold() {
    fetch("http://10.0.0.8/issuer", new Environment(), true);
    fetch("http://10.0.0.8/issuer", null, false);
  }
}
