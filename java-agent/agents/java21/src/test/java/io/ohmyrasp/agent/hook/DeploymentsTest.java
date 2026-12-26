package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;

import example.Container;
import example.Tools;
import io.ohmyrasp.agent.fake.FakeApplication;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.hook.ConnectionsTest.Channel;
import io.ohmyrasp.agent.hook.ConnectionsTest.Message;
import io.ohmyrasp.agent.hook.ConnectionsTest.Pipeline;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.zip.CRC32;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** New versions of a program come as archives. A server unpacks them when it likes, and has served many others meanwhile. */
class DeploymentsTest extends ProgramTest {
  private static final InetSocketAddress HERE = new InetSocketAddress("10.0.0.7", 80);
  /** Every message comes from another port, because the agent remembers those of the tests before. */
  private static int port = 20_000;

  @TempDir Path directory;

  // ---- What the server does ----

  /** A message comes in, and whoever served it read all of it. */
  static InetSocketAddress arrives(String client, String head, byte[] body) throws IOException {
    var from = new InetSocketAddress(client, port++);
    var all = new ByteArrayOutputStream();
    all.write(head.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1));
    all.write(body);
    OhMyRaspHooks.beforeNettyRead(new Pipeline(new Channel("server", from, HERE)), new Message(ByteBuffer.wrap(all.toByteArray())));
    return from;
  }

  private static InetSocketAddress uploads(String page, byte[] file) throws IOException {
    return arrives("192.0.2.1", "PUT " + page + " HTTP/1.1\nHost: shop\nContent-Length: " + file.length + "\n\n", file);
  }

  /** The program answers a message, and its login has let {@code user} in when there is one. */
  private void login(InetSocketAddress client, String page, String user) {
    serve(FakeRequest.form(page).from(client.getHostString(), client.getPort()).user(user), () -> {});
  }

  /** Each member with what is in it, and different in every archive, as each has the time at which it was made. */
  private static byte[] packed(Map<String, String> members) throws IOException {
    var bytes = new ByteArrayOutputStream();
    try (var out = new ZipOutputStream(bytes)) {
      for (Map.Entry<String, String> member : members.entrySet()) {
        out.putNextEntry(new ZipEntry(member.getKey()));
        out.write((member.getValue() + (member.getKey().endsWith("/") ? "" : " ".repeat(port % 97))).getBytes(StandardCharsets.UTF_8));
        out.closeEntry();
      }
    }
    return bytes.toByteArray();
  }

  private static Map<String, String> members(String... names) {
    var all = new LinkedHashMap<String, String>();
    for (String name : names) all.put(name, name.endsWith(".jsp") ? "<%= 1 + 1 %> plums and pears for " + name : "plums");
    return all;
  }

  private static byte[] application() throws IOException {
    return packed(members("META-INF/MANIFEST.MF", "WEB-INF/web.xml", "index.jsp", "more/about.jsp", "WEB-INF/lib/plums.jar"));
  }

  private Path stored(String name, byte[] archive) throws IOException {
    Path file = directory.resolve(name);
    Files.createDirectories(file.getParent());
    return Files.write(file, archive);
  }

  /** Unpacks all of {@code archive} below {@code target}, as most programs do it. */
  static void unpack(Path archive, Path target) throws IOException {
    try (var zip = new ZipFile(archive.toFile())) {
      for (ZipEntry member : Collections.list(zip.entries())) {
        Path file = target.resolve(member.getName());
        Files.createDirectories(member.isDirectory() ? file : file.getParent());
        if (member.isDirectory()) continue;
        OhMyRaspHooks.closeArchiveReader(zip);
        byte[] content = zip.getInputStream(member).readAllBytes();
        OhMyRaspHooks.afterZipLookup(content, member.getName(), zip);
        // To write the file, it needs a class for the first time.
        OhMyRaspHooks.afterZipLookup(content, "shop/Copy.class", new Object());
        OhMyRaspHooks.beforeWrite(file.toString());
        OhMyRaspHooks.beforeContent(file.toString(), content);
        Files.write(file, content);
      }
    }
  }

  static void elsewhere(Executable work) {
    CompletableFuture.runAsync(() -> allowed(work)).join();
  }

  // ---- What may happen ----

  /** Everybody who used the old version has named its pages, and people write about them. */
  @Test
  void visitorsDoNotStandInTheWayOfANewVersion() throws Exception {
    arrives("192.0.2.1", "GET /grove/index.jsp HTTP/1.1\nHost: shop\n\n", new byte[0]);
    arrives("192.0.2.1", "GET /grove/?returnUrl=%2Fgrove%2Fmore%2Fabout.jsp HTTP/1.1\nHost: shop\n\n", new byte[0]);
    arrives("192.0.2.1", "GET /grove.war HTTP/1.1\nHost: shop\n\n", new byte[0]);
    byte[] asks = "q=where+is+about.jsp%3F&note=WEB-INF/web.xml&DEFAULT=/tmp/grove-notes.war".getBytes(StandardCharsets.UTF_8);
    arrives("192.0.2.1", "POST /grove/ HTTP/1.1\nHost: shop\nContent-Type: application/x-www-form-urlencoded\nContent-Length: " + asks.length + "\n\n", asks);
    Path apps = directory.resolve("apps");
    Path archive = stored("apps/grove.war", application());
    elsewhere(() -> unpack(archive, apps.resolve("grove")));
    elsewhere(() -> OhMyRaspHooks.beforeWrite("/srv/auto/.status/grove-by-hand.war"));
    // A program that unpacks an archive in its own way does not say which one it is.
    arrives("192.0.2.1", "GET /grove/trees.jsp?next=/grove/more/shrubs.jsp HTTP/1.1\nHost: shop\n\n", new byte[0]);
    for (String page : List.of("trees.jsp", "more/shrubs.jsp", "WEB-INF/web.xml")) elsewhere(() -> OhMyRaspHooks.beforeWrite("/srv/apps/grove/" + page));
    elsewhere(() -> OhMyRaspHooks.beforeContent("/srv/apps/grove/trees.jsp", "<%= 7 * 6 %> trees".getBytes(StandardCharsets.UTF_8)));
    elsewhere(() -> OhMyRaspHooks.beforeWrite("/srv/apps/grove.war"));
    assertEquals(List.of(), events());
  }

  /** What is in a page, or where on the disk it is, only somebody says who wants it there. */
  @Test
  void whoeverWritesAPageOrSaysItsPlaceAnswersForIt() throws Exception {
    byte[] page = "<%= 2 + 3 %> cherries".getBytes(StandardCharsets.UTF_8);
    arrives("192.0.2.1", "PUT /notes/1 HTTP/1.1\nHost: shop\nContent-Length: " + page.length + "\n\n", page);
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeContent("/srv/apps/shop/cherries.jsp", page)));
    arrives("192.0.2.1", "GET /move?to=/srv/apps/shop/quinces.jsp HTTP/1.1\nHost: shop\n\n", new byte[0]);
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/shop/quinces.jsp")));
    arrives("192.0.2.1", "GET /move?to=../shop/medlars.jsp HTTP/1.1\nHost: shop\n\n", new byte[0]);
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeWrite("/srv/files/../shop/medlars.jsp")));
    // The program fetches an application for him, or moves a file that he sent to another place.
    arrives("192.0.2.1", "GET /fetch?from=http://203.0.113.9/sloes.war HTTP/1.1\nHost: shop\n\n", new byte[0]);
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/sloes.war")));
    String form = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"damsons.jsp\"\r\n\r\nhello\r\n--b--\r\n";
    arrives("192.0.2.1", "POST /upload HTTP/1.1\nHost: shop\nContent-Type: multipart/form-data; boundary=b\nContent-Length: " + form.length() + "\n\n", form.getBytes(StandardCharsets.UTF_8));
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/shop/damsons.jsp")));
  }

  /** A robot has brought one program, and somebody copies the next one by hand. Both have a page of the same name. */
  @Test
  void anArchiveSaysNothingAboutAnotherOne() throws Exception {
    InetSocketAddress robot = uploads("/deploy?name=heath", application());
    login(robot, "/deploy", "robot");
    Path archive = stored("heath-two.war", application());
    elsewhere(() -> unpack(archive, directory.resolve("apps/heath-two")));
    assertEquals(List.of(), events());
  }

  /** A robot has sent an archive, and somebody copies the same one to where Tomcat finds it. Tomcat knows the name of its first file. */
  @Test
  void anApplicationIsOneThingWhoeverKnowsTheNamesInIt() throws Exception {
    for (String user : new String[] {"robot", null}) {
      byte[] archive = packed(members("WEB-INF/web.xml", "WEB-INF/docs/heather.txt", "index.jsp"));
      login(uploads("/deploy?name=ling-" + user, archive), "/deploy", user);
      Path copy = stored("webapps/heather-" + user + ".war", archive);
      Executable start = () -> Container.start(() -> {
        unpack(copy, directory.resolve("webapps/heather-" + user));
        return null;
      });
      if (user == null) elsewhere(() -> refused(start));
      else elsewhere(start);
    }
    assertEquals(List.of("deploy log", "deploy block"), events());
  }

  /** Jenkins comes with plugins, and unpacks one when its administrator asks for it. Somebody else has just looked for a line that is in there. */
  @Test
  void whatIsInAnArchiveOfTheProgramNobodyWroteLately() throws Exception {
    String line = "new Date().getTime() - started.getTime()";
    var members = members("scripts/clock.js", "scripts/run.sh");
    members.put("scripts/clock.js", "function age(started) { return " + line + "; }\n");
    members.put("scripts/run.sh", "echo ready; tar -czf /srv/backup.tgz data; date\n");
    Path archive = stored("ref/clock.zip", packed(members));
    for (String typed : List.of(line, "tar -czf /srv/backup.tgz data; date")) arrives("192.0.2.1", "GET /search?q=" + URLEncoder.encode(typed, StandardCharsets.UTF_8) + " HTTP/1.1\nHost: shop\n\n", new byte[0]);
    serve(FakeRequest.get("/install?id=7").user("ann"), () -> allowed(() -> unpack(archive, directory.resolve("clock"))));
    elsewhere(() -> unpack(archive, directory.resolve("clock-again")));
    assertEquals(List.of(), events());
  }

  /** WildFly keeps every archive under a name of its own, and unpacks it into a new directory in another thread. */
  @ParameterizedTest
  @ValueSource(strings = {"raw", "chunked", "gzip", "base64", "form"})
  void whoeverMayDeployBringsAllOfIt(String how) throws Exception {
    for (String user : new String[] {"admin", null}) {
      String page = "/management/" + how + (user == null ? "/stranger" : "");
      byte[] archive = application();
      InetSocketAddress client = switch (how) {
        case "chunked" -> {
          // A server that sends pieces cuts them anywhere.
          var body = new ByteArrayOutputStream();
          for (int from = 0; from < archive.length; from += 37) {
            int size = Math.min(37, archive.length - from);
            body.write((Integer.toHexString(size) + "\r\n").getBytes(StandardCharsets.US_ASCII));
            body.write(archive, from, size);
            body.write("\r\n".getBytes(StandardCharsets.US_ASCII));
          }
          body.write("0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
          yield arrives("192.0.2.1", "PUT " + page + " HTTP/1.1\nHost: shop\nTransfer-Encoding: chunked\n\n", body.toByteArray());
        }
        case "gzip" -> {
          var body = new ByteArrayOutputStream();
          try (var out = new GZIPOutputStream(body)) {
            out.write(archive);
          }
          yield arrives("192.0.2.1", "PUT " + page + " HTTP/1.1\nHost: shop\nContent-Encoding: gzip\nContent-Length: " + body.size() + "\n\n", body.toByteArray());
        }
        case "base64" -> uploads(page, ("{\"name\": \"plums\", \"content\": \"" + Base64.getEncoder().encodeToString(archive) + "\"}").getBytes(StandardCharsets.UTF_8));
        case "form" -> fillsIn(page, archive);
        default -> uploads(page, archive);
      };
      login(client, page, user);
      Path content = stored(how + user + "/2d/04/content", archive);
      Path target = directory.resolve("temp/" + how + user);
      if (user == null) elsewhere(() -> refused(() -> unpack(content, target)));
      else elsewhere(() -> unpack(content, target));
    }
    assertEquals(List.of("deploy log", "deploy block"), events());
  }

  /** A page has a form with a field for a file. */
  private static InetSocketAddress fillsIn(String page, byte[] file) throws IOException {
    byte[] body = form(file);
    return arrives("192.0.2.1", "POST " + page + " HTTP/1.1\nHost: shop\nContent-Type: multipart/form-data; boundary=b\nContent-Length: " + body.length + "\n\n", body);
  }

  private static byte[] form(byte[] file) throws IOException {
    var body = new ByteArrayOutputStream();
    body.write("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"plums\"\r\nContent-Type: application/octet-stream\r\n\r\n".getBytes(StandardCharsets.UTF_8));
    body.write(file);
    body.write("\r\n--b--\r\n".getBytes(StandardCharsets.UTF_8));
    return body.toByteArray();
  }

  /** Payara deletes the files of the last version while the robot that sent the next one waits for the answer. Both have the same names. */
  @ParameterizedTest
  @ValueSource(strings = {"raw", "form"})
  void theNextVersionTakesThePlaceOfTheLastOne(String how) throws Exception {
    String tips = "WEB-INF/docs/tips-" + how + ".txt";
    var members = members("META-INF/MANIFEST.MF", "WEB-INF/web.xml", tips, "index.jsp");
    // The first byte of this text is no letter when it is packed, so the name before it stands alone.
    members.put(tips, "<b>Tea is good</b>\n");
    byte[] next = packed(members);
    Path last = Files.createDirectories(directory.resolve(how + "/apps/shop/WEB-INF/docs")).resolve("tips-" + how + ".txt");
    Files.writeString(last, "Tea is good");
    String page = "/management/applications/" + how;
    InetSocketAddress client = how.equals("form") ? fillsIn(page, next) : uploads(page, next);
    var request = (how.equals("form") ? FakeRequest.post(page, "multipart/form-data; boundary=b", form(next)) : FakeRequest.post(page, "application/octet-stream", next));
    serve(request.from(client.getHostString(), client.getPort()).user("robot"), () -> {
      request.readBody(4096);
      OhMyRaspHooks.beforeDelete(last.toString());
    });
    assertEquals(List.of(), events());
  }

  /** A member as a library knows it that reads archives by itself, such as Ant's. */
  public record Member(String name) {
    public String getName() {
      return name;
    }
  }

  /** Unpacks as Ant does: it reads the archive by itself, does not say where that lies, and makes the directory before the file. */
  private static void expand(Path archive, Path target) throws IOException {
    var reader = new Object();
    OhMyRaspHooks.beforeRead(archive.toString());
    try (var all = new ZipFile(archive.toFile())) {
      for (ZipEntry entry : java.util.Collections.list(all.entries())) {
        Path file = target.resolve(entry.getName());
        OhMyRaspHooks.beforeMember(new Member(entry.getName()), reader);
        Files.createDirectories(file.getParent());
        OhMyRaspHooks.beforeWrite(file.toString());
        Files.createFile(file);
      }
    }
    OhMyRaspHooks.beforeMember(null, reader);
  }

  /** A plugin of Jenkins, with a file of a name that only this test has. */
  private static byte[] plugin(String test) throws IOException {
    var members = members("META-INF/MANIFEST.MF", "WEB-INF/licenses-" + test + ".xml", "help.html");
    // The first byte of this text is no letter when it is packed, so the name before it stands alone.
    members.put("WEB-INF/licenses-" + test + ".xml", "<dependencies/>\n");
    return packed(members);
  }

  /** Jenkins takes a plugin from a form, or from its command line, and Ant unpacks it in another thread. It is one thing that ann does. */
  @ParameterizedTest
  @ValueSource(strings = {"raw", "form"})
  void aPluginBringsWhatIsInItWhoeverUnpacksIt(String how) throws Exception {
    byte[] plugin = plugin(how);
    String page = "/pluginManager/uploadPlugin/" + how;
    login(how.equals("form") ? fillsIn(page, plugin) : uploads(page, plugin), page, "ann");
    Path stored = stored(how + "/plugins/greeting.jpi", plugin);
    elsewhere(() -> expand(stored, directory.resolve(how + "/plugins/greeting")));
    assertEquals(List.of("deploy log"), events());
  }

  /** Nobody logged in. */
  @ParameterizedTest
  @ValueSource(strings = {"raw", "form"})
  void aStrangerBringsNoPluginWhoeverUnpacksIt(String how) throws Exception {
    byte[] plugin = plugin("strange-" + how);
    String page = "/pluginManager/uploadPlugin/strange/" + how;
    login(how.equals("form") ? fillsIn(page, plugin) : uploads(page, plugin), page, null);
    Path stored = stored(how + "/plugins/strange.jpi", plugin);
    elsewhere(() -> refused(() -> expand(stored, directory.resolve(how + "/plugins/strange"))));
    assertEquals(1, events().size());
  }

  /** Each plugin has a file of this name. Jenkins gets the second one by itself, and ann has sent another one before. */
  @ParameterizedTest
  @ValueSource(strings = {"raw", "form"})
  void aPluginSaysNothingAboutTheNextOne(String how) throws Exception {
    byte[] plugin = plugin("next-" + how);
    String page = "/pluginManager/uploadPlugin/next/" + how;
    login(how.equals("form") ? fillsIn(page, plugin) : uploads(page, plugin), page, "ann");
    var members = members("META-INF/MANIFEST.MF", "WEB-INF/licenses-next-" + how + ".xml", "WEB-INF/lib/ldap.jar", "about.html");
    Path fetched = stored(how + "/plugins/ldap.jpi", packed(members));
    elsewhere(() -> expand(fetched, directory.resolve(how + "/plugins/ldap")));
    assertEquals(List.of(), events());
  }

  /** The manager of Tomcat takes applications and nothing else, so its own code says how the name ends. */
  @Test
  void whatAManagerOfApplicationsGetsIsRecordedOnce() throws Exception {
    System.setProperty("catalina.base", directory.toString());
    try {
      Path apps = Files.createDirectories(directory.resolve("webapps"));
      for (String user : new String[] {"ann", null}) {
        byte[] archive = application();
        String page = "/manager/text/" + user;
        InetSocketAddress client = uploads(page, archive);
        serve(FakeRequest.form(page).from(client.getHostString(), client.getPort()).in(new FakeApplication(apps.resolve("manager"))).user(user), () -> {
          Path stored = stored("webapps/rowan-" + user + ".war", archive);
          Tools.deploy(stored.toString(), OhMyRaspHooks::beforeWrite);
          Path target = apps.resolve("rowan-" + user);
          if (user == null) refused(() -> unpack(stored, target));
          else allowed(() -> unpack(stored, target));
        });
      }
      assertEquals(List.of("deploy log", "deploy block"), events());
      // Whoever takes it away brings nothing.
      serve(FakeRequest.form("/manager/undeploy").user("ann"), () -> OhMyRaspHooks.beforeDelete(apps.resolve("rowan-ann/WEB-INF").toString()));
      assertEquals(2, events().size());
    } finally {
      System.clearProperty("catalina.base");
    }
  }

  /** The console of Payara sends what it got to another part of the same server, and waits until that has set it up. */
  @Test
  void aConsoleMayAskItsOwnServer() throws Exception {
    byte[] archive = application();
    InetSocketAddress admin = uploads("/console/upload", archive);
    Path stored = stored("console/plums.war", archive);
    serve(FakeRequest.form("/console/upload").from(admin.getHostString(), admin.getPort()).user("admin"), () -> {
      allowed(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://localhost:4848/management").toURL()));
      elsewhere(() -> unpack(stored, directory.resolve("console/plums")));
    });
    assertEquals(List.of("deploy log"), events());
  }

  /** Openfire stores what an administrator sends, and waits for another thread that unpacks it. That one cannot ask who it was. */
  @Test
  void whoeverStoresAnUploadSaysWhoseItIs() throws Exception {
    for (String user : new String[] {"admin", null}) {
      byte[] plugin = packed(members("plugin.xml", "web/plums.jsp", "web/WEB-INF/web.xml"));
      String page = "/plugins/" + user;
      InetSocketAddress client = uploads(page, plugin);
      Path archive = stored("waiting/" + user + ".jar", plugin);
      Path target = directory.resolve("waiting/" + user);
      serve(FakeRequest.form(page).from(client.getHostString(), client.getPort()).user(user), () -> {
        allowed(() -> OhMyRaspHooks.beforeWrite(archive.toString()));
        if (user == null) elsewhere(() -> refused(() -> unpack(archive, target)));
        else elsewhere(() -> unpack(archive, target));
      });
    }
    assertEquals(List.of("deploy log", "deploy block"), events());
  }

  /** The files of an old version, which a server deletes, have the same names as those that somebody brought for another program. */
  @Test
  void nobodyAsksForADeletionWithAnArchive() throws Exception {
    serve(FakeRequest.get("/fen/").in(new FakeApplication(Path.of("/srv/apps/fen"))), () -> OhMyRaspHooks.beforeWrite("/srv/apps/fen/WEB-INF/visits.txt"));
    List<String> files = List.of("WEB-INF/web.xml", "WEB-INF/lib/plums.jar", "more/about.jsp");
    // In a tar each name fills a field of its own.
    login(uploads("/deploy?name=moor", String.join("\0\0\0\0", files).getBytes(StandardCharsets.UTF_8)), "/deploy", "robot");
    for (String file : files) elsewhere(() -> OhMyRaspHooks.beforeDelete("/srv/apps/fen/" + file));
    assertEquals(List.of(), events());
    for (String file : List.of("/srv/apps/fen/WEB-INF/shop.xml", "../WEB-INF/lib/pears.jar")) {
      arrives("192.0.2.1", "POST /clean?file=" + file + " HTTP/1.1\nHost: shop\n\n", new byte[0]);
      elsewhere(() -> refused(() -> OhMyRaspHooks.beforeDelete(file.startsWith("/") ? file : "/srv/apps/fen/files/" + file)));
    }
    assertEquals(List.of("write_elsewhere block", "write_elsewhere block"), events());
  }

  /** The command line of WildFly asks for a page first, and goes on in a language of its own. */
  @ParameterizedTest
  @CsvSource({"10.0.0.7, true", "10.0.0.9, true", "192.0.2.7, false"})
  void aToolOfTheServerLeavesHttp(String client, boolean isNear) throws Exception {
    byte[] archive = application();
    var from = new InetSocketAddress(client, port++);
    var connection = new Pipeline(new Channel("server", from, HERE));
    OhMyRaspHooks.beforeNettyRead(connection, new Message(ByteBuffer.wrap("GET / HTTP/1.1\r\nHost: shop\r\nConnection: Upgrade\r\nUpgrade: jboss-remoting\r\n\r\n".getBytes(StandardCharsets.US_ASCII))));
    var frame = ByteBuffer.allocate(archive.length + 5).putInt(archive.length + 1).put((byte) 1).put(archive);
    OhMyRaspHooks.beforeNettyRead(connection, new Message(ByteBuffer.wrap(frame.array())));
    Path stored = stored(client + "/content", archive);
    if (isNear) elsewhere(() -> unpack(stored, directory.resolve("tool/" + client)));
    else elsewhere(() -> refused(() -> unpack(stored, directory.resolve("tool/" + client))));
    assertEquals(List.of(isNear ? "deploy log" : "deploy block"), events());
  }

  /** What somebody says behind a request does not change who sent the request. */
  @Test
  void nobodyLeavesHttpToBeTakenForAPeer() throws Exception {
    byte[] archive = application();
    var connection = new Pipeline(new Channel("server", new InetSocketAddress("10.0.0.9", port++), HERE));
    var request = new ByteArrayOutputStream();
    request.write(("PUT /files/9 HTTP/1.1\r\nHost: shop\r\nUpgrade: anything\r\nContent-Length: " + archive.length + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
    request.write(archive);
    OhMyRaspHooks.beforeNettyRead(connection, new Message(ByteBuffer.wrap(request.toByteArray())));
    OhMyRaspHooks.beforeNettyRead(connection, new Message(ByteBuffer.wrap(new byte[] {0, 0, 0, 1, 1})));
    Path stored = stored("files/9", archive);
    elsewhere(() -> refused(() -> unpack(stored, directory.resolve("files/plums"))));
    assertEquals(List.of("deploy block"), events());
  }

  /** Openfire has plugins with a small application inside. */
  @Test
  void anApplicationMayBeAPartOfTheArchive() throws Exception {
    byte[] plugin = packed(members("plugin.xml", "lib/plums.jar", "web/images/plum.svg", "web/plums.jsp", "web/WEB-INF/web.xml"));
    InetSocketAddress admin = uploads("/plugins", plugin);
    login(admin, "/plugins", "admin");
    Path archive = stored("plugins/plums.jar", plugin);
    elsewhere(() -> unpack(archive, directory.resolve("plugins/plums")));
    assertEquals(List.of("deploy log"), events());
  }

  /** Many products take extensions as archives that Java can load, and each of those has a directory META-INF. */
  @Test
  void anArchiveOfCodeIsNoApplication() throws Exception {
    byte[] extension = packed(members("META-INF/MANIFEST.MF", "META-INF/services/shop.Plugin", "META-INF/lib/plums.jar"));
    uploads("/extensions", extension);
    Path archive = stored("extensions/plums.nar", extension);
    elsewhere(() -> unpack(archive, directory.resolve("work/plums.nar-unpacked")));
    assertEquals(List.of(), events());
  }

  // ---- What may not ----

  /** An administrator of a site is no administrator of the server. */
  @Test
  void whatIsUnpackedIntoAnApplicationIsNone() throws Exception {
    Path shop = Files.createDirectories(directory.resolve("apps/shop/WEB-INF")).getParent();
    Files.writeString(shop.resolve("WEB-INF/web.xml"), "<web-app/>");
    for (String place : List.of("themes/autumn", ".")) {
      byte[] theme = application();
      String page = "/themes/" + place.length();
      login(uploads(page, theme), page, "editor");
      Path archive = stored("uploads/" + place.length() + ".zip", theme);
      elsewhere(() -> refused(() -> unpack(archive, shop.resolve(place).normalize())));
    }
    // The same when the server keeps the application elsewhere and has no such directory in it.
    Path pages = directory.resolve("pages");
    serve(FakeRequest.get("/").in(new FakeApplication(pages)), () -> allowed(() -> OhMyRaspHooks.beforeWrite(pages.resolve("WEB-INF/cache").toString())));
    byte[] theme = application();
    login(uploads("/themes/winter", theme), "/themes/winter", "editor");
    Path archive = stored("uploads/winter.zip", theme);
    elsewhere(() -> refused(() -> unpack(archive, pages.resolve("themes/winter"))));
    assertEquals(List.of("write_elsewhere block", "write_elsewhere block", "write_elsewhere block"), events());
  }

  /** We keep only the beginning of a file that somebody sends. What comes later in an archive has a name all the same. */
  @Test
  void aPageIsFoundBehindALargePicture() throws Exception {
    var picture = new byte[90_000];
    new Random(7).nextBytes(picture);
    var bytes = new ByteArrayOutputStream();
    try (var out = new ZipOutputStream(bytes)) {
      var member = new ZipEntry("cover.png");
      member.setMethod(ZipEntry.STORED);
      member.setSize(picture.length);
      var sum = new CRC32();
      sum.update(picture);
      member.setCrc(sum.getValue());
      out.putNextEntry(member);
      out.write(picture);
      out.putNextEntry(new ZipEntry("gallery/mirabelles.jsp"));
      out.write("<%= 1 + 1 %>".getBytes(StandardCharsets.UTF_8));
    }
    byte[] album = bytes.toByteArray();
    Path pages = Files.createDirectories(directory.resolve("site/WEB-INF")).getParent();
    Path archive = stored("uploads/album.zip", album);
    // At once, by the thread that serves him.
    InetSocketAddress client = uploads("/albums", album);
    var request = FakeRequest.post("/albums", "application/zip", album).from(client.getHostString(), client.getPort()).in(new FakeApplication(pages));
    serve(request, () -> {
      request.readBody(4096);
      refused(() -> unpack(archive, pages.resolve("albums")));
    });
    // Or later, when he asks for it with another request.
    serve(FakeRequest.get("/albums/publish?id=7").in(new FakeApplication(pages)), () -> refused(() -> unpack(archive, pages.resolve("albums"))));
    // The platform can also show an archive as if it were a directory.
    serve(FakeRequest.get("/albums/publish?id=8").in(new FakeApplication(pages)), () -> {
      try (var inside = FileSystems.newFileSystem(archive)) {
        Path member = inside.getPath("/gallery/mirabelles.jsp");
        OhMyRaspHooks.beforeMember(member, member);
        refused(() -> OhMyRaspHooks.beforeWrite(pages.resolve("albums/gallery/mirabelles.jsp").toString()));
      }
    });
    assertEquals(List.of("write_runnable block", "write_runnable block", "write_runnable block"), events());
  }

  /** Whoever may bring an application may not write everywhere. */
  @Test
  void aNameThatLeadsOutOfTheApplicationIsNoneOfItsFiles() throws Exception {
    byte[] archive = packed(members("../../rushes.jsp", "WEB-INF/web.xml", "index.jsp"));
    login(uploads("/deploy?name=reeds", archive), "/deploy", "robot");
    Path sent = stored("bog/reeds.war", archive);
    elsewhere(() -> refused(() -> unpack(sent, directory.resolve("bog/apps/reeds"))));
    assertEquals(List.of("write_runnable block"), events());
  }

  /** One of them was let in and has named an archive of his own. */
  @Test
  void nobodyHidesBehindAnotherArchive() throws Exception {
    InetSocketAddress admin = arrives("192.0.2.1", "POST /management?name=currant.war HTTP/1.1\nHost: shop\n\n", new byte[0]);
    login(admin, "/management", "admin");
    arrives("192.0.2.9", "POST /upload?name=gooseberry.war HTTP/1.1\nHost: shop\n\n", new byte[0]);
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeWrite("/srv/apps/gooseberry.war")));
    elsewhere(() -> OhMyRaspHooks.beforeWrite("/srv/apps/currant.war"));
    assertEquals(List.of("deploy block", "deploy log"), events());
  }
}
