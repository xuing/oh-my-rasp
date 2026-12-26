package io.ohmyrasp.agent.hook;

import static io.ohmyrasp.agent.hook.DeploymentsTest.arrives;
import static io.ohmyrasp.agent.hook.DeploymentsTest.elsewhere;
import static io.ohmyrasp.agent.hook.DeploymentsTest.unpack;
import static org.junit.jupiter.api.Assertions.assertEquals;

import example.Tools;
import io.ohmyrasp.agent.fake.FakeRequest;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Many programs take extensions as archives, unpack them and run what is in there. That is packed once more, so its bytes
 * stand in no message. Whoever sent the archive sent the code in it as well.
 */
class ExtensionsTest extends ProgramTest {
  /** Every archive is another one, because the agent remembers those of the tests before. */
  private static int made;

  @TempDir Path directory;

  // ---- What people send ----

  /** @param members the name of each, and what is in it: a text or bytes */
  private static byte[] packed(Object... members) throws IOException {
    var bytes = new ByteArrayOutputStream();
    try (var out = new ZipOutputStream(bytes)) {
      for (int i = 0; i < members.length; i += 2) {
        out.putNextEntry(new ZipEntry((String) members[i]));
        out.write(members[i + 1] instanceof byte[] content ? content : ((String) members[i + 1]).getBytes(StandardCharsets.UTF_8));
        out.closeEntry();
      }
    }
    return bytes.toByteArray();
  }

  private static byte[] library() throws IOException {
    return packed("shop/plums.txt", "plums and pears, " + made++ + " of them", "shop/Plum.class", classFile());
  }

  /** The class {@code example.Tools}, as good as any other. */
  private static byte[] classFile() throws IOException {
    try (var file = Tools.class.getResourceAsStream("Tools.class")) {
      return file.readAllBytes();
    }
  }

  /**
   * A form with a file comes in, and the program answers it.
   *
   * @param who ann, who is logged in, somebody whom no login names, or a stranger, whose browser shows a page of another site
   */
  private InetSocketAddress sends(String who, byte[] file) throws IOException {
    var body = new ByteArrayOutputStream();
    body.write("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"extension\"\r\n\r\n".getBytes(StandardCharsets.UTF_8));
    body.write(file);
    body.write("\r\n--b--\r\n".getBytes(StandardCharsets.UTF_8));
    String page = "/extensions/" + who + '/' + made++;
    InetSocketAddress client = arrives("192.0.2.1", "POST " + page + " HTTP/1.1\nHost: shop\n" + (who.equals("stranger") ? "Sec-Fetch-Site: cross-site\n" : "")
        + "Content-Type: multipart/form-data; boundary=b\nContent-Length: " + body.size() + "\n\n", body.toByteArray());
    serve(request(who, page, client), () -> {});
    return client;
  }

  private static FakeRequest request(String who, String page, InetSocketAddress client) {
    FakeRequest request = FakeRequest.post(page, "multipart/form-data; boundary=b", "").from(client.getHostString(), client.getPort()).user(who.equals("ann") ? who : null);
    return who.equals("stranger") ? request.header("Sec-Fetch-Site", "cross-site") : request;
  }

  // ---- What the program does ----

  private Path stored(byte[] archive) throws IOException {
    return Files.write(directory.resolve("stored-" + made++), archive);
  }

  /** The program unpacks {@code archive} in another thread. */
  private Path unpacked(Path archive) {
    Path target = directory.resolve("extensions-" + made++);
    elsewhere(() -> unpack(archive, target));
    return target;
  }

  private Path sentAndUnpacked(String who, byte[] archive) throws IOException {
    sends(who, archive);
    return unpacked(stored(archive));
  }

  private static void loads(Object... places) {
    elsewhere(() -> {
      for (Object place : places) OhMyRaspHooks.beforeClassLoader(new URL[] {url(place)});
    });
  }

  private static void mayNotLoad(Object place) {
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeClassLoader(new URL[] {url(place)})));
  }

  private static URL url(Object place) throws IOException {
    return place instanceof Path path ? path.toUri().toURL() : URI.create((String) place).toURL();
  }

  // ---- What may happen ----

  /** Somebody may have a login that we cannot read. A person hears of it once, however many libraries there are. */
  @ParameterizedTest
  @ValueSource(strings = {"ann", "somebody"})
  void whoeverBringsAnExtensionBringsItsLibraries(String who) throws Exception {
    byte[] alone = library();
    sends(who, alone);
    loads(stored(alone));
    assertEquals(List.of("run_script log"), events());
    Path target = sentAndUnpacked(who, packed("plugin.xml", "<plugin/>", "lib/plums.jar", library(), "lib/pears.jar", library()));
    loads(target.resolve("lib/plums.jar"), target.resolve("lib/pears.jar"));
    assertEquals(List.of("run_script log", "run_script log"), events());
  }

  /** Jetty makes a loader for each library of an application that it has unpacked. */
  @Test
  void theLibrariesOfAnApplicationCameWithIt() throws Exception {
    Path target = sentAndUnpacked("ann", packed("WEB-INF/web.xml", "<web-app/>", "WEB-INF/lib/plums.jar", library(), "WEB-INF/classes/example/Tools.class", classFile()));
    loads(target.resolve("WEB-INF/classes"), target.resolve("WEB-INF/lib/plums.jar"));
    assertEquals(List.of("deploy log"), events());
  }

  /** Two of the libraries in the same directory are the program's, and one of them came just now, out of an archive that somebody put there by hand. */
  @Test
  void nobodySentWhatLiesBesideHisLibrary() throws Exception {
    Path target = unpacked(stored(packed("lib/pears.jar", library())));
    Files.write(target.resolve("lib/quinces.jar"), library());
    byte[] archive = packed("lib/plums.jar", library());
    sends("stranger", archive);
    Path stored = stored(archive);
    elsewhere(() -> unpack(stored, target));
    loads(target.resolve("lib/pears.jar"), target.resolve("lib/quinces.jar"), target.resolve("lib"));
    assertEquals(List.of(), events());
    mayNotLoad(target.resolve("lib/plums.jar"));
  }

  /** Tomcat keeps its compiled pages in the directory that an application also gets for temporary files, and makes a loader for each. */
  @Test
  void whatVisitorsSendDoesNotStopThePagesBesideIt() throws Exception {
    sentAndUnpacked("stranger", packed("homework/example/Tools.class", classFile(), "homework/Tools.java", "class Tools {}"));
    loads(directory);
    assertEquals(List.of(), events());
  }

  // ---- What may not ----

  @Test
  void aStrangerBringsNoCode() throws Exception {
    byte[] alone = library();
    sends("stranger", alone);
    mayNotLoad(stored(alone));
    Path target = sentAndUnpacked("stranger", packed("plugin.xml", "<plugin/>", "lib/plums.jar", library(), "lib/pears.jar", library()));
    mayNotLoad(target.resolve("lib/plums.jar"));
    // Openfire says it like this.
    mayNotLoad("jar:" + target.resolve("lib/pears.jar").toUri() + "!/");
    assertEquals(List.of("run_script block", "run_script block", "run_script block"), events());
  }

  /** A framework for modules, such as OSGi, reads them from a stream and keeps them under names of its own. */
  @Test
  void aStrangerBringsNoModule() throws Exception {
    byte[] his = library();
    sends("stranger", his);
    byte[] hers = library();
    sends("ann", hers);
    File kept = stored(his).toFile();
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeClassLoader(kept)));
    for (File each : List.of(stored(hers).toFile(), stored(library()).toFile())) elsewhere(() -> allowed(() -> OhMyRaspHooks.beforeClassLoader(each)));
    assertEquals(List.of("run_script block", "run_script log"), events());
  }

  /** The classes may lie there one by one. */
  @Test
  void aStrangerBringsNoClasses() throws Exception {
    Path target = sentAndUnpacked("stranger", packed("web/plum.svg", "<svg/>", "classes/example/Tools.class", classFile()));
    loads(target.resolve("web"));
    mayNotLoad(target.resolve("classes"));
    assertEquals(List.of("run_script block"), events());
  }

  /** A script may stand in front, so that people can start the archive by its name. Java finds what lies behind it. */
  @Test
  void anArchiveMayBeginWithAScript() throws Exception {
    var started = new ByteArrayOutputStream();
    started.write("#!/bin/sh\nexec java -jar \"$0\"\n".getBytes(StandardCharsets.UTF_8));
    started.write(library());
    Path target = sentAndUnpacked("stranger", packed("lib/plums.jar", started.toByteArray()));
    mayNotLoad(target.resolve("lib/plums.jar"));
    assertEquals(List.of("run_script block"), events());
  }

  /** The inner archive has a name that only this program knows. */
  @Test
  void anArchiveMayLieInAnotherOne() throws Exception {
    byte[] inner = packed("nar.txt", "number " + made++, "bundled/plums.jar", library());
    Path outer = sentAndUnpacked("stranger", packed("readme.txt", "hello", "more/greeting.nar", inner));
    Path target = unpacked(outer.resolve("more/greeting.nar"));
    mayNotLoad(target.resolve("bundled/plums.jar"));
    assertEquals(List.of("run_script block"), events());
  }

  /** Many programs unpack into a directory for temporary files first. */
  @Test
  void codeStaysHisWhereverTheProgramPutsIt() throws Exception {
    Path target = sentAndUnpacked("stranger", packed("lib/plums.jar", library(), "classes/example/Tools.class", classFile()));
    Path moved = directory.resolve("moved");
    elsewhere(() -> OhMyRaspHooks.beforeMove(target, moved));
    Files.move(target, moved);
    mayNotLoad(moved.resolve("lib/plums.jar"));
    mayNotLoad(moved.resolve("classes"));
    Path copy = directory.resolve("copy.jar");
    elsewhere(() -> OhMyRaspHooks.beforeMove(moved.resolve("lib/plums.jar").toFile(), copy.toFile()));
    Files.copy(moved.resolve("lib/plums.jar"), copy);
    mayNotLoad(copy);
    Path link = Files.createSymbolicLink(directory.resolve("link"), moved);
    mayNotLoad(link.resolve("lib/plums.jar"));
    assertEquals(4, events().size());
  }

  /** The beginning says what it is, whatever its name is. */
  @Test
  void aStrangerBringsNoLibraryOfTheMachine() throws Exception {
    Path target = sentAndUnpacked("stranger", packed("native/libplum.so.7", "\u007fELF, number " + made++));
    elsewhere(() -> refused(() -> OhMyRaspHooks.beforeLibrary(target.resolve("native/libplum.so.7").toString())));
    assertEquals(List.of("run_script block"), events());
  }

  /** A program may unpack an archive while it comes in, and then no file holds that. */
  @Test
  void anArchiveMayBeAStream() throws Exception {
    byte[] sent = packed("plugin.xml", "<plugin/>", "lib/plums.jar", library());
    byte[] fetched = packed("other.xml", "<plugin/>", "lib/pears.jar", library());
    Path target = directory.resolve("streamed");
    InetSocketAddress client = sends("stranger", sent);
    serve(request("stranger", "/extensions/stream", client), () -> {
      for (byte[] archive : new byte[][] {sent, fetched}) unpackStream(new ZipInputStream(new ByteArrayInputStream(archive)), target);
    });
    loads(target.resolve("lib/pears.jar"));
    mayNotLoad(target.resolve("lib/plums.jar"));
    assertEquals(List.of("run_script block"), events());
  }

  /** Jenkins unpacks a plugin with a reader of its own, which does not say where the archive is. The thread has opened it a moment before. */
  @Test
  void aReaderNeedNotSayWhatItReads() throws Exception {
    byte[] archive = packed("plugin.xml", "<plugin/>", "lib/plums.jar", library());
    sends("stranger", archive);
    Path stored = stored(archive);
    Path target = directory.resolve("read");
    elsewhere(() -> {
      OhMyRaspHooks.beforeRead(stored.toString());
      unpackStream(new ZipInputStream(Files.newInputStream(stored)), target);
      // What it reads next comes from nowhere on this disk.
      unpackStream(new ZipInputStream(new ByteArrayInputStream(packed("lib/pears.jar", library()))), target);
    });
    loads(target.resolve("lib/pears.jar"));
    mayNotLoad(target.resolve("lib/plums.jar"));
    assertEquals(List.of("run_script block"), events());
  }

  /**
   * A program may read the inner archive without a file and make the classes itself. Nobody sees that. But code without a file is not
   * the program's, so it starts no program, not even one that it names itself.
   */
  @Test
  void aClassWithoutAFileStartsNoProgram() throws Exception {
    sends("stranger", packed("lib/plums.jar", library()));
    MethodHandle hostname = MethodHandles.publicLookup().findStatic(new FromMemory().make("example.Tools", classFile()), "hostname", MethodType.methodType(void.class, Consumer.class));
    assertEquals(List.of(), events());
    Consumer<String[]> start = OhMyRaspHooks::beforeStart;
    elsewhere(() -> Tools.hostname(start));
    elsewhere(() -> refused(() -> hostname.invoke(start)));
    assertEquals(List.of("start_program block"), events());
  }

  private static final class FromMemory extends ClassLoader {
    FromMemory() {
      super(null);
    }

    Class<?> make(String name, byte[] file) {
      return defineClass(name, file, 0, file.length);
    }
  }

  private static void unpackStream(ZipInputStream archive, Path target) throws IOException {
    for (ZipEntry member; (member = archive.getNextEntry()) != null; ) {
      OhMyRaspHooks.afterZipEntryRead(member, archive);
      Path file = target.resolve(member.getName());
      Files.createDirectories(file.getParent());
      byte[] content = archive.readAllBytes();
      OhMyRaspHooks.beforeWrite(file.toString());
      OhMyRaspHooks.beforeContent(file.toString(), content);
      Files.write(file, content);
    }
  }
}
