package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Author;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.hook.OhMyRaspBlockException;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.ProgramTest;
import java.io.File;
import java.io.Reader;
import java.io.StringReader;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Real libraries, changed by the agent as it changes them in a program, do real work. */
class LibrariesTest extends ProgramTest {
  private static final String SOURCE = "public class Demo { public int one() { return 1; } }";

  private static Object make(ClassLoader library, String type) throws Exception {
    return library.loadClass(type).getConstructor().newInstance();
  }

  private static Object call(Object target, String method, Class<?>[] types, Object... arguments) throws Throwable {
    try {
      return (target instanceof Class<?> type ? type : target.getClass()).getMethod(method, types).invoke(target instanceof Class<?> ? null : target, arguments);
    } catch (InvocationTargetException thrown) {
      throw thrown.getCause();
    }
  }

  private List<String> evaluated() {
    return operations.stream().filter(seen -> seen.operation() instanceof Evaluate).map(seen -> ((Evaluate) seen.operation()).text()).toList();
  }

  @Test
  void aCompilerOfJavaTellsItsSourceOnce() throws Throwable {
    var janino = ClassFiles.library("org.codehaus.janino.", "org.codehaus.commons.");
    call(make(janino, "org.codehaus.janino.SimpleCompiler"), "cook", new Class<?>[] {String.class}, SOURCE);
    // The first argument is the name of a file, and nobody may take that for the source.
    call(make(janino, "org.codehaus.janino.SimpleCompiler"), "cook", new Class<?>[] {String.class, String.class}, "Demo.java", SOURCE);
    call(make(janino, "org.codehaus.janino.SimpleCompiler"), "cook", new Class<?>[] {String.class, Reader.class}, "Demo.java", new StringReader(SOURCE));
    call(make(janino, "org.codehaus.janino.ScriptEvaluator"), "cook", new Class<?>[] {String.class}, "int a = 1;");
    assertEquals(List.of(SOURCE, SOURCE, "int a = 1;"), evaluated());
  }

  @Test
  void theNameOfAScriptIsNotItsText() throws Throwable {
    var shell = make(ClassFiles.library("groovy.", "org.codehaus.groovy.", "org.apache.groovy.", "groovyjarjar"), "groovy.lang.GroovyShell");
    assertEquals(3, call(shell, "evaluate", new Class<?>[] {Reader.class, String.class}, new StringReader("1 + 2"), "sums.groovy"));
    assertEquals(List.of("1 + 2"), evaluated());
  }

  @Test
  void aTypeThatDataNamesIsNotFetchedFromAnotherServer() throws Throwable {
    var json = ClassFiles.library("com.alibaba.fastjson.").loadClass("com.alibaba.fastjson.JSON");
    var text = new Class<?>[] {String.class};
    call(json, "parse", text, "{\"@type\":\"java.util.HashMap\",\"name\":\"a\"}");
    // Fastjson puts slashes for the dots and asks its class loader, which takes this for an address (CVE-2022-25845 and later).
    // It catches what we throw there and says itself that it does not know the type. Nothing was fetched.
    assertThrows(RuntimeException.class, () -> call(json, "parse", text, "{\"@type\":\"http:..2130706433:19090.a\"}"));
    assertEquals(List.of("load_code block"), events());
    var gadget = refused(() -> call(json, "parse", text, "{\"@type\":\"com.sun.rowset.JdbcRowSetImpl\"}"));
    assertEquals("create_type", gadget.detection().algorithm());
    assertEquals(List.of("load_code block", "create_type block"), events());
  }

  /** A method may use the variables of its arguments for something else. What we are told when it ends is what it was given. */
  @Test
  void whatADecipheringMethodWasGivenIsKnownWhenItEnds() throws Throwable {
    var cipher = make(ClassFiles.library("example.crypto."), "example.crypto.engines.SM2Engine");
    var types = new Class<?>[] {byte[].class, int.class, int.class};
    var request = FakeRequest.post("/files", "text/plain", Base64.getEncoder().encodeToString(".snnu./rri.he^sr`".getBytes(StandardCharsets.UTF_8)));
    serve(request, () -> {
      byte[] sealed = Base64.getDecoder().decode(request.readBody(4096));
      String path = new String((byte[]) call(cipher, "processBlock", types, sealed, 0, sealed.length), StandardCharsets.UTF_8);
      assertEquals("/root/.ssh/id_rsa", path);
      assertEquals("read_private", refused(() -> OhMyRaspHooks.beforeRead(path)).detection().algorithm());
    });
  }

  @Test
  void whatAnEngineFilledIsKnownWhenTheLastBufferIsFull() throws Throwable {
    var engine = make(ClassFiles.library("example.io.netty."), "example.io.netty.handler.ssl.ReferenceCountedOpenSslEngine");
    var types = new Class<?>[] {ByteBuffer[].class, int.class, int.class, ByteBuffer[].class, int.class, int.class};
    byte[] message = "GET /files?name=/etc/shadow HTTP/1.1\r\nHost: shop\r\n\r\n".getBytes(StandardCharsets.UTF_8);
    OhMyRaspHooks.afterAccept(engine);
    var into = new ByteBuffer[] {ByteBuffer.allocate(20), ByteBuffer.allocate(message.length - 20)};
    call(engine, "unwrap", types, new ByteBuffer[] {ByteBuffer.wrap(message)}, 0, 1, into, 0, 2);
    assertEquals("read_private", refused(() -> OhMyRaspHooks.beforeRead("/etc/shadow")).detection().algorithm());
  }

  @Test
  void aLoginThatThrowsLetsNobodyIn() throws Throwable {
    var servlet = ClassFiles.library("com.mirth.").loadClass("com.mirth.connect.server.api.MirthServlet").getConstructor(boolean.class);
    var none = new Class<?>[0];
    serve(FakeRequest.get("/api/channels"), () -> {
      assertThrows(SecurityException.class, () -> call(servlet.newInstance(false), "initLogin", none));
      assertEquals(Caller.NOT_KNOWN, OhMyRaspHooks.currentRequest().caller());
      call(servlet.newInstance(true), "initLogin", none);
      assertEquals(Caller.LET_IN, OhMyRaspHooks.currentRequest().caller());
    });
  }

  /** Groovy asks it for a text in the middle of its own library. No code of the program is near by then. */
  public static final class Starter {
    @Override
    public String toString() {
      OhMyRaspHooks.beforeStart(new String[] {"uptime"});
      return "started";
    }
  }

  private static final String SCRIPT = "[new io.ohmyrasp.agent.asm.LibrariesTest.Starter()].join('')";

  private Object runs(ClassLoader groovy, String script) throws Throwable {
    return call(make(groovy, "groovy.lang.GroovyShell"), "evaluate", new Class<?>[] {String.class}, script);
  }

  @Test
  void aScriptAnswersForWhatTheLibraryOfItsLanguageDoes() throws Throwable {
    var groovy = ClassFiles.library("groovy.", "org.codehaus.groovy.", "org.apache.groovy.", "groovyjarjar");
    var sent = FakeRequest.form("/console").with("script", SCRIPT);
    serve(sent, () -> {
      // An engine that is there to run scripts does so. What a script from outside does with the machine is another matter.
      var thrown = refused(() -> runs(groovy, sent.getParameter("script")));
      assertInstanceOf(OhMyRaspBlockException.class, thrown);
      assertEquals("start_program", thrown.detection().algorithm());
      assertEquals(Author.OUTSIDE, last().author());
    });
    assertEquals(List.of("uptime"), ((Start) operations.get(operations.size() - 1).operation()).argv());

    // The same script is the program's own when nobody sent it, and then it may.
    serve(FakeRequest.get("/console?script=status"), () -> assertEquals("started", runs(groovy, SCRIPT)));
    assertEquals("start_program log", events().get(events().size() - 1));
    int before = events().size();
    assertEquals("started", runs(groovy, SCRIPT));
    assertEquals(before, events().size());
    assertTrue(evaluated().contains(SCRIPT));
  }

  /**
   * Something of Groovy that compiles as it did until version 3. For each call in the code it then makes a small class when the call
   * comes for the first time, and no file holds that.
   */
  @SuppressWarnings("unchecked")
  private static Object old(ClassLoader groovy, String type, File directory) throws Throwable {
    Object how = make(groovy, "org.codehaus.groovy.control.CompilerConfiguration");
    ((Map<String, Boolean>) call(how, "getOptimizationOptions", new Class<?>[0])).put("indy", false);
    call(how, "setTargetDirectory", new Class<?>[] {File.class}, directory);
    return groovy.loadClass(type).getConstructor(how.getClass()).newInstance(how);
  }

  @Test
  void aProgramInGroovyDoesWhatItsSourceSays(@TempDir File directory) throws Throwable {
    var groovy = ClassFiles.library("groovy.", "org.codehaus.groovy.", "org.apache.groovy.", "groovyjarjar");
    Object compiler = old(groovy, "org.codehaus.groovy.control.CompilationUnit", directory);
    call(compiler, "addSource", new Class<?>[] {String.class, String.class}, "Shop.groovy", """
        class Shop {
          def opens() { new StringBuilder().append(new io.ohmyrasp.agent.asm.LibrariesTest.Starter()).toString() }
          def uses(text, starter) { text.append(starter).toString() }
        }""");
    call(compiler, "compile", new Class<?>[0]);
    try (var program = new URLClassLoader(new URL[] {directory.toURI().toURL()}, groovy)) {
      Object shop = make(program, "Shop");
      serve(FakeRequest.get("/shop"), () -> {
        for (int i = 0; i < 3; i++) {
          assertEquals("started", call(shop, "opens", new Class<?>[0]));
          assertEquals("started", call(shop, "uses", new Class<?>[] {Object.class, Object.class}, new StringBuilder(), new Starter()));
        }
      });
    }
    assertEquals(6, operations.stream().filter(seen -> seen.operation() instanceof Start).count());
    assertEquals(List.of(), events());
  }

  @Test
  void aCallInAScriptIsWhatTheScriptDoes() throws Throwable {
    var groovy = ClassFiles.library("groovy.", "org.codehaus.groovy.", "org.apache.groovy.", "groovyjarjar");
    Object shell = old(groovy, "groovy.lang.GroovyShell", null);
    var sent = FakeRequest.form("/console").with("script", """
        def refused = 0
        for (i in 1..3) try { new StringBuilder().append(new io.ohmyrasp.agent.asm.LibrariesTest.Starter()) } catch (SecurityException no) { refused++ }
        refused""");
    serve(sent, () -> assertEquals(3, call(shell, "evaluate", new Class<?>[] {String.class}, sent.getParameter("script"))));
    assertEquals(List.of("write_code log", "start_program block", "start_program block", "start_program block"), events());
    assertEquals(Author.OUTSIDE, last().author());
  }
}
