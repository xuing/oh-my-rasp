package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import example.Engine;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.fake.Directory;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.Installation;
import io.ohmyrasp.agent.util.ThreadMark;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** Every method that injected code calls: what it takes its arguments for, and that it does no harm. */
class FacadeTest extends ProgramTest {
  private static final Set<String> NOT_INJECTED = Set.of("currentRequest", "blockingEnabled", "installPolicy");
  /** How often something was asked that belongs to the program. */
  private static int asked;

  @AfterEach
  void on() {
    HookActivation.activate();
  }

  // ---- What each method takes its arguments for ----

  private static URL url(String text) {
    return assertDoesNotThrow(() -> URI.create(text).toURL());
  }

  public record Resource(URL getURL) {}

  /** Each call, and the operation that is judged. */
  private static Map<String, Executable> calls() {
    var calls = new LinkedHashMap<String, Executable>();
    calls.put("Start uptime -p", () -> OhMyRaspHooks.beforeStart(new String[] {"uptime", "-p"}));
    calls.put("Start LD_PRELOAD=/tmp/a.so", () -> OhMyRaspHooks.beforeStart(Map.of("LD_PRELOAD", "/tmp/a.so", "LANG", "C")));
    calls.put("Load ldap://192.0.2.9/a", () -> OhMyRaspHooks.beforeLookup("ldap://192.0.2.9/a"));
    calls.put("Load rmi://192.0.2.9/a", () -> OhMyRaspHooks.beforeLookup("//192.0.2.9/a"));
    calls.put("Load rmi://192.0.2.8", () -> OhMyRaspHooks.beforeDirectory(Map.of("java.naming.provider.url", "rmi://192.0.2.8")));
    calls.put("Load ldap://192.0.2.8/cn=a", () -> OhMyRaspHooks.beforeLookup(new Directory("ldap://192.0.2.8"), "cn=a"));
    calls.put("Load http://192.0.2.9/a.jar!/", () -> OhMyRaspHooks.beforeClassLoader(new URL[] {url("file:/srv/a.jar"), url("jar:http://192.0.2.9/a.jar!/")}));
    calls.put("Load /srv/a.so", () -> OhMyRaspHooks.beforeLibrary("/srv/a.so"));
    calls.put("Load http://192.0.2.9/beans.xml", () -> OhMyRaspHooks.beforeConfiguration(new Resource(url("http://192.0.2.9/beans.xml"))));
    calls.put("Load a/B.class", () -> OhMyRaspHooks.beforeClassFile("a/B.class"));
    calls.put("UseFile READ /srv/r1", () -> OhMyRaspHooks.beforeRead(java.nio.file.Path.of("/srv/r1")));
    calls.put("UseFile WRITE /srv/w1", () -> OhMyRaspHooks.beforeWrite("/srv/w1"));
    calls.put("UseFile DELETE /srv/d1", () -> OhMyRaspHooks.beforeDelete(new java.io.File("/srv/d1")));
    calls.put("UseFile DUMP /srv/m1.hprof", () -> OhMyRaspHooks.beforeDump("/srv/m1.hprof"));
    calls.put("UseFile LIST /srv/l1", () -> OhMyRaspHooks.afterList(new String[0], "/srv/l1"));
    calls.put("UseFile READ /srv/r2", () -> OhMyRaspHooks.beforeRandomAccess("/srv/r2", 1));
    calls.put("UseFile WRITE /srv/w2", () -> OhMyRaspHooks.beforeRandomAccess("/srv/w2", 2));
    calls.put("UseFile READ /srv/r3", () -> OhMyRaspHooks.beforeChannel(-1, "/srv/r3", true, false));
    calls.put("UseFile WRITE /srv/w3", () -> OhMyRaspHooks.beforeChannel(-1, "/srv/w3", true, true));
    calls.put("UseFile READ C:\\r4", () -> OhMyRaspHooks.beforeWindowsChannel("C:\\r4", 0x80000000));
    calls.put("UseFile WRITE C:\\w4", () -> OhMyRaspHooks.beforeWindowsChannel("C:\\w4", 0x40000000));
    calls.put("UseFile WRITE /srv/a.jsp .jsp <%1%>", () -> OhMyRaspHooks.beforeContent("/srv/a.jsp", "<%1%>".getBytes()));
    calls.put("UseFile WRITE /srv/a.jsp .jsp <%2%>", () -> OhMyRaspHooks.beforeContent("/srv/a.jsp", "..<%2%>.".getBytes(), 2, 5));
    calls.put("UseFile WRITE /srv/a.jsp .jsp <%3%>", () -> OhMyRaspHooks.beforeContent("/srv/a.jsp", ByteBuffer.wrap("<%3%>".getBytes())));
    calls.put("Resolve db.example.org", () -> OhMyRaspHooks.beforeDnsLookup("db.example.org"));
    calls.put("Connect http://192.0.2.9/a", () -> OhMyRaspHooks.beforeUrlOpen(url("http://192.0.2.9/a")));
    calls.put("Connect http://192.0.2.9/b 192.0.2.10", () -> OhMyRaspHooks.beforeRedirect(new Object(), url("http://192.0.2.10/c"), url("http://192.0.2.9/b")));
    calls.put("Connect http://192.0.2.9/d", () -> OhMyRaspHooks.beforeExchange(new Object(), URI.create("http://192.0.2.9/d")));
    calls.put("Connect http://192.0.2.9/e 192.0.2.10", () -> OhMyRaspHooks.afterRedirect(new Object(), new Object(), URI.create("http://192.0.2.9/e"), URI.create("http://192.0.2.10/f")));
    calls.put("Connect http://api/g 192.0.2.9", () -> OhMyRaspHooks.beforeExchangeConnect(new Object(), URI.create("http://api/g"),
        new InetSocketAddress(InetAddress.getByAddress("api", new byte[] {(byte) 192, 0, 2, 9}), 80)));
    calls.put("Evaluate 1+1", () -> Engine.evaluate(() -> {
      OhMyRaspHooks.beforeEvaluate("ognl", "1+1");
      return null;
    }));
    calls.put("Query //user[@id=1]", () -> OhMyRaspHooks.beforeQuery("XPATH", "//user[@id=1]"));
    calls.put("Evaluate class A {}", () -> OhMyRaspHooks.beforeCompile("class A {}"));
    calls.put("Create com.sun.rowset.JdbcRowSetImpl", () -> OhMyRaspHooks.beforeCreate("com.sun.rowset.JdbcRowSetImpl"));
    calls.put("Create java.lang.String", () -> OhMyRaspHooks.beforeOpenWireThrowable(String.class));
    calls.put("Query select 1", () -> OhMyRaspHooks.beforeSql(new Object(), "select 1"));
    calls.put("Database jdbc:h2:mem:a;INIT=create table t(a int)", () -> {
      var properties = new Properties();
      properties.setProperty("INIT", "create table t(a int)");
      properties.setProperty("password", "secret");
      OhMyRaspHooks.beforeDatabase("jdbc:h2:mem:a", properties);
    });
    calls.put("Include file:/srv/a.ent", () -> OhMyRaspHooks.beforeEntity(url("file:/srv/a.ent"), "a", "file:/srv/a.xml"));
    calls.put("Include file:/srv/b.xsl", () -> OhMyRaspHooks.beforeReference("b.xsl", "file:/srv/a.xsl"));
    calls.put("Include file:/srv/b.txt", () -> OhMyRaspHooks.beforeAttachment("file:/srv/b.txt"));
    calls.put("Load http://192.0.2.9/log4j.xml", () -> OhMyRaspHooks.beforeManage(new Object[] {7, new String[] {"setConfig=http://192.0.2.9/log4j.xml"}}));
    calls.put("UseFile WRITE /srv/dump", () -> OhMyRaspHooks.beforeManage(new Object[] {"/srv/dump"}));
    return calls;
  }

  private static Stream<String> named() {
    return calls().keySet().stream();
  }

  private static String described(Operation operation) {
    String use = operation instanceof UseFile file ? file.use() + " " : "";
    String address = operation instanceof Connect connect && connect.address() != null ? " " + connect.address() : "";
    return operation.getClass().getSimpleName() + ' ' + use + String.join(" ", operation.texts()) + address;
  }

  private List<String> judged() {
    return operations.stream().map(seen -> described(seen.operation())).toList();
  }

  @ParameterizedTest
  @MethodSource("named")
  void anOperationIsJudgedUnlessNobodyIsToLook(String expected) throws Throwable {
    Executable call = calls().get(expected);
    try {
      call.execute();
    } catch (OhMyRaspBlockException refused) {
      // Some of them are never right.
    }
    assertEquals(List.of(expected), judged());

    operations.clear();
    ThreadMark entered = AgentOwnIo.enter();
    try {
      call.execute();
    } finally {
      AgentOwnIo.exit(entered);
    }
    assertEquals(List.of(), judged(), "the agent did it itself");

    HookActivation.deactivate();
    call.execute();
    HookActivation.activate();
    assertEquals(List.of(), judged(), "the agent has not started");

    Installation.is("{\"mode\":\"off\"}");
    call.execute();
    assertEquals(List.of(), judged(), "detection is off");
  }

  // ---- That it does no harm ----

  private static RuntimeException ofTheProgram() {
    asked++;
    return new IllegalStateException("of the program");
  }

  /** Something of the program that fails whatever it is asked. */
  public static final class Broken implements CharSequence {
    @Override public int length() { throw ofTheProgram(); }
    @Override public char charAt(int at) { throw ofTheProgram(); }
    @Override public CharSequence subSequence(int from, int to) { throw ofTheProgram(); }
    @Override public String toString() { throw ofTheProgram(); }
    @Override public int hashCode() { throw ofTheProgram(); }
    @Override public boolean equals(Object other) { throw ofTheProgram(); }
    public URL getURL() { throw ofTheProgram(); }
    public String getMethod() { throw ofTheProgram(); }
    public String getRequestURI() { throw ofTheProgram(); }
    public Object getRequest() { throw ofTheProgram(); }
  }

  private static final class BrokenConnection extends URLConnection {
    BrokenConnection() { super(null); }
    @Override public void connect() { throw ofTheProgram(); }
    @Override public URL getURL() { throw ofTheProgram(); }
  }

  @SuppressWarnings("deprecation")
  private static URL odd() {
    return assertDoesNotThrow(() -> new URL("http", "[::1]", 0, "/%"));
  }

  /** Arguments that a method has to cope with as parameter {@code at}. What the platform or the agent hands over is always whole. */
  private static List<Object> strange(Method method, int at) {
    Class<?> type = method.getParameterTypes()[at];
    String name = method.getName();
    if (name.startsWith("exitBody") && at == 1) return Arrays.asList((Object) null);
    if (name.equals("rethrowIfOhMyRaspBlock")) return List.of(new IllegalStateException());
    if (name.equals("beforeEvaluate") && at == 0) return List.of("ognl", "script", "template");
    if (name.equals("beforeQuery") && at == 0) return List.of("LDAP", "XPATH");
    if (type == String[].class) return List.of(new String[0], new String[] {""});
    if (type == int.class) return List.of(-1, 0, 7, Integer.MAX_VALUE, Integer.MIN_VALUE);
    if (type == boolean.class) return List.of(true, false);
    var values = new ArrayList<Object>();
    values.add(null);
    if (type == Object.class) values.addAll(List.of(new Broken(), new Object[] {null, new Broken()}, new Object[0], inItself()));
    if (type == CharSequence.class) values.add(new Broken());
    if (type == Map.class) values.add(Collections.singletonMap(null, null));
    if (type == Object[].class) values.addAll(List.of(new Object[] {null, new Broken(), new Object[] {null}}, inItself()));
    if (type == String.class) values.addAll(List.of("", "\0", "://", "jdbc:", "a:/\ud800", "%"));
    if (type == byte[].class) values.addAll(List.of(new byte[0], new byte[3]));
    if (type == char[].class) values.addAll(List.of(new char[0], new char[3]));
    if (type == ByteBuffer.class || type == Buffer.class) values.addAll(List.of(ByteBuffer.allocate(0), ByteBuffer.allocate(9).position(4)));
    if (type == CharBuffer.class) values.add(CharBuffer.allocate(3));
    if (type == ByteBuffer[].class) values.addAll(List.of(new ByteBuffer[0], new ByteBuffer[] {null, ByteBuffer.allocate(3)}));
    if (type == URL.class) values.addAll(List.of(url("file:/"), odd()));
    if (type == URI.class) values.addAll(List.of(URI.create("a"), URI.create("mailto:a@b")));
    if (type == Class.class) values.addAll(List.of(int.class, Broken.class));
    if (type == InetAddress[].class) values.addAll(List.of(new InetAddress[0], new InetAddress[] {null}));
    if (type == InetSocketAddress.class || type == SocketAddress.class) values.add(InetSocketAddress.createUnresolved("a", 0));
    if (type == Properties.class) values.add(new Properties());
    if (type == URLConnection.class) values.add(new BrokenConnection());
    return values;
  }

  private static Object[] inItself() {
    var list = new Object[1000];
    Arrays.fill(list, list);
    return list;
  }

  private static List<Method> injected() {
    return Arrays.stream(OhMyRaspHooks.class.getDeclaredMethods())
        .filter(method -> Modifier.isPublic(method.getModifiers()) && !NOT_INJECTED.contains(method.getName()) && !method.isSynthetic()).toList();
  }

  /** Calls {@code method} with every strange value of each parameter, the others being the first or the last of theirs. */
  private static List<String> failuresOf(Method method) throws ReflectiveOperationException {
    var failures = new ArrayList<String>();
    Class<?>[] types = method.getParameterTypes();
    for (int varied = -1; varied < types.length; varied++) {
      for (boolean first : new boolean[] {true, false}) {
        for (Object value : varied < 0 ? List.<Object>of("") : strange(method, varied)) {
          var arguments = new Object[types.length];
          for (int i = 0; i < types.length; i++) {
            List<Object> values = strange(method, i);
            arguments[i] = i == varied ? value : values.get(first ? 0 : values.size() - 1);
          }
          try {
            method.invoke(null, arguments);
          } catch (InvocationTargetException thrown) {
            if (thrown.getCause() instanceof OhMyRaspBlockException) continue;
            String at = thrown.getCause().getStackTrace().length == 0 ? "" : thrown.getCause().getStackTrace()[0].toString();
            failures.add(method.getName() + Arrays.toString(types) + " argument " + varied + ": " + thrown.getCause().getClass().getSimpleName() + " at " + at);
          }
        }
      }
    }
    return failures;
  }

  @Test
  void nothingThatGoesWrongInTheAgentReachesTheProgram() throws Exception {
    var failures = new ArrayList<String>();
    // A thread of its own, because some of the calls say that something begins here and never ends.
    var thread = new Thread(() -> {
      try {
        for (Method method : injected()) failures.addAll(failuresOf(method));
        serve(FakeRequest.get("/any?a=b"), () -> {
          for (Method method : injected()) if (!method.getName().equals("exitRequest")) failures.addAll(failuresOf(method));
        });
      } catch (Throwable failure) {
        failures.add("test: " + failure);
      }
    });
    thread.start();
    thread.join();
    assertEquals("", String.join("\n", failures.stream().distinct().toList()));
  }

  /** A program may have a protocol of its own. How that writes an address is its own affair, and it may even open the address for it. */
  @Test
  void anAddressIsReadWithoutTheProgram() throws Exception {
    asked = 0;
    @SuppressWarnings("deprecation")
    var address = new URL(null, "shop://stock.example:81/a?b=c#d", new URLStreamHandler() {
      @Override
      protected URLConnection openConnection(URL url) {
        throw ofTheProgram();
      }

      @Override
      protected String toExternalForm(URL url) {
        throw ofTheProgram();
      }
    });
    allowed(() -> OhMyRaspHooks.beforeUrlOpen(address));
    assertEquals(List.of("Connect shop://stock.example:81/a?b=c#d"), judged());
    for (String each : List.of("http://a.example/b?c#d", "file:/srv/a.txt", "file:///srv/a.txt", "jar:http://a.example/b.jar!/c", "http://kim:word@[::1]:8080/", "mailto:kim@a.example")) {
      operations.clear();
      allowed(() -> OhMyRaspHooks.beforeUrlOpen(url(each)));
      assertEquals(List.of("Connect " + url(each)), judged());
    }
    assertEquals(0, asked);
  }

  /** What a program writes at once need not fit into the memory that Java has for objects. */
  @Test
  void ofVeryLongCodeTheBeginningIsLookedAt() {
    ByteBuffer code = ByteBuffer.allocateDirect(1 << 24);
    while (code.hasRemaining()) code.put((byte) '#');
    code.flip();
    allowed(() -> OhMyRaspHooks.beforeContent("/srv/jobs/a.sh", code));
    allowed(() -> OhMyRaspHooks.beforeContent("/srv/jobs/b.sh", new ByteBuffer[] {ByteBuffer.wrap(new byte[] {'i', 'd', '\n'}), code, code}, 0, 3));
    assertEquals(List.of(1 << 22, 1 << 22), operations.stream().map(seen -> ((UseFile) seen.operation()).content().length()).toList());
    assertEquals(1 << 24, code.remaining());
  }

  /** A shell may read its script from a pipe, into which the program writes once the shell runs. */
  @Test
  void aProgramThatStartsIsNotKeptWaitingForItsScript(@TempDir Path directory) throws Exception {
    Path pipe = directory.resolve("script.sh");
    assumeTrue(new ProcessBuilder("mkfifo", pipe.toString()).start().waitFor() == 0);
    assertTimeoutPreemptively(Duration.ofSeconds(20), () -> OhMyRaspHooks.beforeStart(new String[] {"/bin/sh", pipe.toString()}));
  }

  @Test
  void beforeTheAgentHasStartedNothingOfTheProgramIsTouched() throws Exception {
    HookActivation.deactivate();
    asked = 0;
    for (Method method : injected()) assertEquals(List.of(), failuresOf(method), method.getName());
    assertEquals(0, asked);
    assertEquals(List.of(), judged());
    var value = new Object();
    assertSame(value, OhMyRaspHooks.jmxAttributeDisplayReceiver(value));
    assertFalse(OhMyRaspHooks.enforceElasticLz4Bounds());
  }

  @Test
  void aRefusalThatTheProgramWrappedGoesOn() {
    var refusal = refused(() -> OhMyRaspHooks.beforeDnsLookup("a1.dnslog.cn"));
    assertSame(refusal, refused(() -> OhMyRaspHooks.rethrowIfOhMyRaspBlock(new IllegalStateException(new RuntimeException(refusal)))));
    allowed(() -> OhMyRaspHooks.rethrowIfOhMyRaspBlock(new IllegalStateException("of the program")));
    assertTrue(events().contains("known_attack block"));
  }
}
