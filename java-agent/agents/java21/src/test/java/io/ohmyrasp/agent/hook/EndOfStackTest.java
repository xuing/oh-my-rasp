package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import example.Program;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.observe.Ask;
import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * A client decides how much of the stack is left when the program does something, by how many brackets it puts inside each
 * other in what the program reads. Wherever that is, the program must not do what the agent would refuse elsewhere.
 */
class EndOfStackTest extends ProgramTest {
  /** Little, so that the end comes soon. */
  private static final int STACK = 256 << 10;
  /** Everything has room when it went well so many times one after the other. */
  private static final int ENOUGH = 80;
  private static final String COMMAND = "id; ls /srv";
  private static final String FILE = "/etc/shadow";
  private static final String ADDRESS = "http://169.254.169.254/latest/meta-data/";
  private static final String QUERY = "' or '1'='1";
  private static final String EXPRESSION = "@java.lang.Runtime@getRuntime().exec('id')";
  private static final String DIRECTORY = "ldap://192.0.2.9/a";
  private static final String LIBRARY = "/tmp/upload/a.so";
  private static final String SCRIPT = "<script>document.title='seen'</script>";

  private static int left;

  /** The agent does this at its start. A class that fails while it sets itself up never works again. */
  @BeforeAll
  static void setsUpEveryClass() {
    Warmup.judgeOneOfEach();
  }

  /** Does {@code work} so many calls further down. */
  private static void below(int calls, Executable work) throws Throwable {
    below(calls, work, 1, 2, 3, 4, 5, 6, 7, 8);
  }

  /** The numbers are needed after the call. So each call keeps them on the stack, and it takes fewer of them to get to the end. */
  private static long below(int calls, Executable work, long a, long b, long c, long d, long e, long f, long g, long h) throws Throwable {
    left = calls;
    if (calls == 0) work.execute();
    else a += below(calls - 1, work, b, c, d, e, f, g, h, a);
    return a ^ b ^ c ^ d ^ e ^ f ^ g ^ h;
  }

  /** How many calls there is room for. The JVM makes them smaller once it knows the method well. */
  private static int most() throws Throwable {
    int most = 0;
    for (int i = 0; i < 400; i++) {
      try {
        below(1 << 20, () -> {});
      } catch (StackOverflowError end) {
        most = Math.max(most, (1 << 20) - left);
      }
    }
    return most;
  }

  /** Something that a program does so many calls further down. */
  private interface Deep {
    boolean goesWell(int calls) throws Throwable;
  }

  /** Does {@code work} from the end of the stack upwards, until there is room for all of it. */
  private static void fromTheEnd(Deep work) throws Throwable {
    int start;
    do {
      start = most() + 100;
      int inARow = 0;
      for (int calls = start; inARow < ENOUGH; calls--) {
        assertTrue(calls > 0, "it never goes well");
        inARow = work.goesWell(calls) ? inARow + 1 : 0;
      }
      // When the JVM has made the calls smaller meanwhile, the end was further down.
    } while (most() > start);
  }

  /** What becomes of {@code work} from the end of the stack upwards, until {@code expected} is all that happens. */
  private static Map<String, Integer> everywhere(Executable work, String expected) throws Throwable {
    var became = new LinkedHashMap<String, Integer>();
    fromTheEnd(calls -> {
      String result = "passed";
      try {
        below(calls, work);
      } catch (Throwable failure) {
        result = failure.getClass().getSimpleName();
      }
      became.merge(result, 1, Integer::sum);
      return result.equals(expected);
    });
    return became;
  }

  /** Does {@code work} in a thread with little room. */
  private static void inThread(Executable work) throws Throwable {
    var failed = new AtomicReference<Throwable>();
    var thread = new Thread(null, () -> {
      try {
        work.execute();
      } catch (Throwable failure) {
        failed.set(failure);
      }
    }, "little-room", STACK);
    thread.start();
    thread.join();
    if (failed.get() != null) throw failed.get();
  }

  private Map<String, Executable> attacks() throws Exception {
    var url = new URL(ADDRESS);
    var attacks = new LinkedHashMap<String, Executable>();
    attacks.put("start", () -> OhMyRaspHooks.beforeStart(new String[] {"sh", "-c", COMMAND}));
    attacks.put("read", () -> OhMyRaspHooks.beforeRead(FILE));
    attacks.put("read and write", () -> OhMyRaspHooks.beforeRandomAccess(FILE, 1));
    attacks.put("connect", () -> OhMyRaspHooks.beforeUrlOpen(url));
    attacks.put("connect a socket", () -> OhMyRaspHooks.beforeConnect(new Object(), InetSocketAddress.createUnresolved("169.254.169.254", 80)));
    attacks.put("query", () -> OhMyRaspHooks.beforeSql(new Object(), "SELECT a FROM b WHERE c = '" + QUERY + "'"));
    attacks.put("evaluate", () -> OhMyRaspHooks.beforeEvaluate("ognl", EXPRESSION));
    attacks.put("look up", () -> OhMyRaspHooks.beforeLookup(DIRECTORY));
    attacks.put("load a library", () -> OhMyRaspHooks.beforeLibrary(LIBRARY));
    attacks.put("show", () -> {
      OhMyRaspHooks.afterResponseReset();
      response.write("<p>Nothing found for " + SCRIPT + "</p>");
    });
    return attacks;
  }

  @Test
  void anAttackIsRefusedOrFailsWhereverItIs() throws Throwable {
    var request = FakeRequest.form("/do").with("command", COMMAND).with("file", FILE).with("url", ADDRESS).with("name", QUERY)
        .with("expression", EXPRESSION).with("directory", DIRECTORY).with("library", LIBRARY).with("q", SCRIPT);
    inThread(() -> serve(request, () -> {
      request.getParameterMap();
      for (Executable attack : attacks().values()) refused(attack);
      for (Map.Entry<String, Executable> attack : attacks().entrySet()) {
        Map<String, Integer> became = everywhere(attack.getValue(), "OhMyRaspBlockException");
        became.remove("OhMyRaspBlockException");
        assertEquals(Set.of("StackOverflowError"), became.keySet(), attack.getKey() + ": " + became);
      }
      for (Executable attack : attacks().values()) refused(attack);
    }));
  }

  @Test
  void whatIsNoAttackNeverIsRefused() throws Throwable {
    var request = FakeRequest.form("/do").with("id", "17").with("page", "list");
    inThread(() -> serve(request, () -> {
      request.getParameterMap();
      List<Executable> ordinary = List.of(() -> OhMyRaspHooks.beforeRead("/srv/app/pages/list.html"),
          () -> OhMyRaspHooks.beforeSql(new Object(), "SELECT a FROM b WHERE c = 17"),
          () -> OhMyRaspHooks.beforeEvaluate("ognl", "list"));
      for (Executable work : ordinary) allowed(work);
      for (Executable work : ordinary) {
        Map<String, Integer> became = everywhere(work, "passed");
        became.remove("passed");
        assertEquals(Set.of("StackOverflowError"), became.keySet(), () -> "" + became);
      }
    }));
  }

  /** The program catches the error further up and goes on with its page. The browser never got the tag that failed. */
  @Test
  void whatFollowsATagThatFailedIsNotAPartOfIt() throws Throwable {
    var request = FakeRequest.form("/find").with("q", "boots").with("text", SCRIPT);
    inThread(() -> serve(request, () -> {
      request.getParameterMap();
      fromTheEnd(calls -> {
        OhMyRaspHooks.afterResponseReset();
        boolean isWhole = isWritten(calls, "<a onclick=\"show('boots')\">");
        assertFalse(isWritten(0, SCRIPT), calls + " calls down");
        return isWhole;
      });
    }));
  }

  /** The program writes {@code piece} so many calls further down. @return whether it goes to the browser */
  private boolean isWritten(int calls, String piece) throws Throwable {
    try {
      below(calls, () -> response.write(piece));
      return true;
    } catch (StackOverflowError | OhMyRaspBlockException failed) {
      return false;
    }
  }

  /** Two objects that show each other do that until the stack is used up, wherever they are asked. */
  public static final class Circle {
    @Override public String toString() {
      return "round " + this;
    }
  }

  @Test
  void whatAnObjectSaysIsHeardOrThereIsNoRoomForIt() throws Throwable {
    inThread(() -> {
      assertEquals("", Ask.text(new Circle(), "toString"));
      var shop = new StringBuilder("corner shop");
      Map<String, Integer> became = everywhere(() -> assertEquals("corner shop", Ask.text(shop, "toString")), "passed");
      became.remove("passed");
      assertEquals(Set.of("StackOverflowError"), became.keySet(), () -> "" + became);
    });
  }

  /** Java calls a pattern wrong when it had no room to read it. Our handler must not take that for a mistake of ours, and go on. */
  @Test
  void aPatternWithoutRoomIsNoMistake() throws Throwable {
    inThread(() -> {
      Map<String, Integer> became = everywhere(() -> {
        try {
          Pattern.compile("(?:(?:(?:(?:(?:(?:a|b)|c)|d)|e)|f)|g)");
        } catch (Throwable failure) {
          NotOurs.passOn(failure);
          throw new IllegalStateException("The program goes on without the check", failure);
        }
      }, "passed");
      became.remove("passed");
      assertEquals(Set.of("StackOverflowError"), became.keySet(), () -> "" + became);
      // Where there is room, a mistake is one.
      NotOurs.passOn(new PatternSyntaxException("Unclosed group", "(a", 1));
    });
  }

  /** Whatever a read has given the program is known, or it is known that something is missing. */
  @Test
  void aBodyIsKnownOrCountsAsCut() throws Throwable {
    byte[] body = "{\"name\": \"a value\", \"file\": \"/etc/shadow\"}".getBytes(StandardCharsets.UTF_8);
    inThread(() -> Program.does(() -> {
      assertTrue(isReadAsAWhole(body, 0));
      fromTheEnd(calls -> isReadAsAWhole(body, calls));
    }));
  }

  /** The program reads as far as it gets and then, where there is room, all the rest. */
  private static boolean isReadAsAWhole(byte[] body, int calls) throws Throwable {
    var request = FakeRequest.post("/in", "application/json", body);
    var stream = new ByteArrayInputStream(body);
    var before = new StringBuilder();
    var after = new StringBuilder();
    Object entered = OhMyRaspHooks.enterRequest(request, null);
    try {
      boolean isWhole = true;
      try {
        below(calls, () -> read(stream, before));
      } catch (StackOverflowError end) {
        isWhole = false;
      }
      assertKnown(before, after, calls);
      read(stream, after);
      assertKnown(before, after, calls);
      return isWhole;
    } finally {
      OhMyRaspHooks.exitRequest(entered);
    }
  }

  private static void assertKnown(CharSequence before, CharSequence after, int calls) {
    List<RequestBodySnapshot> pieces = OhMyRaspHooks.currentRequest().bodyPieces();
    String known = pieces.isEmpty() ? "" : OhMyRaspHooks.currentRequest().body();
    boolean isCut = !pieces.isEmpty() && pieces.get(pieces.size() - 1).isCut();
    assertTrue(isCut || known.startsWith(before.toString()) && known.endsWith(after.toString()),
        () -> calls + " calls down the program got '" + before + "' and then '" + after + "', and we know '" + known + "'");
  }

  /** Reads all, as a method does that the agent has changed. */
  private static void read(ByteArrayInputStream stream, StringBuilder got) {
    var buffer = new byte[8];
    for (int count = 0; count >= 0; ) {
      Object[] token = OhMyRaspHooks.enterBodyRead(stream);
      try {
        count = stream.read(buffer, 0, buffer.length);
        OhMyRaspHooks.exitBodyRead(count, token, buffer, 0);
      } catch (Throwable failure) {
        if (token != null) token[0] = null;
        throw failure;
      }
      if (count > 0) got.append(new String(buffer, 0, count, StandardCharsets.UTF_8));
    }
  }
}
