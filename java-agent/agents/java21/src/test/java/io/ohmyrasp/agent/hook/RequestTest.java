package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Serve;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.runtime.Installation;
import java.io.ByteArrayOutputStream;
import java.lang.ref.WeakReference;
import java.lang.reflect.Constructor;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.GZIPOutputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/** What the agent makes of a request, from where the server hands it to the program until it is answered. */
class RequestTest extends ProgramTest {
  private static final String FILE = "/etc/passwd";

  private void read(String path) {
    OhMyRaspHooks.beforeRead(path);
  }

  private long served() {
    return operations.stream().filter(seen -> seen.operation() instanceof Serve).count();
  }

  @Test
  void itComesInOnceHoweverManyFiltersItPasses() {
    var request = FakeRequest.get("/report?id=17");
    serve(request, () -> {
      // The next filter, with an object of the program's own around the request, and then a servlet.
      serve(new FakeRequest.Wrapper(request, null), () -> serve(request, () -> {}));
      assertTrue(OhMyRaspHooks.currentRequest().active(), "the program is still at work on it");
      assertEquals("/report", OhMyRaspHooks.currentRequest().uri());
    });
    assertEquals(1, served());
    assertFalse(OhMyRaspHooks.currentRequest().active());
  }

  @Test
  void aParameterCountsOnceTheProgramHasReadIt() {
    var request = FakeRequest.form("/show").with("file", FILE);
    serve(request, () -> {
      allowed(() -> read(FILE));
      assertEquals(FILE, request.getParameter("file"));
      refused(() -> read(FILE));
      assertEquals("parameter file", place());
    });
  }

  @Test
  void whatTheProgramGetsAllAtOnceCountsToo() {
    var request = FakeRequest.form("/show").with("id", "17").with("file", "notes.txt", FILE);
    serve(request, () -> {
      request.getParameterMap();
      refused(() -> read(FILE));
      assertEquals("parameter file", place());
    });
  }

  @Test
  void aParameterThatAWrapperOfTheRequestGivesOutIsTheClients() {
    var request = FakeRequest.form("/show");
    serve(request, () -> {
      OhMyRaspHooks.afterParameterAccess(FILE, new FakeRequest.Wrapper(request, null), "file");
      refused(() -> read(FILE));
    });
    // Some other request, which the program made up for itself.
    serve(request, () -> {
      OhMyRaspHooks.afterParameterAccess(FILE, FakeRequest.get("/other"), "file");
      allowed(() -> read(FILE));
    });
  }

  @Test
  void everyPartOfARequestIsTheClients() {
    serve(FakeRequest.get("/show?file=%2Fetc%2Fpasswd"), () -> refused(() -> read(FILE)));
    assertEquals("parameter file", place());
    serve(FakeRequest.get("/show").header("X-File", "a", FILE), () -> refused(() -> read(FILE)));
    assertEquals("header x-file", place());
    serve(FakeRequest.get("/show").header("Cookie", "id=17; file=%2Fetc%2Fpasswd"), () -> refused(() -> read(FILE)));
    assertEquals("cookie file", place());
    serve(FakeRequest.get("/show").header("Cookie", "id=17", "file=" + FILE), () -> refused(() -> read(FILE)));
    assertEquals("cookie file", place());
    serve(FakeRequest.get("/show" + FILE), () -> refused(() -> read(FILE)));
    assertEquals("path", place());
  }

  @Test
  void theServerSaysWhatAnEncodedValueMeans() {
    // The client wrote it in GBK, and only the server knows that.
    String name = "\u56fd' or 1=1--";
    var request = FakeRequest.get("/find?name=%B9%FA%27+or+1%3D1--").with("name", name);
    serve(request, () -> {
      request.getParameter("name");
      refused(() -> OhMyRaspHooks.beforeSql(null, "select * from t where name = '" + name + "'"));
    });
  }

  @Test
  void aBodyCountsAsFarAsTheProgramHasReadIt() {
    for (int size : new int[] {4, 4096}) {
      var request = FakeRequest.post("/show", "application/json", "{\"job\":{\"file\":\"/etc/pass\\u0077d\"}}");
      serve(request, () -> {
        allowed(() -> read(FILE));
        request.readBody(size);
        refused(() -> read(FILE));
      });
    }
    var form = FakeRequest.post("/show", "application/x-www-form-urlencoded", "id=17&file=%2Fetc%2Fpasswd");
    serve(form, () -> {
      form.readBody(4096);
      refused(() -> read(FILE));
      assertEquals("parameter file", place());
    });
    var text = FakeRequest.post("/show", "text/plain", FILE);
    serve(text, () -> {
      text.readBody(4096);
      refused(() -> read(FILE));
    });
  }

  @Test
  void aBodyCountsAlsoWhenItIsPacked() throws Exception {
    var packed = new ByteArrayOutputStream();
    try (var out = new GZIPOutputStream(packed)) {
      out.write("{\"file\":\"/etc/passwd\"}".getBytes(StandardCharsets.UTF_8));
    }
    for (int size : new int[] {7, 4096}) {
      var request = FakeRequest.post("/show", "application/json", packed.toByteArray()).header("Content-Encoding", "gzip");
      serve(request, () -> {
        request.readBody(size);
        refused(() -> read(FILE));
      });
    }
    // A server that unpacks a body does not change what the client said of it, and gives the program more than came in.
    String long_ = "{\"name\":\"" + "x".repeat(5000) + "\",\"file\":\"/etc/passwd\"}";
    var request = FakeRequest.post("/show", "application/json", long_).header("Content-Encoding", "gzip").header("Content-Length", "90");
    serve(request, () -> {
      request.readBody(1000);
      refused(() -> read(FILE));
    });
  }

  /** A program may import a long list and store each line when it has read it. */
  @Test
  void aLongBodyIsReadPieceByPiece() {
    var lines = new StringBuilder();
    for (int i = 0; i < 60_000; i++) lines.append(i == 40_000 ? "{\"id\":40000,\"name\":\"x' or '1'='1\"}\n" : "{\"id\":" + i + ",\"name\":\"somebody or other\"}\n");
    var request = FakeRequest.post("/import", "application/x-ndjson+json", lines.toString());
    long started = System.nanoTime();
    serve(request, () -> {
      var refusals = new ArrayList<Integer>();
      request.readBody(8192, piece -> {
        for (int line : new int[] {0, 39_999, 40_000, 40_001}) {
          if (!piece.contains("{\"id\":" + line + ",")) continue;
          String name = line == 40_000 ? "x' or '1'='1" : "somebody or other";
          try {
            OhMyRaspHooks.beforeSql(null, "insert into t values (" + line + ", '" + name + "')");
          } catch (OhMyRaspBlockException refused) {
            refusals.add(line);
          }
        }
        // It looks up something each time, too.
        OhMyRaspHooks.beforeSql(null, "select 1 from t where id = 17");
      });
      assertEquals(List.of(40_000), refusals);
    });
    assertTrue(System.nanoTime() - started < 20_000_000_000L, "looking at each piece must not mean to look at all of it again");
  }

  /** Most languages between programs write a text as its length and its letters, and what follows may look like a letter. */
  /** A program imports many lines, and does something for each before it reads the next. */
  @Test
  void aBodyThatIsReadLineByLineTakesNoLongerThanItIsLong() throws Exception {
    Constructor<RequestBodySnapshot> piece = RequestBodySnapshot.class.getDeclaredConstructor(String.class, int.class, int.class, boolean.class, boolean.class);
    piece.setAccessible(true);
    var context = new RequestContext("POST", "/import", "", Map.of(), Map.of());
    assertTimeout(Duration.ofSeconds(5), () -> {
      for (int i = 0; i < 400_000; i++) context.observeBody(piece.newInstance("tea " + i, 4, i, false, i > 0));
    });
    assertEquals(400_000, context.bodyPieces().size());
    assertEquals("tea 7", context.bodyPieces().get(7).text());
    context.observeBody(piece.newInstance("all of it", 4, 1, false, false));
    assertEquals("all of it", context.body());
    assertEquals(1, context.bodyPieces().size());
  }

  /** The threads of an HTTP client work for many requests, and live longer than any of them. */
  @Test
  void aThreadThatHelpsKeepsNothingOfTheRequest() throws Exception {
    try (var helper = Executors.newSingleThreadExecutor()) {
      var context = new WeakReference<>(sendsOver(helper));
      for (int i = 0; i < 100 && context.get() != null; i++) {
        System.gc();
        Thread.sleep(20);
        // Who asked for a message is forgotten when somebody sends the next one.
        serve(FakeRequest.get("/show"), () -> OhMyRaspHooks.beforeExchange(new Object(), URI.create("http://192.0.2.9/b")));
        operations.clear();
      }
      assertNull(context.get());
    }
  }

  private RequestContext sendsOver(ExecutorService helper) {
    var context = new RequestContext[1];
    var address = new InetSocketAddress("192.0.2.9", 80);
    serve(FakeRequest.get("/show?page=http://192.0.2.9/a"), () -> {
      context[0] = OhMyRaspHooks.currentRequest();
      var message = new Object();
      OhMyRaspHooks.beforeExchange(message, URI.create("http://192.0.2.9/a"));
      helper.submit(() -> OhMyRaspHooks.beforeExchangeConnect(message, URI.create("http://192.0.2.9/a"), address)).get();
    });
    operations.clear();
    return context[0];
  }

  @Test
  void aTextInBytesEndsWhereItsLengthSays() {
    String call = "c\1\0m\0\5startS\0\6uptimez";
    for (String type : new String[] {"x-application/hessian", "text/plain", ""}) {
      var request = FakeRequest.post("/remote", type, call.getBytes(StandardCharsets.ISO_8859_1));
      serve(request, () -> {
        request.readBody(4096);
        refused(() -> start("uptime"));
      });
    }
    // Others mark the last letter.
    byte[] marked = "\1\1comman\u00e4\3uptim\u00e5".getBytes(StandardCharsets.ISO_8859_1);
    var request = FakeRequest.post("/remote", "application/x-kryo", marked);
    serve(request, () -> {
      request.readBody(4096);
      refused(() -> start("uptime"));
    });
  }

  /** Where a browser encrypts what somebody types, everybody has the key. */
  @Test
  void whatAClientEncryptedIsTheClientsToo() throws Exception {
    var key = new SecretKeySpec("0123456789abcdef".getBytes(StandardCharsets.UTF_8), "AES");
    var encrypt = Cipher.getInstance("AES/CBC/PKCS5Padding");
    encrypt.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]));
    byte[] sealed = encrypt.doFinal("{\"file\":\"/etc/passwd\"}".getBytes(StandardCharsets.UTF_8));
    byte[] behindIv = new byte[16 + sealed.length];
    System.arraycopy(sealed, 0, behindIv, 16, sealed.length);
    var digits = new StringBuilder();
    for (byte each : sealed) digits.append(String.format("%02X", each));

    var requests = Map.of(
        "Base64", FakeRequest.form("/show").with("data", Base64.getEncoder().encodeToString(sealed)),
        "Base64 for addresses", FakeRequest.form("/show").with("data", Base64.getUrlEncoder().encodeToString(sealed)),
        "behind something else", FakeRequest.form("/show").with("data", Base64.getEncoder().encodeToString(behindIv)),
        "digits", FakeRequest.form("/show").with("data", digits.toString()),
        "bytes", FakeRequest.post("/show", "application/octet-stream", sealed));
    for (Map.Entry<String, FakeRequest> each : requests.entrySet()) {
      FakeRequest request = each.getValue();
      serve(request, () -> {
        request.getParameterMap();
        request.readBody(4096);
        allowed(() -> read(FILE));
        var decrypt = Cipher.getInstance("AES/CBC/PKCS5Padding");
        decrypt.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(new byte[16]));
        OhMyRaspHooks.afterCipher(decrypt.doFinal(sealed), sealed);
        refused(() -> read(FILE));
        assertEquals("decrypted", place(), each.getKey());
      });
    }
    // What is in a database does not become the client's because it is encrypted there.
    serve(FakeRequest.get("/show"), () -> {
      OhMyRaspHooks.afterCipher("/etc/passwd".getBytes(StandardCharsets.UTF_8), sealed);
      allowed(() -> read(FILE));
    });
    // A link to a file that only this program could have written.
    OhMyRaspHooks.afterCipher(sealed, "{\"file\":\"/etc/passwd\"}".getBytes(StandardCharsets.UTF_8));
    var link = FakeRequest.get("/show?data=" + Base64.getUrlEncoder().encodeToString(sealed));
    serve(link, () -> {
      OhMyRaspHooks.afterCipher("{\"file\":\"/etc/passwd\"}".getBytes(StandardCharsets.UTF_8), sealed);
      allowed(() -> read(FILE));
    });
  }

  @Test
  void whatTheProgramWritesIntoTheAddressOfAPageIsItsOwn() {
    var request = FakeRequest.get("/save");
    serve(request, () -> {
      OhMyRaspHooks.beforeForward("/WEB-INF/result.jsp?file=/etc/passwd");
      var forwarded = new FakeRequest.Wrapper(request, null);
      serve(forwarded, () -> {
        OhMyRaspHooks.afterParameterAccess(FILE, forwarded, "file");
        allowed(() -> read(FILE));
      });
    });
  }

  @Test
  void aClientMayNotChooseThePageThatIsForwardedTo() {
    serve(FakeRequest.get("/show?page=/WEB-INF/web.xml"), () -> {
      allowed(() -> OhMyRaspHooks.beforeForward("/WEB-INF/view/list.jsp"));
      refused(() -> OhMyRaspHooks.beforeForward("/WEB-INF/web.xml"));
    });
  }

  @Test
  void onlyTheServerSaysThatItIncludesAPage() {
    refused(() -> {
      Object entered = OhMyRaspHooks.enterRequest(FakeRequest.get("/anything.jsp").attribute("javax.servlet.include.request_uri", "/")
          .attribute("javax.servlet.include.path_info", "/WEB-INF/web.xml"), null);
      OhMyRaspHooks.exitRequest(entered);
    });
    assertEquals(List.of("known_attack block"), events());
    assertFalse(OhMyRaspHooks.currentRequest().active());
    // Here it is the server.
    serve(FakeRequest.get("/index.jsp").type("INCLUDE").attribute("javax.servlet.include.path_info", "/WEB-INF/menu.jsp"), () -> {});
    assertEquals(1, events().size());
  }

  @Test
  void aRequestThatIsAnsweredLaterIsStillTheSame() {
    var request = FakeRequest.form("/later").with("file", FILE).later(true);
    serve(request, () -> request.getParameter("file"));
    assertFalse(OhMyRaspHooks.currentRequest().active());

    long before = served();
    CompletableFuture.runAsync(() -> serve(request.type("ASYNC").later(false), () -> {
      refused(() -> read(FILE));
      assertEquals("parameter file", place());
    })).join();
    assertEquals(before, served(), "it came in before");

    // The server hands it out under another address, and says which one the client wrote.
    var moved = FakeRequest.get("/answer").type("ASYNC").attribute("jakarta.servlet.async.request_uri", "/show" + FILE);
    serve(moved, () -> refused(() -> read(FILE)));

    // Answered. When the server uses the same object again it is another request.
    serve(request.type("REQUEST"), () -> allowed(() -> read(FILE)));
  }

  /** While the agent is away the server may answer it, and use the same object for the request of somebody else. */
  @Test
  void aRequestThatIsAnsweredLaterIsForgottenWhenTheAgentIsTakenOut() {
    var request = FakeRequest.form("/later").with("file", FILE).later(true);
    serve(request, () -> request.getParameter("file"));
    HooksActiveListener.turnOff();
    Operations.forgetAll();
    HooksActiveListener.turnOn();
    serve(request.type("ASYNC").later(false), () -> allowed(() -> read(FILE)));
  }

  /** The same, but the program has only put it off when the agent is gone already. */
  @Test
  void aRequestThatIsPutOffAfterTheAgentWasTakenOutIsForgottenToo() {
    var request = FakeRequest.form("/later").with("file", FILE).later(true);
    Object entered = OhMyRaspHooks.enterRequest(request, null);
    request.getParameter("file");
    HooksActiveListener.turnOff();
    Operations.forgetAll();
    OhMyRaspHooks.exitRequest(entered);
    HooksActiveListener.turnOn();
    serve(request.type("ASYNC").later(false), () -> allowed(() -> read(FILE)));
  }

  /** Two pieces that did not stand beside each other may say what nobody sent. */
  @Test
  void aBodyOfWhichTheAgentMissedAPieceIsNotReadOn() {
    String body = "{\"file\":\"" + FILE + "\"}";
    var seen = FakeRequest.post("/notes", "application/json", body);
    serve(seen, () -> {
      seen.readBody(9);
      refused(() -> read(FILE));
    });
    var missed = FakeRequest.post("/notes", "application/json", body);
    serve(missed, () -> {
      missed.readBody(9, piece -> {
        HooksActiveListener.turnOff();
        HooksActiveListener.turnOn();
      });
      allowed(() -> read(FILE));
    });
  }

  @Test
  void oneThreadServesManyRequestsAndTheyKnowNothingOfEachOther() {
    serve(FakeRequest.get("/show?file=/etc/passwd"), () -> refused(() -> read(FILE)));
    allowed(() -> read(FILE));
    serve(FakeRequest.get("/show?file=notes.txt"), () -> allowed(() -> read(FILE)));

    var failing = new IllegalStateException("of the program");
    assertSame(failing, assertThrows(IllegalStateException.class, () -> serve(FakeRequest.get("/show?file=/etc/passwd"), () -> {
      throw failing;
    })));
    assertFalse(OhMyRaspHooks.currentRequest().active());
    allowed(() -> read(FILE));
  }

  @Test
  void whatARequestLeftBehindDoesNotChangeWhatIsToldLater() throws Exception {
    var json = FakeRequest.post("/save", "application/json", "{\"name\":\"canary-17\"}");
    serve(json, () -> json.readBody(4096));
    // An event for a request with a body leaves out what may come from there. This one has nothing to do with it.
    refused(() -> OhMyRaspHooks.beforeEntity(java.net.URI.create("file:/etc/passwd").toURL(), "a", null));
    assertTrue(log().contains("\"url\":\"file:/etc/passwd\""), log());
  }

  @Test
  void whoeverWasRefusedOnceGetsNothingMoreOfTheRequest() {
    // A program that catches what we throw, and tries another way to get at the same form.
    var field = "class.module.classLoader.resources.context.parent.pipeline.first.pattern";
    var inTheBody = FakeRequest.post("/save", "application/x-www-form-urlencoded", "id=17&" + field + "=x");
    serve(inTheBody, () -> {
      var first = refused(() -> inTheBody.readBody(4096));
      assertSame(first, refused(() -> inTheBody.readBody(4096)));
      assertSame(first, refused(() -> inTheBody.getParameter("id")));
    });
    var request = FakeRequest.form("/save").with(field, "x").with("id", "17");
    serve(request, () -> {
      var first = refused(request::getParameterMap);
      assertSame(first, refused(() -> request.getParameter("id")));
    });
    assertEquals(List.of("change_settings block", "change_settings block"), events());
    var next = FakeRequest.form("/save").with("id", "17");
    serve(next, () -> assertEquals("17", next.getParameter("id")));
  }

  @Test
  void aRequestThatIsRefusedAtTheDoorIsSentToAPageThatSaysSo() {
    boolean[] reached = new boolean[1];
    serve(FakeRequest.get("/admin/..;/login"), () -> reached[0] = true);
    assertFalse(reached[0]);
    assertEquals(List.of("mislead_check block"), events());
    assertTrue(response.redirectedTo.startsWith("/rasp/blocked?hook=request&algorithm=mislead_check&message="), response.redirectedTo);
    assertFalse(OhMyRaspHooks.currentRequest().active());
  }

  @Test
  void withDetectionOffNobodyLooksAtRequests() {
    Installation.is("{\"mode\":\"off\"}");
    assertNull(OhMyRaspHooks.enterRequest(FakeRequest.get("/admin/..;/login"), response));
    assertFalse(OhMyRaspHooks.currentRequest().active());
    assertEquals(0, operations.size());
  }

  @Test
  void aFailureOfOursIsNotTheProgramsProblem() {
    var broken = new Object() {
      @SuppressWarnings("unused")
      public String getMethod() {
        throw new StackOverflowError();
      }
    };
    serve(broken, () -> allowed(() -> read(FILE)));
    serve(null, () -> allowed(() -> read(FILE)));
  }
}
