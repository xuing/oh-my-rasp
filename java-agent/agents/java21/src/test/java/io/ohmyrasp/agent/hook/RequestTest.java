package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Serve;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.runtime.Installation;
import java.util.List;
import java.util.concurrent.CompletableFuture;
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
