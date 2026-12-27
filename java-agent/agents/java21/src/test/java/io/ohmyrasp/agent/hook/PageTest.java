package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.fake.FakeResponse;
import io.ohmyrasp.agent.runtime.Installation;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;

/** What the program writes for a browser. The rule cases show which pages are stopped, and this how the agent sees them. */
class PageTest extends ProgramTest {
  private static final String SCRIPT = "<script>document.title='seen'</script>";
  private static final String PAGE = "<p>Nothing found for " + SCRIPT + "</p>";

  private static FakeRequest search(String text) {
    return FakeRequest.get("/find?q=" + URLEncoder.encode(text, StandardCharsets.UTF_8)).with("q", text);
  }

  /** The program asks for the parameter and answers with {@code page}. */
  private void show(FakeRequest request, String page) {
    serve(request, () -> {
      request.getParameter("q");
      response.write(page);
    });
  }

  @Test
  void aPageIsReadHoweverItIsWritten() {
    for (Charset encoding : List.of(StandardCharsets.UTF_8, Charset.forName("GBK"))) {
      for (int size : new int[] {1, 7, 4096}) {
        response.setContentType("text/html;charset=" + encoding);
        var request = search("\u4f60\u597d" + SCRIPT);
        serve(request, () -> {
          request.getParameter("q");
          response.write("<p title='\u6ca1\u6709'>", encoding, size);
          refused(() -> response.write("\u4f60\u597d" + SCRIPT + "</p>", encoding, size));
        });
      }
    }
    assertEquals(6, events().size());
    assertTrue(log().contains("\"parameter\":\"q\""), log());
    assertTrue(response.redirectedTo.startsWith("/rasp/blocked?hook=xss&algorithm=page_grammar&message="), response.redirectedTo);
  }

  /** The program may ask for a field when it has written the first half of a tag. */
  @Test
  void aFormCountsAsSoonAsItIsRead() {
    var form = FakeRequest.form("/find").with("q", "x onfocus=document.title=1 autofocus");
    serve(form, () -> {
      response.write("<input value=");
      form.getParameter("q");
      refused(() -> response.write("x onfocus=document.title=1 autofocus>"));
    });
  }

  @Test
  void onlyWhatAPageOfAnotherSiteCanSendCounts() {
    String document = "{\"q\":\"" + SCRIPT + "\"}";
    for (String type : new String[] {"application/json", "text/xml", ""}) {
      var request = FakeRequest.post("/save", type, document);
      serve(request, () -> {
        request.readBody(4096);
        allowed(() -> response.write(PAGE));
      });
    }
    var request = FakeRequest.post("/save", "text/plain;charset=UTF-8", document);
    serve(request, () -> {
      request.readBody(4096);
      refused(() -> response.write(PAGE));
    });
    show(FakeRequest.get("/find").header("Cookie", "q=" + SCRIPT).header("Referer", "http://example.org/" + SCRIPT), PAGE);
    assertEquals(1, events().size());
  }

  @Test
  void whoAskedForThePageInTheSiteItselfIsOnlyWrittenDown() {
    record Asked(boolean here, String... headers) {}
    for (Asked each : List.of(
        new Asked(true, "Sec-Fetch-Site", "same-origin"),
        new Asked(false, "Sec-Fetch-Site", "same-site", "Referer", "http://shop.example/"),
        new Asked(false, "Sec-Fetch-Site", "cross-site"),
        new Asked(false, "Sec-Fetch-Site", "none"),
        // A site without a certificate.
        new Asked(true, "Origin", "http://shop.example"),
        new Asked(true, "Referer", "http://SHOP.example:8080/find?q=1"),
        new Asked(true, "Origin", "http://www.shop.example", "X-Forwarded-Host", "www.shop.example, proxy"),
        new Asked(false, "Origin", "http://example.org", "Referer", "http://shop.example/"),
        new Asked(false, "Origin", "null"),
        new Asked(false, "Referer", "http://example.org/shop.example"),
        new Asked(false))) {
      var request = search(SCRIPT).header("Host", "shop.example:8081");
      for (int i = 0; i < each.headers.length; i += 2) request.header(each.headers[i], each.headers[i + 1]);
      if (each.here) allowed(() -> show(request, PAGE + PAGE));
      else refused(() -> show(request, PAGE));
      // Once for a page.
      assertEquals(List.of("page_grammar " + (each.here ? "log" : "block")), events().subList(events().size() - 1, events().size()), String.join(" ", each.headers));
    }
    assertEquals(11, events().size());
  }

  @Test
  void aRefusedPageIsTakenBack() {
    refused(() -> show(search(SCRIPT), PAGE));
    assertFalse(response.redirectedTo.isEmpty());

    // The program catches what we throw, and its own page about the error begins from the start.
    var request = search(SCRIPT);
    serve(request, () -> {
      request.getParameter("q");
      response.write("<textarea>");
      refused(() -> response.write("</textarea>" + SCRIPT));
      allowed(() -> response.write("<h1>Error</h1>"));
      refused(() -> response.write(PAGE));
    });

    // What has left cannot be taken back. A browser that gets no more of it does not run it.
    response.hasLeft = true;
    serve(request, () -> {
      request.getParameter("q");
      response.write(PAGE.substring(0, PAGE.indexOf("</script>") + 8));
      var refusal = refused(() -> response.write(">"));
      assertSame(refusal, refused(() -> response.write("\n<p>Bye</p>")));
    });
  }

  /** A page does the same for each of many things. That is compared with what was sent only once, or somebody could keep us busy. */
  @Test
  void whatAPageDoesAgainAndAgainIsLookedAtOnce() {
    var page = new StringBuilder();
    for (int i = 0; i < 1000; i++) page.append("<a href=\"/item/").append(i).append("\" onclick=\"show('boots', ").append(i).append(")\">x</a>");
    show(search("<a onclick=\"show('others')\">"), page.toString());
    assertTrue(operations.size() < 9, operations.size() + " operations");
    // Here somebody wrote more than another number.
    for (String code : new String[] {"show('boots', 7);document.title=1", "show('boots', document.title=1)", "show('//example.org/x', 7)"}) {
      refused(() -> show(search("\" onclick=\"" + code), page + "<a href=\"\" onclick=\"" + code + "\">x</a>"));
    }
  }

  /** A form with many fields is shown in a long table, and each row of that has a button. */
  @Test
  void aLongPageForALongFormTakesNoTime() {
    var form = FakeRequest.form("/list").with("q", "boots (red)");
    for (int i = 0; i < 3_000; i++) form.with("field" + i, "value " + i);
    String rows = "<tr><td><a onclick=\"pick('boots (red)', 7)\">x</a></td></tr>".repeat(30_000);
    assertTimeout(Duration.ofSeconds(10), () -> serve(form, () -> {
      form.getParameterMap();
      response.write("<table>" + rows + "</table>");
    }));
  }

  @Test
  void aLongScriptIsCutInAnEvent() {
    String more = "a = 1;".repeat(5000);
    refused(() -> show(search("';document.title='seen';//"), "<script>" + more + "q = '';document.title='seen';//'" + more + "</script>"));
    assertTrue(log().length() < 5000, "an event of " + log().length() + " letters");
    assertTrue(log().contains("document.title='seen'"), log());
  }

  @Test
  void whoTurnsTheRuleOffTurnsItOff() {
    Installation.is("{\"mode\":\"monitor\"}");
    allowed(() -> show(search(SCRIPT), PAGE));
    assertEquals(List.of("page_grammar monitor"), events());
    Installation.is("{\"mode\":\"block\",\"algorithms\":{\"page_grammar\":false}}");
    allowed(() -> show(search(SCRIPT), PAGE));
    assertEquals(1, events().size());
    assertNull(response.redirectedTo);
  }
}
