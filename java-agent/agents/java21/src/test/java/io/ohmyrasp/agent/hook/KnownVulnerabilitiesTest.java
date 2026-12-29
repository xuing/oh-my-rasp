package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import example.Program;
import io.ohmyrasp.agent.fake.FakeRequest;
import java.util.Map;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/** Each line of the table has a request here that it is about, and one that looks like it and that people send. */
class KnownVulnerabilitiesTest extends ProgramTest {
  /**
   * The vulnerability, an attack on it, and what ordinary people ask for. A request has a method, an address and more words: a field of
   * the form, {@code login=name:password} for the login of HTTP, {@code for=address} for whom a proxy asks, {@code file=name} for a file
   * that the client sends, and {@code runs=name} for a class that the program has.
   */
  private static final String REQUESTS = """
      CVE-2023-42793 | POST /app/rest/users/id:1/tokens/RPC2 | POST /app/rest/users/id:1/tokens/first ; POST /RPC2
      CVE-2023-22518 | POST /json/setup-restore.action?synchronous=true | POST /json/setup-restore-now ; GET /json/startheartbeatactivity.action
      CVE-2023-22518 | POST /json/setup-restore-local.action | POST /admin/restore.action
      CVE-2023-22515 | GET /server-info.action?bootstrapStatusProvider.applicationConfig.setupComplete=false | GET /server-info.action?bootstrapStatusProvider=false
      CVE-2023-22515 | POST /login.action bootstrapStatusProvider.applicationConfig.setupComplete=0 | POST /login.action applicationConfig.setupComplete=0
      CVE-2022-26138 | POST /dologin.action os_username=disabledsystemuser os_password=disabled1system1user6708 | POST /dologin.action os_username=ann os_password=disabled1system1user6708
      CVE-2022-26138 | GET /rest/api/content login=disabledsystemuser:disabled1system1user6708 | GET /rest/api/content login=disabledsystemuser:another
      CVE-2019-11580 | POST /admin/uploadplugin.action | GET /admin/uploadplugin.action ; POST /admin/uploadplugins.action
      CVE-2022-43939 | GET /api/ldap/config/ldapTreeNodeChildren/require.js?url=ldap runs=org/pentaho/platform/web/Filter | GET /content/common-ui/resources/web/require.js ; GET /api/repos/common-ui/resources/web/require.js
      CVE-2022-43939 | GET /api/ldap/config/ldapTreeNodeChildren/requireBjs?url=ldap runs=org/pentaho/platform/web/Filter | GET /api/repo/files/readme.js runs=org/pentaho/platform/web/Filter
      CVE-2022-43939 | GET /api/userroledao/users/require-js-cfg.js runs=org/pentaho/platform/web/Filter | GET /api/v3/repos/root/cups/contents/js/require.js ; GET /api/docs/lib/require.js
      CVE-2021-31602 | GET /api/repo/files/backup?require-cfg.js runs=org/pentaho/platform/web/Filter | GET /api/repo/files/backup?name=required runs=org/pentaho/platform/web/Filter
      CVE-2021-31602 | GET /api/repo/files/backup?x=require.js runs=org/pentaho/platform/web/Filter | GET /api/search?q=require.js ; GET /api/sources/raw?key=shop:src/js/require.js
      CVE-2023-29298 | GET //CFIDE/adminapi/accessmanager.cfc?method=foo | GET //CFIDE/scripts/cfform.js ; GET /CFIDE/administrator/index.cfm ; GET //reports/weekly
      CVE-2023-29298 | GET /shop/%2Fcfide/administrator/index.cfm | GET /shop/cfide/administrator/index.cfm
      CVE-2013-0632 | POST /CFIDE/adminapi/administrator.cfc?method=login adminPassword= rdsPasswordAllowed=1 | POST /CFIDE/adminapi/administrator.cfc?method=login adminPassword=tea rdsPasswordAllowed=1
      CVE-2024-28987 | GET /helpdesk/WebObjects/Helpdesk.woa/ra/OrionTickets login=helpdeskIntegrationUser:dev-C4F8025E7 | GET /helpdesk/WebObjects/Helpdesk.woa/ra/OrionTickets login=helpdeskIntegrationUser:another
      CVE-2025-40536 | GET /helpdesk/WebObjects/Helpdesk.woa/wo/6.7?page=/ajax/ | GET /helpdesk/WebObjects/Helpdesk.woa/wo/6.7?wosid=5 ; GET /shop/search?q=/ajax/
      CVE-2016-1181 | POST /submit.do multipartRequestHandler.servlet.x=0 | POST /submit.do multipartRequestHandler=0
      CVE-2010-0738 | HEAD /jmx-console/HtmlAdaptor?action=invokeOpByName&name=a | GET /jmx-console/HtmlAdaptor?action=inspectMBean&name=a ; HEAD /jmx-console/HtmlAdaptor
      CVE-2010-1428 | PUT /web-console/ServerInfo.jsp | GET /web-console/ServerInfo.jsp ; HEAD /web-console/ServerInfo.jsp
      CVE-2026-129243 | GET /ows?service=wfs/a&request=GetCapabilities | GET /ows?service=WFS&request=GetCapabilities ; GET /shop?service=wash/dry
      CVE-2026-81578 | POST /app service=direct/1/Home/ConfigEditor/quickFindForm runs=biz/papercut/pcng/web/Home | POST /app service=direct/1/Home/Basket/form ; POST /app service=direct/1/Home/$Form.0 runs=biz/papercut/pcng/web/Home
      CVE-2021-44077 | POST /RestAPI/ImportTechnicians?step=1 file=msiexec.exe | POST /RestAPI/ImportTechnicians?step=1 file=people.csv
      CVE-2023-35078 | GET /mifs/aad/api/v2/ping | GET /mifs/api/v2/ping ; GET /mifs/user/login.jsp
      CVE-2023-35082 | GET /mifs/asfV3/api/v2/ping | GET /mifs/asfV3x/api
      CVE-2024-45216 | GET /solr/admin/info/properties:/admin/info/key | GET /solr/admin/info/key ; GET /solr/admin/info/properties
      CVE-2019-9733 | PATCH /access/api/v1/users/admin login=access-admin:password for=127.0.0.1 | PATCH /access/api/v1/users/admin login=access-admin:password
      CVE-2022-1040 | POST /userportal/Controller json={"mode\\u0000ef":716} | POST /userportal/Controller json={"mode":"a\\u0000b"} ; POST /orders json={"\\u0000Order\\u0000size":7}
      """;

  /** Sends it, and has the program read all of it. */
  private void sends(String request) throws Throwable {
    String[] words = request.trim().split(" ");
    FakeRequest sent = FakeRequest.of(words[0], words[1]);
    int question = words[1].indexOf('?');
    if (question >= 0) for (String each : words[1].substring(question + 1).split("&")) sent.with(each.split("=")[0], each.substring(each.indexOf('=') + 1));
    String file = null;
    for (int i = 2; i < words.length; i++) {
      String name = words[i].substring(0, words[i].indexOf('='));
      String value = words[i].substring(words[i].indexOf('=') + 1);
      if (name.equals("login")) sent.header("Authorization", "Basic " + Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8)));
      else if (name.equals("for")) sent.header("X-Forwarded-For", value);
      else if (name.equals("file")) file = value;
      else if (name.equals("runs")) KnownVulnerabilities.defined(value);
      else sent.with(name, value);
    }
    String named = file;
    try {
      Program.does(() -> serve(sent, () -> {
        sent.getParameterMap();
        OhMyRaspHooks.afterUploadName(named);
      }));
    } catch (OhMyRaspBlockException refused) {
      // That is in the events, too.
    } finally {
      KnownVulnerabilities.RUNNING.clear();
    }
  }

  /** ServiceDesk Plus, CVE-2021-44077. The product starts a program of this name later. */
  @Test
  void aProgramIsNoListOfPeople() {
    serve(FakeRequest.form("/RestAPI/ImportTechnicians?step=1"), () -> {
      allowed(() -> OhMyRaspHooks.afterUploadName("people.csv"));
      refused(() -> OhMyRaspHooks.afterUploadName("msiexec.exe"));
    });
    assertEquals(List.of("known_vulnerability block"), events());
  }

  /** Pentaho, CVE-2022-43939 and CVE-2021-31602, and PaperCut, CVE-2026-81578. Many programs have a file of that name, and a page for forms. */
  @Test
  void aProductIsAskedOnlyWhereItRuns() {
    var login = FakeRequest.form("/api/ldap/config/ldapTreeNodeChildren/require.js").with("url", "ldap");
    var form = FakeRequest.form("/app").with("service", "direct/1/Home/ConfigEditor/quickFindForm");
    Executable submits = () -> serve(form, form::getParameterMap);
    serve(login, () -> {});
    allowed(submits);
    assertEquals(List.of(), events());
    KnownVulnerabilities.defined("org/pentaho/platform/web/Filter");
    serve(login, () -> {});
    allowed(submits);
    assertEquals(List.of("known_vulnerability block"), events());
    KnownVulnerabilities.defined("biz/papercut/pcng/web/Home");
    refused(submits);
  }

  @AfterEach
  void nothingRuns() {
    KnownVulnerabilities.RUNNING.clear();
  }

  @Test
  void everyLineHasAnAttackAndSomethingOrdinary() throws Throwable {
    Set<String> missing = new HashSet<>();
    for (var known : KnownVulnerabilities.ALL) missing.add(known.vulnerability());
    for (String line : REQUESTS.split("\n")) {
      String[] cells = line.split(" \\| ");
      int before = events().size();
      sends(cells[1]);
      assertEquals(List.of("known_vulnerability block"), events().subList(before, events().size()), line);
      assertTrue(log().substring(log().lastIndexOf("\"cve\":")).contains(cells[0]), line);
      for (String ordinary : cells[2].split(" ; ")) sends(ordinary);
      assertEquals(before + 1, events().size(), line + "\n" + log());
      missing.removeIf(known -> known.contains(cells[0]));
    }
    assertEquals(Set.of(), missing);
  }

  private static KnownVulnerabilities.Mark mark(String says) {
    return KnownVulnerabilities.Mark.of("page", Pattern.compile(says, Pattern.CASE_INSENSITIVE | Pattern.DOTALL));
  }

  /** The letters with which something begins are only taken for that where nothing else may stand in their place. */
  @Test
  void whatBeginsInAnotherWayIsAskedInFull() {
    Map<String, String> beginnings = Map.of("/app/rest/.+", "/app/rest/", "name\\..+", "name", "POST", "POST", "/api/(a|b)", "/api/", "1|true", "", "ab?c", "", "a(b(c|d))e|f", "", ".*x", "", "", "");
    beginnings.forEach((says, begins) -> assertEquals(begins, mark(says).begins(), says));
    for (String value : List.of("1", "TRUE")) assertTrue(mark("1|true").isIn(place -> List.of("no", value)));
    assertTrue(mark("/App/.+").isIn(place -> List.of("/aPP/x")));
    assertFalse(mark("/app/.+").isIn(place -> List.of("/app/", "x/app/x")));
  }

  /** A client may repeat whatever a line looks for. */
  @Test
  void nobodyKeepsTheServerBusyWithALongText() {
    for (String piece : List.of("\\u0000", "\\u0000\"", "\\u0000\" ", "action=&", "/ajax/", "/x:/admin", "//cfide/", "require.js", "/api/", "127.0.0.1", "direct/1/Home/")) {
      String text = piece.repeat((1 << 20) / piece.length());
      String part = text.substring(0, 1 << 16);
      var sent = FakeRequest.of("PUT", "/app/rest/" + part.replace('"', '-') + "?" + part.replace('"', '-')).with("json", text).with("service", text).with("adminPassword", text).header("X-Forwarded-For", part);
      long started = System.nanoTime();
      serve(sent, sent::getParameterMap);
      long needed = (System.nanoTime() - started) / 1_000_000;
      assertTrue(needed < 2000, () -> piece + " took " + needed + " ms");
    }
  }
}
