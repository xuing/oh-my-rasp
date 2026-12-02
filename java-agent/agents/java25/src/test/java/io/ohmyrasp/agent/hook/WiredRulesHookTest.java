package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.detect.CodeExecutionDetector;
import io.ohmyrasp.agent.detect.HostFileMutationDetector;
import io.ohmyrasp.agent.detect.ProcessDetector;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.io.File;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** End-to-end hook and zero-FP tests for all 18 wired primary rules. */
final class WiredRulesHookTest {

  @AfterEach
  void resetState() {
    OhMyRaspHooks.installPolicy(AgentPolicy.absent(), "");
    OhMyRaspHooks.exitHttpRequest();
    System.clearProperty("ohmyrasp.block");
    System.clearProperty("ohmyrasp.force_block");
  }

  @Test
  void renameLinkAndWebdavHooksDetectAttacksAndSpareBenignOperations() {
    System.setProperty("ohmyrasp.block", "true");

    // Outside a request, renaming in /tmp stays quiet; inside a request, image -> jsp blocks.
    assertDoesNotThrow(
        () -> OhMyRaspHooks.beforeRenameObject(new File("/tmp/avatar.jpg"), new File("/tmp/shell.jsp")));

    enterRequest("POST", "/files/rename", Map.of("name", "shell.jsp"), Map.of(), null);
    OhMyRaspBlockException renameBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeRenameObject(
                Path.of("/srv/uploads/avatar.jpg"), Path.of("/srv/webapps/ROOT/shell.jsp")));
    assertEquals("rename_webshell", renameBlocked.detection().algorithm());

    assertDoesNotThrow(
        () -> OhMyRaspHooks.beforeRenameObject(
            Path.of("/srv/uploads/avatar.jpg"), Path.of("/srv/uploads/profile.png")));

    OhMyRaspBlockException linkBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeLinkObject(
                Path.of("/srv/uploads/avatar.png"), Path.of("/srv/webapps/ROOT/link.jsp"), "symbolic"));
    assertEquals("link_webshell", linkBlocked.detection().algorithm());

    assertDoesNotThrow(
        () -> OhMyRaspHooks.beforeLinkObject(
            Path.of("/srv/uploads/notes.txt"), Path.of("/srv/uploads/notes-link.txt"), "hard"));
    OhMyRaspHooks.exitHttpRequest();

    // WebDAV MOVE Destination header inspection at HTTP request admission.
    OhMyRaspBlockException webdavBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.admitServletRequest(
                new StubRequest(
                    "MOVE",
                    "/uploads/avatar.jpg",
                    Map.of(),
                    Map.of("Destination", "http://localhost/webapps/ROOT/cmd.jsp")),
                new StubResponse("text/plain")));
    assertEquals("fileUpload_webdav", webdavBlocked.detection().algorithm());
    OhMyRaspHooks.exitHttpRequest();

    assertTrue(
        OhMyRaspHooks.admitServletRequest(
            new StubRequest(
                "MOVE",
                "/uploads/avatar.jpg",
                Map.of(),
                Map.of("Destination", "http://localhost/uploads/renamed.jpg")),
            new StubResponse("text/plain")),
        "Benign WebDAV MOVE between images must be allowed");
  }

  @Test
  void loadLibraryUncHandlesWindowsUncAndExcludesLocalDeviceNamespaces() {
    RequestContext req = new RequestContext("POST", "/native", "", Map.of(), Map.of());
    assertEquals(
        "loadLibrary_unc",
        CodeExecutionDetector.detectLoadLibrary("Runtime.load", "\\\\evil.example\\share\\pwn.dll", true, req)
            .orElseThrow()
            .algorithm());
    assertEquals(
        "loadLibrary_unc",
        CodeExecutionDetector.detectLoadLibrary("Runtime.load", "//evil.example/share/pwn.dll", true, req)
            .orElseThrow()
            .algorithm());
    assertEquals(
        "loadLibrary_unc",
        CodeExecutionDetector.detectLoadLibrary("Runtime.load", "\\\\?\\UNC\\evil.example\\share\\pwn.dll", true, req)
            .orElseThrow()
            .algorithm());
    assertTrue(
        CodeExecutionDetector.detectLoadLibrary("Runtime.load", "\\\\.\\pipe\\local", true, req).isEmpty());
    assertTrue(
        CodeExecutionDetector.detectLoadLibrary("Runtime.load", "\\\\?\\C:\\Windows\\System32\\foo.dll", true, req)
            .isEmpty());
    assertTrue(
        CodeExecutionDetector.detectLoadLibrary("Runtime.load", "\\\\evil.example\\share\\pwn.dll", false, req)
            .isEmpty());
  }

  @Test
  void ognlRuntimeExpressionRuntimeAndEvalRegexRespectDefaultsAndPolicy() {
    System.setProperty("ohmyrasp.block", "true");
    enterRequest("POST", "/eval", Map.of("expr", "Runtime.getRuntime().exec('id')"), Map.of(), null);

    // ognl_runtime fires on runtime execution primitive not covered by OGNL_BLACKLIST.
    OhMyRaspBlockException ognlBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeOgnl("Runtime.getRuntime().exec('id')"));
    assertEquals("ognl_runtime", ognlBlocked.detection().algorithm());

    // ognl_runtime also fires via stack analysis when OGNL reaches process launch.
    var ognlStackFinding =
        ProcessDetector.detectCommand(
            List.of("/bin/id"),
            OhMyRaspHooks.currentRequest(),
            List.of("java.lang.ProcessImpl", "ognl.OgnlRuntime"));
    assertEquals("ognl_runtime", ognlStackFinding.orElseThrow().algorithm());

    // expression_runtime fires on generic expression engines (AviatorScript, BeanShell, QLExpress).
    OhMyRaspBlockException exprBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeExpressionEvaluation("expression", "Runtime.getRuntime().exec('id')"));
    assertEquals("expression_runtime", exprBlocked.detection().algorithm());
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeExpressionEvaluation("expression", "price * quantity + tax"));

    // eval_regex is silent without explicit policy, blocks when explicitly enabled.
    String obfuscated = "Base64.getDecoder().decode(payload); loader.defineClass(bytes);";
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeExpressionEvaluation("javascript", obfuscated));

    OhMyRaspHooks.installPolicy(
        AgentPolicy.parse(
            """
            {"version":1,"status":"active","canary_percent":100,"rules":[
              {"hook":"eval","algorithm":"eval_regex","action":"block","expression":"code matches \\"defineClass\\""}
            ]}
            """),
        "agent-one");
    OhMyRaspBlockException evalRegexBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeExpressionEvaluation("javascript", obfuscated));
    assertEquals("eval_regex", evalRegexBlocked.detection().algorithm());
  }

  @Test
  void sqlRegexAndSqlExceptionRequireExplicitPolicyAndCorrelateRequestInput() {
    System.setProperty("ohmyrasp.block", "true");
    enterRequest("GET", "/search", Map.of("q", "admin'"), Map.of(), null);

    // Silent under absent policy for custom pattern not covered by built-in sql_policy.
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeSql("SELECT * FROM users WHERE tag = 'EXFIL_MARKER_42'"));
    assertDoesNotThrow(
        () -> OhMyRaspHooks.afterSqlException(new SQLException("syntax error near 'admin'", "42000", 1064)));

    // Enable sql_regex explicitly.
    OhMyRaspHooks.installPolicy(
        AgentPolicy.parse(
            """
            {"version":2,"status":"active","canary_percent":100,"rules":[
              {"hook":"sql","algorithm":"sql_regex","action":"block","expression":"query matches \\"EXFIL_MARKER_\\\\d+\\""}
            ]}
            """),
        "agent-one");
    OhMyRaspBlockException sqlRegexBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeSql("SELECT * FROM users WHERE tag = 'EXFIL_MARKER_42'"));
    assertEquals("sql_regex", sqlRegexBlocked.detection().algorithm());

    // Enable sql_exception explicitly: fires on request-tainted SQL error, silent on untainted query.
    OhMyRaspHooks.installPolicy(
        AgentPolicy.parse(
            """
            {"version":3,"status":"active","canary_percent":100,"rules":[
              {"hook":"sql_exception","algorithm":"sql_exception","action":"block","expression":"algorithm == \\"sql_exception\\""}
            ]}
            """),
        "agent-one");
    OhMyRaspHooks.beforeSql("SELECT * FROM users WHERE name = 'admin''");
    OhMyRaspBlockException sqlErrBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.afterSqlException(new SQLException("You have an error in your SQL syntax", "42000", 1064)));
    assertEquals("sql_exception", sqlErrBlocked.detection().algorithm());

    // Untainted internal query syntax error stays quiet (0% FP).
    OhMyRaspHooks.beforeSql("SELECT id FROM internal_healthcheck");
    assertDoesNotThrow(
        () -> OhMyRaspHooks.afterSqlException(new SQLException("syntax error", "42000", 1064)));
  }

  @Test
  void dispatcherIncludeAndResponseOutputHooksPreserveZeroFpDefaultsAndRespectPolicy() {
    System.setProperty("ohmyrasp.block", "true");

    // 1. include_protocol blocks remote scheme by default.
    enterRequest("GET", "/view", Map.of("page", "http://evil.example/shell.jsp"), Map.of(), null);
    OhMyRaspBlockException protoBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeDispatcherInclude(new StubDispatcher("http://evil.example/shell.jsp"), "include"));
    assertEquals("include_protocol", protoBlocked.detection().algorithm());
    OhMyRaspHooks.exitHttpRequest();

    // 2. include_userinput blocks traversal / WEB-INF by default, but spares plain local MVC view.
    enterRequest("GET", "/view", Map.of("page", "../WEB-INF/web.xml"), Map.of(), null);
    OhMyRaspBlockException traversalBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeDispatcherInclude(new StubDispatcher("../WEB-INF/web.xml"), "forward"));
    assertEquals("include_userinput", traversalBlocked.detection().algorithm());
    OhMyRaspHooks.exitHttpRequest();

    enterRequest("GET", "/view", Map.of("page", "/views/home.jsp"), Map.of(), null);
    assertDoesNotThrow(
        () -> OhMyRaspHooks.beforeDispatcherInclude(new StubDispatcher("/views/home.jsp"), "forward"),
        "Plain local MVC include must not false-positive under default policy");

    OhMyRaspHooks.installPolicy(
        AgentPolicy.parse(
            """
            {"version":4,"status":"active","canary_percent":100,"rules":[
              {"hook":"include","algorithm":"include_userinput","action":"block","expression":"algorithm == \\"include_userinput\\""}
            ]}
            """),
        "agent-one");
    OhMyRaspBlockException explicitInclude =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeDispatcherInclude(new StubDispatcher("/views/home.jsp"), "forward"));
    assertEquals("include_userinput", explicitInclude.detection().algorithm());
    OhMyRaspHooks.exitHttpRequest();

    // 3. Response inspection fast-path is disabled by default.
    OhMyRaspHooks.installPolicy(AgentPolicy.absent(), "");
    assertFalse(AgentRuntime.get().isResponseInspectionEnabled());
    enterRequest("GET", "/search", Map.of("q", "<script>alert(1)</script>"), Map.of(), new StubResponse("text/html"));
    assertDoesNotThrow(() -> {
      OhMyRaspHooks.observeResponseString("<div><script>alert(1)</script></div>", 0, 36);
      OhMyRaspHooks.beforeResponseFlush();
    });
    OhMyRaspHooks.exitHttpRequest();

    // 4. Explicit xss_echo policy detects reflected HTML markup, skips application/json.
    OhMyRaspHooks.installPolicy(
        AgentPolicy.parse(
            """
            {"version":5,"status":"active","canary_percent":100,"rules":[
              {"hook":"response","algorithm":"xss_echo","action":"block","expression":"algorithm == \\"xss_echo\\""}
            ]}
            """),
        "agent-one");
    assertTrue(AgentRuntime.get().isResponseInspectionEnabled());
    enterRequest("GET", "/search", Map.of("q", "<script>alert(1)</script>"), Map.of(), new StubResponse("text/html; charset=UTF-8"));
    String html = "<div><script>alert(1)</script></div>";
    OhMyRaspHooks.observeResponseString(html, 0, html.length());
    OhMyRaspBlockException xssBlocked = assertThrows(OhMyRaspBlockException.class, OhMyRaspHooks::beforeResponseFlush);
    assertEquals("xss_echo", xssBlocked.detection().algorithm());
    OhMyRaspHooks.exitHttpRequest();

    enterRequest("GET", "/api/search", Map.of("q", "<script>alert(1)</script>"), Map.of(), new StubResponse("application/json"));
    OhMyRaspHooks.observeResponseString(html, 0, html.length());
    assertDoesNotThrow(OhMyRaspHooks::beforeResponseFlush, "xss_echo must not trigger on JSON responses");
    OhMyRaspHooks.exitHttpRequest();

    // 5. Explicit response_dataLeak policy detects valid Chinese ID in JSON, skips binary image/png.
    OhMyRaspHooks.installPolicy(
        AgentPolicy.parse(
            """
            {"version":6,"status":"active","canary_percent":100,"rules":[
              {"hook":"response","algorithm":"response_dataLeak","action":"block","expression":"algorithm == \\"response_dataLeak\\""}
            ]}
            """),
        "agent-one");
    enterRequest("GET", "/api/profile", Map.of(), Map.of(), new StubResponse("application/json"));
    String pii = "{\"idCard\":\"11010519491231002X\"}";
    OhMyRaspHooks.observeResponseString(pii, 0, pii.length());
    OhMyRaspBlockException leakBlocked = assertThrows(OhMyRaspBlockException.class, OhMyRaspHooks::beforeResponseFlush);
    assertEquals("response_dataLeak", leakBlocked.detection().algorithm());
    OhMyRaspHooks.exitHttpRequest();

    enterRequest("GET", "/avatar.png", Map.of(), Map.of(), new StubResponse("image/png"));
    OhMyRaspHooks.observeResponseString(pii, 0, pii.length());
    assertDoesNotThrow(OhMyRaspHooks::beforeResponseFlush, "Binary responses must skip response inspection");
  }

  @Test
  void webshellRulesDetectJavaWebshellsAndAvoidFalsePositives() {
    System.setProperty("ohmyrasp.block", "true");
    enterRequest(
        "POST",
        "/shell.jsp",
        Map.of(
            "cmd", "whoami",
            "expr", "1 + 2 + 3",
            "fn", "exec",
            "payload", "<% out.println(1); %>"),
        Map.of(),
        null);
    RequestContext req = OhMyRaspHooks.currentRequest();

    // 1. webshell_ld_preload: blocks explicit LD_PRELOAD, ignores null / benign / inherited env.
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessEnv(null));
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessEnv(Map.of("APP_ENV", "prod")));
    OhMyRaspBlockException preloadBlocked =
        assertThrows(
            OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeProcessEnv(Map.of("LD_PRELOAD", "/tmp/ohmyrasp-evil.so")));
    assertEquals("webshell_ld_preload", preloadBlocked.detection().algorithm());

    // Inherited env var unchanged must not trigger (zero-FP on jemalloc containers).
    String inheritedLdPreload = System.getenv("LD_PRELOAD");
    if (inheritedLdPreload != null && !inheritedLdPreload.isBlank()) {
      assertDoesNotThrow(() -> OhMyRaspHooks.beforeProcessEnv(Map.of("LD_PRELOAD", inheritedLdPreload)));
    }

    // 2. webshell_command: default-on from compiled JSP, explicit-only from ordinary controller.
    List<String> jspStack = List.of("java.lang.ProcessImpl", "java.lang.Runtime", "org.apache.jsp.shell_jsp");
    List<String> controllerStack = List.of("java.lang.ProcessImpl", "java.lang.Runtime", "com.example.AppController");
    assertEquals(
        "webshell_command",
        ProcessDetector.detectWebshellCommandFromHook(List.of("whoami"), jspStack, req, false)
            .orElseThrow()
            .algorithm());
    assertTrue(
        ProcessDetector.detectWebshellCommandFromHook(List.of("whoami"), controllerStack, req, false).isEmpty());
    assertEquals(
        "webshell_command",
        ProcessDetector.detectWebshellCommandFromHook(List.of("whoami"), controllerStack, req, true)
            .orElseThrow()
            .algorithm());

    // 3. webshell_eval: default-on from compiled JSP, explicit-only from ordinary controller.
    assertEquals(
        "webshell_eval",
        CodeExecutionDetector.detectWebshellEvalFromHook("javascript", "1 + 2 + 3", jspStack, req, false)
            .orElseThrow()
            .algorithm());
    assertTrue(
        CodeExecutionDetector.detectWebshellEvalFromHook("javascript", "1 + 2 + 3", controllerStack, req, false)
            .isEmpty());
    assertEquals(
        "webshell_eval",
        CodeExecutionDetector.detectWebshellEvalFromHook("javascript", "1 + 2 + 3", controllerStack, req, true)
            .orElseThrow()
            .algorithm());

    // 4. webshell_callable: requires direct reflective caller at sink (Spring MVC controller reflection far up stack is ignored).
    List<String> jspReflectStack =
        List.of("java.lang.ProcessImpl", "java.lang.Runtime", "java.lang.reflect.Method", "org.apache.jsp.shell_jsp");
    List<String> springControllerStack =
        List.of("java.lang.ProcessImpl", "java.lang.Runtime", "com.example.AppController", "java.lang.reflect.Method");
    assertEquals(
        "webshell_callable",
        CodeExecutionDetector.detectWebshellCallableDispatch("process", jspReflectStack, req, false)
            .orElseThrow()
            .algorithm());
    assertTrue(
        CodeExecutionDetector.detectWebshellCallableDispatch("process", springControllerStack, req, true).isEmpty(),
        "Reflection above controller must not trigger webshell_callable");

    // 5. webshell_file_put_contents: requires script target + request-controlled script payload marker.
    assertEquals(
        "webshell_file_put_contents",
        HostFileMutationDetector.detectWebshellFileWriteFromHook("/srv/webapps/ROOT/dropper.jsp", "<% out.println(1); %>", req)
            .orElseThrow()
            .algorithm());
    assertTrue(
        HostFileMutationDetector.detectWebshellFileWriteFromHook("/srv/webapps/ROOT/weekly.jsp", "weekly", req).isEmpty(),
        "Plain non-script content stays on writeFile_script path");
    assertTrue(
        HostFileMutationDetector.detectWebshellFileWriteFromHook("/srv/webapps/ROOT/notes.txt", "<% out.println(1); %>", req)
            .isEmpty(),
        "Non-script file target must stay quiet");
  }

  private static void enterRequest(
      String method, String uri, Map<String, String> params, Map<String, String> headers, StubResponse response) {
    OhMyRaspHooks.enterHttpRequest(new StubRequest(method, uri, params, headers), response);
  }

  public static final class StubDispatcher {
    @SuppressWarnings("unused")
    private final String requestURI;

    StubDispatcher(String requestURI) {
      this.requestURI = requestURI;
    }
  }

  public static final class StubResponse {
    private final String contentType;

    StubResponse(String contentType) {
      this.contentType = contentType;
    }

    public String getContentType() {
      return contentType;
    }
  }

  public static final class StubRequest {
    private final String method;
    private final String uri;
    private final Map<String, String[]> params;
    private final Map<String, String> headers;

    StubRequest(String method, String uri, Map<String, String> params, Map<String, String> headers) {
      this.method = method;
      this.uri = uri;
      this.params = new LinkedHashMap<>();
      params.forEach((k, v) -> this.params.put(k, new String[] {v}));
      this.headers = new LinkedHashMap<>(headers);
    }

    public String getMethod() { return method; }
    public String getRequestURI() { return uri; }
    public String getQueryString() { return ""; }
    public Map<String, String[]> getParameterMap() { return params; }
    public Enumeration<String> getHeaderNames() { return Collections.enumeration(headers.keySet()); }
    public String getHeader(String name) { return headers.get(name); }
    public Enumeration<String> getAttributeNames() { return Collections.emptyEnumeration(); }
    public Object getAttribute(String name) { return null; }
  }
}
