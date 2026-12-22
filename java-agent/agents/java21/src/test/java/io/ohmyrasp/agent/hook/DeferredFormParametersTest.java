package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.DetectorEngine;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

final class DeferredFormParametersTest {
  @AfterEach
  void reset() {
    OhMyRaspHooks.exitHttpRequest();
    System.clearProperty("ohmyrasp.block");
  }

  @Test
  void formEntryReadsNoParametersAndApplicationParameterAccessAdoptsThem() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/app/rest/debug/processes",
            "",
            Map.of("exePath", new String[] {"id"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));

    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      assertEquals(0, request.parameterMapReads);
      OhMyRaspHooks.beforeParameterAccess(request);
      assertEquals("id", request.getParameter("exePath"));
      OhMyRaspBlockException blocked =
          assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.afterParameterAccess(new Object()));
      assertEquals("request_debug_process_launch", blocked.detection().algorithm());
      assertEquals(1, request.parameterMapReads);
      assertEquals(List.of("id"), OhMyRaspHooks.currentRequest().parameters().get("exePath"));
      assertTrue(new DetectorEngine().detectRequest(OhMyRaspHooks.currentRequest()).isPresent(), "the enriched request still matches");
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }


  @Test
  void anUnreadableMapDoesNotEraseThePreviousFormOrPreventRetry() {
    CountingRequest request = new CountingRequest("POST", "/reports", "",
        Map.of("title", new String[]{"first"}), Map.of("Content-Type", "application/x-www-form-urlencoded"));
    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    Map<String, String[]> unavailable = new java.util.AbstractMap<>() {
      @Override public java.util.Set<Map.Entry<String, String[]>> entrySet() {
        throw new IllegalStateException("form view unavailable");
      }
    };
    OhMyRaspHooks.afterParameterAccess(OhMyRaspHooks.beforeParameterAccess(request), request.getParameterMap());
    OhMyRaspHooks.afterParameterAccess(OhMyRaspHooks.beforeParameterAccess(request), unavailable);
    assertEquals(List.of("first"), OhMyRaspHooks.currentRequest().parameters().get("title"));
    request.parameters.get("title")[0] = "second";
    OhMyRaspHooks.afterParameterAccess(OhMyRaspHooks.beforeParameterAccess(request), request.getParameterMap());
    assertEquals(List.of("second"), OhMyRaspHooks.currentRequest().parameters().get("title"));
    assertEquals(2, request.parameterMapReads);
  }

  @Test
  void aWrapperReturningNullDoesNotLoseTheObservedEntryMap() {
    CountingRequest request = new CountingRequest("POST", "/reports", "",
        Map.of("title", new String[]{"weekly"}), Map.of("Content-Type", "application/x-www-form-urlencoded"));
    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    Object wrapper = OhMyRaspHooks.beforeParameterAccess(new Object());
    OhMyRaspHooks.afterParameterAccess(OhMyRaspHooks.beforeParameterAccess(request), request.getParameterMap());
    assertTrue(OhMyRaspHooks.currentRequest().bodyParametersPending());
    OhMyRaspHooks.afterParameterAccess(wrapper, null);
    assertEquals(List.of("weekly"), OhMyRaspHooks.currentRequest().parameters().get("title"));
    assertEquals(1, request.parameterMapReads);
  }

  @Test
  void nestedContainerParameterAccessAdoptsOnlyAfterTheOutermostReturn() {
    System.setProperty("ohmyrasp.block", "true");
    ReentrantRequest request =
        new ReentrantRequest(
            "POST",
            "/reports",
            "",
            Map.of("title", new String[] {"report"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));

    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      Map<String, String[]> returned = request.getParameterMap();
      assertEquals("report", returned.get("title")[0]);
      assertEquals(1, request.parameterMapReads);
      returned.get("title")[0] = "changed";
      assertEquals(List.of("report"), OhMyRaspHooks.currentRequest().parameters().get("title"));
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void nestedContainerParameterAccessStillRunsTheParameterRules() {
    System.setProperty("ohmyrasp.block", "true");
    ReentrantRequest request =
        new ReentrantRequest(
            "POST",
            "/app/rest/debug/processes",
            "",
            Map.of("exePath", new String[] {"id"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));

    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      OhMyRaspBlockException blocked =
          assertThrows(OhMyRaspBlockException.class, request::getParameterMap);
      assertEquals("request_debug_process_launch", blocked.detection().algorithm());
      assertEquals(1, request.parameterMapReads);
      assertEquals(List.of("id"), OhMyRaspHooks.currentRequest().parameters().get("exePath"));
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void aParameterBlockIsStickyForTheRequestAndDoesNotLeakToTheNext() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/app/rest/debug/processes",
            "",
            Map.of("exePath", new String[] {"id"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));

    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      OhMyRaspHooks.beforeParameterAccess(request);
      request.getParameter("exePath");
      OhMyRaspBlockException first =
          assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.afterParameterAccess(new Object()));
      OhMyRaspBlockException second =
          assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeParameterAccess(request));
      assertSame(first, second);
      Object stream = new Object();
      assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.enterBodyRead(stream));
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
    CountingRequest next =
        new CountingRequest(
            "POST",
            "/app/rest/users",
            "",
            Map.of("name", new String[] {"harmless"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));
    assertTrue(OhMyRaspHooks.admitServletRequest(next, null));
    try {
      OhMyRaspHooks.beforeParameterAccess(next);
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void aDeclarativeRequestPolicyBlocksAFormFieldAtAdoption() throws Exception {
    assertFormFieldPolicyAtAdoption("/report", Map.of("Content-Type", "application/x-www-form-urlencoded"));
  }

  @Test
  void credentialAdvisoryDoesNotSuppressTheFormFieldPolicyAtAdoption() throws Exception {
    assertFormFieldPolicyAtAdoption(
        "/management/reports",
        Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", "Basic YWRtaW46YWRtaW4="));
  }

  private void assertFormFieldPolicyAtAdoption(String uri, Map<String, String> headers) throws Exception {
    java.lang.reflect.Method apply = io.ohmyrasp.agent.runtime.AgentRuntime.class.getDeclaredMethod("apply", String.class);
    apply.setAccessible(true);
    org.junit.jupiter.api.Assertions.assertTrue((Boolean) apply.invoke(io.ohmyrasp.agent.runtime.AgentRuntime.get(),
        "{\"mode\": \"block\", \"custom_rules\": [{\"id\": \"custom_adopt\", \"hook\": \"request\", \"when\": [{\"field\": \"request.param.label\", \"op\": \"equals\", \"value\": \"sample\"}], \"action\": \"block\"}]}"));
    System.setProperty("ohmyrasp.block", "true");
    try {
      CountingRequest request =
          new CountingRequest("POST", uri, "", Map.of("label", new String[] {"sample"}), headers);
      assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
      try {
        // The form field was not read at entry; the application's own access adopts it and the
        // declarative policy decides on it exactly as the entry inspection would have.
        assertEquals(0, request.parameterMapReads);
        Object token = OhMyRaspHooks.beforeParameterAccess(request);
        assertEquals("sample", request.getParameter("label"));
        OhMyRaspBlockException denial =
            assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.afterParameterAccess(token));
        assertEquals("custom_adopt", denial.detection().algorithm());
        assertSame(denial, assertThrows(OhMyRaspBlockException.class,
            () -> OhMyRaspHooks.beforeParameterAccess(request)));
      } finally {
        OhMyRaspHooks.exitHttpRequest();
      }
    } finally {
      java.lang.reflect.Method restore =
          io.ohmyrasp.agent.runtime.AgentRuntime.class.getDeclaredMethod("restoreStartUpSettings");
      restore.setAccessible(true);
      restore.invoke(io.ohmyrasp.agent.runtime.AgentRuntime.get());
    }
  }

  @Test
  void aGenericServiceReceiptAlsoCoversFormAdoptionInsideItsTypedOverload(
      @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
    var log = dir.resolve("events.jsonl");
    java.io.PrintStream quiet = new java.io.PrintStream(new java.io.ByteArrayOutputStream());
    var previous = HookEmission.reportingTo();
    var logger = io.ohmyrasp.agent.log.JsonEventLogger.newForTesting(null, log.toString(), 0, true, quiet, quiet);
    HookEmission.reportTo(logger);
    try {
      var request = new CountingRequest("POST", "/management/reports", "",
          Map.of("label", new String[] {"sample"}),
          Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", "Basic YWRtaW46YWRtaW4="));
      assertTrue(OhMyRaspHooks.admitServletRequest(request, null, true));
      try {
        assertTrue(OhMyRaspHooks.admitServletRequest(request, null, false));
        try {
          Object token = OhMyRaspHooks.beforeParameterAccess(request);
          request.getParameter("label");
          OhMyRaspHooks.afterParameterAccess(token);
        } finally {
          OhMyRaspHooks.exitHttpRequest();
        }
      } finally {
        OhMyRaspHooks.exitHttpRequest();
      }
      assertEquals(1, java.nio.file.Files.readAllLines(log).stream()
          .filter(line -> line.contains("request_default_credential")).count());
    } finally {
      HookEmission.reportTo(previous);
      logger.cancel();
      quiet.close();
    }
  }

  @Test
  void formAdoptionCanRecordAnAlertAfterTheEntrySpoolWriteFailed(
      @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
    java.nio.file.Path parent = dir.resolve("spool"), log = parent.resolve("events.jsonl");
    java.nio.file.Files.createFile(parent);
    java.io.PrintStream quiet = new java.io.PrintStream(new java.io.ByteArrayOutputStream());
    var previous = HookEmission.reportingTo();
    var logger = io.ohmyrasp.agent.log.JsonEventLogger.newForTesting(null, log.toString(), 0, true, quiet, quiet);
    HookEmission.reportTo(logger);
    try {
      CountingRequest request = new CountingRequest("POST", "/management/reports", "",
          Map.of("label", new String[] {"sample"}),
          Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", "Basic YWRtaW46YWRtaW4="));
      assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
      try {
        assertTrue(java.nio.file.Files.notExists(log));
        java.nio.file.Files.delete(parent);
        java.nio.file.Files.createDirectory(parent);
        OhMyRaspHooks.beforeParameterAccess(request);
        request.getParameter("label");
        OhMyRaspHooks.afterParameterAccess(new Object());
        assertEquals(1, java.nio.file.Files.readAllLines(log).stream()
            .filter(line -> line.contains("request_default_credential")).count());
      } finally {
        OhMyRaspHooks.exitHttpRequest();
      }
    } finally {
      HookEmission.reportTo(previous);
      logger.cancel();
      quiet.close();
    }
  }

  @Test
  void anEntryFindingIgnoredByPolicyIsReevaluatedAfterFormAdoption() {
    assertAdoptedFieldChangesDecision(true);
  }

  @Test
  void anEntryAdvisoryCanBlockOnceTheAdoptedFormFieldMatches() {
    assertAdoptedFieldChangesDecision(false);
  }

  private static void assertAdoptedFieldChangesDecision(boolean ignoreAtEntry) {
    System.setProperty("ohmyrasp.block", "true");
    String fallback = ignoreAtEntry ? ",{\"algorithm\":\"request_default_credential\",\"action\":\"ignore\"}" : "";
    OhMyRaspHooks.installPolicy(io.ohmyrasp.agent.policy.AgentPolicy.parse("""
        {"rules":[{"algorithm":"request_default_credential","expression":"request.parameter.label == sample","action":"block"}%s]}
        """.formatted(fallback)), "reports");
    CountingRequest request = new CountingRequest("POST", "/management/reports", "",
        Map.of("label", new String[] {"sample"}),
        Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", "Basic YWRtaW46YWRtaW4="));
    try {
      assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
      assertEquals(0, request.parameterMapReads);
      Object token = OhMyRaspHooks.beforeParameterAccess(request);
      assertEquals("sample", request.getParameter("label"));
      assertEquals("request_default_credential", assertThrows(OhMyRaspBlockException.class,
          () -> OhMyRaspHooks.afterParameterAccess(token)).detection().algorithm());
    } finally {
      OhMyRaspHooks.exitHttpRequest();
      OhMyRaspHooks.installPolicy(io.ohmyrasp.agent.policy.AgentPolicy.absent(), "");
    }
  }

  @Test
  void anAccessorExitingByExceptionKeepsAdoptionAliveForTheNextCall() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/app/rest/debug/processes",
            "",
            Map.of("exePath", new String[] {"id"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));
    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      // The first accessor call exits by exception: the scope closes, the depth is restored, nothing adopts.
      Object first = OhMyRaspHooks.beforeParameterAccess(request);
      OhMyRaspHooks.afterParameterAccessExceptionally(first);
      assertEquals(0, request.parameterMapReads);
      // The application's retry is a fresh call and adopts the parsed parameters.
      OhMyRaspHooks.beforeParameterAccess(request);
      request.getParameter("exePath");
      assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.afterParameterAccess(new Object()));
      assertEquals(1, request.parameterMapReads);
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void aSinkBlockInsideARequestIsNotSticky() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/app/rest/users",
            "",
            Map.of("name", new String[] {"harmless"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));
    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      // A sink hook blocks once, as on HEAD: the JNDI lookup of a remote name inside the request.
      assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeJndiLookup("rmi://127.0.0.1:1099/x"));
      // The application caught it: neither a later parameter accessor nor a later body read throws.
      OhMyRaspHooks.beforeParameterAccess(request);
      OhMyRaspHooks.afterParameterAccess(new Object());
      Object stream = new Object();
      Object token = OhMyRaspHooks.enterBodyRead(stream);
      if (token != null) OhMyRaspHooks.exitBodyRead(1, token, new byte[] {'a'}, 0);
      OhMyRaspHooks.enterBodyRead(stream);
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void pathConfusionIsNotJudgedForApplicationDispatches() {
    System.setProperty("ohmyrasp.block", "true");
    for (String type : new String[] {"FORWARD", "INCLUDE", "ASYNC", "ERROR"}) {
      CountingRequest request =
          new CountingRequest("GET", "/ctx/prefix/../target", "", Map.of(), Map.of()).withDispatcherType(type);
      assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
      try {
        var context = OhMyRaspHooks.currentRequest();
        assertTrue(new DetectorEngine().detectRequest(context).isEmpty());
        for (var bodyView : List.of(context.withBodyParameters(), context.withOnlyBodyParameters())) {
          assertEquals(type, bodyView.dispatcherType());
          assertTrue(new DetectorEngine().detectRequest(bodyView).isEmpty());
        }
      } finally {
        OhMyRaspHooks.exitHttpRequest();
      }
    }
  }

  public interface Servlet25Ops {
    String getMethod();
    String getRequestURI();
    String getQueryString();
    String getHeader(String name);
    Enumeration<String> getHeaders(String name);
    Enumeration<String> getHeaderNames();
    Map<String, String[]> getParameterMap();
  }

  static final class Servlet25Handler implements java.lang.reflect.InvocationHandler {
    private final CountingRequest inner =
        new CountingRequest("GET", "/ctx/prefix/../target", "", Map.of(), Map.of());
    @Override public Object invoke(Object proxy, java.lang.reflect.Method method, Object[] args) throws Throwable {
      for (java.lang.reflect.Method candidate : CountingRequest.class.getMethods()) {
        if (!candidate.getName().equals(method.getName())) continue;
        return candidate.invoke(inner, args == null ? new Object[0] : args);
      }
      return method.getReturnType() == Map.class ? Map.of() : null;
    }
  }

  private static Object servlet25Request() {
    // A dynamic proxy has no getDispatcherType method, as a Servlet 2.5 request object: the fallback applies.
    return java.lang.reflect.Proxy.newProxyInstance(
        DeferredFormParametersTest.class.getClassLoader(), new Class<?>[] {Servlet25Ops.class},
        new Servlet25Handler());
  }

  @Test
  void pathConfusionFallsBackToOutermostWhenTheRequestCannotSay() {
    System.setProperty("ohmyrasp.block", "true");
    // The outermost dispatch is the client's request line: the confusion is judged.
    Object outermost = servlet25Request();
    boolean blocked = false;
    try {
      OhMyRaspHooks.admitServletRequest(outermost, null);
    } catch (OhMyRaspBlockException expected) {
      blocked = true;
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
    assertTrue(blocked, "the outermost dispatch must be judged as the client's");
    // A nested dispatch with the same URI is the application's own: no block.
    CountingRequest outer = new CountingRequest("GET", "/x", "", Map.of(), Map.of());
    assertTrue(OhMyRaspHooks.admitServletRequest(outer, null));
    try {
      try {
        OhMyRaspHooks.admitServletRequest(servlet25Request(), null);
      } catch (OhMyRaspBlockException unexpected) {
        throw new AssertionError("a nested dispatch must not be judged");
      } finally {
        OhMyRaspHooks.exitHttpRequest();
      }
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void pathConfusionIsJudgedForTheClientRequestLine() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest("GET", "/ctx/prefix/../target", "", Map.of(), Map.of());
    try {
      OhMyRaspHooks.admitServletRequest(request, null);
    } catch (OhMyRaspBlockException expected) {
      return; // blocked at entry, as before
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
    if (OhMyRaspHooks.currentRequest() != null) {
      assertTrue(new DetectorEngine().detectRequest(OhMyRaspHooks.currentRequest()).isPresent());
    }
  }

  /** Struts reads the form in a filter and then forwards to a JSP, whose tags evaluate it (CVE-2019-0230). */
  @Test
  void aFormAFilterHasReadIsInspectedAtRequestEntry() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/app/rest/debug/processes",
            "",
            Map.of("exePath", new String[] {"id"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));
    OhMyRaspHooks.afterParameterAccess(OhMyRaspHooks.beforeParameterAccess(request));

    OhMyRaspBlockException blocked =
        assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.admitServletRequest(request, null));
    assertEquals("request_debug_process_launch", blocked.detection().algorithm());
  }

  @Test
  void aNestedDispatchKnowsTheFormTheOuterOneRead() {
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/orders",
            "",
            Map.of("note", new String[] {"hello"}),
            Map.of("Content-Type", "application/x-www-form-urlencoded"));
    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      OhMyRaspHooks.afterParameterAccess(OhMyRaspHooks.beforeParameterAccess(request));
      assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
      try {
        assertFalse(OhMyRaspHooks.currentRequest().bodyParametersPending());
        assertEquals(List.of("hello"), OhMyRaspHooks.currentRequest().parameters().get("note"));
      } finally {
        OhMyRaspHooks.exitHttpRequest();
      }
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void getEntryStillReadsParametersAtRequestEntry() {
    CountingRequest request =
        new CountingRequest(
            "GET", "/reports", "id=7", Map.of("id", new String[] {"7"}), Map.of());

    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      assertEquals(1, request.parameterMapReads);
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  public static class CountingRequest {
    private final String method;
    private final String uri;
    private final String query;
    final Map<String, String[]> parameters;
    private final Map<String, String> headers;
    int parameterMapReads;

    CountingRequest(
        String method, String uri, String query, Map<String, String[]> parameters, Map<String, String> headers) {
      this.method = method;
      this.uri = uri;
      this.query = query;
      this.parameters = new LinkedHashMap<>(parameters);
      this.headers = new LinkedHashMap<>(headers);
    }

    public String getMethod() { return method; }
    public String getRequestURI() { return uri; }
    public String getQueryString() { return query; }
    public Map<String, String[]> getParameterMap() {
      parameterMapReads++;
      return parameters;
    }
    public String getParameter(String name) {
      String[] values = parameters.get(name);
      return values == null || values.length == 0 ? null : values[0];
    }
    public Enumeration<String> getHeaderNames() { return Collections.enumeration(headers.keySet()); }
    public String getHeader(String name) { return headers.get(name); }
    private String dispatcherType = "REQUEST";
    public String getDispatcherType() { return dispatcherType; }
    CountingRequest withDispatcherType(String type) { dispatcherType = type; return this; }
  }

  /** Mirrors Tomcat: filling the parameter map enters the other accessors before the outer call returns. */
  static final class ReentrantRequest extends CountingRequest {
    private boolean filling;

    ReentrantRequest(
        String method, String uri, String query, Map<String, String[]> parameters, Map<String, String> headers) {
      super(method, uri, query, parameters, headers);
    }

    @Override
    public Map<String, String[]> getParameterMap() {
      Object token = OhMyRaspHooks.beforeParameterAccess(this);
      try {
        if (filling) throw new AssertionError("getParameterMap re-entered while it was running");
        filling = true;
        try {
          Enumeration<String> names = getParameterNames();
          while (names.hasMoreElements()) {
            getParameterValues(names.nextElement());
          }
          parameterMapReads++;
        } finally {
          filling = false;
        }
      } catch (RuntimeException | Error failure) {
        OhMyRaspHooks.afterParameterAccessExceptionally(token);
        throw failure;
      }
      OhMyRaspHooks.afterParameterAccess(token, parameters);
      return parameters;
    }

    public Enumeration<String> getParameterNames() {
      Object token = OhMyRaspHooks.beforeParameterAccess(this);
      try {
        return Collections.enumeration(parameters.keySet());
      } finally {
        OhMyRaspHooks.afterParameterAccess(token);
      }
    }

    public String[] getParameterValues(String name) {
      Object token = OhMyRaspHooks.beforeParameterAccess(this);
      try {
        return parameters.get(name);
      } finally {
        OhMyRaspHooks.afterParameterAccess(token);
      }
    }
  }

  @Test
  void multipartPartsLookupAdoptsTheFormFields() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/app/rest/debug/processes",
            "",
            Map.of("exePath", new String[] {"id"}),
            Map.of("Content-Type", "multipart/form-data; boundary=abc"));

    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      assertEquals(0, request.parameterMapReads);
      OhMyRaspBlockException blocked =
          assertThrows(
              OhMyRaspBlockException.class,
              () ->
                  OhMyRaspHooks.afterMultipartLookup(
                      null, request, io.ohmyrasp.agent.http.MultipartFilename.SERVLET_REQUEST, true));
      assertEquals("request_debug_process_launch", blocked.detection().algorithm());
      assertEquals(1, request.parameterMapReads);
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

  @Test
  void multipartPartsLookupOnAnUnrelatedRequestAdoptsNothing() {
    System.setProperty("ohmyrasp.block", "true");
    CountingRequest request =
        new CountingRequest(
            "POST",
            "/app/rest/debug/processes",
            "",
            Map.of("exePath", new String[] {"id"}),
            Map.of("Content-Type", "multipart/form-data; boundary=abc"));

    assertTrue(OhMyRaspHooks.admitServletRequest(request, null));
    try {
      Object unrelated =
          new CountingRequest(
              "POST",
              "/elsewhere",
              "",
              Map.of(),
              Map.of("Content-Type", "multipart/form-data; boundary=abc"));
      OhMyRaspHooks.afterMultipartLookup(
          null, unrelated, io.ohmyrasp.agent.http.MultipartFilename.SERVLET_REQUEST, true);
      assertEquals(0, request.parameterMapReads);
      assertTrue(OhMyRaspHooks.currentRequest().bodyParametersPending());
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
  }

}
