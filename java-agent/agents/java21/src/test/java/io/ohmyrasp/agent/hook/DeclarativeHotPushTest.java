package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public final class DeclarativeHotPushTest {

  @AfterEach
  void cleanup() throws Exception {
    restoreStartUpSettings();
    OhMyRaspHooks.reportTo(null);
    OhMyRaspHooks.exitHttpRequest();
    System.clearProperty("ohmyrasp.block");
  }

  private static void applyControl(String controlJson) throws Exception {
    java.lang.reflect.Method apply = AgentRuntime.class.getDeclaredMethod("apply", String.class);
    apply.setAccessible(true);
    assertTrue((Boolean) apply.invoke(AgentRuntime.get(), controlJson));
  }

  private static void restoreStartUpSettings() throws Exception {
    java.lang.reflect.Method restore =
        AgentRuntime.class.getDeclaredMethod("restoreStartUpSettings");
    restore.setAccessible(true);
    restore.invoke(AgentRuntime.get());
  }

  @SuppressWarnings("unused")
  public static final class StubServletRequest {
    public String getMethod() {
      return "POST";
    }

    public String getRequestURI() {
      return "/api/v1/render";
    }

    public String getQueryString() {
      return "target=acme-0day-marker";
    }

    public Map<String, String[]> getParameterMap() {
      return Map.of("target", new String[] {"acme-0day-marker"});
    }

    public Enumeration<String> getHeaderNames() {
      return Collections.enumeration(List.of("X-Tenant"));
    }

    public String getHeader(String name) {
      return "X-Tenant".equalsIgnoreCase(name) ? "prod" : null;
    }
  }

  @Test
  void formStreamReportsTheBuiltInAdvisoryBeforeApplyingTheIndependentReportRule(
      @org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
    byte[] body = "username=admin&password=admin&label=sample".getBytes(StandardCharsets.UTF_8);
    Path log = dir.resolve("form.jsonl");
    PrintStream sink = new PrintStream(new ByteArrayOutputStream());
    OhMyRaspHooks.reportTo(JsonEventLogger.newForTesting(null, log.toString(), 0, true, sink, sink));
    System.setProperty("ohmyrasp.block", "true");
    applyControl("{\"mode\":\"block\",\"custom_rules\":[{\"id\":\"report_label\",\"hook\":\"request\","
        + "\"when\":[{\"field\":\"request.param.label\",\"op\":\"equals\",\"value\":\"sample\"}],\"action\":\"block\"}]}");
    OhMyRaspHooks.enterHttpRequest(new OhMyRaspHooksRequestBodyTest.BodyRequest(
        "/management/reports", "application/x-www-form-urlencoded", body.length), null);
    Object token = OhMyRaspHooks.enterBodyRead(new Object());
    var denial = assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.exitBodyRead(body.length, token, body, 0));
    assertTrue("report_label".equals(denial.detection().algorithm()));
    String recorded = Files.readString(log);
    int advisory = recorded.indexOf("request_default_credential");
    assertTrue(advisory >= 0 && recorded.indexOf("report_label") > advisory, recorded);
  }

  @Test
  void aConfiguredReportRuleStillAppliesAfterASuppressedBuiltInAtEntryOrAdoption() throws Exception {
    System.setProperty("ohmyrasp.block", "true");
    applyControl("{\"mode\":\"block\",\"algorithms\":{\"request_internal_identity\":false},"
        + "\"custom_rules\":[{\"id\":\"report_label\",\"hook\":\"request\",\"when\":[{\"field\":\"request.param.label\","
        + "\"op\":\"equals\",\"value\":\"sample\"}],\"action\":\"block\"}]}");
    for (String method : List.of("GET", "POST")) {
      var request = new DeferredFormParametersTest.CountingRequest(method, "/admin/reports", "",
          Map.of("label", new String[] {"sample"}),
          Map.of("User-Agent", "nacos-server", "Content-Type", "application/x-www-form-urlencoded"));
      try {
        var denial = assertThrows(OhMyRaspBlockException.class, () -> {
          OhMyRaspHooks.admitServletRequest(request, null);
          if (method.equals("POST")) {
            OhMyRaspHooks.beforeParameterAccess(request);
            request.getParameter("label");
            OhMyRaspHooks.afterParameterAccess(new Object());
          }
        });
        assertTrue("report_label".equals(denial.detection().algorithm()));
      } finally {
        OhMyRaspHooks.exitHttpRequest();
      }
    }
  }

  @Test
  void hotRuleDecidesWhenJsonBodyArrives(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
    byte[] body = "{\"label\":\"sample\",\"password\":\"private-canary\"}".getBytes(StandardCharsets.UTF_8);
    Path log = dir.resolve("body.jsonl");
    PrintStream sink = new PrintStream(new ByteArrayOutputStream());
    OhMyRaspHooks.reportTo(JsonEventLogger.newForTesting(null, log.toString(), 0, true, sink, sink));
    System.setProperty("ohmyrasp.block", "true");
    applyControl("{\"mode\": \"block\", \"custom_rules\": [{\"id\": \"custom_body\", \"hook\": \"request\", \"when\": [{\"field\": \"request.param.label\", \"op\": \"equals\", \"value\": \"sample\"}], \"action\": \"block\"}]}");
    OhMyRaspHooks.enterHttpRequest(new OhMyRaspHooksRequestBodyTest.BodyRequest("/report", "application/json", body.length), null);
    Object stream = new Object();
    Object token = OhMyRaspHooks.enterBodyRead(stream);
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.exitBodyRead(body.length, token, body, 0));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.enterBodyRead(stream));
    String recorded = new String(Files.readAllBytes(log), StandardCharsets.UTF_8);
    assertTrue(recorded.contains("custom_body"), recorded);
    assertFalse(recorded.contains("private-canary"), recorded);
  }

  @Test
  void directPolicyAndControlRulesHaveIndependentLifetimes() throws Exception {
    AgentRuntime runtime = AgentRuntime.get();
    String rule = "{\"id\":\"direct_cmd\",\"hook\":\"command\",\"arg_contains\":\"sample\"}";
    try {
      applyControl("{\"custom_rules\":[" + rule.replace("command", "request") + "]}");
      runtime.installPolicy(io.ohmyrasp.agent.policy.AgentPolicy.parse("{\"rules\":[" + rule + "]}"), "test");
      assertTrue(runtime.declarativeRules().hasHook(io.ohmyrasp.agent.semantic.SemanticConfig.HOOK_REQUEST));
      assertFalse(runtime.declarativeRules().hasHook(io.ohmyrasp.agent.semantic.SemanticConfig.HOOK_COMMAND));
      restoreStartUpSettings();
      assertTrue(runtime.declarativeRules().hasHook(io.ohmyrasp.agent.semantic.SemanticConfig.HOOK_COMMAND));
      applyControl("{\"revision\":100}");
      assertTrue(runtime.declarativeRules().isActive());
    } finally {
      runtime.installPolicy(io.ohmyrasp.agent.policy.AgentPolicy.absent(), "");
    }
    assertFalse(runtime.declarativeRules().isActive());
  }

  @Test
  void hotPushedRuleBlocksInBlockModeLogsInMonitorModeAndWithdrawsOnRemoval(@TempDir Path dir)
      throws Exception {
    Path logFile = dir.resolve("events.jsonl");
    PrintStream sink = new PrintStream(new ByteArrayOutputStream());
    OhMyRaspHooks.reportTo(
        JsonEventLogger.newForTesting(null, logFile.toString(), 0, true, sink, sink));
    System.setProperty("ohmyrasp.block", "true");

    RequestHooks.enterHttpRequest(new StubServletRequest(), null, false);

    // 1. Before hot-push: benign marker command passes with zero detections.
    assertDoesNotThrow(
        () -> ProcessHooks.beforeProcessLaunch(new String[] {"printf", "%s", "acme-0day-marker"}));
    assertFalse(Files.exists(logFile) && Files.size(logFile) > 0);

    // 2. Hot-push default-action declarative rule (action omitted -> safe default "log").
    applyControl(
        "{"
            + "\"mode\":\"block\","
            + "\"revision\":10,"
            + "\"custom_rules\":[{"
            + "  \"id\":\"cve_2026_9999_canary\","
            + "  \"hook\":\"command\","
            + "  \"arg_contains\":\"acme-0day-marker\","
            + "  \"request_uri_prefix\":\"/api/v1/render\","
            + "  \"request_correlated\":true"
            + "}]"
            + "}");
    assertDoesNotThrow(
        () -> ProcessHooks.beforeProcessLaunch(new String[] {"printf", "%s", "acme-0day-marker"}));
    String logged = Files.readString(logFile, StandardCharsets.UTF_8);
    assertTrue(logged.contains("\"algorithm\":\"cve_2026_9999_canary\""), logged);
    assertTrue(logged.contains("\"action\":\"log\""), logged);

    // 3. Promote declarative rule to action="block" -> immediate block in BLOCK mode without restart.
    Files.writeString(logFile, "", StandardCharsets.UTF_8);
    applyControl(
        "{"
            + "\"mode\":\"block\","
            + "\"revision\":11,"
            + "\"custom_rules\":[{"
            + "  \"id\":\"cve_2026_9999_canary\","
            + "  \"hook\":\"command\","
            + "  \"action\":\"block\","
            + "  \"arg_contains\":\"acme-0day-marker\","
            + "  \"request_uri_prefix\":\"/api/v1/render\","
            + "  \"request_correlated\":true"
            + "}]"
            + "}");
    assertThrows(
        OhMyRaspBlockException.class,
        () -> ProcessHooks.beforeProcessLaunch(new String[] {"printf", "%s", "acme-0day-marker"}));
    String blocked = Files.readString(logFile, StandardCharsets.UTF_8);
    assertTrue(blocked.contains("\"algorithm\":\"cve_2026_9999_canary\""), blocked);
    assertTrue(blocked.contains("\"action\":\"block\""), blocked);

    // 4. Switch mode to monitor -> logs, does NOT block.
    Files.writeString(logFile, "", StandardCharsets.UTF_8);
    applyControl(
        "{"
            + "\"mode\":\"monitor\","
            + "\"revision\":12,"
            + "\"custom_rules\":[{"
            + "  \"id\":\"cve_2026_9999_canary\","
            + "  \"hook\":\"command\","
            + "  \"action\":\"block\","
            + "  \"arg_contains\":\"acme-0day-marker\""
            + "}]"
            + "}");
    assertDoesNotThrow(
        () -> ProcessHooks.beforeProcessLaunch(new String[] {"printf", "%s", "acme-0day-marker"}));
    assertTrue(Files.readString(logFile, StandardCharsets.UTF_8).contains("\"action\":\"log\""));

    // 5. Withdraw custom_rules -> hook returns to inactive zero-overhead state.
    Files.writeString(logFile, "", StandardCharsets.UTF_8);
    applyControl("{\"mode\":\"block\",\"revision\":13}");
    assertFalse(AgentRuntime.get().declarativeRules().isActive());
    assertDoesNotThrow(
        () -> ProcessHooks.beforeProcessLaunch(new String[] {"printf", "%s", "acme-0day-marker"}));
    assertTrue(Files.readString(logFile, StandardCharsets.UTF_8).isEmpty());
  }
}
