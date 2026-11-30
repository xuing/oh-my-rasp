package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.ohmyrasp.agent.policy.AgentPolicy;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

final class OhMyRaspHooksPolicyTest {
  @AfterEach
  void resetPolicy() {
    OhMyRaspHooks.installPolicy(AgentPolicy.absent(), "");
    OhMyRaspHooks.exitHttpRequest();
    System.clearProperty("ohmyrasp.block");
    System.clearProperty("ohmyrasp.force_block");
  }

  @Test
  void exitingAnInnerDispatchRestoresTheOuterRequest() {
    enterSqlRequest();
    var outer = OhMyRaspHooks.currentRequest();
    OhMyRaspHooks.enterHttpRequest(null, null);
    try {
      assertFalse(OhMyRaspHooks.currentRequest().active());
    } finally {
      OhMyRaspHooks.exitHttpRequest();
    }
    assertSame(outer, OhMyRaspHooks.currentRequest());
  }

  @Test
  void globalBlockCannotPromoteAnArchiveMetadataObservation() {
    System.setProperty("ohmyrasp.force_block", "true");
    System.setProperty("ohmyrasp.block", "true");
    OhMyRaspHooks.enterHttpRequest(new FakeRequest("/plugin/add"), new FakeResponse());
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFileUpload("release.jar"));
    for (String action : List.of("log", "block")) {
      OhMyRaspHooks.installPolicy(AgentPolicy.parse("""
          {"rules":[{"algorithm":"fileUpload_java_archive","action":"%s"}]}
          """.formatted(action)), "agent-one");
      if (action.equals("log")) {
        assertDoesNotThrow(() -> OhMyRaspHooks.beforeFileUpload("release.jar"));
      } else {
        assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeFileUpload("release.jar"));
      }
    }
  }

  @Test
  void policyLogActionDoesNotBlockEvenWhenLegacyFlagIsEnabled() {
    System.setProperty("ohmyrasp.block", "true");
    OhMyRaspHooks.installPolicy(policy("log"), "agent-one");
    enterSqlRequest();

    assertDoesNotThrow(() -> OhMyRaspHooks.beforeSql(vulnerableSql()));
  }

  @Test
  void policyBlockActionThrowsBlockException() {
    OhMyRaspHooks.installPolicy(policy("block"), "agent-one");
    enterSqlRequest();

    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeSql(vulnerableSql()));
  }

  @Test
  void applicationAllowlistSuppressesPolicyBlock() {
    OhMyRaspHooks.installPolicy(allowlistPolicy(), "agent-one");
    enterSqlRequest();

    assertDoesNotThrow(() -> OhMyRaspHooks.beforeSql(vulnerableSql()));
  }

  @Test
  void emptyPolicyAllowsBuiltinBlockingAndHonorsAllowlistAndOutsideRequest() {
    System.setProperty("ohmyrasp.block", "true");
    OhMyRaspHooks.installPolicy(AgentPolicy.empty(), "agent-one");
    enterSqlRequest();

    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeSql(vulnerableSql()));
    OhMyRaspHooks.exitHttpRequest();

    AgentPolicy emptyWithConfig =
        AgentPolicy.parse(
            """
            {
              "version": 0,
              "status": "empty",
              "canary_percent": 0,
              "rules": [],
              "config": {
                "allowlist": {
                  "enabled": true,
                  "entries": ["/login"]
                },
                "hardening": {
                  "outside_request": "log"
                }
              }
            }
            """);
    OhMyRaspHooks.installPolicy(emptyWithConfig, "agent-one");

    // Allowlist still suppresses findings on /login under status="empty".
    enterSqlRequest();
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeSql(vulnerableSql()));
    OhMyRaspHooks.exitHttpRequest();

    // Non-allowlisted requests still block.
    OhMyRaspHooks.enterHttpRequest(new FakeRequest("/search"), new FakeResponse());
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeSql(vulnerableSql()));
    OhMyRaspHooks.exitHttpRequest();

    // config.hardening.outside_request="log" still downgrades context-dependent outside-request findings.
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFileRead("/etc/passwd"));
    OhMyRaspHooks.enterHttpRequest(new FakeRequest("/files"), new FakeResponse());
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeFileRead("/etc/passwd"));
    OhMyRaspHooks.exitHttpRequest();

    // requiresExplicitRule() detections remain ignored under status="empty".
    OhMyRaspHooks.enterHttpRequest(new FakeRequest("/plugin/add"), new FakeResponse());
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFileUpload("release.jar"));
  }

  @Test
  void partialActivePolicyEnforcesUnmatchedBuiltinRulesWhileHonoringIgnoreAndExplicitRules() {
    System.setProperty("ohmyrasp.block", "true");
    AgentPolicy partial =
        AgentPolicy.parse(
            """
            {
              "version": 5,
              "status": "active",
              "canary_percent": 100,
              "rules": [
                {
                  "name": "Command only",
                  "hook": "command",
                  "algorithm": "command_common",
                  "action": "log",
                  "expression": "algorithm == \\"command_common\\""
                }
              ]
            }
            """);
    OhMyRaspHooks.installPolicy(partial, "agent-one");
    enterSqlRequest();

    // Unmatched non-explicit rule still blocks under built-in protection.
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeSql(vulnerableSql()));
    // requiresExplicitRule() still requires an explicit rule.
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFileUpload("release.jar"));

    // Explicit ignore rule suppresses the finding.
    OhMyRaspHooks.installPolicy(policy("ignore"), "agent-one");
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeSql(vulnerableSql()));
  }

  @Test
  void fastjsonWorkerEnforcesTheSelectedResourcePolicy() {
    assertFalse(OhMyRaspHooks.currentRequest().active());
    String resource = "https://example.invalid/report.class";
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFastjsonClassResource(resource));
    System.setProperty("ohmyrasp.block", "true");
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFastjsonClassResource("reports/Weekly.class"));
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeFastjsonClassResource(resource));

    OhMyRaspHooks.installPolicy(AgentPolicy.parse("""
        {"rules":[{"algorithm":"deserialization_fastjson_resource_url","action":"log"}]}
        """), "agent-one");
    assertDoesNotThrow(() -> OhMyRaspHooks.beforeFastjsonClassResource(resource));
  }

  @Test
  void protocolClassInstantiationPolicyBlockThrowsWithoutHttpRequest() {
    OhMyRaspHooks.installPolicy(protocolPolicy("block"), "agent-one");

    assertThrows(
        OhMyRaspBlockException.class,
        () -> OhMyRaspHooks.beforeOpenWireThrowable(StringBuilder.class));
  }

  @Test
  void base64TailUnderflowBlocksWithoutHttpRequestUnderBlockFlagAndPolicy() {
    byte[] candidate = ("A".repeat(64) + "A=").getBytes(StandardCharsets.ISO_8859_1);

    System.setProperty("ohmyrasp.block", "true");
    assertThrows(
        OhMyRaspBlockException.class,
        () -> OhMyRaspHooks.beforeBase64Decode(candidate, 0, candidate.length, false, false));
    System.clearProperty("ohmyrasp.block");

    OhMyRaspHooks.installPolicy(base64Policy("block"), "agent-one");
    assertThrows(
        OhMyRaspBlockException.class,
        () -> OhMyRaspHooks.beforeBase64Decode(candidate, 0, candidate.length, false, false));

    OhMyRaspHooks.installPolicy(base64Policy("log"), "agent-one");
    assertDoesNotThrow(
        () -> OhMyRaspHooks.beforeBase64Decode(candidate, 0, candidate.length, false, false));
  }

  @Test
  void standaloneSqlStatementBlocksWithoutHttpRequestUnderBlockFlag() {
    System.setProperty("ohmyrasp.block", "true");
    assertThrows(
        OhMyRaspBlockException.class,
        () -> OhMyRaspHooks.beforeSql("SELECT * FROM users WHERE username = 'admin' OR 1=1'"));
  }

  private static AgentPolicy policy(String action) {
    return AgentPolicy.parse(
        """
        {
          "version": 4,
          "status": "active",
          "canary_percent": 100,
          "rules": [
            {
              "name": "SQL policy action",
              "hook": "sql",
              "algorithm": "sql_userinput",
              "action": "%s",
              "severity": "critical",
              "expression": "algorithm == \\"sql_userinput\\""
            }
          ]
        }
        """
            .formatted(action));
  }

  private static AgentPolicy allowlistPolicy() {
    return AgentPolicy.parse(
        """
        {
          "version": 4,
          "status": "active",
          "canary_percent": 100,
          "config": {
            "allowlist": {
              "enabled": true,
              "mode": "enforce",
              "entries": ["/login"]
            }
          },
          "rules": [
            {
              "name": "SQL policy action",
              "hook": "sql",
              "algorithm": "sql_userinput",
              "action": "block",
              "severity": "critical",
              "expression": "algorithm == \\"sql_userinput\\""
            }
          ]
        }
        """);
  }

  private static AgentPolicy protocolPolicy(String action) {
    return AgentPolicy.parse(
        """
        {
          "version": 4,
          "status": "active",
          "canary_percent": 100,
          "rules": [
            {
              "name": "Protocol class block",
              "hook": "deserialization",
              "algorithm": "deserialization_protocol_class",
              "action": "%s",
              "severity": "critical",
              "expression": "algorithm == \\"deserialization_protocol_class\\""
            }
          ]
        }
        """
            .formatted(action));
  }

  private static AgentPolicy base64Policy(String action) {
    return AgentPolicy.parse(
        """
        {
          "version": 4,
          "status": "active",
          "canary_percent": 100,
          "rules": [
            {
              "name": "Base64 CVE-2026-114938 block",
              "hook": "base64",
              "algorithm": "base64_avx512_tail_underflow",
              "action": "%s",
              "severity": "critical",
              "expression": "algorithm == \\"base64_avx512_tail_underflow\\""
            }
          ]
        }
        """
            .formatted(action));
  }

  private static void enterSqlRequest() {
    OhMyRaspHooks.enterHttpRequest(new FakeRequest(), new FakeResponse());
  }

  private static String vulnerableSql() {
    return "select * from users where name = '' OR '1'='1'";
  }

  public static final class FakeRequest {
    private final String path;

    FakeRequest() { this("/login"); }
    FakeRequest(String path) { this.path = path; }

    public String getMethod() {
      return "GET";
    }

    public String getRequestURI() {
      return path;
    }

    public String getQueryString() {
      return "value=' OR '1'='1";
    }

    public Map<String, List<String>> getParameterMap() {
      return Map.of("value", List.of("' OR '1'='1"));
    }

    public Enumeration<String> getHeaderNames() {
      return Collections.enumeration(List.of("user-agent"));
    }

    public String getHeader(String name) {
      return "JUnit";
    }
  }

  public static final class FakeResponse {
    private String location;

    public void sendRedirect(String location) {
      this.location = location;
    }

    public String location() {
      return location;
    }
  }
}
