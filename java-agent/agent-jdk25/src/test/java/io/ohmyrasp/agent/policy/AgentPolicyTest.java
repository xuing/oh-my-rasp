package io.ohmyrasp.agent.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

final class AgentPolicyTest {
  @Test
  void locationReflectionAndOrdinaryDirectoryInputEachRequireExactSelection() {
    var broad = AgentPolicy.parse("""
        {"rules":[{"hook":"directory","action":"block"}]}
        """);
    Map.of("directory_userinput", "requested_path_only", "directory_unwanted", "directory_location",
        "directory_reflect", "directory_dispatch").forEach((algorithm, basis) -> {
      var candidate = Detection.log("directory", algorithm, 65, "directory policy", RequestContext.empty(),
          Map.of("path", "/srv/reports", "decision_basis", basis));
      assertTrue(AgentPolicy.absent().evaluate(candidate, "").ignored());
      assertTrue(broad.evaluate(candidate, "").ignored());
      var selected = AgentPolicy.parse("""
          {"rules":[{"algorithm":"%s","action":"log"}]}
          """.formatted(algorithm));
      assertEquals("log", selected.evaluate(candidate, "").detection().action());
    });
  }

  @Test
  void reflectiveProcessDispatchRequiresItsOwnRule() {
    var candidate = Detection.log("command", "command_reflect", 70, "reflective dispatch",
        RequestContext.empty(), Map.of("decision_basis", "process_dispatch"));
    assertTrue(AgentPolicy.absent().evaluate(candidate, "").ignored());
    assertTrue(AgentPolicy.parse("""
        {"rules":[{"hook":"command","action":"block"}]}
        """).evaluate(candidate, "").ignored());
    assertEquals("log", AgentPolicy.parse("""
        {"rules":[{"algorithm":"command_reflect","action":"log"}]}
        """).evaluate(candidate, "").detection().action());
  }

  @Test
  void systemDirectoryReadRequiresAnExplicitFileRule() {
    var candidate = Detection.log("readFile", "readFile_outsideWebroot", 65, "system directory",
        RequestContext.empty(), Map.of("decision_basis", "system_directory", "path", "/etc/service/config"));
    assertTrue(AgentPolicy.absent().evaluate(candidate, "").ignored());
    var broad = AgentPolicy.parse("""
        {"rules":[{"hook":"readFile","action":"block"}]}
        """);
    assertTrue(broad.evaluate(candidate, "").ignored());
    for (String action : List.of("log", "block")) {
      var explicit = AgentPolicy.parse("""
          {"rules":[{"algorithm":"readFile_outsideWebroot","action":"%s"}]}
          """.formatted(action));
      assertEquals(action, explicit.evaluate(candidate, "").detection().action());
    }
  }

  @Test
  void onlyAnExplicitInputRuleSelectsAnOrdinaryRequestedFile() {
    var candidate = Detection.log("readFile", "readFile_userinput", 65, "requested path",
        RequestContext.empty(), Map.of("decision_basis", "requested_path_only", "path", "/srv/reports/inventory.csv"));
    assertTrue(AgentPolicy.absent().evaluate(candidate, "").ignored());
    assertTrue(AgentPolicy.parse("""
        {"rules":[{"hook":"readFile","action":"block"}]}
        """).evaluate(candidate, "").ignored());
    var rule = AgentPolicy.parse("""
        {"rules":[{"algorithm":"readFile_userinput","action":"log"}]}
        """);
    assertEquals("log", rule.evaluate(candidate, "").detection().action());
  }

  @Test
  void requiresExplicitPolicySelectionForArchiveMetadata() {
    var candidate = Detection.log("fileUpload", "fileUpload_java_archive", 90, "archive",
        RequestContext.empty(), Map.of("decision_basis", "deployment_context"));
    assertTrue(AgentPolicy.absent().evaluate(candidate, "").ignored());
    for (String field : List.of("algorithm", "event.algorithm")) {
      var monitor = AgentPolicy.parse("""
          {"status":"active","rules":[
            {"hook":"fileUpload","action":"block"},
            {"expression":"%s == 'fileUpload_java_archive'","action":"log"}]}
          """.formatted(field));
      assertEquals("log", monitor.evaluate(candidate, "").detection().action());
    }
    var broad = AgentPolicy.parse("""
        {"rules":[{"hook":"fileUpload","action":"block"}]}
        """);
    assertTrue(broad.evaluate(candidate, "").ignored());
    var block = AgentPolicy.parse("""
        {"rules":[{"algorithm":"fileUpload_java_archive","action":"block"}]}
        """);
    assertEquals("block", block.evaluate(candidate, "").detection().action());
  }

  @Test
  void appliesMatchingBlockRule() {
    AgentPolicy policy =
        AgentPolicy.parse(
            """
            {
              "version": 2,
              "status": "active",
              "canary_percent": 100,
              "rules": [
                {
                  "id": "rul_sql",
                  "name": "SQL block",
                  "hook": "sql",
                  "algorithm": "sql_userinput",
                  "action": "block",
                  "severity": "critical",
                  "expression": "algorithm == \\"sql_userinput\\""
                }
              ]
            }
            """);

    PolicyEvaluation evaluation = policy.evaluate(sqlDetection(), "agent-one");

    assertTrue(evaluation.controlled());
    assertFalse(evaluation.ignored());
    assertEquals("block", evaluation.detection().action());
  }

  @Test
  void leavesUnmatchedNonExplicitDetectionUncontrolledWhenPartialActivePolicyIsLoaded() {
    AgentPolicy policy =
        AgentPolicy.parse(
            """
            {
              "version": 2,
              "status": "active",
              "canary_percent": 100,
              "rules": [
                {
                  "name": "Command only",
                  "hook": "command",
                  "algorithm": "command_common",
                  "action": "block",
                  "expression": "algorithm == \\"command_common\\""
                }
              ]
            }
            """);

    PolicyEvaluation evaluation = policy.evaluate(sqlDetection(), "agent-one");

    assertFalse(evaluation.controlled());
    assertFalse(evaluation.ignored());
    assertEquals("log", evaluation.detection().action());
  }

  @Test
  void emptyPolicyLeavesBuiltinDetectionsUncontrolledWhileHonoringConfigAndExplicitOnlyRules() {
    // Matches the exact Go API payload (postgres/store.go) where status="empty" carries canary_percent=0.
    AgentPolicy policy =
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
                  "entries": ["/health/*"]
                },
                "hardening": {
                  "outside_request": "log"
                }
              }
            }
            """);

    assertFalse(policy.permitsOutsideRequestBlock());

    PolicyEvaluation normal = policy.evaluate(sqlDetection("/login"), "agent-one");
    assertFalse(normal.controlled());
    assertFalse(normal.ignored());
    assertEquals("log", normal.detection().action());

    assertTrue(policy.evaluate(sqlDetection("/health/live"), "agent-one").ignored());

    Detection explicitOnly =
        Detection.log(
            "fileUpload",
            "fileUpload_java_archive",
            90,
            "archive",
            RequestContext.empty(),
            Map.of("decision_basis", "deployment_context"));
    assertTrue(policy.evaluate(explicitOnly, "agent-one").ignored());
  }

  @Test
  void honorsIgnoreActionAndCanaryMissKeepsBuiltinProtection() {
    AgentPolicy ignorePolicy =
        AgentPolicy.parse(
            """
            {
              "version": 2,
              "status": "active",
              "canary_percent": 100,
              "rules": [
                {
                  "name": "Ignore SQL",
                  "hook": "sql",
                  "algorithm": "sql_userinput",
                  "action": "ignore",
                  "expression": "algorithm == \\"sql_userinput\\""
                }
              ]
            }
            """);
    AgentPolicy zeroCanary =
        AgentPolicy.parse(
            """
            {
              "version": 2,
              "status": "canary",
              "canary_percent": 0,
              "rules": [
                {
                  "name": "SQL block",
                  "hook": "sql",
                  "algorithm": "sql_userinput",
                  "action": "block",
                  "expression": "algorithm == \\"sql_userinput\\""
                }
              ]
            }
            """);
    AgentPolicy tenPercentCanary =
        AgentPolicy.parse(
            """
            {
              "version": 3,
              "status": "canary",
              "canary_percent": 10,
              "rules": [
                {
                  "name": "SQL block",
                  "hook": "sql",
                  "algorithm": "sql_userinput",
                  "action": "block",
                  "expression": "algorithm == \\"sql_userinput\\""
                }
              ]
            }
            """);

    assertTrue(ignorePolicy.evaluate(sqlDetection(), "agent-one").ignored());

    // Non-canary hosts stay uncontrolled (preserving built-in protection) rather than ignoring detections.
    PolicyEvaluation zeroEval = zeroCanary.evaluate(sqlDetection(), "agent-one");
    assertFalse(zeroEval.controlled());
    assertFalse(zeroEval.ignored());
    Detection explicitOnly =
        Detection.log(
            "fileUpload",
            "fileUpload_java_archive",
            90,
            "archive",
            RequestContext.empty(),
            Map.of("decision_basis", "deployment_context"));
    assertTrue(zeroCanary.evaluate(explicitOnly, "agent-one").ignored());

    String inBucket = null;
    String outOfBucket = null;
    for (int i = 0; i < 200 && (inBucket == null || outOfBucket == null); i++) {
      String candidate = "host-" + i;
      int bucket = AgentPolicy.canaryBucket(candidate);
      if (bucket < 10 && inBucket == null) {
        inBucket = candidate;
      } else if (bucket >= 10 && outOfBucket == null) {
        outOfBucket = candidate;
      }
    }
    assertTrue(inBucket != null && outOfBucket != null, "expected host keys on both sides of 10% canary");

    PolicyEvaluation hit = tenPercentCanary.evaluate(sqlDetection(), inBucket);
    assertTrue(hit.controlled());
    assertFalse(hit.ignored());
    assertEquals("block", hit.detection().action());

    PolicyEvaluation miss = tenPercentCanary.evaluate(sqlDetection(), outOfBucket);
    assertFalse(miss.controlled());
    assertFalse(miss.ignored());
    assertTrue(tenPercentCanary.evaluate(explicitOnly, outOfBucket).ignored());
  }

  @Test
  void distinctHostKeysDistributeAcrossCanaryBucketsWithoutInetAddress() throws Exception {
    java.util.Set<Integer> buckets = new java.util.HashSet<>();
    for (int i = 0; i < 50; i++) {
      buckets.add(AgentPolicy.canaryBucket("app-node-" + i + ".prod.internal"));
    }
    assertTrue(buckets.size() > 10, "distinct host keys should spread across buckets: " + buckets);

    assertEquals("ctrl-id", AgentPolicy.resolveStableHostKey("ctrl-id", "sys-id", "env-id", "host-a", "win-a", "u", "/d"));
    assertEquals("sys-id", AgentPolicy.resolveStableHostKey(null, "sys-id", "env-id", "host-a", "win-a", "u", "/d"));
    assertEquals("env-id", AgentPolicy.resolveStableHostKey("", " ", "env-id", "host-a", "win-a", "u", "/d"));
    assertEquals("host-a", AgentPolicy.resolveStableHostKey(null, null, null, "host-a", "win-a", "u", "/d"));
    assertEquals("win-a", AgentPolicy.resolveStableHostKey(null, null, null, "", "win-a", "u", "/d"));
    assertEquals("u@/d", AgentPolicy.resolveStableHostKey(null, null, null, null, null, "u", "/d"));
    assertEquals("unknown", AgentPolicy.resolveStableHostKey(null, null, null, null, null, "", ""));

    // Preload invariant: AgentPolicy must never reference java.net.InetAddress.
    byte[] bytes =
        AgentPolicy.class
            .getResourceAsStream("/" + AgentPolicy.class.getName().replace('.', '/') + ".class")
            .readAllBytes();
    String text = new String(bytes, java.nio.charset.StandardCharsets.ISO_8859_1);
    assertFalse(text.contains("java/net/InetAddress"), "AgentPolicy must not reference InetAddress");
  }

  @Test
  void absentPolicyLeavesDetectionUncontrolledForStandaloneMode() {
    PolicyEvaluation evaluation = AgentPolicy.absent().evaluate(sqlDetection(), "agent-one");

    assertFalse(evaluation.controlled());
    assertFalse(evaluation.ignored());
    assertEquals("log", evaluation.detection().action());
  }

  @Test
  void appliesResolvedApplicationAllowlist() {
    AgentPolicy policy =
        AgentPolicy.parse(
            """
            {
              "version": 2,
              "status": "active",
              "canary_percent": 100,
              "config": {
                "allowlist": {
                  "enabled": true,
                  "mode": "enforce",
                  "entries": ["/admin/*"]
                }
              },
              "rules": [
                {
                  "name": "SQL block",
                  "hook": "sql",
                  "algorithm": "sql_userinput",
                  "action": "block",
                  "expression": "algorithm == \\"sql_userinput\\""
                }
              ]
            }
            """);

    PolicyEvaluation evaluation = policy.evaluate(sqlDetection("/admin/search"), "agent-one");

    assertTrue(policy.config().allowlistEnabled());
    assertTrue(evaluation.ignored());
  }

  @Test
  void hardeningEnforcementCanPromoteProcessDetectionToBlock() {
    AgentPolicy policy =
        AgentPolicy.parse(
            """
            {
              "version": 2,
              "status": "active",
              "canary_percent": 100,
              "config": {
                "hardening": {
                  "mode": "enforce",
                  "block_process_execution": true,
                  "block_reflection_abuse": false
                }
              },
              "rules": []
            }
            """);

    PolicyEvaluation evaluation = policy.evaluate(commandDetection(), "agent-one");

    assertTrue(evaluation.controlled());
    assertFalse(evaluation.ignored());
    assertEquals("block", evaluation.detection().action());
  }

  @Test
  void matchesCanonicalPrimaryDetectionAgainstAliasedRuleSelectorAndExpression() {
    AgentPolicy aliasPolicy =
        AgentPolicy.parse(
            """
            {
              "version": 4,
              "status": "active",
              "canary_percent": 100,
              "rules": [
                {
                  "name": "Legacy Java8 script write",
                  "hook": "writefile",
                  "algorithm": "java8_file_script_write",
                  "action": "block",
                  "expression": "algorithm == \\"java8_file_script_write\\""
                }
              ]
            }
            """);

    Detection primaryWrite =
        Detection.log(
            "writefile",
            "writeFile_script",
            95,
            "Script file write detected",
            RequestContext.empty(),
            Map.of("path", "/srv/app/shell.jsp"));

    assertTrue(aliasPolicy.selectsAlgorithm("writeFile_script"));
    PolicyEvaluation matched = aliasPolicy.evaluate(primaryWrite, "agent-one");
    assertTrue(matched.controlled());
    assertFalse(matched.ignored());
    assertEquals("block", matched.detection().action());

    AgentPolicy negatedAliasPolicy =
        AgentPolicy.parse(
            """
            {
              "version": 5,
              "status": "active",
              "canary_percent": 100,
              "rules": [
                {
                  "name": "Exclude script write",
                  "hook": "writefile",
                  "action": "ignore",
                  "expression": "algorithm != \\"java8_file_script_write\\""
                }
              ]
            }
            """);
    PolicyEvaluation notIgnored = negatedAliasPolicy.evaluate(primaryWrite, "agent-one");
    assertFalse(notIgnored.controlled());
    assertFalse(notIgnored.ignored());
  }

  @Test
  void precomputesOptInFlagsAndCompiledPatternsOnPolicyLoad() {
    AgentPolicy absent = AgentPolicy.absent();
    assertFalse(absent.responseInspectionEnabled());
    assertFalse(absent.sqlRegexSelected());
    assertFalse(absent.sqlExceptionSelected());
    assertFalse(absent.evalRegexSelected());
    assertTrue(absent.compiledPatternsFor("sql_regex").isEmpty());

    AgentPolicy optIn =
        AgentPolicy.parse(
            """
            {
              "version": 6,
              "status": "active",
              "canary_percent": 100,
              "rules": [
                {
                  "name": "Custom SQL regex",
                  "hook": "sql",
                  "algorithm": "sql_regex",
                  "action": "block",
                  "expression": "query matches \\"EXFIL_MARKER_\\\\d+\\""
                },
                {
                  "name": "Malformed SQL regex safely dropped",
                  "hook": "sql",
                  "algorithm": "sql_regex",
                  "action": "block",
                  "expression": "query matches \\"[invalid\\""
                },
                {
                  "name": "Custom eval regex",
                  "hook": "eval",
                  "algorithm": "eval_regex",
                  "action": "block",
                  "expression": "code matches \\"defineClass\\""
                },
                {
                  "name": "SQL error probe",
                  "hook": "sql_exception",
                  "algorithm": "sql_exception",
                  "action": "log",
                  "expression": "algorithm == \\"sql_exception\\""
                },
                {
                  "name": "Response PII",
                  "hook": "response",
                  "algorithm": "response_dataLeak",
                  "action": "block",
                  "expression": "algorithm == \\"response_dataLeak\\""
                }
              ]
            }
            """);

    assertTrue(optIn.responseInspectionEnabled());
    assertTrue(optIn.sqlRegexSelected());
    assertTrue(optIn.sqlExceptionSelected());
    assertTrue(optIn.evalRegexSelected());
    assertEquals(1, optIn.compiledPatternsFor("sql_regex").size());
    assertEquals("EXFIL_MARKER_\\d+", optIn.compiledPatternsFor("sql_regex").get(0).pattern());
    assertEquals(1, optIn.compiledPatternsFor("eval_regex").size());
    assertEquals("defineClass", optIn.compiledPatternsFor("eval_regex").get(0).pattern());

    // Explicit-only bases on newly wired rules must not be selected by broad hook rules.
    var broad = AgentPolicy.parse("""
        {"rules":[
          {"hook":"include","action":"block"},
          {"hook":"sql","action":"block"},
          {"hook":"sql_exception","action":"block"},
          {"hook":"eval","action":"block"},
          {"hook":"webshell","action":"block"},
          {"hook":"response","action":"block"}
        ]}
        """);
    Map.of(
        "include_userinput", "requested_include_path_only",
        "sql_exception", "sql_error_signal",
        "sql_regex", "policy_regex",
        "eval_regex", "policy_regex",
        "webshell_command", "request_command_only",
        "webshell_eval", "request_eval_only",
        "webshell_callable", "reflective_callable_only"
    ).forEach((algorithm, basis) -> {
      var candidate = Detection.log("test", algorithm, 70, "explicit rule", RequestContext.empty(),
          Map.of("decision_basis", basis));
      assertTrue(candidate.requiresExplicitRule(), algorithm + " must require explicit rule");
      assertTrue(AgentPolicy.absent().evaluate(candidate, "").ignored());
      assertTrue(broad.evaluate(candidate, "").ignored());
    });
  }

  private static Detection sqlDetection() {
    return sqlDetection("/login");
  }

  private static Detection sqlDetection(String uri) {
    return new Detection(
        Instant.parse("2026-06-01T00:00:00Z"),
        "sql",
        "sql_userinput",
        "log",
        95,
        "SQL query structure appears altered by request input",
        new RequestContext("GET", uri, "value=x", Map.of("value", List.of("' OR '1'='1")), Map.of()),
        Map.of("query", "select * from users where name = '' OR '1'='1'"));
  }

  private static Detection commandDetection() {
    return new Detection(
        Instant.parse("2026-06-01T00:00:00Z"),
        "command",
        "command_common",
        "log",
        90,
        "Command execution observed",
        new RequestContext("POST", "/run", "", Map.of(), Map.of()),
        Map.of("command", "sh -c id"));
  }
}
