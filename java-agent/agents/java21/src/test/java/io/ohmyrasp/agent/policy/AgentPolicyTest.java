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
  /** Only a policy that names it asks for a rule that is off otherwise. A rule about its whole kind does not mean it. */
  @Test
  void aRuleThatIsOffByItselfHasToBeNamed() {
    var candidate = Detection.log("response", "response_dataLeak", 80, "answer", RequestContext.empty(), Map.of("kind", "Bank Card"));
    assertTrue(AgentPolicy.absent().evaluate(candidate, "").ignored());
    assertTrue(AgentPolicy.parse("""
        {"rules":[{"hook":"response","action":"block"}]}
        """).evaluate(candidate, "").ignored());
    for (String rule : List.of("\"algorithm\":\"response_dataLeak\"", "\"expression\":\"event.algorithm == 'response_dataLeak'\"")) {
      for (String action : List.of("log", "block")) {
        var named = AgentPolicy.parse("{\"rules\":[{" + rule + ",\"action\":\"" + action + "\"}]}");
        assertEquals(action, named.evaluate(candidate, "").detection().action());
      }
    }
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
                  "algorithm": "query_grammar",
                  "action": "block",
                  "severity": "critical",
                  "expression": "algorithm == \\"query_grammar\\""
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
                  "algorithm": "start_program",
                  "action": "block",
                  "expression": "algorithm == \\"start_program\\""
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
        Detection.log("response", "response_dataLeak", 80, "answer", RequestContext.empty(), Map.of("kind", "Bank Card"));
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
                  "algorithm": "query_grammar",
                  "action": "ignore",
                  "expression": "algorithm == \\"query_grammar\\""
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
                  "algorithm": "query_grammar",
                  "action": "block",
                  "expression": "algorithm == \\"query_grammar\\""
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
                  "algorithm": "query_grammar",
                  "action": "block",
                  "expression": "algorithm == \\"query_grammar\\""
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
        Detection.log("response", "response_dataLeak", 80, "answer", RequestContext.empty(), Map.of("kind", "Bank Card"));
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
                  "algorithm": "query_grammar",
                  "action": "block",
                  "expression": "algorithm == \\"query_grammar\\""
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
  void matchesACanonicalDetectionAgainstAliasedRuleSelectorAndExpression() {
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

    Detection scriptWrite =
        Detection.log(
            "writefile",
            "write_runnable",
            95,
            "Script file write detected",
            RequestContext.empty(),
            Map.of("path", "/srv/app/shell.jsp"));

    assertTrue(aliasPolicy.selectsAlgorithm("write_runnable"));
    PolicyEvaluation matched = aliasPolicy.evaluate(scriptWrite, "agent-one");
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
    PolicyEvaluation notIgnored = negatedAliasPolicy.evaluate(scriptWrite, "agent-one");
    assertFalse(notIgnored.controlled());
    assertFalse(notIgnored.ignored());
  }

  @Test
  void precomputesOptInFlagsAndCompiledPatternsOnPolicyLoad() {
    AgentPolicy absent = AgentPolicy.absent();
    assertFalse(absent.responseInspectionEnabled());
    assertFalse(absent.sqlRegexSelected());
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
    assertTrue(optIn.evalRegexSelected());
    assertEquals(1, optIn.compiledPatternsFor("sql_regex").size());
    assertEquals("EXFIL_MARKER_\\d+", optIn.compiledPatternsFor("sql_regex").get(0).pattern());
    assertEquals(1, optIn.compiledPatternsFor("eval_regex").size());
    assertEquals("defineClass", optIn.compiledPatternsFor("eval_regex").get(0).pattern());
  }

  private static Detection sqlDetection() {
    return sqlDetection("/login");
  }

  private static Detection sqlDetection(String uri) {
    return new Detection(
        Instant.parse("2026-06-01T00:00:00Z"),
        "sql",
        "query_grammar",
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
        "start_program",
        "log",
        90,
        "Command execution observed",
        new RequestContext("POST", "/run", "", Map.of(), Map.of()),
        Map.of("command", "sh -c id"));
  }
}
