package io.ohmyrasp.agent.backport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.request.HttpRequestInput;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import io.ohmyrasp.agent.semantic.SemanticHookSupport;
import java.util.Collections;
import org.junit.jupiter.api.Test;

final class BackportSemanticHooksTest {

  /** The request may hold what a mapper put into the SQL, under any name: none of its input goes to the model. */
  @Test
  void aMapperSubstitutionsFindingReportsOnARequestWithoutInput() {
    HttpRequestInput told = BackportRequestClassifier.reported("sql_identifier_injection", "mapper_substitution_at_jdbc",
        new HttpRequestInput("GET", "/reports", "sort=id;drop",
            Collections.singletonMap("sort", Collections.singletonList("id;drop")),
            Collections.singletonMap("x-sort", "id;drop"), ""));
    assertEquals("GET /reports", told.method() + " " + told.uri());
    assertEquals("", told.query());
    assertTrue(told.parameters().isEmpty() && told.headers().isEmpty());
  }

  @Test
  void hookIndexForAlgorithmMatchesRegistryCatalogueAcrossAllAliases() {
    assertEquals(
        SemanticConfig.HOOK_WRITEFILE,
        BackportSemanticHooks.hookIndexForAlgorithm("java8_file_script_write", "script_write"));
    assertEquals(
        SemanticConfig.HOOK_WRITEFILE,
        BackportSemanticHooks.hookIndexForAlgorithm("java11_jmx_script_file_write", "jmx_mlet"));
    assertEquals(
        SemanticConfig.HOOK_WRITEFILE,
        BackportSemanticHooks.hookIndexForAlgorithm("jmx_file_write", null));
    assertEquals(
        SemanticConfig.HOOK_SSRF,
        BackportSemanticHooks.hookIndexForAlgorithm("jmx_remote_config", null));
    assertEquals(
        SemanticConfig.HOOK_READFILE,
        BackportSemanticHooks.hookIndexForAlgorithm("java11_file_sensitive_read", null));
    assertEquals(
        SemanticConfig.HOOK_EXPRESSION,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "java8_command_execution_exploit_primitive", "expression_evaluation"));
    assertEquals(
        SemanticConfig.HOOK_EXPRESSION,
        BackportSemanticHooks.hookIndexForAlgorithm("ognl_blacklist", null));
    assertEquals(
        SemanticConfig.HOOK_DESERIALIZATION,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "java17_command_execution_exploit_primitive", "object_deserialization"));
    assertEquals(
        SemanticConfig.HOOK_SQL,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "java8_command_execution_exploit_primitive", "database_stack"));
    assertEquals(
        SemanticConfig.HOOK_COMMAND,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "java8_command_execution_exploit_primitive", "command_arguments"));
    // Registry-authoritative mapping: request_session_file_deserialization belongs to
    // deserialization in rules/registry.json, while request_ogc_filter_sql_injection and
    // request_typed_payload_deserialization belong to request.
    assertEquals(
        SemanticConfig.HOOK_DESERIALIZATION,
        BackportSemanticHooks.hookIndexForAlgorithm("request_session_file_deserialization", null));
    assertEquals(
        SemanticConfig.HOOK_DESERIALIZATION,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "java8_request_session_file_deserialization", null));
    assertEquals(
        SemanticConfig.HOOK_REQUEST,
        BackportSemanticHooks.hookIndexForAlgorithm("request_ogc_filter_sql_injection", null));
    assertEquals(
        SemanticConfig.HOOK_REQUEST,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "java8_request_ogc_filter_sql_injection", "ogc_filter"));
    assertEquals(
        SemanticConfig.HOOK_REQUEST,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "request_typed_payload_deserialization", null));
    assertEquals(
        SemanticConfig.HOOK_REQUEST,
        BackportSemanticHooks.hookIndexForAlgorithm(
            "java17_request_typed_payload_deserialization", "typed_payload"));
    // Every single rule in RuleIds must map consistently with its registry hook (base64 -> -1).
    for (int ord = 0; ord < RuleIds.COUNT; ord++) {
      String id = RuleIds.nameOf(ord);
      String hook = RuleIds.hookOf(ord);
      int resolved = SemanticHookSupport.hookIndexForAlgorithm(id, null);
      if ("base64".equals(hook)) {
        assertEquals(-1, resolved, "base64 rule must never map to a semantic family: " + id);
      } else {
        assertEquals(
            SemanticHookSupport.registryHookToSemanticFamily(id, hook),
            resolved,
            "rule must match registry hook family: " + id + " (" + hook + ")");
      }
    }
  }
}
