package io.ohmyrasp.agent.semantic;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

final class SemanticHookSupportTest {

  @Test
  void aRuleAndItsAliasesResolveToTheHookFamilyOfTheRegistry() {
    assertEquals(SemanticConfig.HOOK_COMMAND, SemanticHookSupport.hookIndexForAlgorithm("command_common"));
    assertEquals(SemanticConfig.HOOK_EXPRESSION, SemanticHookSupport.hookIndexForAlgorithm("ognl_blacklist"));
    assertEquals(SemanticConfig.HOOK_WRITEFILE, SemanticHookSupport.hookIndexForAlgorithm("jmx_file_write"));
    assertEquals(SemanticConfig.HOOK_SSRF, SemanticHookSupport.hookIndexForAlgorithm("jmx_remote_config"));
    assertEquals(
        SemanticConfig.HOOK_REQUEST,
        SemanticHookSupport.hookIndexForAlgorithm("request_ogc_filter_sql_injection"));
    assertEquals(
        SemanticConfig.HOOK_WRITEFILE, SemanticHookSupport.hookIndexForAlgorithm("java8_file_script_write"));
    assertEquals(
        SemanticConfig.HOOK_READFILE, SemanticHookSupport.hookIndexForAlgorithm("java11_file_sensitive_read"));
    assertEquals(
        SemanticConfig.HOOK_DESERIALIZATION,
        SemanticHookSupport.hookIndexForAlgorithm("java17_request_session_file_deserialization"));
    // The Base64 decoder has no semantic hook.
    assertEquals(-1, SemanticHookSupport.hookIndexForAlgorithm("base64_avx512_tail_underflow"));
    assertEquals(-1, SemanticHookSupport.hookIndexForAlgorithm("no_such_rule"));
    assertEquals(-1, SemanticHookSupport.hookIndexForAlgorithm(null));
  }
}
