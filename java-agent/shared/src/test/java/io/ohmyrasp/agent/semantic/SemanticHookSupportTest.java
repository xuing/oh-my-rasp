package io.ohmyrasp.agent.semantic;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

final class SemanticHookSupportTest {

  @Test
  void aRuleAndItsAliasesResolveToTheHookFamilyOfTheRegistry() {
    assertEquals(SemanticConfig.HOOK_COMMAND, SemanticHookSupport.hookIndexForAlgorithm("start_program"));
    assertEquals(SemanticConfig.HOOK_EXPRESSION, SemanticHookSupport.hookIndexForAlgorithm("ognl_blacklist"));
    assertEquals(SemanticConfig.HOOK_WRITEFILE, SemanticHookSupport.hookIndexForAlgorithm("write_runnable"));
    assertEquals(SemanticConfig.HOOK_SSRF, SemanticHookSupport.hookIndexForAlgorithm("connect_inside"));
    assertEquals(SemanticConfig.HOOK_REQUEST, SemanticHookSupport.hookIndexForAlgorithm("mislead_check"));
    assertEquals(SemanticConfig.HOOK_READFILE, SemanticHookSupport.hookIndexForAlgorithm("java11_file_sensitive_read"));
    assertEquals(SemanticConfig.HOOK_DESERIALIZATION, SemanticHookSupport.hookIndexForAlgorithm("java17_request_session_file_deserialization"));
    // The Base64 decoder has no semantic hook.
    assertEquals(-1, SemanticHookSupport.hookIndexForAlgorithm("base64_avx512_tail_underflow"));
    assertEquals(-1, SemanticHookSupport.hookIndexForAlgorithm("no_such_rule"));
    assertEquals(-1, SemanticHookSupport.hookIndexForAlgorithm(null));
  }
}
