package io.ohmyrasp.agent.rules;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class RuleIdsTest {

  /** A customer who switched a rule of an older agent off, or wrote a policy for it, goes on with the rule that covers it now. */
  @Test
  void anOldNameMeansTheRuleThatCoversItNow() {
    String[][] names = {
      {"command_grammar", "command_common", "java8_command_execution_exploit_primitive", "JAVA17_COMMAND_EXECUTION_SHELL_META"},
      {"query_grammar", "sql_userinput"},
      {"read_private", "readFile_unwanted", "java11_file_sensitive_read"},
      {"create_type", "deserialization_blacklist"},
      {"load_code", "jndi_disable_all"},
      {"write_elsewhere", "  deleteFile_userinput "},
    };
    for (String[] each : names) {
      for (String name : each) {
        assertEquals(each[0], RuleIds.canonical(name), name);
        assertEquals(RuleIds.ordinalOf(each[0]), RuleIds.ordinalOf(name), name);
      }
    }
    assertEquals("command", RuleIds.hookOf("java8_command_execution_exploit_primitive"));
    assertEquals("start_program", RuleIds.nameOf(RuleIds.ordinalOf("start_program")));
  }

  @Test
  void whatStopsAttacksIsOnFromTheStartAndTheRestIsAskedFor() {
    for (String rule : new String[] {"start_program", "query_grammar", "known_attack", "mislead_check"}) assertTrue(RuleIds.isDefaultPolicy(rule), rule);
    for (String rule : new String[] {"response_dataLeak", "sql_regex", "command_semantic_decision"}) assertFalse(RuleIds.isDefaultPolicy(rule), rule);
  }

  @Test
  void unknownAndBlankIdsAreHandledSafely() {
    assertEquals("", RuleIds.canonical(null));
    assertEquals("", RuleIds.canonical(""));
    assertEquals("", RuleIds.canonical("   "));
    assertEquals("custom_rule", RuleIds.canonical("  Custom_Rule  "));

    assertEquals(-1, RuleIds.ordinalOf(null));
    assertEquals(-1, RuleIds.ordinalOf(""));
    assertEquals(-1, RuleIds.ordinalOf("custom_rule"));
    assertFalse(RuleIds.isKnown("custom_rule"));
    assertNull(RuleIds.hookOf("custom_rule"));
    assertNull(RuleIds.nameOf(-1));
    assertNull(RuleIds.nameOf(RuleIds.COUNT));
    assertNull(RuleIds.hookOf(-1));
    assertFalse(RuleIds.isDefaultPolicy(-1));
  }
}
