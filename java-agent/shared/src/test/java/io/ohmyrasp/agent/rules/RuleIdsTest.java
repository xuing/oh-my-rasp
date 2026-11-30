package io.ohmyrasp.agent.rules;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class RuleIdsTest {

  @Test
  void canonicalAndOrdinalResolveAliasesAndAsciiCase() {
    assertTrue(RuleIds.COUNT >= 125);

    int cmdCommon = RuleIds.ordinalOf("command_common");
    assertTrue(cmdCommon >= 0 && cmdCommon < RuleIds.COUNT);
    assertEquals("command_common", RuleIds.nameOf(cmdCommon));
    assertEquals("command", RuleIds.hookOf(cmdCommon));
    assertEquals("command", RuleIds.hookOf("java8_command_execution_exploit_primitive"));
    assertTrue(RuleIds.isDefaultPolicy(cmdCommon));

    assertEquals("command_common", RuleIds.canonical("command_common"));
    assertEquals("command_common", RuleIds.canonical("COMMAND_COMMON"));
    // command_execution_exploit_primitive is a multi-category backport umbrella rule and must NOT
    // alias directly onto command_common (specific basis mapping lives in DecisionCore).
    assertEquals(
        "command_execution_exploit_primitive",
        RuleIds.canonical("  command_execution_exploit_primitive  "));
    assertEquals(
        "command_execution_exploit_primitive",
        RuleIds.canonical("java8_command_execution_exploit_primitive"));
    assertEquals(
        "command_execution_exploit_primitive",
        RuleIds.canonical("JAVA11_COMMAND_EXECUTION_EXPLOIT_PRIMITIVE"));
    assertEquals(
        "command_execution_exploit_primitive",
        RuleIds.canonical("java17_command_execution_exploit_primitive"));
    assertNotEquals(cmdCommon, RuleIds.ordinalOf("java8_command_execution_exploit_primitive"));

    // True 1-to-1 backport aliases still map to their primary canonical ID.
    int cmdUser = RuleIds.ordinalOf("command_userinput");
    assertEquals("command_userinput", RuleIds.canonical("java8_command_execution_shell_meta"));
    assertEquals("command_userinput", RuleIds.canonical("JAVA17_COMMAND_EXECUTION_SHELL_META"));
    assertEquals(cmdUser, RuleIds.ordinalOf("java8_command_execution_shell_meta"));
    assertEquals(cmdUser, RuleIds.ordinalOf("java17_command_execution_shell_meta"));

    assertEquals("deleteFile_userinput", RuleIds.canonical("deletefile_userinput"));
    assertEquals("deleteFile_userinput", RuleIds.canonical("deleteFile_userinput"));
    assertEquals("deletefile", RuleIds.hookOf("deleteFile_userinput"));
  }

  @Test
  void derbyJdbcCodeLoadingNeverAliasesDerbySqlExecution() {
    assertEquals("jdbc_derby_code_loading", RuleIds.canonical("jdbc_derby_code_loading"));
    assertEquals("jdbc_derby_code_loading", RuleIds.canonical("java8_jdbc_derby_code_loading"));
    assertEquals("sql_derby_code_execution", RuleIds.canonical("sql_derby_code_execution"));
    assertNotEquals(
        RuleIds.ordinalOf("jdbc_derby_code_loading"),
        RuleIds.ordinalOf("sql_derby_code_execution"));
    assertNotEquals(
        RuleIds.ordinalOf("jdbc_h2_code_execution"),
        RuleIds.ordinalOf("sql_h2_code_execution"));
    assertEquals(
        RuleIds.ordinalOf("jdbc_h2_init"),
        RuleIds.ordinalOf("java8_jdbc_h2_code_execution"));
  }

  @Test
  void defaultPolicyIsCuratedSubsetNotAllRules() {
    int defaultCount = 0;
    for (int i = 0; i < RuleIds.COUNT; i++) {
      if (RuleIds.isDefaultPolicy(i)) {
        defaultCount++;
      }
    }
    assertTrue(defaultCount > 0 && defaultCount < RuleIds.COUNT,
        "default_policy should be an explicit curated subset, got " + defaultCount + "/" + RuleIds.COUNT);
    assertTrue(RuleIds.isDefaultPolicy("sql_userinput"));
    assertFalse(RuleIds.isDefaultPolicy("archive_traversal"));
    assertFalse(RuleIds.isDefaultPolicy("unknown_rule"));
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
