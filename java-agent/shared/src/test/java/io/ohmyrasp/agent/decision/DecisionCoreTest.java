package io.ohmyrasp.agent.decision;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.config.StartupSettings;
import org.junit.jupiter.api.Test;

/** What a mode, a switch, a policy and the setting for work outside a request make of a finding. */
final class DecisionCoreTest {
  private static final ControlSnapshot BLOCK = ControlSnapshot.startup(StartupSettings.Mode.BLOCK);
  private static final ControlSnapshot MONITOR = ControlSnapshot.startup(StartupSettings.Mode.MONITOR);
  private static final ControlSnapshot NO_MODE = ControlSnapshot.startup(null);
  private static final DecisionCore.PolicyAction NONE = DecisionCore.PolicyAction.UNCONTROLLED;

  /** What becomes of a finding of {@code rule}: {@code block}, {@code log}, {@code monitor}, or null when nobody hears of it. */
  private static String decided(ControlSnapshot control, String rule, DecisionCore.PolicyAction policy, boolean inRequest) {
    Decision decision = DecisionCore.decide(new DecisionCore.Finding(rule, false, policy, false), control,
        DecisionCore.RequestEvidence.forPrimary(inRequest, false, false, false));
    assertEquals(decision.blocks(), "block".equals(decision.action));
    return decision.suppressed() ? null : decision.action;
  }

  @Test
  void theModeDecidesWhatNoPolicyNames() {
    assertEquals("block", decided(BLOCK, "start_program", NONE, true));
    assertEquals("log", decided(NO_MODE, "start_program", NONE, true));
    assertNull(decided(ControlSnapshot.startup(StartupSettings.Mode.OFF), "start_program", DecisionCore.PolicyAction.BLOCK, true));
  }

  /** Whoever tries the agent out wants to know what it would have stopped, and not a list of everything that it saw. */
  @Test
  void monitorSaysWhatBlockWouldHaveDone() {
    for (boolean outside : new boolean[] {true, false}) {
      ControlSnapshot block = ControlSnapshot.startup(StartupSettings.Mode.BLOCK, outside);
      ControlSnapshot monitor = ControlSnapshot.startup(StartupSettings.Mode.MONITOR, outside);
      for (String rule : new String[] {"start_program", "known_attack", "request_default_credential"}) {
        for (DecisionCore.PolicyAction policy : DecisionCore.PolicyAction.values()) {
          for (boolean inRequest : new boolean[] {true, false}) {
            String expected = decided(block, rule, policy, inRequest);
            assertEquals("block".equals(expected) ? "monitor" : expected, decided(monitor, rule, policy, inRequest), rule + " " + policy + " " + inRequest + " " + outside);
          }
        }
      }
    }
  }

  @Test
  void aPolicyDecidesOverTheMode() {
    assertEquals("log", decided(BLOCK, "start_program", DecisionCore.PolicyAction.LOG, true));
    assertNull(decided(BLOCK, "start_program", DecisionCore.PolicyAction.IGNORE, true));
    assertEquals("block", decided(NO_MODE, "start_program", DecisionCore.PolicyAction.BLOCK, true));
    assertEquals("monitor", decided(MONITOR, "start_program", DecisionCore.PolicyAction.BLOCK, true));
  }

  @Test
  void outsideARequestTheSettingDecidesExceptAboutWhatOnlyAttackersDo() {
    ControlSnapshot log = ControlSnapshot.startup(StartupSettings.Mode.BLOCK, false);
    assertEquals("block", decided(BLOCK, "start_program", NONE, false));
    assertEquals("log", decided(log, "start_program", NONE, false));
    assertEquals("block", decided(log, "start_program", NONE, true));
    for (String rule : new String[] {"known_attack", "create_type", "base64_avx512_tail_underflow"}) assertEquals("block", decided(log, rule, NONE, false), rule);
  }

  @Test
  void aDeliveredPasswordStopsNobodyUnlessAPolicySaysSo() {
    assertEquals("log", decided(BLOCK, "request_default_credential", NONE, true));
    assertEquals("block", decided(BLOCK, "request_default_credential", DecisionCore.PolicyAction.BLOCK, true));
  }

  @Test
  void theFlagsBlockWithoutAModeAndTheAgentsOwnWorkIsNeverJudged() {
    DecisionCore.Finding finding = new DecisionCore.Finding("start_program", false, DecisionCore.PolicyAction.LOG, false);
    assertFalse(DecisionCore.decide(finding, NO_MODE, DecisionCore.RequestEvidence.forPrimary(true, false, true, false)).blocks());
    assertTrue(DecisionCore.decide(finding, NO_MODE, DecisionCore.RequestEvidence.forPrimary(true, false, false, true)).blocks());
    assertTrue(DecisionCore.decide(finding, BLOCK, DecisionCore.RequestEvidence.forPrimary(true, true, true, true)).suppressed());
  }

  @Test
  void aRuleIsSwitchedOffByItsNameOrAnOldOne() {
    ControlDocument.Parsed parsed = ControlDocument.parse("{\"mode\":\"block\",\"outside_request\":\"log\",\"revision\":9,"
        + "\"algorithms\":{\"JAVA8_COMMAND_EXECUTION_SHELL_META\":false,\"query_grammar\":true,\"deletefile_userinput\":false},"
        + "\"policy\":\"{\\\"version\\\":3}\",\"agent_id\":\"agent-1\"}");
    assertEquals(StartupSettings.Mode.BLOCK, parsed.mode);
    assertEquals(ControlDocument.OUTSIDE_LOG, parsed.outsideRequestState);
    assertEquals(Long.valueOf(9L), parsed.revision);
    assertEquals(ControlDocument.POLICY_PRESENT, parsed.policyState);
    assertEquals("{\"version\":3}", parsed.rawPolicyJson);
    assertEquals("agent-1", parsed.agentId);

    ControlSnapshot control = withSwitches(parsed);
    assertNull(decided(control, "command_grammar", DecisionCore.PolicyAction.BLOCK, true));
    assertNull(decided(control, "write_elsewhere", NONE, true));
    assertEquals("block", decided(control, "query_grammar", NONE, true));
  }

  @Test
  void aRuleThatIsSwitchedOnAndOffIsOff() {
    ControlDocument.Parsed parsed = ControlDocument.parse(
        "{\"mode\":\"block\",\"algorithms\":{\"command_grammar\":false,\"java8_command_execution_shell_meta\":true}}");
    assertNull(decided(withSwitches(parsed), "command_grammar", NONE, true));
  }

  @Test
  void malformedControlDocumentsAndRevisionOverflowAreRejected() {
    assertThrows(IllegalArgumentException.class, () -> ControlDocument.parse("{\"mode\":\"off\""));
    assertThrows(IllegalArgumentException.class, () -> ControlDocument.parse("{\"mode\":\"off\"} trailing"));
    assertThrows(IllegalArgumentException.class, () -> ControlDocument.parse("[{\"mode\":\"off\"}]"));
    assertThrows(
        IllegalArgumentException.class,
        () -> ControlDocument.parse("{\"mode\":\"off\",\"revision\":123456789012345678901234567890}"));
    ControlDocument.Parsed empty = ControlDocument.parse("{}");
    assertNull(empty.mode);
    assertFalse(empty.hasAlgorithms);
    assertEquals(ControlDocument.OUTSIDE_ABSENT, empty.outsideRequestState);
  }

  private static ControlSnapshot withSwitches(ControlDocument.Parsed parsed) {
    return new ControlSnapshot(parsed.mode, true, parsed.algorithms, null, null, null, 1L);
  }
}
