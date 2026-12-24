package io.ohmyrasp.agent.decision;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.rules.OutsideRequest;
import org.junit.jupiter.api.Test;

final class DecisionCoreTest {

  @Test
  void controlDocumentParsesModeOutsideRequestCanonicalAlgorithmsAndPolicy() {
    ControlDocument.Parsed parsed =
        ControlDocument.parse(
            "{\"mode\":\"block\",\"outside_request\":\"log\",\"revision\":9,"
                + "\"algorithms\":{\"JAVA8_COMMAND_EXECUTION_SHELL_META\":false,"
                + "\"sql_userinput\":true,\"deletefile_userinput\":false},"
                + "\"policy\":\"{\\\"version\\\":3}\","
                + "\"agent_id\":\"agent-1\"}");

    assertEquals(StartupSettings.Mode.BLOCK, parsed.mode);
    assertEquals(ControlDocument.OUTSIDE_LOG, parsed.outsideRequestState);
    assertTrue(parsed.hasAlgorithms);
    assertEquals(Long.valueOf(9L), parsed.revision);
    assertEquals(ControlDocument.POLICY_PRESENT, parsed.policyState);
    assertEquals("{\"version\":3}", parsed.rawPolicyJson);
    assertEquals("agent-1", parsed.agentId);

    ControlSnapshot applied = withSwitches(parsed);
    assertFalse(applied.isAlgorithmEnabled("command_userinput"));
    assertFalse(applied.isAlgorithmEnabled("java8_command_execution_shell_meta"));
    assertFalse(applied.isAlgorithmEnabled("java17_command_execution_shell_meta"));
    assertTrue(applied.isAlgorithmEnabled("sql_userinput"));
    assertFalse(applied.isAlgorithmEnabled("deleteFile_userinput"));
  }

  @Test
  void conflictingAliasSwitchesInSameDocumentFailSafeToDisabled() {
    ControlDocument.Parsed parsed =
        ControlDocument.parse(
            "{\"mode\":\"block\",\"algorithms\":{"
                + "\"command_userinput\":false,"
                + "\"java8_command_execution_shell_meta\":true}}");
    ControlSnapshot snap = withSwitches(parsed);
    assertFalse(snap.isAlgorithmEnabled("command_userinput"));
    assertFalse(snap.isAlgorithmEnabled("java8_command_execution_shell_meta"));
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

  @Test
  void theModeThenTheRulesSwitchThenTheScopeDecide() {
    // 1. OFF mode suppresses.
    assertTrue(
        DecisionCore.decide(
                DecisionCore.Finding.uncontrolled("command_common", null),
                ControlSnapshot.startup(StartupSettings.Mode.OFF),
                DecisionCore.RequestEvidence.forPrimary(true, false, false, false))
            .suppressed());

    // 2. A rule switched off by one of its aliases is suppressed BEFORE enforcement, whatever the block flags say.
    ControlSnapshot cmdDisabled =
        withSwitches(
            ControlDocument.parse(
                "{\"mode\":\"block\",\"algorithms\":{\"java11_command_execution_shell_meta\":false}}"));
    assertTrue(
        DecisionCore.decide(
                DecisionCore.Finding.uncontrolled("command_userinput", "request_shell_syntax"),
                cmdDisabled,
                DecisionCore.RequestEvidence.forPrimary(true, false, true, true))
            .suppressed());

    // 3. outside_request=log lets context-dependent findings log, while intrinsic exploit signatures STILL block.
    ControlSnapshot outsideLog = ControlSnapshot.startup(StartupSettings.Mode.BLOCK, false);
    Decision intrinsic =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("command_common", null),
            outsideLog,
            DecisionCore.RequestEvidence.forPrimary(false, false, false, false));
    assertTrue(intrinsic.blocks());
    assertEquals(OutsideRequest.INTRINSIC, intrinsic.scope);
    Decision context =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("command_config_listener", null),
            outsideLog,
            DecisionCore.RequestEvidence.forPrimary(false, false, false, false));
    assertFalse(context.blocks());
    assertEquals("log", context.action);

    // 4. MONITOR mode never blocks: "monitor" for a block the policy asked for, "log" without one.
    ControlSnapshot monitor = ControlSnapshot.startup(StartupSettings.Mode.MONITOR);
    Decision policyBlock =
        DecisionCore.decide(
            new DecisionCore.Finding("command_common", null, false, DecisionCore.PolicyAction.BLOCK),
            monitor,
            DecisionCore.RequestEvidence.forPrimary(true, false, false, false));
    assertFalse(policyBlock.blocks());
    assertEquals("monitor", policyBlock.action);
    Decision uncontrolled =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("command_common", null),
            monitor,
            DecisionCore.RequestEvidence.forPrimary(true, false, false, false));
    assertFalse(uncontrolled.blocks());
    assertEquals("log", uncontrolled.action);
  }

  @Test
  void preservesDetectorBlockActionForUncontrolledFindings() {
    ControlSnapshot unsetMode = ControlSnapshot.startup(null, true);
    DecisionCore.Finding detectorBlock =
        new DecisionCore.Finding(
            "deserialization_fastjson_resource",
            null,
            false,
            DecisionCore.PolicyAction.UNCONTROLLED,
            true);

    // Unset mode + no policy + no legacy block flag -> honors detector's block in request scope.
    Decision inRequest =
        DecisionCore.decide(
            detectorBlock,
            unsetMode,
            DecisionCore.RequestEvidence.forPrimary(true, false, false, false));
    assertTrue(inRequest.blocks());
    assertEquals("block", inRequest.action);

    // Outside request when outside_request=log -> context-dependent finding is still scoped down to log,
    // while intrinsic deserialization findings still block.
    ControlSnapshot unsetOutsideLog = ControlSnapshot.startup(null, false);
    Decision outsideContext =
        DecisionCore.decide(
            new DecisionCore.Finding(
                "file_sensitive_read",
                null,
                false,
                DecisionCore.PolicyAction.UNCONTROLLED,
                true),
            unsetOutsideLog,
            DecisionCore.RequestEvidence.forPrimary(false, false, false, false));
    assertFalse(outsideContext.blocks());
    assertEquals("log", outsideContext.action);

    Decision outsideIntrinsic =
        DecisionCore.decide(
            new DecisionCore.Finding(
                "deserialization_fastjson_resource_url",
                null,
                false,
                DecisionCore.PolicyAction.UNCONTROLLED,
                true),
            unsetOutsideLog,
            DecisionCore.RequestEvidence.forPrimary(false, false, false, false));
    assertTrue(outsideIntrinsic.blocks());
    assertEquals("block", outsideIntrinsic.action);

    // Explicit MONITOR mode downgrades detector block to monitor.
    ControlSnapshot monitor = ControlSnapshot.startup(StartupSettings.Mode.MONITOR);
    Decision monitored =
        DecisionCore.decide(
            detectorBlock,
            monitor,
            DecisionCore.RequestEvidence.forPrimary(true, false, false, false));
    assertFalse(monitored.blocks());
    assertEquals("monitor", monitored.action);

    // Explicit policy LOG overrides detector block.
    Decision policyLog =
        DecisionCore.decide(
            new DecisionCore.Finding(
                "deserialization_fastjson_resource",
                null,
                false,
                DecisionCore.PolicyAction.LOG,
                true),
            unsetMode,
            DecisionCore.RequestEvidence.forPrimary(true, false, false, false));
    assertFalse(policyLog.blocks());
    assertEquals("log", policyLog.action);
  }

  private static ControlSnapshot withSwitches(ControlDocument.Parsed parsed) {
    return new ControlSnapshot(parsed.mode, true, parsed.algorithms, null, null, null, 1L);
  }
}
