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
                + "\"algorithms\":{\"JAVA8_COMMAND_EXECUTION_EXPLOIT_PRIMITIVE\":false,"
                + "\"sql_userinput\":true,\"deletefile_userinput\":false},"
                + "\"policy\":\"{\\\"version\\\":3,\\\"config\\\":{\\\"hardening\\\":{\\\"outside_request\\\":\\\"log\\\"}}}\","
                + "\"agent_id\":\"agent-1\"}");

    assertEquals(StartupSettings.Mode.BLOCK, parsed.mode);
    assertEquals(ControlDocument.OUTSIDE_LOG, parsed.outsideRequestState);
    assertTrue(parsed.hasAlgorithms);
    assertEquals(Long.valueOf(9L), parsed.revision);
    assertEquals(ControlDocument.POLICY_PRESENT, parsed.policyState);
    assertFalse(parsed.policyPermitsOutsideBlock);
    assertEquals("agent-1", parsed.agentId);

    ControlSnapshot startup = ControlSnapshot.startup(StartupSettings.Mode.BLOCK, false, true);
    ControlSnapshot applied = startup.apply(parsed, startup);
    assertFalse(applied.isAlgorithmEnabled("command_common"));
    assertFalse(applied.isAlgorithmEnabled("java8_command_execution_exploit_primitive"));
    assertFalse(applied.isAlgorithmEnabled("java17_command_execution_exploit_primitive"));
    assertTrue(applied.isAlgorithmEnabled("sql_userinput"));
    assertFalse(applied.isAlgorithmEnabled("deleteFile_userinput"));
    assertFalse(applied.outsideRequestBlocks);
  }

  @Test
  void conflictingAliasSwitchesInSameDocumentFailSafeToDisabled() {
    ControlDocument.Parsed parsed =
        ControlDocument.parse(
            "{\"mode\":\"block\",\"algorithms\":{"
                + "\"command_common\":false,"
                + "\"java8_command_execution_exploit_primitive\":true}}");
    ControlSnapshot snap = ControlSnapshot.startup(StartupSettings.Mode.BLOCK).apply(parsed,
        ControlSnapshot.startup(StartupSettings.Mode.BLOCK));
    assertFalse(snap.isAlgorithmEnabled("command_common"));
    assertFalse(snap.isAlgorithmEnabled("java8_command_execution_exploit_primitive"));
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
  void decisionCoreAppliesUnifiedPrecedenceAcrossPrimaryAndBackport() {
    ControlSnapshot startup = ControlSnapshot.startup(StartupSettings.Mode.BLOCK, false, true);

    // 1. OFF mode suppresses both engines.
    ControlSnapshot off = ControlSnapshot.startup(StartupSettings.Mode.OFF, false, true);
    assertTrue(
        DecisionCore.decide(
                DecisionCore.Finding.uncontrolled("command_common", "command_arguments"),
                off,
                DecisionCore.RequestEvidence.forPrimary(true, false, false, false))
            .suppressed());
    assertTrue(
        DecisionCore.decide(
                DecisionCore.Finding.uncontrolled("java8_command_execution_exploit_primitive", "command_arguments"),
                off,
                DecisionCore.RequestEvidence.forBackport(true, false, false))
            .suppressed());

    // 2. Algorithm disabled by alias suppresses canonical AND backport BEFORE enforcement.
    ControlDocument.Parsed disableCmd =
        ControlDocument.parse(
            "{\"mode\":\"block\",\"algorithms\":{\"java11_command_execution_exploit_primitive\":false}}");
    ControlSnapshot cmdDisabled = startup.apply(disableCmd, startup);
    Decision primSuppressed =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("command_common", "command_arguments"),
            cmdDisabled,
            DecisionCore.RequestEvidence.forPrimary(true, false, true, true));
    Decision bpSuppressed =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("java8_command_execution_exploit_primitive", "command_arguments"),
            cmdDisabled,
            DecisionCore.RequestEvidence.forBackport(true, false, true));
    assertTrue(primSuppressed.suppressed());
    assertTrue(bpSuppressed.suppressed());
    assertEquals("command_common", primSuppressed.canonicalAlgorithm);
    assertEquals("command_common", bpSuppressed.canonicalAlgorithm);

    // 3. outside_request=log lets context-dependent findings log, while intrinsic exploit signatures STILL block.
    ControlDocument.Parsed outsideLogDoc =
        ControlDocument.parse("{\"mode\":\"block\",\"outside_request\":\"log\"}");
    ControlSnapshot outsideLog = startup.apply(outsideLogDoc, startup);

    Decision intrinsicPrimary =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("command_common", "command_arguments"),
            outsideLog,
            DecisionCore.RequestEvidence.forPrimary(false, false, false, false));
    Decision intrinsicBackport =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("java8_command_execution_exploit_primitive", "command_arguments"),
            outsideLog,
            DecisionCore.RequestEvidence.forBackport(false, false, false));
    assertTrue(intrinsicPrimary.blocks());
    assertTrue(intrinsicBackport.blocks());
    assertEquals(OutsideRequest.INTRINSIC, intrinsicPrimary.scope);
    assertEquals(OutsideRequest.INTRINSIC, intrinsicBackport.scope);

    Decision contextPrimary =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("command_config_listener", "configured_listener"),
            outsideLog,
            DecisionCore.RequestEvidence.forPrimary(false, false, false, false));
    Decision contextBackport =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("java8_command_execution_exploit_primitive", "configured_listener"),
            outsideLog,
            DecisionCore.RequestEvidence.forBackport(false, false, false));
    assertFalse(contextPrimary.blocks());
    assertFalse(contextBackport.blocks());
    assertEquals("log", contextPrimary.action);
    assertEquals("log", contextBackport.action);

    // 4. MONITOR mode never blocks (primary reports "monitor" if policy/legacy asked for block, backport reports "log").
    ControlSnapshot monitor = ControlSnapshot.startup(StartupSettings.Mode.MONITOR, false, true);
    Decision monPrimaryPolicyBlock =
        DecisionCore.decide(
            new DecisionCore.Finding("command_common", "command_arguments", false, DecisionCore.PolicyAction.BLOCK),
            monitor,
            DecisionCore.RequestEvidence.forPrimary(true, false, false, false));
    Decision monBackport =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("java8_command_execution_exploit_primitive", "command_arguments"),
            monitor,
            DecisionCore.RequestEvidence.forBackport(true, false, false));
    assertFalse(monPrimaryPolicyBlock.blocks());
    assertEquals("monitor", monPrimaryPolicyBlock.action);
    assertFalse(monBackport.blocks());
    assertEquals("log", monBackport.action);
  }
}
