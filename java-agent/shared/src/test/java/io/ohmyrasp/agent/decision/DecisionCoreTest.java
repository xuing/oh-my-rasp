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
    assertFalse(applied.isAlgorithmEnabled("command_userinput"));
    assertFalse(applied.isAlgorithmEnabled("java8_command_execution_shell_meta"));
    assertFalse(applied.isAlgorithmEnabled("java17_command_execution_shell_meta"));
    assertTrue(applied.isAlgorithmEnabled("sql_userinput"));
    assertFalse(applied.isAlgorithmEnabled("deleteFile_userinput"));
    assertFalse(applied.outsideRequestBlocks);
  }

  @Test
  void conflictingAliasSwitchesInSameDocumentFailSafeToDisabled() {
    ControlDocument.Parsed parsed =
        ControlDocument.parse(
            "{\"mode\":\"block\",\"algorithms\":{"
                + "\"command_userinput\":false,"
                + "\"java8_command_execution_shell_meta\":true}}");
    ControlSnapshot snap = ControlSnapshot.startup(StartupSettings.Mode.BLOCK).apply(parsed,
        ControlSnapshot.startup(StartupSettings.Mode.BLOCK));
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
            "{\"mode\":\"block\",\"algorithms\":{\"java11_command_execution_shell_meta\":false}}");
    ControlSnapshot cmdDisabled = startup.apply(disableCmd, startup);
    Decision primSuppressed =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("command_userinput", "request_shell_syntax"),
            cmdDisabled,
            DecisionCore.RequestEvidence.forPrimary(true, false, true, true));
    Decision bpSuppressed =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled("java8_command_execution_shell_meta", "request_shell_syntax"),
            cmdDisabled,
            DecisionCore.RequestEvidence.forBackport(true, false, true));
    assertTrue(primSuppressed.suppressed());
    assertTrue(bpSuppressed.suppressed());
    assertEquals("command_userinput", primSuppressed.canonicalAlgorithm);
    assertEquals("command_userinput", bpSuppressed.canonicalAlgorithm);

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

  @Test
  void preservesDetectorBlockActionForUncontrolledPrimaryFindings() {
    ControlSnapshot unsetMode = ControlSnapshot.startup(null, false, true);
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
    ControlSnapshot unsetOutsideLog = ControlSnapshot.startup(null, false, false);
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
    ControlSnapshot monitor = ControlSnapshot.startup(StartupSettings.Mode.MONITOR, false, true);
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

  @Test
  void disablingCommandCommonDoesNotSuppressOtherCommandExploitPrimitiveBases() {
    ControlSnapshot startup = ControlSnapshot.startup(StartupSettings.Mode.BLOCK, false, true);
    ControlSnapshot cmdCommonDisabled =
        startup.apply(
            ControlDocument.parse("{\"mode\":\"block\",\"algorithms\":{\"command_common\":false}}"),
            startup);

    // command_arguments maps to command_common -> suppressed.
    assertTrue(
        DecisionCore.decide(
                DecisionCore.Finding.uncontrolled(
                    "java8_command_execution_exploit_primitive", "command_arguments"),
                cmdCommonDisabled,
                DecisionCore.RequestEvidence.forBackport(true, false, false))
            .suppressed());

    // Distinct bases under command_execution_exploit_primitive are NOT suppressed by command_common=false.
    for (String basis :
        new String[] {
          "remote_bean_init_dispatch",
          "configured_listener",
          "expression_evaluation",
          "script_evaluation",
          "search_script_evaluation",
          "object_deserialization",
          "xml_deserialization",
          "database_stack",
        }) {
      Decision decision =
          DecisionCore.decide(
              DecisionCore.Finding.uncontrolled("java8_command_execution_exploit_primitive", basis),
              cmdCommonDisabled,
              DecisionCore.RequestEvidence.forBackport(true, false, false));
      assertTrue(decision.blocks(), "command_common=false must not suppress " + basis);
    }

    // Disabling command_spring_remote_init specifically suppresses remote_bean_init_dispatch.
    ControlSnapshot springDisabled =
        startup.apply(
            ControlDocument.parse(
                "{\"mode\":\"block\",\"algorithms\":{\"command_spring_remote_init\":false}}"),
            startup);
    assertTrue(
        DecisionCore.decide(
                DecisionCore.Finding.uncontrolled(
                    "java8_command_execution_exploit_primitive", "remote_bean_init_dispatch"),
                springDisabled,
                DecisionCore.RequestEvidence.forBackport(true, false, false))
            .suppressed());
    assertTrue(
        DecisionCore.decide(
                DecisionCore.Finding.uncontrolled(
                    "java8_command_execution_exploit_primitive", "command_arguments"),
                springDisabled,
                DecisionCore.RequestEvidence.forBackport(true, false, false))
            .blocks());
  }

  @Test
  void searchScriptEvaluationUsesTheScriptEvaluationCanonicalId() {
    assertEquals(
        DecisionCore.basisSpecificAlgorithm(
            "java8_command_execution_exploit_primitive", "script_evaluation"),
        DecisionCore.basisSpecificAlgorithm(
            "java8_command_execution_exploit_primitive", "search_script_evaluation"));
  }
}
