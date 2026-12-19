package io.ohmyrasp.agent.decision;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.decision.DecisionCore.PolicyAction;
import io.ohmyrasp.agent.rules.OutsideRequest;
import org.junit.jupiter.api.Test;

/** Block-scope classes of the corpus false-positive rules and the policy exception for alert-only findings. */
final class Java8DecisionCoreScopeTest {
  private static final ControlSnapshot BLOCK = ControlSnapshot.startup(StartupSettings.Mode.BLOCK);

  @Test
  void compilationsAndScriptEvaluationAreRequestOnlyOutsideARequest() {
    for (String rule : new String[] {"java_compile_runtime", "java_compile_runtime_execution"}) {
      assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope(rule, null), rule);
    }
    assertEquals(
        OutsideRequest.REQUEST_ONLY,
        OutsideRequest.scope("command_execution_exploit_primitive", "script_evaluation"));
    assertEquals(
        OutsideRequest.CONTEXT,
        OutsideRequest.scope("command_execution_exploit_primitive", "search_script_evaluation"));
  }

  @Test
  void writeAndXxeDecisionBasesSelectTheRequestOnlyCases() {
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("file_script_write", "path_traversal"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("file_script_write", "webroot_script"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("file_script_write", "deployment_artifact"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("file_script_write", "source_webroot"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("xxe_external_entity_protocol", "local_entity"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("xxe_external_entity_protocol", "parser_url_open"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("xxe_external_entity_protocol", "protected_host_entity"));
  }

  @Test
  void uploadHtmlAndDefaultCredentialsAreAlertOnlyEverywhere() {
    for (String rule : new String[] {"fileUpload_multipart_html", "request_default_credential"}) {
      assertEquals(OutsideRequest.ALERT_ONLY, OutsideRequest.scope(rule, null), rule);
    }
    assertFalse(OutsideRequest.mayBlock(OutsideRequest.ALERT_ONLY, true, true));
    assertFalse(OutsideRequest.mayBlock(OutsideRequest.ALERT_ONLY, false, true));
  }

  @Test
  void writeAndXxeScopesDecideOutsideARequestAndRequestEvidenceBlocks() {
    for (String basis : new String[] {"path_traversal", "webroot_script"}) {
      assertEquals(Decision.Outcome.BLOCK,
          primary("file_script_write", basis, PolicyAction.UNCONTROLLED, false, true, true).outcome, basis);
    }
    for (String basis : new String[] {"deployment_artifact", "source_webroot"}) {
      assertEquals(Decision.Outcome.LOG,
          primary("file_script_write", basis, PolicyAction.UNCONTROLLED, false, true, true).outcome, basis);
    }
    assertEquals(Decision.Outcome.LOG,
        primary("xxe_external_entity_protocol", "local_entity", PolicyAction.UNCONTROLLED, false, true, true).outcome);
    assertEquals(Decision.Outcome.LOG,
        primary("xxe_external_entity_protocol", "parser_url_open", PolicyAction.UNCONTROLLED, false, true, true).outcome);
    assertEquals(Decision.Outcome.BLOCK,
        primary("xxe_external_entity_protocol", "protected_host_entity", PolicyAction.UNCONTROLLED, false, true, true).outcome);
    for (String basis : new String[] {"path_traversal", "webroot_script", "deployment_artifact", "source_webroot"}) {
      assertEquals(Decision.Outcome.BLOCK,
          primary("file_script_write", basis, PolicyAction.UNCONTROLLED, true, false, false).outcome, basis);
    }
    assertEquals(Decision.Outcome.BLOCK,
        primary("xxe_external_entity_protocol", "local_entity", PolicyAction.UNCONTROLLED, true, false, false).outcome);
    assertEquals(Decision.Outcome.BLOCK,
        primary("xxe_external_entity_protocol", "parser_url_open", PolicyAction.UNCONTROLLED, true, false, false).outcome);
  }

  @Test
  void scriptEvaluationStaysRequestOnlyOutsideARequest() {
    Decision scripted = primary(
        "java8_command_execution_exploit_primitive", "script_evaluation", PolicyAction.UNCONTROLLED, false, true, false);

    assertEquals(Decision.Outcome.LOG, scripted.outcome);
    assertEquals(Decision.Outcome.BLOCK,
        primary("java8_command_execution_exploit_primitive", "search_script_evaluation", PolicyAction.UNCONTROLLED, false, true, false).outcome);
  }

  @Test
  void anAlertOnlyFindingBlocksOnlyWhenAPrimaryPolicySelectsItWithBlock() {
    for (String rule : new String[] {"fileUpload_multipart_html", "request_default_credential"}) {
      assertEquals(
          Decision.Outcome.LOG,
          primary(rule, null, PolicyAction.UNCONTROLLED, true, true, true).outcome,
          rule + " uncontrolled");
      assertEquals(
          Decision.Outcome.LOG,
          primary(rule, null, PolicyAction.LOG, true, true, true).outcome,
          rule + " policy log");
      assertEquals(
          Decision.Outcome.BLOCK,
          primary(rule, null, PolicyAction.BLOCK, true, false, false).outcome,
          rule + " policy block");
      assertEquals(
          Decision.Outcome.LOG,
          backport(rule, null, true).outcome,
          rule + " backport");
    }
  }

  private static Decision primary(
      String algorithm,
      String basis,
      PolicyAction policy,
      boolean inRequest,
      boolean legacyBlock,
      boolean forceBlock) {
    return DecisionCore.decide(
        new DecisionCore.Finding(algorithm, basis, false, policy, true),
        BLOCK,
        DecisionCore.RequestEvidence.forPrimary(inRequest, false, legacyBlock, forceBlock));
  }

  private static Decision backport(String algorithm, String basis, boolean inRequest) {
    return DecisionCore.decide(
        DecisionCore.Finding.uncontrolled(algorithm, basis),
        BLOCK,
        DecisionCore.RequestEvidence.forBackport(inRequest, false, true));
  }
}
