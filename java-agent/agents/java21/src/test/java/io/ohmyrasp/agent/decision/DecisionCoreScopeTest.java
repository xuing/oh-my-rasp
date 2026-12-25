package io.ohmyrasp.agent.decision;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.decision.DecisionCore.PolicyAction;
import io.ohmyrasp.agent.rules.OutsideRequest;
import org.junit.jupiter.api.Test;

/** Block-scope classes of the corpus false-positive rules and the policy exception for alert-only findings. */
final class DecisionCoreScopeTest {
  private static final ControlSnapshot BLOCK = ControlSnapshot.startup(StartupSettings.Mode.BLOCK);

  @Test
  void compilationsAndScriptEvaluationAreRequestOnlyOutsideARequest() {
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("java_compile_runtime", null));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("script_runtime", "script_evaluation"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("script_runtime", "script_service"));
  }

  @Test
  void writeAndXxeDecisionBasesSelectTheRequestOnlyCases() {
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("writeFile_script", "path_traversal"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("writeFile_script", "webroot_script"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("writeFile_script", "deployment_artifact"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("writeFile_script", "source_webroot"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("xxe_protocol", "local_entity"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("xxe_protocol", "parser_url_open"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("xxe_protocol", "protected_host_entity"));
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
          decide("writeFile_script", basis, PolicyAction.UNCONTROLLED, false, true, true).outcome, basis);
    }
    for (String basis : new String[] {"deployment_artifact", "source_webroot"}) {
      assertEquals(Decision.Outcome.LOG,
          decide("writeFile_script", basis, PolicyAction.UNCONTROLLED, false, true, true).outcome, basis);
    }
    assertEquals(Decision.Outcome.LOG,
        decide("xxe_protocol", "local_entity", PolicyAction.UNCONTROLLED, false, true, true).outcome);
    assertEquals(Decision.Outcome.LOG,
        decide("xxe_protocol", "parser_url_open", PolicyAction.UNCONTROLLED, false, true, true).outcome);
    assertEquals(Decision.Outcome.BLOCK,
        decide("xxe_protocol", "protected_host_entity", PolicyAction.UNCONTROLLED, false, true, true).outcome);
    for (String basis : new String[] {"path_traversal", "webroot_script", "deployment_artifact", "source_webroot"}) {
      assertEquals(Decision.Outcome.BLOCK,
          decide("writeFile_script", basis, PolicyAction.UNCONTROLLED, true, false, false).outcome, basis);
    }
    assertEquals(Decision.Outcome.BLOCK,
        decide("xxe_protocol", "local_entity", PolicyAction.UNCONTROLLED, true, false, false).outcome);
    assertEquals(Decision.Outcome.BLOCK,
        decide("xxe_protocol", "parser_url_open", PolicyAction.UNCONTROLLED, true, false, false).outcome);
  }

  @Test
  void scriptEvaluationStaysRequestOnlyOutsideARequest() {
    assertEquals(Decision.Outcome.LOG,
        decide("script_runtime", "script_evaluation", PolicyAction.UNCONTROLLED, false, true, false).outcome);
    assertEquals(Decision.Outcome.BLOCK,
        decide("script_runtime", "script_service", PolicyAction.UNCONTROLLED, false, true, false).outcome);
  }

  @Test
  void anAlertOnlyFindingBlocksOnlyWhenAPolicySelectsItWithBlock() {
    for (String rule : new String[] {"fileUpload_multipart_html", "request_default_credential"}) {
      assertEquals(
          Decision.Outcome.LOG,
          decide(rule, null, PolicyAction.UNCONTROLLED, true, true, true).outcome,
          rule + " uncontrolled");
      assertEquals(
          Decision.Outcome.LOG,
          decide(rule, null, PolicyAction.LOG, true, true, true).outcome,
          rule + " policy log");
      assertEquals(
          Decision.Outcome.BLOCK,
          decide(rule, null, PolicyAction.BLOCK, true, false, false).outcome,
          rule + " policy block");
    }
  }

  private static Decision decide(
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
}
