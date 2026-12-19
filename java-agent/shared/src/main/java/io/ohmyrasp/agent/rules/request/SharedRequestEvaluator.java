package io.ohmyrasp.agent.rules.request;

import java.util.ArrayList;
import java.util.List;

/**
 * Shared request-entry and request-body evaluator uniting primary and backport HTTP request rules
 * in a single plain Java 8, zero-{@code invokedynamic} chain.
 */
public final class SharedRequestEvaluator {
  private SharedRequestEvaluator() {}

  /**
   * Evaluates the shared request-entry rules in chain order, returning the first match that is not alert-only,
   * or null. An alert-only match (one whose {@link OutsideRequest} scope is ALERT_ONLY, such as the default
   * credential rule) never ends the chain: it is collected for its own log event and the evaluation continues
   * exactly as if that rule had not matched.
   */
  public static RequestRuleMatch evaluateEntry(HttpRequestView request) {
    for (RequestRuleMatch match : evaluateEntryChain(request)) {
      if (!alertOnly(match)) {
        return match;
      }
    }
    return null;
  }

  /**
   * The entry chain's matches up to and including the first non-alert-only one, in chain order: every leading
   * alert-only match (each owed its own log event) and then the match that decides the request, when there is one.
   */
  public static List<RequestRuleMatch> evaluateEntryChain(HttpRequestView request) {
    List<RequestRuleMatch> out = new ArrayList<RequestRuleMatch>(2);
    if (request == null || !request.active()) {
      return out;
    }
    runChain(request, out, true);
    return out;
  }

  /** Whether the match's rule is alert-only: recorded wherever it is seen, never ending the chain, never blocking. */
  public static boolean alertOnly(RequestRuleMatch match) {
    return match != null
        && io.ohmyrasp.agent.rules.OutsideRequest.scope(match.family, match.detailValue == null ? null : basisOf(match))
            == io.ohmyrasp.agent.rules.OutsideRequest.ALERT_ONLY;
  }

  private static String basisOf(RequestRuleMatch match) {
    return match.evidence.get("decision_basis");
  }

  /**
   * Evaluates every shared request/body rule in chain order so an earlier finding never hides a
   * later body finding.
   */
  public static List<RequestRuleMatch> evaluateAll(HttpRequestView request) {
    List<RequestRuleMatch> out = new ArrayList<RequestRuleMatch>(2);
    if (request == null || !request.active()) {
      return out;
    }
    runChain(request, out, false);
    return out;
  }

  private static boolean add(List<RequestRuleMatch> out, boolean firstOnly, RequestRuleMatch match) {
    if (match == null) {
      return false;
    }
    out.add(match);
    return firstOnly && !alertOnly(match);
  }

  private static void runChain(
      HttpRequestView request, List<RequestRuleMatch> out, boolean firstOnly) {
    if (add(out, firstOnly, RequestCredentialRules.serializedClientState(request))) return;
    if (add(out, firstOnly, RequestCredentialRules.defaultCredential(request))) return;
    if (add(out, firstOnly, RequestCredentialRules.emptyCredentialBypass(request))) return;
    if (add(out, firstOnly, RequestCredentialRules.javaBeanPollution(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.schedulerShellJob(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.dynamicScriptConfig(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.templateLoaderEnable(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.messageSelectorExpression(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.expressionHeader(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.jndiLookup(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.templateParameter(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.expressionParameter(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.jsonPatchExpression(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.expressionParameterName(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.expressionPath(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.xxePayload(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.typedParameterDeserialization(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.xmlPolymorphicGadget(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.remoteContentStream(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.remoteImportScriptWrite(request))) return;
    if (add(out, firstOnly, RequestConfigPayloadRules.repositoryWebrootWrite(request))) return;
    if (add(out, firstOnly, RequestExpressionRules.plotCommandInjection(request))) return;
    if (add(out, firstOnly, RequestCredentialRules.setupStateReset(request))) return;
    if (add(out, firstOnly, RequestCredentialRules.serverSideScriptPut(request))) return;
    add(out, firstOnly, RequestCredentialRules.uploadFilenameOverride(request));
  }
}
