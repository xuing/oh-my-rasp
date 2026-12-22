package io.ohmyrasp.agent.rules.request;

import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.util.Redaction;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Shared request-entry and request-body evaluator uniting primary and backport HTTP request rules
 * in a single plain Java 8, zero-{@code invokedynamic} chain.
 */
public final class SharedRequestEvaluator {
  /** The rules that show one marker for a parameter they withhold a value of, however many values it has. */
  private static final Set<String> ONE_MARKER =
      RequestTextUtil.setOf(
          "request_default_credential",
          "request_debug_process_launch",
          "request_template_source",
          "request_remote_content_stream",
          "request_remote_import_script_write",
          "request_repository_webroot_write");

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

  /**
   * {@code request} as a finding of the request rule {@code family} reports on it, in its event and to the decision
   * model: the marker in place of each value the rule decides on, in the parameters, the query, the headers and the
   * path, and no body. Each rule class says what its rules withhold.
   */
  public static HttpRequestInput reported(String family, HttpRequestView request) {
    Set<String> delegated = "request_expression_parameter".equals(family)
        ? RequestExpressionRules.delegatedExpressionParameters(request) : Collections.<String>emptySet();
    Map<String, List<String>> parameters = new LinkedHashMap<String, List<String>>();
    for (Map.Entry<String, List<String>> field : request.parameters().entrySet()) {
      String name = field.getKey();
      List<String> values = new ArrayList<String>(field.getValue());
      boolean withheld = false;
      for (int i = 0; i < values.size(); i++) {
        if (delegated.contains(name) || withholds(family, request, name, values.get(i))) {
          values.set(i, Redaction.MARKER);
          withheld = true;
        }
      }
      parameters.put(reportedName(family, name),
          withheld && ONE_MARKER.contains(family) ? Collections.singletonList(Redaction.MARKER) : values);
    }
    String[] pieces = request.query().split("&", -1);
    StringBuilder query = new StringBuilder(request.query().length());
    for (int i = 0; i < pieces.length; i++) {
      int separator = pieces[i].indexOf('=');
      String written = separator < 0 ? pieces[i] : pieces[i].substring(0, separator);
      String name = formDecoded(written);
      String value = separator < 0 ? "" : formDecoded(pieces[i].substring(separator + 1));
      String shown = reportedName(family, name);
      query.append(i == 0 ? "" : "&").append(delegated.contains(name) || withholds(family, request, name, value)
          ? (shown.equals(name) ? written : shown) + "=" + Redaction.MARKER : pieces[i]);
    }
    Map<String, String> headers = new LinkedHashMap<String, String>();
    for (Map.Entry<String, String> header : request.headers().entrySet()) {
      headers.put(header.getKey(), reportedHeader(family, header.getKey(), header.getValue()));
    }
    String uri = "request_expression_path".equals(family) ? "/" + Redaction.MARKER : request.uri();
    return new HttpRequestInput(request.method(), uri, query.toString(), parameters, headers, "");
  }

  private static boolean withholds(String family, HttpRequestView request, String name, String value) {
    return RequestCredentialRules.withholds(family, name, value)
        || RequestConfigPayloadRules.withholds(family, request, name, value)
        || RequestExpressionRules.withholds(family, request, name, value);
  }

  private static String reportedHeader(String family, String name, String value) {
    if (RequestCredentialRules.withholdsHeader(family, name)) {
      return EventRedactor.redactHeaderValue(name, value);
    }
    return RequestExpressionRules.withholdsHeader(family, name, value) ? Redaction.MARKER : value;
  }

  /** A parameter's name without the expression its rule found in it. */
  private static String reportedName(String family, String name) {
    return "request_expression_parameter_name".equals(family) && RequestExpressionRules.expressionName(name)
        ? RequestExpressionRules.safeExpressionParameterNamePrefix(name) + Redaction.MARKER : name;
  }

  /** A name or value of the query as a container decodes it. */
  private static String formDecoded(String text) {
    return RequestTextUtil.percentDecode(text.replace('+', ' '));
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
