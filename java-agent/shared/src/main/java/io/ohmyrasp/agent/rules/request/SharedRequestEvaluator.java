package io.ohmyrasp.agent.rules.request;

import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.util.Redaction;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** What the finding of a request rule shows of its request: the values the rule decided on are withheld. */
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
    return new HttpRequestInput(request.method(), uri, query.toString(), parameters, headers);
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
}
