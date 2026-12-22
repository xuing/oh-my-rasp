package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import static io.ohmyrasp.agent.rules.request.RequestExpressionRules.OGC_FILTER_PARAMETERS;
import static io.ohmyrasp.agent.rules.request.RequestExpressionRules.OGC_FILTER_SQL;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.DetectorStrings.normalizeParameterName;
import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** Expression-bearing parameters, headers, paths, patches and spatial filters. */
final class RequestExpressionDetector {

  private static final Pattern OGC_XPATH_CONTROL_PATH =
      Pattern.compile("(?i)(?:^|/)(?:ows|wfs|wms|wps)(?:[;/]|/|$)");

  private static final Set<String> OGC_XPATH_SERVICES = Set.of("wfs", "wms", "wps", "ows");

  private static final Set<String> OGC_XPATH_REQUESTS =
      Set.of(
          "getpropertyvalue",
          "getfeature",
          "getmap",
          "getfeatureinfo",
          "getlegendgraphic",
          "execute");

  private RequestExpressionDetector() {}

  static Optional<Detection> header(RequestContext request) {
    var expressionHeader = RequestExpressionRules.expressionHeader(request);
    if (expressionHeader != null) return Optional.of(RequestValues.finding(expressionHeader, request));
    return Optional.empty();
  }

  static Optional<Detection> parametersAndPath(RequestContext request) {
    var expressionParameter = RequestExpressionRules.expressionParameter(request);
    if (expressionParameter != null) return Optional.of(RequestValues.finding(expressionParameter, request));
    var jsonPatchExpression = RequestExpressionRules.jsonPatchExpression(request);
    if (jsonPatchExpression != null) return Optional.of(RequestValues.finding(jsonPatchExpression, request));
    var expressionParameterName = RequestExpressionRules.expressionParameterName(request);
    if (expressionParameterName != null) return Optional.of(RequestValues.finding(expressionParameterName, request));
    var expressionPath = RequestExpressionRules.expressionPath(request);
    if (expressionPath != null) return Optional.of(RequestValues.finding(expressionPath, request));
    return Optional.empty();
  }

  static Optional<Detection> spatialFilter(RequestContext request) {
    Optional<OgcFilterSqlInjectionMatch> ogcFilterSqlInjection = ogcFilterSqlInjection(request);
    if (ogcFilterSqlInjection.isPresent()) {
      OgcFilterSqlInjectionMatch match = ogcFilterSqlInjection.orElseThrow();
      RequestContext redactedRequest = RequestValues.reported("request_ogc_filter_sql_injection", request);
      return Optional.of(
          Detection.log(
              "request",
              "request_ogc_filter_sql_injection",
              90,
              "Request OGC filter carries a SQL control expression",
              redactedRequest,
              Map.of(
                  "parameter", match.parameter(),
                  "valueLength", String.valueOf(match.valueLength()),
                  "uri", abbreviate(request.uri()),
                  "method", request.method())));
    }
    return Optional.empty();
  }

  private record OgcFilterSqlInjectionMatch(String parameter, int valueLength) {}

  static boolean dangerousParserHeaderExpression(String engine, String value) {
    String compact = lower(value).replaceAll("\\s+", "");
    return "ognl".equals(engine)
        && compact.contains("%{")
        && (compact.contains("#context")
            || compact.contains("_memberaccess")
            || compact.contains("@java.lang.")
            || compact.contains("@ognl.")
            || compact.contains("processbuilder")
            || compact.contains("runtime"));
  }

  private static boolean ogcXPathRequestContext(RequestContext request) {
    if (request == null || !request.active()) {
      return false;
    }
    String uri = request.uri() == null ? "" : request.uri();
    if (OGC_XPATH_CONTROL_PATH.matcher(uri).find()) {
      return true;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      String normalizedName = normalizeParameterName(entry.getKey());
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        String normalizedValue = normalizeParameterName(value);
        if (normalizedName.equals("service") && OGC_XPATH_SERVICES.contains(normalizedValue)) {
          return true;
        }
        if (normalizedName.equals("request") && OGC_XPATH_REQUESTS.contains(normalizedValue)) {
          return true;
        }
      }
    }
    String body = lower(request.body());
    return body.contains("getpropertyvalue")
        || body.contains("valuereference")
        || body.contains("propertyname");
  }

  private static Optional<OgcFilterSqlInjectionMatch> ogcFilterSqlInjection(
      RequestContext request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return Optional.empty();
    }
    if (!ogcXPathRequestContext(request)) {
      return Optional.empty();
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!OGC_FILTER_PARAMETERS.contains(normalizeParameterName(entry.getKey()))) {
        continue;
      }
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        if (OGC_FILTER_SQL.matcher(percentDecode(value)).find()) {
          return Optional.of(new OgcFilterSqlInjectionMatch(entry.getKey(), value.length()));
        }
      }
    }
    return Optional.empty();
  }
}
