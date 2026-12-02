package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import static io.ohmyrasp.agent.rules.request.RequestExpressionRules.dangerousExpressionHeader;
import static io.ohmyrasp.agent.rules.request.RequestExpressionRules.safeExpressionParameterNamePrefix;
import static io.ohmyrasp.agent.rules.request.RequestExpressionRules.dangerousRequestExpressionValue;
import static io.ohmyrasp.agent.rules.request.RequestExpressionRules.requestExpressionParameterEngine;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.DetectorStrings.normalizeParameterName;
import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;
import static io.ohmyrasp.agent.detect.RequestDecoding.pathVariants;
import static io.ohmyrasp.agent.detect.RequestTemplateDetector.isDangerousTemplateParameterValue;
import static io.ohmyrasp.agent.detect.RequestTemplateDetector.templateParameterEngine;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** Expression-bearing parameters, headers, paths, patches and spatial filters. */
final class RequestExpressionDetector {

  private static final Pattern OGC_XPATH_CONTROL_PATH =
      Pattern.compile("(?i)(?:^|/)(?:ows|wfs|wms|wps)(?:[;/]|/|$)");

  private static final Pattern OGC_FILTER_SQL_INJECTION_VALUE =
      Pattern.compile(
          "(?is)(?:--|/\\*|\\bunion\\s+(?:all\\s+)?select\\b|\\bcast\\s*\\(\\s*\\(?\\s*\\(?\\s*select\\b|\\bselect\\b.{0,160}\\b(?:version|current_database|database|user)\\s*\\(|\\b(?:pg_sleep|sleep|benchmark)\\s*\\()");

  private static final Pattern OGNL_DELEGATED_PARAMETER_DOT =
      Pattern.compile(
          "(?is)\\.\\s*findValue\\s*\\(\\s*#parameters\\.([A-Za-z0-9_.-]{1,80})\\b");

  private static final Pattern OGNL_DELEGATED_PARAMETER_BRACKET =
      Pattern.compile(
          "(?is)\\.\\s*findValue\\s*\\(\\s*#parameters\\s*\\[\\s*['\"]([A-Za-z0-9_.-]{1,80})['\"]\\s*\\]");

  private static final Set<String> REQUEST_EXPRESSION_PARAMETER_NAMES =
      Set.of(
          "expression",
          "expr",
          "spel",
          "ognl",
          "routingexpression",
          "script",
          "valueexpression",
          "querystring",
          "responsetype");

  private static final Set<String> OGC_XPATH_EXPRESSION_PARAMETERS =
      Set.of("valuereference", "propertyname");

  private static final Set<String> OGC_FILTER_SQL_PARAMETERS =
      Set.of("cqlfilter", "ecqlfilter", "filter");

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
    if (expressionHeader != null) return Optional.of(RequestValues.finding(expressionHeader, redactExpressionHeaderRequest(request)));
    return Optional.empty();
  }

  static Optional<Detection> parametersAndPath(RequestContext request) {
    var expressionParameter = RequestExpressionRules.expressionParameter(request);
    if (expressionParameter != null) return Optional.of(RequestValues.finding(expressionParameter, redactExpressionParameterRequest(request)));
    var jsonPatchExpression = RequestExpressionRules.jsonPatchExpression(request);
    if (jsonPatchExpression != null) return Optional.of(RequestValues.finding(jsonPatchExpression, request));
    var expressionParameterName = RequestExpressionRules.expressionParameterName(request);
    if (expressionParameterName != null) return Optional.of(RequestValues.finding(expressionParameterName, redactExpressionParameterNameRequest(request)));
    var expressionPath = RequestExpressionRules.expressionPath(request);
    if (expressionPath != null) return Optional.of(RequestValues.finding(expressionPath, redactExpressionPathRequest(request)));
    return Optional.empty();
  }

  static Optional<Detection> spatialFilter(RequestContext request) {
    Optional<OgcFilterSqlInjectionMatch> ogcFilterSqlInjection = ogcFilterSqlInjection(request);
    if (ogcFilterSqlInjection.isPresent()) {
      OgcFilterSqlInjectionMatch match = ogcFilterSqlInjection.orElseThrow();
      RequestContext redactedRequest = redactOgcFilterSqlInjectionRequest(request);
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

  private static RequestContext redactExpressionHeaderRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var headers = new LinkedHashMap<String, String>();
    for (var field : request.headers().entrySet()) {
      var name = field.getKey();
      var value = field.getValue();
      if (dangerousExpressionHeader(name, value)) {
        headers.put(name, "[redacted]");
        continue;
      }
      headers.put(name, value);
    }
    return new RequestContext(
        request.method(), request.uri(), request.query(), request.parameters(), headers);
  }

  private static Optional<String> delegatedOgnlParameterName(String value) {
    String decoded = percentDecode(value);
    var dotMatcher = OGNL_DELEGATED_PARAMETER_DOT.matcher(decoded);
    if (dotMatcher.find()) {
      return Optional.of(dotMatcher.group(1));
    }
    var bracketMatcher = OGNL_DELEGATED_PARAMETER_BRACKET.matcher(decoded);
    if (bracketMatcher.find()) {
      return Optional.of(bracketMatcher.group(1));
    }
    return Optional.empty();
  }

  private static boolean hasDangerousDelegatedExpressionTarget(
      RequestContext request, String targetName) {
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!entry.getKey().equals(targetName)) {
        continue;
      }
      for (String targetValue : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        if (dangerousDelegatedExpressionTargetValue(request, targetName, targetValue)) {
          return true;
        }
      }
    }
    return false;
  }

  private static boolean dangerousDelegatedExpressionTargetValue(
      RequestContext request, String targetName, String targetValue) {
    if (targetValue == null || targetValue.isBlank()) {
      return false;
    }
    String expressionEngine = requestExpressionParameterEngine(targetValue);
    if (!expressionEngine.isBlank()
        && dangerousRequestExpressionValue(expressionEngine, targetValue)) {
      return true;
    }
    String templateEngine = templateParameterEngine(request, targetName, targetValue);
    return isDangerousTemplateParameterValue(templateEngine, targetValue);
  }

  private static boolean isRequestExpressionParameterContext(String name, String engine) {
    return isRequestExpressionParameterContext(null, name, engine);
  }

  private static boolean isRequestExpressionParameterContext(
      RequestContext request, String name, String engine) {
    if ("xpath".equals(engine)) {
      return isOgcXPathExpressionContext(request, name);
    }
    if ("ognl".equals(engine)) {
      return true;
    }
    String normalized = normalizeParameterName(name);
    return REQUEST_EXPRESSION_PARAMETER_NAMES.contains(normalized)
        || normalized.endsWith("expression")
        || normalized.endsWith("script");
  }

  private static boolean isOgcXPathExpressionContext(RequestContext request, String name) {
    String normalizedName = normalizeParameterName(name);
    return OGC_XPATH_EXPRESSION_PARAMETERS.contains(normalizedName)
        && ogcXPathRequestContext(request);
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
      if (!isOgcFilterSqlParameter(entry.getKey())) {
        continue;
      }
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        if (dangerousOgcFilterSqlValue(value)) {
          return Optional.of(new OgcFilterSqlInjectionMatch(entry.getKey(), value.length()));
        }
      }
    }
    return Optional.empty();
  }

  private static boolean isOgcFilterSqlParameter(String name) {
    return OGC_FILTER_SQL_PARAMETERS.contains(normalizeParameterName(name));
  }

  private static boolean dangerousOgcFilterSqlValue(String value) {
    if (value == null || value.isBlank()) {
      return false;
    }
    String decoded = percentDecode(value);
    return OGC_FILTER_SQL_INJECTION_VALUE.matcher(decoded).find();
  }

  private static RequestContext redactOgcFilterSqlInjectionRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      if (!isOgcFilterSqlParameter(name)) {
        parameters.put(name, values == null ? List.of() : values);
        continue;
      }
      var redactedValues = new ArrayList<String>();
      for (String value : values == null ? List.<String>of() : values) {
        redactedValues.add(
            value != null && dangerousOgcFilterSqlValue(value) ? "[redacted]" : value);
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactOgcFilterSqlInjectionQuery(request.query()),
        parameters,
        request.headers(),
        request.body());
  }

  private static String redactOgcFilterSqlInjectionQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = parts[i].substring(0, separator);
      String value = percentDecode(parts[i].substring(separator + 1));
      if (isOgcFilterSqlParameter(percentDecode(name)) && dangerousOgcFilterSqlValue(value)) {
        parts[i] = name + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static RequestContext redactExpressionParameterRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    Set<String> delegatedExpressionParameters = delegatedExpressionParameterNames(request);
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      var redactedValues = new ArrayList<String>();
      for (String value : values == null ? List.<String>of() : values) {
        String engine = requestExpressionParameterEngine(value);
        redactedValues.add(
            delegatedExpressionParameters.contains(name)
                    || (isRequestExpressionParameterContext(request, name, engine)
                        && dangerousRequestExpressionValue(engine, value))
                ? "[redacted]"
                : value);
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactExpressionParameterQuery(request, delegatedExpressionParameters),
        parameters,
        request.headers());
  }

  private static Set<String> delegatedExpressionParameterNames(RequestContext request) {
    if (request == null || request.parameters().isEmpty()) {
      return Set.of();
    }
    var names = new LinkedHashSet<String>();
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        if (!"ognl".equals(requestExpressionParameterEngine(value))) {
          continue;
        }
        Optional<String> delegatedTargetName = delegatedOgnlParameterName(value);
        if (delegatedTargetName.isEmpty()) {
          continue;
        }
        String targetName = delegatedTargetName.orElseThrow();
        if (!hasDangerousDelegatedExpressionTarget(request, targetName)) {
          continue;
        }
        names.add(entry.getKey());
        names.add(targetName);
      }
    }
    return Set.copyOf(names);
  }

  private static String redactExpressionParameterQuery(
      RequestContext request, Set<String> delegatedExpressionParameters) {
    String query = request.query();
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String value = percentDecode(parts[i].substring(separator + 1));
      String engine = requestExpressionParameterEngine(value);
      String name = percentDecode(parts[i].substring(0, separator));
      if (delegatedExpressionParameters.contains(name)
          || (isRequestExpressionParameterContext(request, name, engine)
              && dangerousRequestExpressionValue(engine, value))) {
        parts[i] = parts[i].substring(0, separator) + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static RequestContext redactExpressionParameterNameRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      String engine = requestExpressionParameterEngine(name);
      String safeName =
          !engine.isBlank() && dangerousRequestExpressionValue(engine, name)
              ? safeExpressionParameterName(name)
              : name;
      parameters.put(safeName, values == null ? List.of() : values);
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactExpressionParameterNameQuery(request.query()),
        parameters,
        request.headers());
  }

  private static String redactExpressionParameterNameQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      String rawName = separator < 0 ? parts[i] : parts[i].substring(0, separator);
      String engine = requestExpressionParameterEngine(rawName);
      if (!engine.isBlank() && dangerousRequestExpressionValue(engine, rawName)) {
        parts[i] = safeExpressionParameterName(rawName) + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static String safeExpressionParameterName(String name) {
    String prefix = safeExpressionParameterNamePrefix(name);
    return prefix.isBlank() ? "[redacted]" : prefix + "[redacted]";
  }

  private static RequestContext redactExpressionPathRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    return new RequestContext(
        request.method(),
        redactExpressionPathUri(request.uri()),
        request.query(),
        request.parameters(),
        request.headers());
  }

  private static String redactExpressionPathUri(String uri) {
    if (uri == null || uri.isBlank()) {
      return uri == null ? "" : uri;
    }
    for (String variant : pathVariants(uri)) {
      String engine = requestExpressionParameterEngine(variant);
      if (!engine.isBlank() && dangerousRequestExpressionValue(engine, variant)) {
        return "/[redacted]";
      }
    }
    return uri;
  }
}
