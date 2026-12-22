package io.ohmyrasp.agent.rules.request;

import static io.ohmyrasp.agent.rules.general.ExpressionSyntax.containsRuntimeExpressionPrimitive;
import static io.ohmyrasp.agent.rules.general.ExpressionSyntax.looksLikeScriptCommandExecution;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.abbreviate;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.decodeJavaUnicodeEscapes;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.decodeUnicodeEscapes;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.decodeXmlCharacterReferences;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.decodedVariants;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.isBlank;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.jsonConfigBody;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.jsonStringFields;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.lower;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizeHeaderName;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizeParameterName;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.parseJsonString;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.pathVariants;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.percentDecode;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.protocolOf;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.setOf;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.stripWrappingQuotes;

import io.ohmyrasp.agent.file.GeneratedScriptRules;
import io.ohmyrasp.agent.rules.request.RequestTextUtil.JsonStringField;
import io.ohmyrasp.agent.rules.request.RequestTextUtil.JsonStringToken;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared expression, JNDI, JSON Patch, STOMP selector, XXE, and plot-command request rules. Plain
 * Java 8 with zero {@code invokedynamic}.
 */
public final class RequestExpressionRules {
  private static final Pattern REQUEST_JNDI_LOOKUP =
      Pattern.compile("(?is)\\$\\{[^\\r\\n]{0,512}?jndi\\s*:\\s*([a-z][a-z0-9.+-]{0,20})://");
  private static final Pattern LOG4J_DEFAULT_LOOKUP =
      Pattern.compile("\\$\\{\\s*::-\\s*([a-z0-9])\\s*}");
  private static final Pattern LOG4J_CASE_LOOKUP =
      Pattern.compile("\\$\\{\\s*(?:lower|upper)\\s*:\\s*([a-z0-9])\\s*}");
  private static final Pattern LOG4J_ENV_LOOKUP =
      Pattern.compile("\\$\\{\\s*env\\s*:[^}:]{1,80}\\s*:-\\s*([a-z0-9])\\s*}");

  private static final Pattern EXPRESSION_BODY_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:service/(?:rest|extdirect)|repository|repositories|groups?|roles?|users?|admin|manage|management|config|settings)(?:[;/]|/|$)");

  private static final Pattern OGC_XPATH_CONTROL_PATH =
      Pattern.compile("(?i)(?:^|/)(?:ows|wfs|wms|wps)(?:[;/]|/|$)");

  private static final Pattern OGC_XPATH_XML_TEXT_FIELD =
      Pattern.compile(
          "(?is)<\\s*(?:[A-Za-z0-9_.-]+:)?(valueReference|propertyName)\\b[^>]*>(.*?)<\\s*/\\s*(?:[A-Za-z0-9_.-]+:)?\\1\\s*>");

  private static final Pattern OGNL_DELEGATED_PARAMETER_DOT =
      Pattern.compile("(?is)\\.\\s*findValue\\s*\\(\\s*#parameters\\.([A-Za-z0-9_.-]{1,80})\\b");

  private static final Pattern OGNL_DELEGATED_PARAMETER_BRACKET =
      Pattern.compile(
          "(?is)\\.\\s*findValue\\s*\\(\\s*#parameters\\s*\\[\\s*['\"]([A-Za-z0-9_.-]{1,80})['\"]\\s*\\]");

  private static final Pattern MESSAGE_SELECTOR_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:websocket|sockjs|stomp|message|messages|topic|queue|gs-guide-websocket)(?:[;/]|/|$)");

  private static final Pattern STOMP_COMMAND =
      Pattern.compile("(?im)(?:^|[\\r\\n])(?:CONNECT|SUBSCRIBE|SEND|MESSAGE|UNSUBSCRIBE)\\b");

  private static final Pattern STOMP_SELECTOR_HEADER =
      Pattern.compile("(?im)(?:^|[\\r\\n])selector\\s*:\\s*([^\\r\\n\\u0000]{1,1000})");

  private static final Pattern REQUEST_XXE_EXTERNAL_ENTITY =
      Pattern.compile(
          "(?is)<!\\s*DOCTYPE\\b.{0,4096}<!\\s*ENTITY\\b.{0,1024}\\b(?:SYSTEM|PUBLIC)\\b.{0,512}['\"]\\s*([a-z][a-z0-9.+-]{0,20}):");

  private static final Pattern PLOT_COMMAND_CONTROL_PATH =
      Pattern.compile("(?i)(?:^|/)(?:q|graph|graphs|plot|plots|chart|charts|render|query)(?:[;/]|/|$)");

  private static final Set<String> JNDI_LOOKUP_PROTOCOLS =
      setOf(
          "ldap",
          "ldaps",
          "rmi",
          "dns",
          "iiop",
          "iiopname",
          "corba",
          "corbaname",
          "corbaloc",
          "nis");

  private static final Set<String> JNDI_DRIVER_PARAMETER_NAMES =
      setOf("driver", "driverclass", "driverclassname", "jdbcdriver", "jdbcdriverclass");

  private static final Set<String> JNDI_REMOTE_URL_PARAMETER_NAMES =
      setOf(
          "url",
          "jdbcurl",
          "jndiurl",
          "providerurl",
          "javanamingproviderurl",
          "connectionurl",
          "datasourceurl");

  private static final Set<String> EXPRESSION_HEADER_NAMES =
      setOf(
          "springcloudfunctionroutingexpression",
          "spring.cloud.function.routingexpression",
          "routingexpression",
          "expression",
          "spel",
          "script");

  private static final Set<String> EXPRESSION_PARSER_HEADER_NAMES =
      setOf("contenttype", "contentdisposition");

  private static final Set<String> REQUEST_EXPRESSION_PARAMETER_NAMES =
      setOf(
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
      setOf("valuereference", "propertyname");

  private static final Set<String> OGC_XPATH_SERVICES = setOf("wfs", "wms", "wps", "ows");

  private static final Set<String> OGC_XPATH_REQUESTS =
      setOf("getpropertyvalue", "getfeature", "getmap", "getfeatureinfo", "getlegendgraphic", "execute");

  private static final Set<String> XXE_EXTERNAL_ENTITY_PROTOCOLS =
      setOf("file", "jar", "http", "https", "ftp", "gopher", "ldap", "rmi", "netdoc");

  private static final Set<String> PLOT_COMMAND_PARAMETERS =
      setOf("yrange", "y2range", "xrange", "x2range", "key");

  private static final Set<String> PLOT_CONTEXT_PARAMETERS =
      setOf("m", "start", "end", "wxh", "style", "grid", "json", "yrange", "y2range", "xrange", "x2range", "key");

  /** The names, as an engine normalizes them, of an OGC request's filter. */
  public static final Set<String> OGC_FILTER_PARAMETERS = setOf("cqlfilter", "ecqlfilter", "filter");

  /** SQL that an OGC filter has no use for. */
  public static final Pattern OGC_FILTER_SQL =
      Pattern.compile(
          "(?is)(?:--|/\\*|\\bunion\\s+(?:all\\s+)?select\\b|\\bcast\\s*\\(\\s*\\(?\\s*\\(?\\s*select\\b|\\bselect\\b.{0,160}\\b(?:version|current_database|database|user)\\s*\\(|\\b(?:pg_sleep|sleep|benchmark)\\s*\\()");

  private RequestExpressionRules() {}

  /** Whether the rule {@code family} withholds this value: see {@link SharedRequestEvaluator#reported}. */
  static boolean withholds(String family, HttpRequestView request, String name, String value) {
    switch (family) {
      case "request_jndi_lookup":
        // The request is searched for the selector only for a value that is a lookup's with one.
        return jndiParameterProtocol(name, value, true).length() > 0
            && jndiParameterProtocol(name, value, requestHasJndiDriverSelector(request)).length() > 0;
      case "request_expression_parameter":
        String engine = requestExpressionParameterEngine(value);
        return isRequestExpressionParameterContext(request, name, engine)
            && dangerousRequestExpressionValue(engine, value);
      case "request_expression_parameter_name":
        // What follows a name's expression may be the rest of it.
        return expressionName(name);
      case "request_ogc_filter_sql_injection":
        return OGC_FILTER_PARAMETERS.contains(normalizeParameterName(name).replace(".", ""))
            && OGC_FILTER_SQL.matcher(percentDecode(value)).find();
      case "request_xxe_payload":
        return xxePayloadScheme(value).length() > 0;
      case "request_plot_command_injection":
        return plotCommand(name, value);
      default:
        return false;
    }
  }

  /** {@link #withholds} for the value of a header. */
  static boolean withholdsHeader(String family, String name, String value) {
    return ("request_jndi_lookup".equals(family) && jndiLookupProtocol(value).length() > 0)
        || ("request_expression_header".equals(family) && dangerousExpressionHeader(name, value));
  }

  /**
   * The parameters that hand a dangerous expression to another one, and those others: the rule {@code
   * request_expression_parameter} withholds every value of both.
   */
  static Set<String> delegatedExpressionParameters(HttpRequestView request) {
    Set<String> names = new HashSet<String>();
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      for (String value : entry.getValue()) {
        String target = delegatedExpressionTarget(request, value);
        if (target != null) {
          names.add(entry.getKey());
          names.add(target);
        }
      }
    }
    return names;
  }

  public static RequestRuleMatch expressionHeader(HttpRequestView request) {
    if (request == null || !request.active() || request.headers().isEmpty()) {
      return null;
    }
    for (Map.Entry<String, String> entry : request.headers().entrySet()) {
      String header = entry.getKey();
      String value = entry.getValue();
      if (!dangerousExpressionHeader(header, value)) {
        continue;
      }
      String engine = expressionHeaderEngine(header, value);
      return new RequestRuleMatch(
          "request_expression_header",
          90,
          "Request header carries a runtime expression payload",
          "header",
          abbreviate(
              "uri="
                  + request.uri()
                  + " source=header parameter="
                  + header
                  + " engine="
                  + engine
                  + " expressionLength="
                  + (value == null ? 0 : value.length()),
              1200),
            "source", "header", "parameter", header, "engine", engine, "expressionLength", String.valueOf(value.length()));
    }
    return null;
  }

  public static RequestRuleMatch jndiLookup(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    boolean jndiDriverSelector = requestHasJndiDriverSelector(request);
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        String protocol = jndiParameterProtocol(entry.getKey(), value, jndiDriverSelector);
        if (protocol.length() > 0) {
          return new RequestRuleMatch(
              "request_jndi_lookup",
              95,
              "Request carries a JNDI lookup payload",
              "jndi",
              abbreviate(
                  "uri="
                      + request.uri()
                      + " source=parameter parameter="
                      + entry.getKey()
                      + " protocol="
                      + protocol
                      + " valueLength="
                      + (value == null ? 0 : value.length()),
                  1200),
            "source", "parameter", "parameter", entry.getKey(), "protocol", protocol, "valueLength", String.valueOf(value.length()));
        }
      }
    }
    for (Map.Entry<String, String> entry : request.headers().entrySet()) {
      String value = entry.getValue();
      String protocol = jndiLookupProtocol(value);
      if (protocol.length() > 0) {
        return new RequestRuleMatch(
            "request_jndi_lookup",
            95,
            "Request carries a JNDI lookup payload",
            "jndi",
            abbreviate(
                "uri="
                    + request.uri()
                    + " source=header parameter="
                    + entry.getKey()
                    + " protocol="
                    + protocol
                    + " valueLength="
                    + (value == null ? 0 : value.length()),
                1200),
            "source", "header", "parameter", entry.getKey(), "protocol", protocol, "valueLength", String.valueOf(value.length()));
      }
    }
    return null;
  }

  public static RequestRuleMatch messageSelectorExpression(HttpRequestView request) {
    if (request == null || !request.active() || isBlank(request.body())) {
      return null;
    }
    List<String> frames = messageSelectorFrames(request.body());
    for (int i = 0; i < frames.size(); i++) {
      String frame = frames.get(i);
      if (!stompSelectorContext(request, frame)) {
        continue;
      }
      Matcher matcher = STOMP_SELECTOR_HEADER.matcher(frame);
      while (matcher.find()) {
        String selector = matcher.group(1).trim();
        if (selector.length() == 0) {
          continue;
        }
        String engine = messageSelectorEngine(selector);
        if (engine.length() > 0 && dangerousRequestExpressionValue(engine, selector)) {
          return new RequestRuleMatch(
              "request_message_selector_expression",
              92,
              "Request message selector carries a runtime expression",
              "selector",
              abbreviate(
                  "uri="
                      + request.uri()
                      + " engine="
                      + engine
                      + " selectorLength="
                      + selector.length(),
                  1200),
            "engine", engine, "selectorLength", String.valueOf(selector.length()));
        }
      }
    }
    return null;
  }

  public static RequestRuleMatch expressionParameter(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        if (isBlank(value)) {
          continue;
        }
        String engine = requestExpressionParameterEngine(value);
        if (engine.length() > 0
            && isRequestExpressionParameterContext(request, entry.getKey(), engine)
            && dangerousRequestExpressionValue(engine, value)) {
          return new RequestRuleMatch(
              "request_expression_parameter",
              90,
              "Request parameter carries a runtime expression payload",
              "parameter",
              abbreviate(
                  "uri="
                      + request.uri()
                      + " parameter="
                      + entry.getKey()
                      + " engine="
                      + engine
                      + " expressionLength="
                      + value.length(),
                  1200),
            "parameter", entry.getKey(), "engine", engine, "expressionLength", String.valueOf(value.length()));
        }
      }
    }
    RequestRuleMatch delegated = delegatedExpressionParameter(request);
    if (delegated != null) {
      return delegated;
    }
    RequestRuleMatch bodyMatch = expressionJsonBody(request);
    if (bodyMatch != null) {
      return bodyMatch;
    }
    return expressionXmlBody(request);
  }

  public static RequestRuleMatch jsonPatchExpression(HttpRequestView request) {
    if (request == null || !request.active() || isBlank(request.body())) {
      return null;
    }
    if (!"patch".equalsIgnoreCase(request.method())) {
      return null;
    }
    String contentType = lower(request.headerValue("content-type"));
    if (contentType.indexOf("application/json-patch+json") < 0) {
      return null;
    }
    String body = request.body();
    if (!body.trim().startsWith("[") || body.indexOf("\"path\"") < 0) {
      return null;
    }
    List<JsonStringField> fields = jsonStringFields(body);
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField field = fields.get(i);
      if (!"path".equals(field.name)) {
        continue;
      }
      String engine = requestExpressionParameterEngine(field.value);
      if (engine.length() > 0 && dangerousRequestExpressionValue(engine, field.value)) {
        return new RequestRuleMatch(
            "request_json_patch_expression",
            90,
            "JSON Patch path carries a runtime expression payload",
            "patch",
            abbreviate(
                "uri="
                    + request.uri()
                    + " parameter=path engine="
                    + engine
                    + " expressionLength="
                    + field.value.length()
                    + " bodyLength="
                    + body.length(),
                1200),
            "parameter", "path", "engine", engine, "expressionLength", String.valueOf(field.value.length()), "bodyLength", String.valueOf(body.length()));
      }
    }
    return null;
  }

  public static RequestRuleMatch expressionParameterName(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    for (String name : request.parameters().keySet()) {
      if (expressionName(name)) {
        String engine = requestExpressionParameterEngine(name);
        return new RequestRuleMatch(
            "request_expression_parameter_name",
            90,
            "Request parameter name carries a runtime expression payload",
            "parameter",
            abbreviate(
                "uri="
                    + request.uri()
                    + " parameter="
                    + safeExpressionParameterNamePrefix(name)
                    + " engine="
                    + engine
                    + " expressionLength="
                    + percentDecode(name).length(),
                1200),
            "parameter", safeExpressionParameterNamePrefix(name), "engine", engine, "expressionLength", String.valueOf(percentDecode(name).length()));
      }
    }
    return null;
  }

  /** Whether a parameter's name carries a runtime expression. */
  static boolean expressionName(String name) {
    return dangerousRequestExpressionValue(requestExpressionParameterEngine(name), name);
  }

  public static RequestRuleMatch expressionPath(HttpRequestView request) {
    if (request == null || !request.active() || isBlank(request.uri())) {
      return null;
    }
    List<String> variants = pathVariants(request.uri());
    for (int i = 0; i < variants.size(); i++) {
      String variant = variants.get(i);
      String engine = requestExpressionParameterEngine(variant);
      if (engine.length() > 0 && dangerousRequestExpressionValue(engine, variant)) {
        return new RequestRuleMatch(
            "request_expression_path",
            90,
            "Request path carries a runtime expression payload",
            "path",
            abbreviate("engine=" + engine + " expressionLength=" + variant.length(), 1200),
            "engine", engine, "expressionLength", String.valueOf(variant.length()));
      }
    }
    return null;
  }

  public static RequestRuleMatch xxePayload(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        String scheme = xxePayloadScheme(value);
        if (scheme.length() > 0) {
          return new RequestRuleMatch(
              "request_xxe_payload",
              90,
              "Request parameter carries an external XML entity payload",
              "xxe",
              abbreviate(
                  "uri="
                      + request.uri()
                      + " parameter="
                      + entry.getKey()
                      + " scheme="
                      + scheme
                      + " xmlLength="
                      + (value == null ? 0 : value.length()),
                  1200),
            "parameter", entry.getKey(), "scheme", scheme, "xmlLength", String.valueOf(value.length()));
        }
      }
    }
    return null;
  }

  public static RequestRuleMatch plotCommandInjection(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    if (!PLOT_COMMAND_CONTROL_PATH.matcher(request.uri()).find()) {
      return null;
    }
    int contextMarkers = 0;
    for (String name : request.parameters().keySet()) {
      if (PLOT_CONTEXT_PARAMETERS.contains(normalizeParameterName(name))) {
        contextMarkers++;
      }
    }
    if (contextMarkers < 2) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        if (plotCommand(entry.getKey(), value)) {
          return new RequestRuleMatch(
              "request_plot_command_injection",
              90,
              "Request plotting parameter carries an interpreter command directive",
              "parameter",
              abbreviate(
                  "uri="
                      + request.uri()
                      + " parameter="
                      + entry.getKey()
                      + " valueLength="
                      + value.length(),
                  1200),
            "parameter", entry.getKey(), "valueLength", String.valueOf(value.length()));
        }
      }
    }
    return null;
  }

  private static boolean plotCommand(String name, String value) {
    return PLOT_COMMAND_PARAMETERS.contains(normalizeParameterName(name))
        && !isBlank(value)
        && value.length() <= 4096
        && GeneratedScriptRules.hasExecutionPrimitive(percentDecode(value));
  }

  public static String requestExpressionParameterEngine(String value) {
    String normalized = lower(expressionDecodedValue(value));
    String compact = normalized.replaceAll("\\s+", "");
    if (compact.indexOf("@java.lang.runtime@") >= 0
        || compact.indexOf("@java.lang.processbuilder@") >= 0
        || compact.indexOf("_memberaccess") >= 0
        || compact.indexOf("xwork.methodaccessor") >= 0
        || compact.indexOf("ognl.") >= 0
        || compact.indexOf("#context") >= 0
        || compact.indexOf("#parameters") >= 0
        || compact.indexOf("%{") >= 0) {
      return "ognl";
    }
    if (compact.indexOf("#{") >= 0
        || compact.indexOf("t(java.lang.") >= 0
        || (compact.indexOf("#this") >= 0 && compact.indexOf("java.lang.") >= 0)
        || springBindingExpressionName(compact)) {
      return "spel";
    }
    if (compact.indexOf("scriptenginemanager") >= 0 && compact.indexOf(".eval") >= 0) {
      return "expression";
    }
    boolean escapedEl = escapedElExpression(compact);
    if ((compact.indexOf("${") >= 0 || escapedEl) && compact.indexOf("java.lang.runtime") >= 0) {
      return "el";
    }
    if (compact.indexOf("${") >= 0 || escapedEl || compact.indexOf("#{") >= 0) {
      return "expression";
    }
    if (xpathRuntimeExpression(compact)) {
      return "xpath";
    }
    return "";
  }

  public static boolean dangerousRequestExpressionValue(String engine, String value) {
    if (isBlank(engine)) {
      return false;
    }
    String decoded = expressionDecodedValue(value);
    return containsRuntimeExpressionPrimitive(engine, decoded)
        || looksLikeScriptCommandExecution(decoded)
        || ("ognl".equals(engine) && opensStrutsSandbox(decoded));
  }

  /**
   * Whether an expression touches the lists of what Struts expressions may not use. Emptying them runs nothing by
   * itself, but the application stays open to every later request until it restarts.
   */
  private static boolean opensStrutsSandbox(String expression) {
    String text = lower(expression);
    return text.indexOf("excludedclasses") >= 0 || text.indexOf("excludedpackagename") >= 0;
  }

  private static String expressionDecodedValue(String value) {
    String decoded = percentDecode(value);
    decoded = decodeJavaUnicodeEscapes(decoded);
    return decodeUnicodeEscapes(decoded);
  }

  private static boolean xpathRuntimeExpression(String compactValue) {
    if (isBlank(compactValue)) {
      return false;
    }
    boolean runtimeExec =
        compactValue.indexOf("java.lang.runtime") >= 0
            && compactValue.indexOf("getruntime") >= 0
            && compactValue.indexOf("exec") >= 0;
    boolean processBuilderStart =
        compactValue.indexOf("processbuilder") >= 0 && compactValue.indexOf(".start") >= 0;
    return (runtimeExec || processBuilderStart) && compactValue.indexOf('(') >= 0;
  }

  private static boolean escapedElExpression(String compactValue) {
    int marker = compactValue.indexOf("$\\");
    return marker >= 0
        && marker + 3 < compactValue.length()
        && compactValue.charAt(marker + 3) == '{';
  }

  private static boolean springBindingExpressionName(String compactValue) {
    return compactValue.startsWith("_(")
        && (compactValue.indexOf("newjava.lang.processbuilder") >= 0
            || compactValue.indexOf("java.lang.runtime") >= 0
            || compactValue.indexOf("runtime.getruntime") >= 0
            || compactValue.indexOf("scriptenginemanager") >= 0);
  }

  private static boolean isExpressionHeaderName(String name) {
    String normalized = normalizeHeaderName(name);
    return EXPRESSION_HEADER_NAMES.contains(normalized)
        || normalized.endsWith("expression")
        || normalized.endsWith("script")
        || normalized.indexOf("routingexpression") >= 0;
  }

  private static boolean isParserExpressionHeaderName(String name) {
    return EXPRESSION_PARSER_HEADER_NAMES.contains(normalizeHeaderName(name));
  }

  public static String expressionHeaderEngine(String name, String value) {
    String normalizedName = normalizeHeaderName(name);
    String valueEngine = requestExpressionParameterEngine(value);
    if (valueEngine.length() > 0) {
      return valueEngine;
    }
    String normalizedValue = lower(percentDecode(value));
    if (normalizedName.indexOf("spel") >= 0
        || normalizedName.indexOf("springcloudfunction") >= 0
        || normalizedValue.indexOf("t(java.lang.") >= 0) {
      return "spel";
    }
    if (normalizedName.indexOf("jexl") >= 0) {
      return "jexl";
    }
    if (normalizedName.indexOf("ognl") >= 0) {
      return "ognl";
    }
    if (normalizedName.indexOf("el") >= 0) {
      return "el";
    }
    if (normalizedName.indexOf("script") >= 0) {
      return "script";
    }
    return "expression";
  }

  private static boolean dangerousExpressionHeader(String name, String value) {
    if (isBlank(value)) {
      return false;
    }
    String engine = expressionHeaderEngine(name, value);
    if (isExpressionHeaderName(name)) {
      String decoded = percentDecode(value);
      return containsRuntimeExpressionPrimitive(engine, decoded)
          || looksLikeScriptCommandExecution(decoded);
    }
    if (!isParserExpressionHeaderName(name) || engine.length() == 0) {
      return false;
    }
    String decoded = percentDecode(value);
    if (dangerousRequestExpressionValue(engine, decoded)) {
      return true;
    }
    String compact = lower(decoded).replaceAll("\\s+", "");
    return "ognl".equals(engine)
        && compact.indexOf("%{") >= 0
        && (compact.indexOf("#context") >= 0
            || compact.indexOf("_memberaccess") >= 0
            || compact.indexOf("@java.lang.") >= 0
            || compact.indexOf("@ognl.") >= 0
            || compact.indexOf("processbuilder") >= 0
            || compact.indexOf("runtime") >= 0);
  }

  private static RequestRuleMatch delegatedExpressionParameter(HttpRequestView request) {
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        if (delegatedExpressionTarget(request, value) != null) {
          return new RequestRuleMatch(
              "request_expression_parameter",
              90,
              "Request parameter carries a runtime expression payload",
              "parameter",
              abbreviate("uri=" + request.uri() + " parameter=" + entry.getKey() + " engine=ognl", 1200),
            "parameter", entry.getKey(), "engine", "ognl", "expressionLength", String.valueOf(value.length()));
        }
      }
    }
    return null;
  }

  /** The parameter {@code value} hands a dangerous expression to, or null. */
  private static String delegatedExpressionTarget(HttpRequestView request, String value) {
    if (isBlank(value) || !"ognl".equals(requestExpressionParameterEngine(value))) {
      return null;
    }
    String targetName = delegatedOgnlParameterName(value);
    List<String> targets = targetName == null ? null : request.parameters().get(targetName);
    if (targets == null) {
      return null;
    }
    for (int i = 0; i < targets.size(); i++) {
      String targetValue = targets.get(i);
      String targetEngine = requestExpressionParameterEngine(targetValue);
      if ((targetEngine.length() > 0 && dangerousRequestExpressionValue(targetEngine, targetValue))
          || RequestConfigPayloadRules.isDangerousTemplateParameterValue(
              RequestConfigPayloadRules.templateParameterEngine(request, targetName, targetValue),
              targetValue)) {
        return targetName;
      }
    }
    return null;
  }

  private static String delegatedOgnlParameterName(String value) {
    String decoded = percentDecode(value);
    Matcher dot = OGNL_DELEGATED_PARAMETER_DOT.matcher(decoded);
    if (dot.find()) {
      return dot.group(1);
    }
    Matcher bracket = OGNL_DELEGATED_PARAMETER_BRACKET.matcher(decoded);
    if (bracket.find()) {
      return bracket.group(1);
    }
    return null;
  }

  private static RequestRuleMatch expressionJsonBody(HttpRequestView request) {
    if (!jsonConfigBody(request)) {
      return null;
    }
    boolean controlPath = EXPRESSION_BODY_CONTROL_PATH.matcher(request.uri()).find();
    List<JsonStringField> fields = jsonStringFields(request.body());
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField field = fields.get(i);
      if (isBlank(field.value)) {
        continue;
      }
      String engine = requestExpressionParameterEngine(field.value);
      boolean ok =
          "xpath".equals(engine)
              ? isRequestExpressionParameterContext(request, field.name, engine)
              : (controlPath || isRequestExpressionParameterContext(request, field.name, engine));
      if (engine.length() > 0 && ok && dangerousRequestExpressionValue(engine, field.value)) {
        return new RequestRuleMatch(
            "request_expression_parameter",
            90,
            "Request parameter carries a runtime expression payload",
            "parameter",
            abbreviate(
                "uri="
                    + request.uri()
                    + " parameter=body."
                    + field.name
                    + " engine="
                    + engine
                    + " expressionLength="
                    + field.value.length(),
                1200),
            "parameter", RequestTextUtil.bodyField(field.name), "engine", engine, "expressionLength", String.valueOf(field.value.length()));
      }
    }
    if (!controlPath) {
      return null;
    }
    String bodyEngine = requestExpressionBodyEngineSignal(fields);
    if (bodyEngine.length() == 0) {
      return null;
    }
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField field = fields.get(i);
      if (!isExpressionBodyRuntimeValueField(field.name) || isBlank(field.value)) {
        continue;
      }
      if (dangerousRequestExpressionValue(bodyEngine, field.value)) {
        return new RequestRuleMatch(
            "request_expression_parameter",
            90,
            "Request parameter carries a runtime expression payload",
            "parameter",
            abbreviate(
                "uri="
                    + request.uri()
                    + " parameter=body."
                    + field.name
                    + " engine="
                    + bodyEngine
                    + " expressionLength="
                    + field.value.length(),
                1200),
            "parameter", RequestTextUtil.bodyField(field.name), "engine", bodyEngine, "expressionLength", String.valueOf(field.value.length()));
      }
    }
    return null;
  }

  private static String requestExpressionBodyEngineSignal(List<JsonStringField> fields) {
    String fallback = "";
    boolean typeProperty = false;
    String valueEngine = "";
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField field = fields.get(i);
      String normalizedName = normalizeParameterName(field.name);
      String normalizedValue = normalizeParameterName(field.value);
      if ("type".equals(normalizedName)
          || "engine".equals(normalizedName)
          || normalizedName.endsWith("type")
          || normalizedName.endsWith("engine")) {
        String engine = expressionEngineName(normalizedValue);
        if (engine.length() > 0) {
          return engine;
        }
      }
      if (("property".equals(normalizedName) || "name".equals(normalizedName) || "field".equals(normalizedName))
          && ("type".equals(normalizedValue) || "engine".equals(normalizedValue))) {
        typeProperty = true;
      }
      if ("value".equals(normalizedName)) {
        String engine = expressionEngineName(normalizedValue);
        if (engine.length() > 0) {
          valueEngine = engine;
        }
      }
      if (("property".equals(normalizedName) || "name".equals(normalizedName) || "field".equals(normalizedName))
          && isExpressionBodyRuntimeValueField(normalizedValue)) {
        fallback = "expression";
      }
    }
    return (typeProperty && valueEngine.length() > 0) ? valueEngine : fallback;
  }

  private static String expressionEngineName(String normalized) {
    if ("jexl".equals(normalized) || "commonsjexl".equals(normalized)) {
      return "jexl";
    }
    if ("el".equals(normalized) || "javaxel".equals(normalized) || "jakartael".equals(normalized)) {
      return "el";
    }
    if ("spel".equals(normalized) || "springel".equals(normalized)) {
      return "spel";
    }
    if ("ognl".equals(normalized)) {
      return "ognl";
    }
    if ("expression".equals(normalized) || "script".equals(normalized)) {
      return "expression";
    }
    return "";
  }

  public static boolean isExpressionBodyRuntimeValueField(String name) {
    String normalized = normalizeParameterName(name);
    return REQUEST_EXPRESSION_PARAMETER_NAMES.contains(normalized)
        || "value".equals(normalized)
        || "payload".equals(normalized)
        || normalized.endsWith("value")
        || normalized.endsWith("expression")
        || normalized.endsWith("script");
  }

  private static RequestRuleMatch expressionXmlBody(HttpRequestView request) {
    String body = request.body();
    if (isBlank(body) || body.length() > 65536) {
      return null;
    }
    String contentType = lower(request.headerValue("content-type"));
    if (contentType.indexOf("xml") < 0 && !body.trim().startsWith("<")) {
      return null;
    }
    if (!ogcXPathRequestContext(request)) {
      return null;
    }
    Matcher matcher = OGC_XPATH_XML_TEXT_FIELD.matcher(body);
    while (matcher.find()) {
      String name = matcher.group(1);
      String raw = matcher.group(2);
      String stripped = raw.replace("<![CDATA[", "").replace("]]>", "").replaceAll("(?is)<[^>]+>", "");
      String value =
          decodeXmlCharacterReferences(stripped)
              .replace("&lt;", "<")
              .replace("&gt;", ">")
              .replace("&quot;", "\"")
              .replace("&apos;", "'")
              .replace("&amp;", "&");
      String engine = requestExpressionParameterEngine(value);
      if (engine.length() > 0
          && isRequestExpressionParameterContext(request, name, engine)
          && dangerousRequestExpressionValue(engine, value)) {
        return new RequestRuleMatch(
            "request_expression_parameter",
            90,
            "Request parameter carries a runtime expression payload",
            "parameter",
            abbreviate("uri=" + request.uri() + " parameter=body." + name + " engine=" + engine, 1200),
            "parameter", RequestTextUtil.bodyField(name), "engine", engine, "expressionLength", String.valueOf(value.length()));
      }
    }
    return null;
  }

  private static boolean isRequestExpressionParameterContext(
      HttpRequestView request, String name, String engine) {
    if ("xpath".equals(engine)) {
      return OGC_XPATH_EXPRESSION_PARAMETERS.contains(normalizeParameterName(name))
          && ogcXPathRequestContext(request);
    }
    if ("ognl".equals(engine)) {
      return true;
    }
    String normalized = normalizeParameterName(name);
    return REQUEST_EXPRESSION_PARAMETER_NAMES.contains(normalized)
        || normalized.endsWith("expression")
        || normalized.endsWith("script");
  }

  private static boolean ogcXPathRequestContext(HttpRequestView request) {
    if (request == null || !request.active()) {
      return false;
    }
    if (OGC_XPATH_CONTROL_PATH.matcher(request.uri()).find()) {
      return true;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      String normalizedName = normalizeParameterName(entry.getKey());
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String normalizedValue = normalizeParameterName(values.get(i));
        if ("service".equals(normalizedName) && OGC_XPATH_SERVICES.contains(normalizedValue)) {
          return true;
        }
        if ("request".equals(normalizedName) && OGC_XPATH_REQUESTS.contains(normalizedValue)) {
          return true;
        }
      }
    }
    String body = lower(request.body());
    return body.indexOf("getpropertyvalue") >= 0
        || body.indexOf("valuereference") >= 0
        || body.indexOf("propertyname") >= 0;
  }

  private static List<String> messageSelectorFrames(String body) {
    List<String> frames = new ArrayList<String>();
    frames.add(body);
    if (body.trim().startsWith("[")) {
      int index = 0;
      while (index < body.length()) {
        int quote = body.indexOf('"', index);
        if (quote < 0) {
          break;
        }
        JsonStringToken token = parseJsonString(body, quote);
        if (token == null) {
          index = quote + 1;
          continue;
        }
        frames.add(token.value);
        index = token.nextIndex;
      }
    }
    return frames;
  }

  private static boolean stompSelectorContext(HttpRequestView request, String frame) {
    if (isBlank(frame)) {
      return false;
    }
    boolean messagePath = MESSAGE_SELECTOR_CONTROL_PATH.matcher(request.uri()).find();
    String lowerFrame = lower(frame);
    boolean stompFrame =
        STOMP_COMMAND.matcher(frame).find()
            && lowerFrame.indexOf("destination:") >= 0
            && lowerFrame.indexOf("selector:") >= 0;
    return stompFrame && (messagePath || lower(request.headerValue("content-type")).indexOf("json") >= 0);
  }

  public static String messageSelectorEngine(String selector) {
    String engine = requestExpressionParameterEngine(selector);
    if (engine.length() > 0) {
      return engine;
    }
    String normalized = lower(selector);
    if (normalized.indexOf("t(java.lang.") >= 0
        || normalized.indexOf("springframework.expression") >= 0) {
      return "spel";
    }
    if (normalized.indexOf("java.lang.runtime") >= 0 || normalized.indexOf("processbuilder") >= 0) {
      return "expression";
    }
    return "";
  }

  private static String jndiLookupProtocol(String value) {
    if (isBlank(value)) {
      return "";
    }
    if (value.indexOf('$') < 0 && value.indexOf('%') < 0) {
      return "";
    }
    String decoded = percentDecode(value);
    String[] variants =
        new String[] {value, decoded, percentDecode(decoded), deobfuscateLog4jLookup(decoded)};
    for (int i = 0; i < variants.length; i++) {
      Matcher matcher = REQUEST_JNDI_LOOKUP.matcher(variants[i]);
      while (matcher.find()) {
        String protocol = lower(matcher.group(1));
        if (JNDI_LOOKUP_PROTOCOLS.contains(protocol)) {
          return protocol;
        }
      }
    }
    return "";
  }

  private static String jndiParameterProtocol(
      String name, String value, boolean jndiDriverSelector) {
    String protocol = jndiLookupProtocol(value);
    if (protocol.length() > 0) {
      return protocol;
    }
    if (jndiDriverSelector
        && JNDI_REMOTE_URL_PARAMETER_NAMES.contains(normalizeParameterName(name).replace(".", ""))) {
      List<String> variants = decodedVariants(value);
      for (int i = 0; i < variants.size(); i++) {
        String p = protocolOf(stripWrappingQuotes(variants.get(i).trim()));
        if (JNDI_LOOKUP_PROTOCOLS.contains(p)) {
          return p;
        }
      }
    }
    return "";
  }

  private static boolean requestHasJndiDriverSelector(HttpRequestView request) {
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!JNDI_DRIVER_PARAMETER_NAMES.contains(normalizeParameterName(entry.getKey()).replace(".", ""))) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        List<String> variants = decodedVariants(values.get(i));
        for (int j = 0; j < variants.size(); j++) {
          String normalized = lower(variants.get(j)).replace('/', '.').trim();
          if ("javax.naming.initialcontext".equals(normalized)
              || "javax.naming.ldap.initialldapcontext".equals(normalized)
              || normalized.startsWith("com.sun.jndi.")) {
            return true;
          }
        }
      }
    }
    return false;
  }

  private static String deobfuscateLog4jLookup(String value) {
    String normalized = lower(value);
    for (int i = 0; i < 3; i++) {
      normalized = LOG4J_DEFAULT_LOOKUP.matcher(normalized).replaceAll("$1");
      normalized = LOG4J_CASE_LOOKUP.matcher(normalized).replaceAll("$1");
      normalized = LOG4J_ENV_LOOKUP.matcher(normalized).replaceAll("$1");
    }
    return normalized;
  }

  private static String xxePayloadScheme(String value) {
    if (isBlank(value)) {
      return "";
    }
    String decoded = decodeXmlCharacterReferences(percentDecode(value));
    Matcher matcher = REQUEST_XXE_EXTERNAL_ENTITY.matcher(decoded);
    while (matcher.find()) {
      String scheme = lower(matcher.group(1));
      if (XXE_EXTERNAL_ENTITY_PROTOCOLS.contains(scheme)) {
        return scheme;
      }
    }
    return "";
  }

  public static String safeExpressionParameterNamePrefix(String name) {
    String decoded = percentDecode(name);
    if (decoded.startsWith("_(")) {
      return "_";
    }
    int colon = decoded.indexOf(':');
    if (colon > 0) {
      String colonPrefix = decoded.substring(0, colon);
      if (colonPrefix.matches("[A-Za-z0-9_.-]{1,80}")) {
        return colonPrefix;
      }
    }
    int boundary = decoded.length();
    String[] markers = new String[] {"[", "%{", "#{", "${"};
    for (int i = 0; i < markers.length; i++) {
      int idx = decoded.indexOf(markers[i]);
      if (idx >= 0 && idx < boundary) {
        boundary = idx;
      }
    }
    String prefix = decoded.substring(0, boundary).trim();
    if (prefix.endsWith(":")) {
      String colonPrefix = prefix.substring(0, prefix.length() - 1);
      if (colonPrefix.matches("[A-Za-z0-9_.-]{1,80}")) {
        return colonPrefix;
      }
    }
    return prefix.matches("[A-Za-z0-9_.-]{1,80}") ? prefix : "";
  }
}
