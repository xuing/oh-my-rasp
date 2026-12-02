package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import static io.ohmyrasp.agent.rules.request.RequestExpressionRules.deobfuscateLog4jLookup;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.DetectorStrings.normalizeParameterName;
import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;
import static io.ohmyrasp.agent.detect.DetectorStrings.protocolOf;
import static io.ohmyrasp.agent.rules.general.ExpressionSyntax.containsRuntimeExpressionPrimitive;
import static io.ohmyrasp.agent.rules.general.ExpressionSyntax.looksLikeScriptCommandExecution;
import static io.ohmyrasp.agent.detect.JdbcDetector.h2JdbcInitConfig;
import static io.ohmyrasp.agent.detect.RemoteResourceDetector.JNDI_LOOKUP_PROTOCOLS;
import static io.ohmyrasp.agent.detect.RemoteResourceDetector.remoteConfigScheme;
import static io.ohmyrasp.agent.detect.RequestDecoding.decodeJavaUnicodeEscapes;
import static io.ohmyrasp.agent.detect.RequestDecoding.decodedVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.stripWrappingQuotes;
import static io.ohmyrasp.agent.detect.RequestJson.jsonConfigBody;
import static io.ohmyrasp.agent.detect.RequestJson.jsonStringFields;
import static io.ohmyrasp.agent.detect.RequestValues.redactBodyRequest;
import static io.ohmyrasp.agent.serialization.StreamTypeNames.CONFIG_CONTEXT_TYPES;

import io.ohmyrasp.agent.detect.RequestJson.JsonStringField;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** Scheduler, dynamic configuration, selector and JNDI request rules. */
final class RequestConfigurationDetector {
  private static final Pattern BASE64_CONFIG_VALUE =
      Pattern.compile("(?is)^[A-Za-z0-9+/=_-]{32,8192}$");

  private static final Pattern REQUEST_JNDI_LOOKUP =
      Pattern.compile("(?is)\\$\\{[^\\r\\n]{0,512}?jndi\\s*:\\s*([a-z][a-z0-9.+-]{0,20})://");

  // Log4j lookup obfuscations, compiled once: ${::-j}, ${lower:j}, ${env:X:-j} stand for the letter.

  private static final Pattern DYNAMIC_SCRIPT_CONFIG_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:actuator/gateway(?:/routes)?|api/setup/validate|setup/validate|h2-console/login\\.do|datasource/validate|connection/validate|context\\.json|dataimport|sampler|verification|checkscript|programexport|gremlin|console|_search|_scripts|config|configs|settings)(?:[;/]|/|$)");

  private static final Pattern JAVA_CONFIG_CONSTRUCTOR_ARGUMENT =
      Pattern.compile("(?s)[\"']([^\"']{1,2048})[\"']");

  private static final Set<String> JNDI_DRIVER_PARAMETER_NAMES =
      Set.of("driver", "driverclass", "driverclassname", "jdbcdriver", "jdbcdriverclass");

  private static final Set<String> JNDI_REMOTE_URL_PARAMETER_NAMES =
      Set.of(
          "url",
          "jdbcurl",
          "jndiurl",
          "providerurl",
          "javanamingproviderurl",
          "connectionurl",
          "datasourceurl");

  private static final Set<String> SCHEDULER_JOB_SOURCE_PARAMETERS =
      Set.of(
          "gluesource",
          "script",
          "source",
          "command",
          "commandline",
          "shell",
          "code",
          "payload");

  private static final Set<String> SCHEDULER_JOB_CONTEXT_PARAMETERS =
      Set.of(
          "jobid",
          "logid",
          "logdatetime",
          "executorhandler",
          "executorparams",
          "executorblockstrategy",
          "broadcastindex",
          "broadcasttotal",
          "glueupdatetime",
          "gluetype",
          "gluesource");

  private static final Set<String> DEBUG_PROCESS_LAUNCH_PARAMETERS =
      Set.of("exepath", "executable", "executablepath", "command", "commandline", "cmd");

  private static final Set<String> DYNAMIC_SCRIPT_CONFIG_PARAMETERS =
      Set.of(
          "dataconfig",
          "routeconfig",
          "routedefinition",
          "gatewayroute",
          "filterconfig",
          "scriptfields",
          "scriptfield",
          "scriptconfig",
          "validationrules",
          "groovyprogram");

  private RequestConfigurationDetector() {}

  static Optional<Detection> configuration(RequestContext request) {
    var schedulerJob = RequestConfigPayloadRules.schedulerShellJob(request);
    if (schedulerJob != null) return Optional.of(RequestValues.finding(schedulerJob, redactSchedulerShellJobRequest(request)));
    Optional<DebugProcessLaunchMatch> debugProcess = debugProcessLaunch(request);
    if (debugProcess.isPresent()) {
      DebugProcessLaunchMatch match = debugProcess.orElseThrow();
      RequestContext redactedRequest = redactDebugProcessLaunchRequest(request);
      return Optional.of(
          Detection.log(
              "request",
              "request_debug_process_launch",
              88,
              "Request invokes a debug process launch endpoint with an executable parameter",
              redactedRequest,
              Map.of(
                  "parameter", match.parameter(),
                  "commandLength", String.valueOf(match.commandLength()),
                  "uri", abbreviate(request.uri()),
                  "method", request.method())));
    }
    var dynamicConfig = RequestConfigPayloadRules.dynamicScriptConfig(request);
    if (dynamicConfig != null) return Optional.of(RequestValues.finding(dynamicConfig, redactDynamicScriptConfigRequest(request)));
    return Optional.empty();
  }

  static Optional<Detection> messageSelector(RequestContext request) {
    var messageSelectorExpression = RequestExpressionRules.messageSelectorExpression(request);
    if (messageSelectorExpression != null) return Optional.of(RequestValues.finding(messageSelectorExpression, redactBodyRequest(request)));
    return Optional.empty();
  }

  static Optional<Detection> naming(RequestContext request) {
    var jndiLookup = RequestExpressionRules.jndiLookup(request);
    if (jndiLookup != null) return Optional.of(RequestValues.finding(jndiLookup, redactJndiLookupRequest(request)));
    return Optional.empty();
  }

  private record DebugProcessLaunchMatch(String parameter, int commandLength) {}

  private record DynamicScriptConfigValue(String value, int sourceLength) {}

  private static int schedulerContextSignalCount(Map<String, List<String>> parameters) {
    int count = 0;
    for (String name : parameters.keySet()) {
      if (SCHEDULER_JOB_CONTEXT_PARAMETERS.contains(normalizeParameterName(name))) {
        count++;
      }
    }
    return count;
  }

  private static int schedulerContextSignalCount(List<JsonStringField> fields) {
    int count = 0;
    var seen = new LinkedHashSet<String>();
    for (JsonStringField field : fields == null ? List.<JsonStringField>of() : fields) {
      String normalized = normalizeParameterName(field.name());
      if (SCHEDULER_JOB_CONTEXT_PARAMETERS.contains(normalized) && seen.add(normalized)) {
        count++;
      }
    }
    return count;
  }

  private static RequestContext redactSchedulerShellJobRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      var redactedValues = new ArrayList<String>();
      for (String value : values == null ? List.<String>of() : values) {
        redactedValues.add(
            SCHEDULER_JOB_SOURCE_PARAMETERS.contains(normalizeParameterName(name))
                    && value != null
                    && !value.isBlank()
                ? "[redacted]"
                : value);
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactSchedulerShellJobQuery(request.query()),
        parameters,
        request.headers(),
        request.body());
  }

  private static String redactSchedulerShellJobQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = percentDecode(parts[i].substring(0, separator));
      if (SCHEDULER_JOB_SOURCE_PARAMETERS.contains(normalizeParameterName(name))) {
        parts[i] = parts[i].substring(0, separator) + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static Optional<DebugProcessLaunchMatch> debugProcessLaunch(RequestContext request) {
    if (request == null || !request.active() || !debugProcessLaunchContext(request)) {
      return Optional.empty();
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!DEBUG_PROCESS_LAUNCH_PARAMETERS.contains(normalizeParameterName(entry.getKey()))) {
        continue;
      }
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        if (value != null && !value.isBlank()) {
          return Optional.of(new DebugProcessLaunchMatch(entry.getKey(), value.length()));
        }
      }
    }
    if (jsonConfigBody(request)) {
      for (JsonStringField field : jsonStringFields(request.body())) {
        if (DEBUG_PROCESS_LAUNCH_PARAMETERS.contains(normalizeParameterName(field.name()))
            && field.value() != null
            && !field.value().isBlank()) {
          return Optional.of(
              new DebugProcessLaunchMatch("body." + field.name(), field.value().length()));
        }
      }
    }
    return Optional.empty();
  }

  private static boolean debugProcessLaunchContext(RequestContext request) {
    String method = lower(request.method()).replaceAll("[^a-z]", "");
    if (!Set.of("post", "put", "patch").contains(method)) {
      return false;
    }
    String uri = lower(percentDecode(request.uri() == null ? "" : request.uri())).replace('\\', '/');
    return (uri.contains("/debug/") || uri.endsWith("/debug"))
        && (uri.contains("/process") || uri.contains("/processes"));
  }

  private static RequestContext redactDebugProcessLaunchRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      if (DEBUG_PROCESS_LAUNCH_PARAMETERS.contains(normalizeParameterName(name))) {
        parameters.put(name, List.of("[redacted]"));
      } else {
        parameters.put(name, values == null ? List.of() : values);
      }
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactDebugProcessLaunchQuery(request.query()),
        parameters,
        request.headers());
  }

  private static String redactDebugProcessLaunchQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String rawName = parts[i].substring(0, separator);
      String name = percentDecode(rawName);
      if (DEBUG_PROCESS_LAUNCH_PARAMETERS.contains(normalizeParameterName(name))) {
        parts[i] = rawName + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static Optional<DynamicScriptConfigValue> dangerousDynamicScriptConfigValue(
      RequestContext request, String name, String value, boolean controlPath) {
    String normalizedName = normalizeParameterName(name);
    boolean configParameter = DYNAMIC_SCRIPT_CONFIG_PARAMETERS.contains(normalizedName);
    if (!controlPath && !configParameter) {
      return Optional.empty();
    }
    if (value == null || value.isBlank()) {
      return Optional.empty();
    }
    for (DynamicScriptConfigValue inspected : dynamicScriptConfigValues(value)) {
      String engine = dynamicScriptConfigEngine(request.uri(), name, inspected.value());
      if (containsRuntimeExpressionPrimitive(engine, inspected.value())
          || looksLikeScriptCommandExecution(inspected.value())
          || h2JdbcInitConfig(inspected.value())
          || dangerousJavaConfigConstructor(inspected.value())) {
        return Optional.of(inspected);
      }
    }
    return Optional.empty();
  }

  private static List<DynamicScriptConfigValue> dynamicScriptConfigValues(String value) {
    var values = new ArrayList<DynamicScriptConfigValue>();
    values.add(new DynamicScriptConfigValue(value, value.length()));
    String unicodeDecoded = decodeJavaUnicodeEscapes(value);
    if (!unicodeDecoded.equals(value)) {
      values.add(new DynamicScriptConfigValue(unicodeDecoded, unicodeDecoded.length()));
    }
    var decoded = decodedBase64ConfigValue(value);
    if (decoded.isPresent()) values.add(new DynamicScriptConfigValue(decoded.get(), decoded.get().length()));
    return List.copyOf(values);
  }

  private static Optional<String> decodedBase64ConfigValue(String value) {
    if (value == null) {
      return Optional.empty();
    }
    String compact = value.replaceAll("\\s+", "");
    if (!BASE64_CONFIG_VALUE.matcher(compact).matches()) {
      return Optional.empty();
    }
    Optional<String> decoded = base64DecodeUtf8(compact);
    if (decoded.isEmpty()) {
      return Optional.empty();
    }
    String text = decoded.orElseThrow();
    return lower(text).contains("jdbc:h2:") ? Optional.of(text) : Optional.empty();
  }

  private static Optional<String> base64DecodeUtf8(String value) {
    try {
      return Optional.of(new String(Base64.getDecoder().decode(value), StandardCharsets.UTF_8));
    } catch (IllegalArgumentException first) {
      try {
        return Optional.of(
            new String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8));
      } catch (IllegalArgumentException second) {
        return Optional.empty();
      }
    }
  }

  private static boolean dangerousJavaConfigConstructor(String value) {
    for (String variant : decodedVariants(value)) {
      String normalized = lower(variant).replace('/', '.');
      for (String type : CONFIG_CONTEXT_TYPES) {
        String normalizedType = lower(type);
        int classIndex = normalized.indexOf(normalizedType);
        if (classIndex < 0) {
          continue;
        }
        int openParen = normalized.indexOf('(', classIndex + normalizedType.length());
        if (openParen < 0) {
          continue;
        }
        String arguments = variant.substring(Math.min(openParen + 1, variant.length()));
        var matcher = JAVA_CONFIG_CONSTRUCTOR_ARGUMENT.matcher(arguments);
        while (matcher.find()) {
          if (remoteConfigScheme(matcher.group(1)).isPresent()) {
            return true;
          }
        }
      }
    }
    return false;
  }

  private static RequestContext redactDynamicScriptConfigRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    boolean controlPath =
        DYNAMIC_SCRIPT_CONFIG_CONTROL_PATH.matcher(request.uri() == null ? "" : request.uri())
            .find();
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      var redactedValues = new ArrayList<String>();
      for (String value : values == null ? List.<String>of() : values) {
        redactedValues.add(
            dangerousDynamicScriptConfigValue(request, name, value, controlPath).isPresent()
                ? "[redacted]"
                : value);
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactDynamicScriptConfigQuery(request, controlPath),
        parameters,
        request.headers());
  }

  private static String redactDynamicScriptConfigQuery(RequestContext request, boolean controlPath) {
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
      String rawName = parts[i].substring(0, separator);
      String name = percentDecode(rawName);
      String value = percentDecode(parts[i].substring(separator + 1));
      if (dangerousDynamicScriptConfigValue(request, name, value, controlPath).isPresent()) {
        parts[i] = rawName + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static String dynamicScriptConfigEngine(String uri, String parameter, String value) {
    String normalizedUri = lower(uri);
    String normalizedParameter = normalizeParameterName(parameter);
    String normalizedValue = lower(value);
    if (normalizedValue.contains("jdbc:h2:")) {
      return "h2";
    }
    if (normalizedValue.contains("filesystemxmlapplicationcontext")
        || normalizedValue.contains("classpathxmlapplicationcontext")
        || normalizedValue.contains("resourcexmlapplicationcontext")) {
      return "spring";
    }
    if (normalizedValue.contains("shellsession")) {
      return "mvel";
    }
    if (normalizedUri.contains("/actuator/gateway")
        || normalizedValue.contains("#{")
        || normalizedValue.contains("t(java.lang.")) {
      return "spel";
    }
    String compactValue = normalizedValue.replaceAll("\\s+", "");
    if (normalizedValue.contains("script::") || normalizedParameter.contains("mvel")) {
      return "mvel";
    }
    if (normalizedUri.contains("groovy")
        || normalizedParameter.contains("groovy")
        || normalizedUri.contains("gremlin")
        || normalizedParameter.equals("gremlin")
        || normalizedValue.contains("gremlin-groovy")) {
      return "groovy";
    }
    if (compactValue.contains("#runtimeclass")
        || (compactValue.contains("#this")
            && compactValue.contains("getdeclaredmethods")
            && compactValue.contains("invoke"))) {
      return "ognl";
    }
    if (normalizedUri.contains("dataimport")
        || normalizedParameter.equals("dataconfig")
        || normalizedParameter.equals("validationrules")
        || normalizedParameter.equals("function")
        || normalizedValue.contains("function")
        || normalizedValue.contains("//javascript")
        || normalizedValue.contains("<script")
        || normalizedValue.contains("transformer=\"script:")) {
      return "javascript";
    }
    if (normalizedUri.contains("_search")
        || normalizedParameter.equals("scriptfields")
        || normalizedParameter.equals("scriptfield")) {
      return "mvel";
    }
    return "script";
  }

  private static String jndiLookupProtocol(String value) {
    if (value == null || value.isBlank()) {
      return "";
    }
    // Every variant below needs "${": only a '$' or a percent escape of one can supply it.
    if (value.indexOf('$') < 0 && value.indexOf('%') < 0) {
      return "";
    }
    var variants = new ArrayList<String>();
    variants.add(value);
    String decoded = percentDecode(value);
    variants.add(decoded);
    variants.add(percentDecode(decoded));
    variants.add(deobfuscateLog4jLookup(decoded));
    for (String variant : variants) {
      var matcher = REQUEST_JNDI_LOOKUP.matcher(variant);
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
    if (!protocol.isBlank()) {
      return protocol;
    }
    if (jndiDriverSelector && isJndiRemoteUrlParameter(name)) {
      return directJndiUrlProtocol(value);
    }
    return "";
  }

  private static boolean requestHasJndiDriverSelector(RequestContext request) {
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!isJndiDriverParameter(entry.getKey())) {
        continue;
      }
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        if (isJndiDriverClass(value)) {
          return true;
        }
      }
    }
    return false;
  }

  private static boolean isJndiDriverParameter(String name) {
    return JNDI_DRIVER_PARAMETER_NAMES.contains(normalizeDottedParameterName(name));
  }

  private static boolean isJndiRemoteUrlParameter(String name) {
    return JNDI_REMOTE_URL_PARAMETER_NAMES.contains(normalizeDottedParameterName(name));
  }

  private static String normalizeDottedParameterName(String name) {
    return normalizeParameterName(name).replace(".", "");
  }

  private static boolean isJndiDriverClass(String value) {
    for (String variant : decodedVariants(value)) {
      String normalized = lower(variant).replace('/', '.').trim();
      if (normalized.equals("javax.naming.initialcontext")
          || normalized.equals("javax.naming.ldap.initialldapcontext")
          || normalized.startsWith("com.sun.jndi.")) {
        return true;
      }
    }
    return false;
  }

  private static String directJndiUrlProtocol(String value) {
    for (String variant : decodedVariants(value)) {
      String protocol = protocolOf(stripWrappingQuotes(variant.trim()));
      if (JNDI_LOOKUP_PROTOCOLS.contains(protocol)) {
        return protocol;
      }
    }
    return "";
  }

  private static RequestContext redactJndiLookupRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    boolean jndiDriverSelector = requestHasJndiDriverSelector(request);
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      var redactedValues = new ArrayList<String>();
      for (String value : values == null ? List.<String>of() : values) {
        redactedValues.add(
            jndiParameterProtocol(name, value, jndiDriverSelector).isBlank()
                ? value
                : "[redacted]");
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    var headers = new LinkedHashMap<String, String>();
    for (var field : request.headers().entrySet()) {
      String value = field.getValue();
      headers.put(field.getKey(), jndiLookupProtocol(value).isBlank() ? value : "[redacted]");
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactJndiLookupQuery(request.query(), jndiDriverSelector),
        parameters,
        headers);
  }

  private static String redactJndiLookupQuery(String query, boolean jndiDriverSelector) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = percentDecode(parts[i].substring(0, separator));
      String value = percentDecode(parts[i].substring(separator + 1));
      if (!jndiParameterProtocol(name, value, jndiDriverSelector).isBlank()) {
        parts[i] = parts[i].substring(0, separator) + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }
}
