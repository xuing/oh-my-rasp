package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.file.ScriptFileWrite;
import io.ohmyrasp.agent.rules.general.SessionIdRules;
import io.ohmyrasp.agent.rules.request.HttpRequestInput;
import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.rules.request.RequestRuleMatch;
import io.ohmyrasp.agent.rules.request.SharedRequestEvaluator;
import io.ohmyrasp.agent.serialization.StreamTypeNames;
import io.ohmyrasp.agent.util.Redaction;
import io.ohmyrasp.agent.http.BodyEvidence;
import io.ohmyrasp.agent.http.PercentEncodedText;
import java.lang.reflect.Array;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import io.ohmyrasp.agent.backport.BackportHooks.Finding;
import static io.ohmyrasp.agent.backport.BackportHooks.LAST_LOGGED_AT;
import static io.ohmyrasp.agent.backport.BackportHooks.REMOTE_JNDI_LOOKUP;
import static io.ohmyrasp.agent.backport.BackportEventWriter.*;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.*;
import static io.ohmyrasp.agent.backport.BackportSqlHooks.*;
import static io.ohmyrasp.agent.backport.BackportFileHooks.*;
import static io.ohmyrasp.agent.backport.BackportProcessNetworkHooks.*;
import static io.ohmyrasp.agent.backport.BackportDeserExpressionHooks.*;

/** HTTP request classifiers and path-confusion decoding for the backport hooks. */
final class BackportRequestClassifier {
  private BackportRequestClassifier() {}

  static final byte[] SHIRO_DEFAULT_REMEMBERME_KEY =
      decodeBase64OrEmpty("kPH+bIxk5D2deZiIxcaaaA==");

  static final int MAX_DEFAULT_CRYPTO_COOKIE_LENGTH = 12000;

  static final Pattern TYPED_PAYLOAD_CLASS_ATTRIBUTE =
      Pattern.compile("(?is)(?:\\btype|\\bclass)\\s*=\\s*[\"']([^\"'<>\\s]{1,256})[\"']");

  static final Pattern TYPED_PAYLOAD_JSON_TYPE =
      Pattern.compile("(?is)[\"']@type[\"']\\s*:\\s*[\"']([^\"']{1,256})[\"']");

  static final Pattern TYPED_PAYLOAD_YAML_TAG =
      Pattern.compile("(?m)(?:^|[\\s\\[{,])!!([a-zA-Z_$][\\w$]*(?:\\.[a-zA-Z_$][\\w$]*)+)");

  static final Pattern TYPED_PAYLOAD_REMOTE_NAMING_URL =
      Pattern.compile("(?is)\\b(ldap|ldaps|rmi|iiop|corbaname|corbaloc)://[^\\s\"'<>\\u0000]{1,2048}");

  static final Pattern TYPED_PAYLOAD_H2_INIT =
      Pattern.compile("(?is)jdbc:h2:[^\\s\"'<>]{0,4096}\\bINIT\\s*=");

  static final Pattern SENSITIVE_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:auth|admin|user|users|role|roles|permission|permissions|ops|manage|management|console)(?:/|$)");

  static final Pattern INTERNAL_FORWARD_JSP_SUFFIX =
      Pattern.compile("(?i);\\s*\\.jspx?(?:$|[/?#])");

  static final Pattern INTERNAL_FORWARD_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:auth|admin|user|users|role|roles|permission|permissions|token|tokens|debug|config|ops|manage|management|console)(?:/|$)");

  static final Pattern JWT_HMAC_ALGORITHM =
      Pattern.compile("\"alg\"\\s*:\\s*\"(HS(?:256|384|512))\"");

  static final Pattern PROTECTED_WEB_RESOURCE_PATH =
      Pattern.compile("(?i)(?:^|/)(?:WEB-INF|META-INF)(?:/|$)");

  static final Pattern TEMPLATE_SOURCE_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:admin|administrator|adminapi|ajax|cfc|control|filemanager|include|includes|macro|preview|render|resource|resources|template|templates|tinymce|view|views)(?:[!;/]|/|$)");

  static final Pattern REMOTE_TEMPLATE_SOURCE_URL =
      Pattern.compile("(?is)^\\s*(?:https?|ftp|ldap|rmi)://[^\\s\\u0000]{1,2048}");

  static final Pattern LOCAL_TEMPLATE_SOURCE_URL =
      Pattern.compile("(?is)^\\s*(?:file|jar|netdoc):[^\\s\\u0000]{1,2048}");

  static final Pattern TEMPLATE_SOURCE_SENSITIVE_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:web\\.xml|server\\.xml|context\\.xml|confluence\\.cfg\\.xml|database\\.properties|application\\.properties|password\\.properties|proc/self/environ|passwd|shadow|[^/]*(?:access|application|coldfusion-out|error|server)\\.log)(?:$|[?#])");

  static final Pattern OGC_REQUEST_CONTROL_PATH =
      Pattern.compile("(?i)(?:^|/)(?:ows|wfs|wms|wps)(?:[;/]|/|$)");

  static final Pattern OGC_FILTER_SQL_INJECTION_VALUE =
      Pattern.compile(
          "(?is)(?:--|/\\*|\\bunion\\s+(?:all\\s+)?select\\b|\\bcast\\s*\\(\\s*\\(?\\s*\\(?\\s*select\\b|\\bselect\\b.{0,160}\\b(?:version|current_database|database|user)\\s*\\(|\\b(?:pg_sleep|sleep|benchmark)\\s*\\()");

  static final String HUGEGRAPH_DEFAULT_JWT_SECRET = "FXQXbJtbCLxODc6tGci732pkH1cyf8Qg";

  static Finding classifyHttpRequest(Object request, Map<?, ?> parameters) {
    if (request == null) {
      return null;
    }
    String uri = requestUri(request);
    String query = requestQuery(request);
    if (uri.length() == 0) {
      return null;
    }
    Finding cryptoCookie = classifyDefaultCryptoCookie(request);
    if (cryptoCookie != null) {
      return cryptoCookie;
    }
    Finding internalIdentity = classifyInternalIdentityRequest(request, uri);
    if (internalIdentity != null) {
      return internalIdentity;
    }
    Finding defaultJwt = classifyDefaultJwtSecret(request, uri);
    if (defaultJwt != null) {
      return defaultJwt;
    }
    Finding typedPayload = classifyTypedPayloadDeserializationRequest(parameters, uri);
    if (typedPayload != null) {
      return typedPayload;
    }
    Finding debugProcessLaunch = classifyDebugProcessLaunchRequest(request, uri, query, parameters);
    if (debugProcessLaunch != null) {
      return debugProcessLaunch;
    }
    Finding ogcFilterSqlInjection = classifyOgcFilterSqlInjectionRequest(parameters, uri);
    if (ogcFilterSqlInjection != null) {
      return ogcFilterSqlInjection;
    }
    Finding templateSource = classifyTemplateSourceRequest(parameters, uri);
    if (templateSource != null) {
      return templateSource;
    }
    Finding forgedInclude = classifyForgedIncludeRequest(request, uri);
    if (forgedInclude != null) {
      return forgedInclude;
    }
    Finding internalForward = classifyInternalForwardRequest(parameters, uri);
    if (internalForward != null) {
      return internalForward;
    }
    Finding sessionFile = classifySessionFileDeserializationRequest(request, uri);
    if (sessionFile != null) {
      return sessionFile;
    }
    Finding webdavScript = classifyWebdavScriptDestination(request, uri);
    if (webdavScript != null) {
      return webdavScript;
    }
    RequestRuleMatch sharedMatch =
        SharedRequestEvaluator.evaluateEntry(buildHttpRequestInput(request, uri, query, parameters, ""));
    if (sharedMatch != null) {
      return toFinding(sharedMatch);
    }
    if (isTeamCityInstallLinksFragmentPath(uri)) {
      return null;
    }
    String inspected = query.length() == 0 ? uri : uri + "?" + query;
    String confusingPath = confusingRequestPath(inspected);
    if (confusingPath.length() == 0) {
      return null;
    }
    return new Finding(
        rule("request_path_confusion"),
        90,
        "HTTP request URI contains " + line().displayName + " path normalization confusion",
        "uri",
        abbreviate(uri + " -> " + confusingPath, 1200));
  }

  static Finding toFinding(RequestRuleMatch match) {
    return new Finding(rule(match.family), match.confidence, match.message, match.detailKey, match.detailValue)
        .on(match.evidence.get(BodyEvidence.PARAMETER));
  }

  static HttpRequestInput buildHttpRequestInput(
      Object request, String uri, String query, Map<?, ?> rawParameters, String body) {
    String method = stringValue(invokeServlet(request, "getMethod")).trim();
    return new HttpRequestInput(
        method, uri, query, parameterLists(rawParameters), readRequestHeaders(request), body);
  }

  /** A servlet's parameter map with each parameter's values as a list. */
  static Map<String, List<String>> parameterLists(Map<?, ?> rawParameters) {
    Map<String, List<String>> params = new java.util.LinkedHashMap<String, List<String>>();
    if (rawParameters != null) {
      for (Map.Entry<?, ?> entry : rawParameters.entrySet()) {
        if (entry.getKey() == null) {
          continue;
        }
        List<String> values = new ArrayList<String>();
        collectParameterValues(values, entry.getValue());
        params.put(String.valueOf(entry.getKey()), values);
      }
    }
    return params;
  }

  /**
   * {@code request} as a finding of the rule {@code family} reports on it: the marker in place of each value a request
   * rule decides on, in the parameters, the query, the headers and the path, and no input at all where a mapper put
   * one into the SQL. The JDK 21 and 25 agent withholds the same.
   */
  static HttpRequestInput reported(String family, String basis, HttpRequestInput request) {
    if ("mapper_substitution_at_jdbc".equals(basis)) {
      return new HttpRequestInput(request.method(), request.uri(), "", null, null, "");
    }
    if (!family.startsWith("request_")) {
      return request;
    }
    Set<String> delegated = "request_expression_parameter".equals(family)
        ? RequestExpressionRules.delegatedExpressionParameters(request) : Collections.<String>emptySet();
    Map<String, List<String>> parameters = new java.util.LinkedHashMap<String, List<String>>();
    for (Map.Entry<String, List<String>> field : request.parameters().entrySet()) {
      List<String> values = new ArrayList<String>(field.getValue().size());
      for (String value : field.getValue()) {
        values.add(delegated.contains(field.getKey()) || withholds(family, request, field.getKey(), value)
            ? Redaction.MARKER : value);
      }
      parameters.put(reportedName(family, field.getKey()), values);
    }
    String[] pieces = request.query().split("&", -1);
    StringBuilder query = new StringBuilder(request.query().length());
    for (int i = 0; i < pieces.length; i++) {
      int separator = pieces[i].indexOf('=');
      String name = separator < 0 ? pieces[i] : pieces[i].substring(0, separator);
      String field = percentDecode(name);
      String value = separator < 0 ? "" : percentDecode(pieces[i].substring(separator + 1));
      String shown = reportedName(family, name);
      boolean withheld = !shown.equals(name) || delegated.contains(field) || withholds(family, request, field, value);
      query.append(i == 0 ? "" : "&").append(withheld ? shown + "=" + Redaction.MARKER : pieces[i]);
    }
    Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
    for (Map.Entry<String, String> header : request.headers().entrySet()) {
      headers.put(header.getKey(), SharedRequestEvaluator.withholdsHeader(family, header.getKey(), header.getValue())
          ? Redaction.MARKER : header.getValue());
    }
    String uri = "request_expression_path".equals(family) ? "/" + Redaction.MARKER : request.uri();
    return new HttpRequestInput(request.method(), uri, query.toString(), parameters, headers, "");
  }

  /** {@link SharedRequestEvaluator#withholds}, and the same of the request rules this class has of its own. */
  private static boolean withholds(String family, HttpRequestInput request, String name, String value) {
    switch (family) {
      case "request_typed_payload_deserialization":
        return typedPayloadMatch(value) != null;
      case "request_debug_process_launch":
        return isDebugProcessLaunchParameter(name);
      case "request_ogc_filter_sql_injection":
        return isOgcFilterSqlParameter(name) && dangerousOgcFilterSqlValue(value);
      case "request_template_source":
        // JDK 21 and 25 also decide on these names, and withhold them.
        String source = normalizeParameterName(name);
        return isTemplateSourceParameterName(name) || source.contains("bundle") || source.startsWith("locale")
            || "javaclass".equals(source);
      default:
        return SharedRequestEvaluator.withholds(family, request, name, value);
    }
  }

  /** A parameter's name without the expression a request rule found in it. */
  private static String reportedName(String family, String name) {
    return "request_expression_parameter_name".equals(family)
        && RequestExpressionRules.dangerousRequestExpressionValue(
            RequestExpressionRules.requestExpressionParameterEngine(name), name)
        ? RequestExpressionRules.safeExpressionParameterNamePrefix(name) + Redaction.MARKER : name;
  }

  static Map<String, String> readRequestHeaders(Object request) {
    Map<String, String> headers = new java.util.LinkedHashMap<String, String>();
    if (request == null) {
      return headers;
    }
    Object namesObj = invokeServlet(request, "getHeaderNames");
    if (namesObj instanceof java.util.Enumeration<?>) {
      java.util.Enumeration<?> names = (java.util.Enumeration<?>) namesObj;
      int count = 0;
      while (names.hasMoreElements() && count < 128) {
        Object next = names.nextElement();
        if (next == null) {
          continue;
        }
        String name = String.valueOf(next);
        String value = requestHeader(request, name);
        headers.put(lower(name), value);
        count++;
      }
      return headers;
    }
    String[] fallback = new String[] {"Authorization", "Content-Type", "Content-Disposition", "User-Agent"};
    for (int i = 0; i < fallback.length; i++) {
      String value = requestHeader(request, fallback[i]);
      if (value.length() > 0) {
        headers.put(lower(fallback[i]), value);
      }
    }
    return headers;
  }

  static Finding classifyWebdavScriptDestination(Object request, String uri) {
    String method = stringValue(invokeServlet(request, "getMethod")).trim();
    if (!"MOVE".equalsIgnoreCase(method) && !"COPY".equalsIgnoreCase(method)) {
      return null;
    }
    String destination = requestHeader(request, "Destination").trim();
    if (destination.length() == 0) {
      return null;
    }
    String destPath = destination;
    int scheme = destPath.indexOf("://");
    if (scheme > 0) {
      int slash = destPath.indexOf('/', scheme + 3);
      destPath = slash >= 0 ? destPath.substring(slash) : "";
    }
    int queryIdx = destPath.indexOf('?');
    if (queryIdx >= 0) {
      destPath = destPath.substring(0, queryIdx);
    }
    String normalizedSource = ScriptFileWrite.normalize(uri);
    String normalizedDest = ScriptFileWrite.normalize(destPath);
    if (!ScriptFileWrite.isScriptFile(normalizedSource) && ScriptFileWrite.isScriptFile(normalizedDest)) {
      return new Finding(
          rule("file_script_write"),
          95,
          "WebDAV " + method + " targets a server-side script file",
          "path",
          abbreviate(normalizedDest, 600),
          "webdav_script_destination");
    }
    return null;
  }

  static Finding classifyInternalIdentityRequest(Object request, String uri) {
    String userAgent = lower(requestHeader(request, "User-Agent").trim());
    if (!isInternalServiceUserAgent(userAgent)) {
      return null;
    }
    String path = uri == null ? "" : uri;
    if (isBenignInternalServicePath(path)) {
      return null;
    }
    if (!SENSITIVE_CONTROL_PATH.matcher(path).find()) {
      return null;
    }
    return new Finding(
        rule("request_internal_identity"),
        90,
        "Internal service identity reached a " + line().displayName + " sensitive control path",
        "request",
        abbreviate("user-agent=" + userAgent + " uri=" + path, 1200));
  }

  static Finding classifyTypedPayloadDeserializationRequest(Map<?, ?> parameters, String uri) {
    if (parameters == null) {
      return null;
    }
    for (Map.Entry<?, ?> entry : parameters.entrySet()) {
      String name = String.valueOf(entry.getKey());
      List<String> values = new ArrayList<String>();
      collectParameterValues(values, entry.getValue());
      for (String value : values) {
        TypedPayloadMatch match = typedPayloadMatch(value);
        if (match == null) {
          continue;
        }
        return new Finding(
            rule("request_typed_payload_deserialization"),
            92,
            "Request parameter carries a " + line().displayName + " dangerous typed payload",
            "payload",
            abbreviate(
                "uri="
                    + uri
                    + " parameter="
                    + name
                    + " class="
                    + match.className
                    + " trigger="
                    + match.trigger
                    + " valueLength="
                    + String.valueOf(value == null ? 0 : value.length())
                    + " value=[redacted]",
                1200)).on(name);
      }
    }
    return null;
  }

  static boolean isInternalServiceUserAgent(String userAgent) {
    return "nacos-server".equals(userAgent) || userAgent.startsWith("nacos-server/");
  }

  static boolean isBenignInternalServicePath(String path) {
    String normalized = lower(path == null ? "" : path);
    return normalized.equals("/nacos/v1/cs/ops/data/removal")
        || normalized.startsWith("/nacos/v1/cs/ops/data/removal/");
  }

  static TypedPayloadMatch typedPayloadMatch(String value) {
    if (value == null || value.trim().length() == 0) {
      return null;
    }
    String inspected = value.length() > 8192 ? value.substring(0, 8192) : value;
    List<String> variants = new ArrayList<String>();
    variants.add(inspected);
    String decoded = percentDecode(inspected);
    if (!decoded.equals(inspected)) {
      variants.add(decoded);
      String decodedTwice = percentDecode(decoded);
      if (!decodedTwice.equals(decoded)) {
        variants.add(decodedTwice);
      }
    }
    for (String variant : variants) {
      if (!typedPayloadBindingSyntax(variant)) {
        continue;
      }
      String className = typedPayloadDangerousClass(variant);
      if (className.length() == 0) {
        continue;
      }
      String trigger = typedPayloadTrigger(variant);
      if (trigger.length() > 0) {
        return new TypedPayloadMatch(className, trigger);
      }
    }
    return null;
  }

  static boolean typedPayloadBindingSyntax(String value) {
    String normalized = lower(value);
    return normalized.indexOf("<wddxpacket") >= 0
        || normalized.indexOf("<struct") >= 0
        || TYPED_PAYLOAD_CLASS_ATTRIBUTE.matcher(value).find()
        || TYPED_PAYLOAD_JSON_TYPE.matcher(value).find()
        || TYPED_PAYLOAD_YAML_TAG.matcher(value).find()
        || normalized.indexOf("@type") >= 0
        || normalized.indexOf("!!") >= 0;
  }

  static String typedPayloadDangerousClass(String value) {
    List<String> candidates = new ArrayList<String>();
    Matcher attributeMatcher = TYPED_PAYLOAD_CLASS_ATTRIBUTE.matcher(value);
    while (attributeMatcher.find()) {
      candidates.add(attributeMatcher.group(1));
    }
    Matcher jsonMatcher = TYPED_PAYLOAD_JSON_TYPE.matcher(value);
    while (jsonMatcher.find()) {
      candidates.add(jsonMatcher.group(1));
    }
    Matcher yamlMatcher = TYPED_PAYLOAD_YAML_TAG.matcher(value);
    while (yamlMatcher.find()) {
      candidates.add(yamlMatcher.group(1));
    }
    for (String candidate : candidates) {
      String className = typedPayloadDangerousClassCandidate(candidate);
      if (className.length() > 0) {
        return className;
      }
    }
    return "";
  }

  static String typedPayloadDangerousClassCandidate(String rawClassName) {
    if (rawClassName == null || rawClassName.trim().length() == 0) {
      return "";
    }
    List<String> candidates = new ArrayList<String>();
    String normalized = normalizeJavaTypeName(rawClassName);
    candidates.add(normalized);
    if (normalized.length() > 2 && normalized.startsWith("x") && normalized.endsWith("x")) {
      candidates.add(normalized.substring(1, normalized.length() - 1));
    }
    for (String candidate : candidates) {
      String className = normalizeJavaTypeName(candidate);
      if (StreamTypeNames.listedForConstruction(className)
          || "org.h2.jdbc.JdbcConnection".equals(className)) {
        return className;
      }
    }
    return "";
  }

  static String typedPayloadTrigger(String value) {
    Matcher namingMatcher = TYPED_PAYLOAD_REMOTE_NAMING_URL.matcher(value);
    if (namingMatcher.find()) {
      return "jndi:" + lower(namingMatcher.group(1));
    }
    String normalized = lower(value);
    if (normalized.indexOf("hexasciiserializedmap") >= 0 || normalized.indexOf("aced0005") >= 0) {
      return "serialized";
    }
    if (TYPED_PAYLOAD_H2_INIT.matcher(value).find()) {
      return "jdbc-h2-init";
    }
    return "";
  }

  static Finding classifyDebugProcessLaunchRequest(
      Object request, String uri, String query, Map<?, ?> parameters) {
    if (!isDebugProcessLaunchContext(request, uri)) {
      return null;
    }
    if (parameters != null) {
      for (Map.Entry<?, ?> entry : parameters.entrySet()) {
        String name = String.valueOf(entry.getKey());
        if (!isDebugProcessLaunchParameter(name)) {
          continue;
        }
        List<String> values = new ArrayList<String>();
        collectParameterValues(values, entry.getValue());
        for (String value : values) {
          if (value != null && value.trim().length() > 0) {
            return debugProcessLaunchFinding(uri, name, value.length());
          }
        }
      }
    }
    return classifyDebugProcessLaunchQuery(uri, query);
  }

  static Finding classifyDebugProcessLaunchQuery(String uri, String query) {
    if (query == null || query.trim().length() == 0) {
      return null;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = percentDecode(parts[i].substring(0, separator));
      if (!isDebugProcessLaunchParameter(name)) {
        continue;
      }
      String value = percentDecode(parts[i].substring(separator + 1));
      if (value.trim().length() > 0) {
        return debugProcessLaunchFinding(uri, name, value.length());
      }
    }
    return null;
  }

  static Finding debugProcessLaunchFinding(String uri, String parameter, int length) {
    return new Finding(
        rule("request_debug_process_launch"),
        88,
        "Request invokes a " + line().displayName + " debug process launch endpoint",
        "process",
        abbreviate(
            "uri="
                + uri
                + " parameter="
                + parameter
                + " commandLength="
                + String.valueOf(length)
                + " value=[redacted]",
            1200)).on(parameter);
  }

  static boolean isDebugProcessLaunchContext(Object request, String uri) {
    String method = lower(stringValue(invokeServlet(request, "getMethod"))).replaceAll("[^a-z]", "");
    if (!"post".equals(method) && !"put".equals(method) && !"patch".equals(method)) {
      return false;
    }
    String path = lower(percentDecode(uri == null ? "" : uri)).replace('\\', '/');
    return (path.contains("/debug/") || path.endsWith("/debug"))
        && (path.contains("/process") || path.contains("/processes"));
  }

  static boolean isDebugProcessLaunchParameter(String name) {
    String normalized = normalizeParameterName(name);
    return "exepath".equals(normalized)
        || "executable".equals(normalized)
        || "executablepath".equals(normalized)
        || "command".equals(normalized)
        || "commandline".equals(normalized)
        || "cmd".equals(normalized);
  }

  static Finding classifyOgcFilterSqlInjectionRequest(Map<?, ?> parameters, String uri) {
    if (!isOgcRequest(parameters, uri)) {
      return null;
    }
    if (parameters == null) {
      return null;
    }
    for (Map.Entry<?, ?> entry : parameters.entrySet()) {
      String name = String.valueOf(entry.getKey());
      if (!isOgcFilterSqlParameter(name)) {
        continue;
      }
      List<String> values = new ArrayList<String>();
      collectParameterValues(values, entry.getValue());
      for (String value : values) {
        if (!dangerousOgcFilterSqlValue(value)) {
          continue;
        }
        return new Finding(
            rule("request_ogc_filter_sql_injection"),
            95,
            "OGC filter parameter contains " + line().displayName + " SQL injection primitives",
            "filter",
            abbreviate(
                "uri="
                    + uri
                    + " parameter="
                    + name
                    + " valueLength="
                    + String.valueOf(value == null ? 0 : value.length())
                    + " value=[redacted]",
                1200)).on(name);
      }
    }
    return null;
  }

  static boolean isOgcRequest(Map<?, ?> parameters, String uri) {
    if (OGC_REQUEST_CONTROL_PATH.matcher(uri == null ? "" : uri).find()) {
      return true;
    }
    if (parameters == null) {
      return false;
    }
    for (Map.Entry<?, ?> entry : parameters.entrySet()) {
      String name = normalizeParameterName(String.valueOf(entry.getKey()));
      List<String> values = new ArrayList<String>();
      collectParameterValues(values, entry.getValue());
      for (String value : values) {
        String normalizedValue = normalizeParameterName(value);
        if ("service".equals(name) && isOgcServiceValue(normalizedValue)) {
          return true;
        }
        if ("request".equals(name) && isOgcRequestValue(normalizedValue)) {
          return true;
        }
      }
    }
    return false;
  }

  static boolean isOgcServiceValue(String value) {
    return "wfs".equals(value) || "wms".equals(value) || "wps".equals(value);
  }

  static boolean isOgcRequestValue(String value) {
    return "getfeature".equals(value)
        || "getmap".equals(value)
        || "getpropertyvalue".equals(value)
        || "describefeaturetype".equals(value);
  }

  static boolean isOgcFilterSqlParameter(String name) {
    String normalized = normalizeParameterName(name);
    return "cqlfilter".equals(normalized)
        || "ecqlfilter".equals(normalized)
        || "filter".equals(normalized);
  }

  static boolean dangerousOgcFilterSqlValue(String value) {
    if (value == null || value.trim().length() == 0) {
      return false;
    }
    return OGC_FILTER_SQL_INJECTION_VALUE.matcher(percentDecode(value)).find();
  }

  static Finding classifyTemplateSourceRequest(Map<?, ?> parameters, String uri) {
    if (!TEMPLATE_SOURCE_CONTROL_PATH.matcher(uri == null ? "" : uri).find()) {
      return null;
    }
    if (parameters == null) {
      return null;
    }
    for (Map.Entry<?, ?> entry : parameters.entrySet()) {
      String name = String.valueOf(entry.getKey());
      if (!isTemplateSourceParameterName(name)) {
        continue;
      }
      List<String> values = new ArrayList<String>();
      collectParameterValues(values, entry.getValue());
      for (String value : values) {
        String targetType = templateSourceTargetType(value);
        if (targetType.length() > 0) {
          return new Finding(
              rule("request_template_source"),
              88,
              "Request selects an unsafe template source path or URL",
              "source",
              abbreviate(
                  "uri="
                      + uri
                      + " parameter="
                      + name
                      + " target="
                      + targetType
                      + " valueLength="
                      + String.valueOf(value == null ? 0 : value.length()),
                  1200)).on(name);
        }
      }
    }
    return null;
  }

  static String templateSourceTargetType(String value) {
    if (value == null || value.trim().length() == 0) {
      return "";
    }
    String inspected = percentDecode(value.trim());
    if (REMOTE_TEMPLATE_SOURCE_URL.matcher(inspected).find()) {
      return "remote-url";
    }
    if (LOCAL_TEMPLATE_SOURCE_URL.matcher(inspected).find()) {
      return "local-url";
    }
    List<String> variants = pathVariants(inspected);
    for (int i = 0; i < variants.size(); i++) {
      String normalized = variants.get(i).trim().replace('\\', '/').toLowerCase(java.util.Locale.ROOT);
      while (normalized.startsWith(". ")) {
        normalized = normalized.substring(1).trim();
      }
      if (normalized.length() == 0) {
        continue;
      }
      if ("..".equals(normalized)
          || normalized.startsWith("../")
          || normalized.indexOf("/../") >= 0
          || normalized.endsWith("/..")) {
        return "path-traversal";
      }
      if (PROTECTED_WEB_RESOURCE_PATH.matcher(normalized).find()) {
        return "protected-resource";
      }
      if (TEMPLATE_SOURCE_SENSITIVE_PATH.matcher(normalized).find()) {
        return "sensitive-file";
      }
    }
    return "";
  }

  static Finding classifyForgedIncludeRequest(Object request, String uri) {
    IncludeAttributes include = servletIncludeAttributes(request, "javax.servlet.include.", "javax");
    if (!include.present) {
      include = servletIncludeAttributes(request, "jakarta.servlet.include.", "jakarta");
    }
    if (!include.present || isLegitimateRequestDispatcherInclude()) {
      return null;
    }
    if (isKnownLiferayPortalInclude(uri, include)) {
      return null;
    }
    List<String> candidates = new ArrayList<String>();
    addIncludeCandidate(candidates, include.pathInfo);
    addIncludeCandidate(candidates, include.servletPath);
    addIncludeCandidate(candidates, include.requestUri);
    addIncludeCandidate(candidates, joinIncludePath(include.servletPath, include.pathInfo));
    addIncludeCandidate(candidates, joinIncludePath(include.requestUri, include.pathInfo));
    for (int i = 0; i < candidates.size(); i++) {
      String target = forgedIncludeTarget(candidates.get(i));
      if (target.length() > 0) {
        return new Finding(
            rule("request_forged_include_attribute"),
            90,
            "Forged servlet include attributes reached a " + line().displayName + " request",
            "include",
            abbreviate("uri=" + uri + " namespace=" + include.namespace + " target=" + target, 1200));
      }
    }
    return null;
  }

  static Finding classifyInternalForwardRequest(Map<?, ?> parameters, String uri) {
    if (parameters == null) {
      return null;
    }
    for (Map.Entry<?, ?> entry : parameters.entrySet()) {
      String name = String.valueOf(entry.getKey());
      if (!isInternalForwardParameter(name)) {
        continue;
      }
      List<String> values = new ArrayList<String>();
      collectParameterValues(values, entry.getValue());
      for (String value : values) {
        String target = internalForwardTarget(value);
        if (target.length() > 0) {
          return new Finding(
              rule("request_internal_forward"),
              90,
              "Request parameter attempts internal forwarding to a " + line().displayName + " sensitive control path",
              "forward",
              abbreviate("uri=" + uri + " parameter=" + name + " target=" + target, 1200)).on(name);
        }
      }
    }
    return null;
  }

  static boolean isInternalForwardParameter(String name) {
    if (name == null || name.trim().length() == 0) {
      return false;
    }
    String normalized =
        lower(name).replace("-", "").replace("_", "").replace(".", "");
    return "jsp".equals(normalized)
        || "view".equals(normalized)
        || "viewname".equals(normalized)
        || "forward".equals(normalized)
        || "forwardto".equals(normalized)
        || "dispatch".equals(normalized)
        || "dispatcher".equals(normalized)
        || "template".equals(normalized);
  }

  static String internalForwardTarget(String value) {
    if (value == null || value.trim().length() == 0) {
      return "";
    }
    for (String variant : pathVariants(value.trim())) {
      String normalized = variant.trim().replace('\\', '/');
      if (!normalized.startsWith("/") || !INTERNAL_FORWARD_JSP_SUFFIX.matcher(normalized).find()) {
        continue;
      }
      String path = normalized.split("[?#]", 2)[0];
      String stripped = stripServletPathParameters(path);
      if (INTERNAL_FORWARD_CONTROL_PATH.matcher(stripped).find()) {
        return normalized;
      }
    }
    return "";
  }

  static Finding classifySessionFileDeserializationRequest(Object request, String uri) {
    Object cookies = invokeServlet(request, "getCookies");
    if (cookies == null || !cookies.getClass().isArray()) {
      return null;
    }
    int length = Array.getLength(cookies);
    for (int i = 0; i < length; i++) {
      Object cookie = Array.get(cookies, i);
      String name = invokeString(cookie, "getName");
      if (!"JSESSIONID".equalsIgnoreCase(name)) {
        continue;
      }
      String value = invokeString(cookie, "getValue");
      String reason = sessionFileSessionIdReason(value);
      if (reason.length() == 0) {
        continue;
      }
      return new Finding(
          rule("request_session_file_deserialization"),
          90,
          "Filesystem-shaped JSESSIONID reached a " + line().displayName + " request",
          "session",
          abbreviate("uri=" + uri + " cookie=JSESSIONID reason=" + reason, 1200));
    }
    return null;
  }

  static String sessionFileSessionIdReason(String value) {
    return SessionIdRules.sessionFileSessionIdReason(value);
  }

  static IncludeAttributes servletIncludeAttributes(
      Object request, String prefix, String namespace) {
    return new IncludeAttributes(
        namespace,
        requestAttribute(request, prefix + "request_uri"),
        requestAttribute(request, prefix + "path_info"),
        requestAttribute(request, prefix + "servlet_path"));
  }

  static void addIncludeCandidate(List<String> candidates, String value) {
    if (value == null || value.trim().length() == 0 || candidates.contains(value)) {
      return;
    }
    candidates.add(value);
  }

  static String joinIncludePath(String base, String path) {
    if (!hasText(base)) {
      return path;
    }
    if (!hasText(path)) {
      return base;
    }
    String trimmedBase = base.trim();
    String trimmedPath = path.trim();
    if (trimmedPath.startsWith("/")) {
      return trimmedPath;
    }
    if (trimmedBase.endsWith("/")) {
      return trimmedBase + trimmedPath;
    }
    return trimmedBase + "/" + trimmedPath;
  }

  static boolean isKnownLiferayPortalInclude(String uri, IncludeAttributes include) {
    String normalizedUri = normalizePath(uri == null ? "" : uri);
    if (!("/".equals(normalizedUri)
        || normalizedUri.startsWith("/c/portal/")
        || normalizedUri.startsWith("/o/"))) {
      return false;
    }
    List<String> candidates = new ArrayList<String>();
    addIncludeCandidate(candidates, include.pathInfo);
    addIncludeCandidate(candidates, include.servletPath);
    addIncludeCandidate(candidates, include.requestUri);
    addIncludeCandidate(candidates, joinIncludePath(include.servletPath, include.pathInfo));
    addIncludeCandidate(candidates, joinIncludePath(include.requestUri, include.pathInfo));
    for (int i = 0; i < candidates.size(); i++) {
      List<String> variants = pathVariants(candidates.get(i));
      for (int j = 0; j < variants.size(); j++) {
        String normalized = normalizePath(stripServletPathParameters(variants.get(j)));
        if (isKnownLiferayInternalIncludePath(normalizedUri, normalized)) {
          return true;
        }
        String canonical = collapsePathDotSegments(normalized);
        if (isKnownLiferayInternalIncludePath(normalizedUri, canonical)) {
          return true;
        }
      }
    }
    return false;
  }

  static boolean isKnownLiferayInternalIncludePath(String uri, String path) {
    if (path == null) {
      return false;
    }
    if (path.startsWith("/html/portal/")
        || path.startsWith("/html/common/")
        || path.startsWith("/html/taglib/")) {
      return true;
    }
    if (uri != null
        && uri.startsWith("/c/portal/")
        && path.startsWith("/dynamic_include/")) {
      return true;
    }
    return uri != null
        && uri.startsWith("/o/")
        && ("/view.jsp".equals(path)
            || path.endsWith("/view.jsp")
            || path.startsWith("/search/bar/"));
  }

  static String forgedIncludeTarget(String value) {
    if (value == null || value.trim().length() == 0) {
      return "";
    }
    List<String> variants = decodedPathVariants(value);
    int decodedCount = variants.size();
    addLowByteVariants(variants, value);
    for (int i = 0; i < variants.size(); i++) {
      String normalized = normalizePath(stripServletPathParameters(variants.get(i)));
      if (PROTECTED_WEB_RESOURCE_PATH.matcher(normalized).find()) {
        return normalized;
      }
      if (ScriptFileWrite.isScriptFile(normalized)) {
        return normalized;
      }
      if (hasConfusingDotSegment(normalized) || (i < decodedCount && hasPathControlCharacter(normalized))) {
        return normalized;
      }
      String canonicalProtectedPath = canonicalProtectedWebResourcePath(normalized);
      if (canonicalProtectedPath.length() > 0) {
        return canonicalProtectedPath;
      }
    }
    return "";
  }

  static boolean isLegitimateRequestDispatcherInclude() {
    StackTraceElement[] stack = Thread.currentThread().getStackTrace();
    for (int i = 0; i < stack.length; i++) {
      String className = stack[i].getClassName();
      String methodName = stack[i].getMethodName();
      if (!"include".equals(methodName) && !"doInclude".equals(methodName)) {
        continue;
      }
      if (className.endsWith("ApplicationDispatcher")
          || "org.eclipse.jetty.server.Dispatcher".equals(className)
          || "io.undertow.servlet.spec.RequestDispatcherImpl".equals(className)) {
        return true;
      }
    }
    return false;
  }

  static boolean isTemplateSourceParameterName(String name) {
    String normalized = normalizeParameterName(name);
    if (normalized.length() == 0) {
      return false;
    }
    if ("class".equals(normalized)
        || "classname".equals(normalized)
        || "locale".equals(normalized)
        || "resource".equals(normalized)
        || "resourcefile".equals(normalized)
        || "resourcepath".equals(normalized)
        || "resourceurl".equals(normalized)
        || "template".equals(normalized)
        || "templatepath".equals(normalized)
        || "templatefile".equals(normalized)
        || "templateurl".equals(normalized)
        || "templatesource".equals(normalized)
        || "templatesourceurl".equals(normalized)
        || "templatesourcepath".equals(normalized)) {
      return true;
    }
    return (normalized.contains("decorator") && normalized.contains("location"))
        || (normalized.contains("screen") && normalized.contains("location"))
        || (normalized.contains("template")
            && (normalized.contains("source")
                || normalized.contains("path")
                || normalized.contains("file")
                || normalized.contains("url")));
  }

  static Finding classifyDefaultJwtSecret(Object request, String uri) {
    String authorization = requestHeader(request, "Authorization").trim();
    if (!authorization.regionMatches(true, 0, "Bearer ", 0, "Bearer ".length())) {
      return null;
    }
    String token = authorization.substring("Bearer ".length()).trim();
    if (token.length() == 0 || token.length() > 8192) {
      return null;
    }
    String[] parts = token.split("\\.", -1);
    if (parts.length != 3
        || parts[0].length() == 0
        || parts[1].length() == 0
        || parts[2].length() == 0) {
      return null;
    }
    String algorithm = jwtHmacAlgorithm(parts[0]);
    if (algorithm.length() == 0) {
      return null;
    }
    byte[] signature = decodeBase64UrlOrEmpty(parts[2]);
    if (signature.length == 0) {
      return null;
    }
    byte[] expected = jwtHmac(parts[0] + "." + parts[1], algorithm, HUGEGRAPH_DEFAULT_JWT_SECRET);
    if (expected.length == 0 || !MessageDigest.isEqual(signature, expected)) {
      return null;
    }
    return new Finding(
        rule("request_default_jwt_secret"),
        95,
        "Bearer JWT is signed with a known " + line().displayName + " default HMAC secret",
        "jwt",
        abbreviate("key=hugegraph-default-token-secret alg=" + algorithm + " uri=" + uri, 1200));
  }

  static String jwtHmacAlgorithm(String headerPart) {
    byte[] headerBytes = decodeBase64UrlOrEmpty(headerPart);
    if (headerBytes.length == 0) {
      return "";
    }
    String header = new String(headerBytes, StandardCharsets.UTF_8);
    Matcher matcher = JWT_HMAC_ALGORITHM.matcher(header);
    return matcher.find() ? matcher.group(1) : "";
  }

  static byte[] jwtHmac(String signingInput, String jwtAlgorithm, String secret) {
    String macAlgorithm = "";
    if ("HS256".equals(jwtAlgorithm)) {
      macAlgorithm = "HmacSHA256";
    } else if ("HS384".equals(jwtAlgorithm)) {
      macAlgorithm = "HmacSHA384";
    } else if ("HS512".equals(jwtAlgorithm)) {
      macAlgorithm = "HmacSHA512";
    }
    if (macAlgorithm.length() == 0) {
      return new byte[0];
    }
    try {
      Mac mac = Mac.getInstance(macAlgorithm);
      mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), macAlgorithm));
      return mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8));
    } catch (Exception ignored) {
      return new byte[0];
    }
  }

  static Finding classifyDefaultCryptoCookie(Object request) {
    Object cookies = invokeServlet(request, "getCookies");
    if (cookies == null || !cookies.getClass().isArray()) {
      return null;
    }
    int length = Array.getLength(cookies);
    for (int i = 0; i < length; i++) {
      Object cookie = Array.get(cookies, i);
      String name = invokeString(cookie, "getName");
      if (!"rememberMe".equals(name)) {
        continue;
      }
      String value = invokeString(cookie, "getValue");
      if (isDefaultEncryptedSerializedCookie(value)) {
        return new Finding(
            rule("request_default_crypto_cookie"),
            94,
            "Default-key encrypted Java serialization cookie reached a " + line().displayName + " request",
            "cookie",
            "rememberMe shiro-default-aes-cbc");
      }
    }
    return null;
  }

  static boolean isDefaultEncryptedSerializedCookie(String value) {
    if (value == null) {
      return false;
    }
    String trimmed = value.trim();
    if (trimmed.length() < 44 || trimmed.length() > MAX_DEFAULT_CRYPTO_COOKIE_LENGTH) {
      return false;
    }
    try {
      byte[] encrypted = Base64.getDecoder().decode(trimmed);
      if (encrypted.length < 32 || ((encrypted.length - 16) % 16) != 0) {
        return false;
      }
      byte[] iv = new byte[16];
      System.arraycopy(encrypted, 0, iv, 0, iv.length);
      byte[] ciphertext = new byte[encrypted.length - iv.length];
      System.arraycopy(encrypted, iv.length, ciphertext, 0, ciphertext.length);
      Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
      cipher.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(SHIRO_DEFAULT_REMEMBERME_KEY, "AES"),
          new IvParameterSpec(iv));
      byte[] plaintext = cipher.doFinal(ciphertext);
      return plaintext.length >= 4
          && (plaintext[0] & 0xff) == 0xac
          && (plaintext[1] & 0xff) == 0xed
          && plaintext[2] == 0
          && plaintext[3] == 5;
    } catch (Exception ignored) {
      return false;
    }
  }

  static String confusingRequestPath(String uri) {
    if (uri == null || uri.trim().length() == 0) {
      return "";
    }
    String[] parts = uri.split("\\?", 2);
    String path = parts[0];
    String query = parts.length > 1 ? parts[1] : "";
    boolean sensitiveControlPath = SENSITIVE_CONTROL_PATH.matcher(path).find();
    List<String> variants = decodedPathVariants(path);
    int decodedCount = variants.size();
    addLowByteVariants(variants, path);
    for (int i = 0; i < variants.size(); i++) {
      String normalized = variants.get(i).replace('\\', '/');
      if (hasConfusingDotSegment(normalized)
          || (sensitiveControlPath && i < decodedCount && hasPathControlCharacter(normalized))) {
        return normalized;
      }
      String canonicalControlPath = canonicalSensitiveControlPath(normalized);
      if (canonicalControlPath.length() > 0) {
        return canonicalControlPath;
      }
      String canonicalProtectedPath = canonicalProtectedWebResourcePath(normalized);
      if (canonicalProtectedPath.length() > 0) {
        return canonicalProtectedPath;
      }
    }
    return protectedInternalResourceConfusion(path, query);
  }

  private static final io.ohmyrasp.agent.http.InternalResourcePathRules.VariantExpander INTERNAL_RESOURCE_EXPANDER =
      new io.ohmyrasp.agent.http.InternalResourcePathRules.VariantExpander() {
        @Override
        public List<String> expand(String value) {
          return pathVariants(value);
        }
      };

  static String protectedInternalResourceConfusion(String path, String query) {
    io.ohmyrasp.agent.http.InternalResourcePathRules.Match match =
        io.ohmyrasp.agent.http.InternalResourcePathRules.findMatch(path, query, INTERNAL_RESOURCE_EXPANDER);
    return match == null ? "" : match.matchedNormalized;
  }

  static boolean isTeamCityInstallLinksFragmentPath(String uri) {
    if (uri == null || uri.trim().length() == 0) {
      return false;
    }
    String path = uri.split("\\?", 2)[0].replace('\\', '/');
    return "/admin/../installlinks.jspf".equals(lower(path));
  }

  static String canonicalSensitiveControlPath(String path) {
    if (path == null || path.trim().length() == 0) {
      return "";
    }
    String normalized = stripServletPathParameters(path.replace('\\', '/'));
    if (!hasSingleDotSegment(normalized) && normalized.indexOf("//") < 0) {
      return "";
    }
    String canonical = collapsePathDotSegments(normalized);
    if (canonical.equals(normalized) || !SENSITIVE_CONTROL_PATH.matcher(canonical).find()) {
      return "";
    }
    return canonical;
  }

  static String canonicalProtectedWebResourcePath(String path) {
    if (path == null || path.trim().length() == 0) {
      return "";
    }
    String normalized = stripServletPathParameters(path.replace('\\', '/'));
    if (!hasSingleDotSegment(normalized) && normalized.indexOf("//") < 0) {
      return "";
    }
    String canonical = collapsePathDotSegments(normalized);
    if (canonical.equals(normalized) || !PROTECTED_WEB_RESOURCE_PATH.matcher(canonical).find()) {
      return "";
    }
    return canonical;
  }

  static List<String> pathVariants(String path) {
    List<String> variants = decodedPathVariants(path);
    addLowByteVariants(variants, path);
    return variants;
  }

  static List<String> decodedPathVariants(String path) {
    List<String> variants = new ArrayList<String>();
    addVariant(variants, path);
    addOverlongUtf8Variants(variants, path);
    String once = PercentEncodedText.decode(path, false);
    addVariant(variants, once);
    addVariant(variants, decodeUnicodeEscapes(once));
    addLenientPercentVariants(variants, once);
    addOverlongUtf8Variants(variants, once);
    String twice = PercentEncodedText.decode(once, false);
    addVariant(variants, twice);
    addVariant(variants, decodeUnicodeEscapes(twice));
    addLenientPercentVariants(variants, twice);
    addOverlongUtf8Variants(variants, twice);
    addLenientPercentVariants(variants, path);
    return variants;
  }

  static void addLowByteVariants(List<String> variants, String path) {
    String ghost = lowByteUnicodeDecode(path);
    if (!ghost.equals(path)) {
      addVariant(variants, ghost);
      addVariant(variants, decodeUnicodeEscapes(ghost));
      addOverlongUtf8Variants(variants, ghost);
      String decodedGhost = PercentEncodedText.decode(ghost, false);
      addVariant(variants, decodedGhost);
      addVariant(variants, decodeUnicodeEscapes(decodedGhost));
      addLenientPercentVariants(variants, decodedGhost);
      addOverlongUtf8Variants(variants, decodedGhost);
    }
  }

  static void addOverlongUtf8Variants(List<String> variants, String value) {
    String overlong = overlongUtf8Decode(value);
    if (!overlong.equals(value)) {
      addVariant(variants, overlong);
      addVariant(variants, decodeUnicodeEscapes(overlong));
    }
  }

  static void addLenientPercentVariants(List<String> variants, String value) {
    String lenient = jettyLenientPercentDecode(value);
    if (!lenient.equals(value)) {
      addVariant(variants, lenient);
      addVariant(variants, decodeUnicodeEscapes(lenient));
    }
  }

  static void addVariant(List<String> variants, String value) {
    if (value == null || value.trim().length() == 0) {
      return;
    }
    if (!variants.contains(value)) {
      variants.add(value);
    }
  }

  static boolean hasConfusingDotSegment(String path) {
    String[] segments = path.split("/+");
    for (int i = 0; i < segments.length; i++) {
      String segment = segments[i];
      if (segment.length() == 0) {
        continue;
      }
      int semicolon = segment.indexOf(';');
      if (semicolon >= 0) {
        segment = segment.substring(0, semicolon);
      }
      if ("..".equals(segment)) {
        return true;
      }
    }
    return false;
  }

  static boolean hasSingleDotSegment(String path) {
    String[] segments = path.split("/", -1);
    for (int i = 0; i < segments.length; i++) {
      if (".".equals(segments[i])) {
        return true;
      }
    }
    return false;
  }

  static boolean hasPathControlCharacter(String path) {
    for (int i = 0; i < path.length(); i++) {
      if (Character.isISOControl(path.charAt(i))) {
        return true;
      }
    }
    return false;
  }

  static String collapsePathDotSegments(String path) {
    boolean absolute = path.startsWith("/");
    List<String> segments = new ArrayList<String>();
    String[] rawSegments = path.split("/+", -1);
    for (int i = 0; i < rawSegments.length; i++) {
      String segment = rawSegments[i];
      if (segment.trim().length() == 0 || ".".equals(segment)) {
        continue;
      }
      if ("..".equals(segment)) {
        if (!segments.isEmpty()) {
          segments.remove(segments.size() - 1);
        }
        continue;
      }
      segments.add(segment);
    }
    String collapsed = joinPathSegments(segments);
    if (absolute) {
      collapsed = "/" + collapsed;
    }
    return collapsed.trim().length() == 0 ? "/" : collapsed;
  }

  static String joinPathSegments(List<String> segments) {
    StringBuilder builder = new StringBuilder();
    for (int i = 0; i < segments.size(); i++) {
      if (i > 0) {
        builder.append('/');
      }
      builder.append(segments.get(i));
    }
    return builder.toString();
  }

  static String stripServletPathParameters(String path) {
    String[] segments = path.split("/", -1);
    StringBuilder stripped = new StringBuilder(path.length());
    for (int i = 0; i < segments.length; i++) {
      if (i > 0) {
        stripped.append('/');
      }
      String segment = segments[i];
      int semicolon = segment.indexOf(';');
      stripped.append(semicolon >= 0 ? segment.substring(0, semicolon) : segment);
    }
    return stripped.toString();
  }

  static String percentDecode(String value) {
    if (value == null || value.indexOf('%') < 0) {
      return value == null ? "" : value;
    }
    StringBuilder decoded = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (ch == '%' && i + 2 < value.length()) {
        int high = Character.digit(value.charAt(i + 1), 16);
        int low = Character.digit(value.charAt(i + 2), 16);
        if (high >= 0 && low >= 0) {
          decoded.append((char) ((high << 4) + low));
          i += 2;
          continue;
        }
      }
      decoded.append(ch);
    }
    return decoded.toString();
  }

  static String jettyLenientPercentDecode(String value) {
    return PercentEncodedText.decode(value, true);
  }

  static String overlongUtf8Decode(String value) {
    if (value == null || value.trim().length() == 0) {
      return value == null ? "" : value;
    }
    StringBuilder decoded = new StringBuilder(value.length());
    boolean changed = false;
    for (int i = 0; i < value.length(); i++) {
      int first = encodedByteValue(value, i);
      int firstNext = encodedByteNextIndex(value, i);
      if (first >= 0xc0 && first <= 0xdf && firstNext < value.length()) {
        int second = encodedByteValue(value, firstNext);
        int secondNext = encodedByteNextIndex(value, firstNext);
        if ((second & 0xc0) == 0x80) {
          int codepoint = ((first & 0x1f) << 6) | (second & 0x3f);
          if (overlongPathCharacter(codepoint)) {
            decoded.append((char) codepoint);
            i = secondNext - 1;
            changed = true;
            continue;
          }
        }
      }
      if (first == 0xe0 && firstNext < value.length()) {
        int second = encodedByteValue(value, firstNext);
        int secondNext = encodedByteNextIndex(value, firstNext);
        if ((second & 0xc0) == 0x80 && secondNext < value.length()) {
          int third = encodedByteValue(value, secondNext);
          int thirdNext = encodedByteNextIndex(value, secondNext);
          if ((third & 0xc0) == 0x80) {
            int codepoint =
                ((first & 0x0f) << 12) | ((second & 0x3f) << 6) | (third & 0x3f);
            if (overlongPathCharacter(codepoint)) {
              decoded.append((char) codepoint);
              i = thirdNext - 1;
              changed = true;
              continue;
            }
          }
        }
      }
      decoded.append(value.charAt(i));
    }
    return changed ? decoded.toString() : value;
  }

  static boolean overlongPathCharacter(int codepoint) {
    return codepoint == '.' || codepoint == '/' || codepoint == '\\';
  }

  static int encodedByteValue(String value, int index) {
    if (index < 0 || index >= value.length()) {
      return -1;
    }
    char ch = value.charAt(index);
    if (ch == '%' && index + 2 < value.length()) {
      int high = Character.digit(value.charAt(index + 1), 16);
      int low = Character.digit(value.charAt(index + 2), 16);
      if (high >= 0 && low >= 0) {
        return (high << 4) + low;
      }
    }
    return ch <= 0xff ? ch : -1;
  }

  static int encodedByteNextIndex(String value, int index) {
    if (index < 0 || index >= value.length()) {
      return value.length();
    }
    char ch = value.charAt(index);
    if (ch == '%'
        && index + 2 < value.length()
        && Character.digit(value.charAt(index + 1), 16) >= 0
        && Character.digit(value.charAt(index + 2), 16) >= 0) {
      return index + 3;
    }
    return index + 1;
  }

  static String decodeUnicodeEscapes(String value) {
    if (value == null || lower(value).indexOf("%u") < 0) {
      return value == null ? "" : value;
    }
    StringBuilder decoded = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (ch == '%'
          && i + 5 < value.length()
          && (value.charAt(i + 1) == 'u' || value.charAt(i + 1) == 'U')) {
        int codepoint = 0;
        boolean valid = true;
        for (int offset = 2; offset < 6; offset++) {
          int digit = Character.digit(value.charAt(i + offset), 16);
          if (digit < 0) {
            valid = false;
            break;
          }
          codepoint = (codepoint << 4) + digit;
        }
        if (valid) {
          decoded.append((char) codepoint);
          i += 5;
          continue;
        }
      }
      decoded.append(ch);
    }
    return decoded.toString();
  }

  static String lowByteUnicodeDecode(String value) {
    if (value == null || value.trim().length() == 0) {
      return value == null ? "" : value;
    }
    StringBuilder decoded = new StringBuilder(value.length());
    boolean changed = false;
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (ch > 0x7f) {
        decoded.append((char) (ch & 0xff));
        changed = true;
      } else {
        decoded.append(ch);
      }
    }
    return changed ? decoded.toString() : value;
  }

  static final class IncludeAttributes {
    final String namespace;
    final String requestUri;
    final String pathInfo;
    final String servletPath;
    final boolean present;

    IncludeAttributes(String namespace, String requestUri, String pathInfo, String servletPath) {
      this.namespace = namespace;
      this.requestUri = requestUri;
      this.pathInfo = pathInfo;
      this.servletPath = servletPath;
      this.present = hasText(requestUri) || hasText(pathInfo) || hasText(servletPath);
    }
  }

  static final class TypedPayloadMatch {
    final String className;
    final String trigger;

    TypedPayloadMatch(String className, String trigger) {
      this.className = className;
      this.trigger = trigger;
    }
  }
}
