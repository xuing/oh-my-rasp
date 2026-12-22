package io.ohmyrasp.agent.rules.request;

import static io.ohmyrasp.agent.rules.request.RequestTextUtil.abbreviate;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.containsParentSegment;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.decodedVariants;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.firstNonBlankParameter;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.isBlank;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.isWindowsAbsolutePath;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.lower;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizeBindingPath;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizeParameterName;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.pathVariants;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.percentDecode;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.setOf;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Shared credential, client-state, bean-pollution, setup-reset, script-PUT, and multipart
 * filename-override request rules. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class RequestCredentialRules {
  private static final Pattern DEFAULT_CREDENTIAL_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:admin|console|manager|host-manager|manage|management|api|jolokia|login|cas|oauth|securityrealm|webtools|accounting)(?:[;/]|/|$)");

  private static final Pattern EMPTY_CREDENTIAL_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:webtools|control|admin|admins|console|manage|management|account|accounts|user|users)(?:[;/]|/|$)");

  private static final Pattern SETUP_STATE_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:server-info\\.action|setup|install|bootstrap|setupadministrator\\.action|finishsetup\\.action)(?:[;/]|/|$)");

  private static final Pattern SCRIPT_FILE_REQUEST_PATH =
      Pattern.compile(
          "(?is).+\\.(?:aspx?|jspx?|php[345]?|phar|phtml|sh|py|pl|rb|so|dll|dylib|ashx|cer|asa)(?:[;/\\\\].*|\\.*$)");

  private static final Set<String> DEFAULT_CREDENTIAL_USERNAME_PARAMETERS =
      setOf("username", "user", "userid", "login", "loginid", "account", "jusername");

  private static final Set<String> DEFAULT_CREDENTIAL_PASSWORD_PARAMETERS =
      setOf("password", "passwd", "pwd", "pass", "jpassword");

  private static final Map<String, String> DEFAULT_CREDENTIAL_PAIRS;

  static {
    Map<String, String> pairs = new HashMap<String, String>();
    pairs.put("admin\nadmin", "activemq-admin-default");
    pairs.put("tomcat\ntomcat", "tomcat-manager-default");
    pairs.put("weblogic\noracle@123", "weblogic-lab-default");
    pairs.put("weblogic\nweblogic", "weblogic-common-default");
    pairs.put("admin\nvulhub", "jenkins-lab-default");
    DEFAULT_CREDENTIAL_PAIRS = Collections.unmodifiableMap(pairs);
  }

  private static final Set<String> EMPTY_CREDENTIAL_USERNAME_PARAMETERS =
      setOf("username", "user", "userid", "login", "loginid", "account");

  private static final Set<String> EMPTY_CREDENTIAL_PASSWORD_PARAMETERS =
      setOf("password", "passwd", "pwd", "pass");

  private static final Set<String> EMPTY_CREDENTIAL_BYPASS_PARAMETERS =
      setOf(
          "requirepasswordchange",
          "passwordchange",
          "changepassword",
          "forcepasswordchange",
          "externalloginkey",
          "securitygroupid");

  private static final Set<String> CLIENT_STATE_PARAMETER_NAMES =
      setOf(
          "javax.faces.viewstate",
          "jakarta.faces.viewstate",
          "viewstate",
          "facesviewstate",
          "clientstate");

  private static final Set<String> BEAN_POLLUTION_TARGETS =
      setOf(
          "resources.context.parent.pipeline",
          "protectiondomain.codesource.location",
          "ucp.path",
          "urlclassloader",
          "systemclassloader");

  private static final Set<String> TOKEN_HEADERS =
      setOf("authorization", "x-de-token", "x-auth-token", "x-access-token", "x-jwt-token");

  private RequestCredentialRules() {}

  /** Whether the rule {@code family} withholds this value: see {@link SharedRequestEvaluator#reported}. */
  static boolean withholds(String family, String name, String value) {
    switch (family) {
      case "request_serialized_client_state":
        return isClientStateParameterName(name);
      case "request_default_credential":
        return isCredentialPasswordName(name);
      case "request_java_bean_pollution":
        return looksLikeJavaBeanPollution(name);
      case "request_upload_filename_override":
        return uploadFilenameOverrideParameter(name) && uploadFilenameOverrideTarget(value) != null;
      default:
        return false;
    }
  }

  /** {@link #withholds} for a header: the one a credential came in, and those a token may have come in. */
  static boolean withholdsHeader(String family, String name) {
    return ("request_default_credential".equals(family) && "authorization".equalsIgnoreCase(name))
        || ("request_jwt_verification_failure".equals(family) && TOKEN_HEADERS.contains(lower(name)));
  }

  public static RequestRuleMatch serializedClientState(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!isClientStateParameterName(entry.getKey())) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        StatePayload payload = serializedClientStatePayload(value);
        if (payload != null) {
          return new RequestRuleMatch(
              "request_serialized_client_state",
              92,
              "Client-side state parameter carries a Java serialized object stream",
              "state",
              abbreviate(
                  "uri="
                      + request.uri()
                      + " parameter="
                      + entry.getKey()
                      + " encoding="
                      + payload.encoding
                      + " valueLength="
                      + (value == null ? 0 : value.length()),
                  1200), "parameter", entry.getKey(), "encoding", payload.encoding,
              "valueLength", String.valueOf(value.length()), "payloadLength", String.valueOf(payload.length));
        }
      }
    }
    return null;
  }

  public static final class DefaultCredential {
    public final String credentialId, mechanism, username, usernameSource;
    private DefaultCredential(String credentialId, String mechanism, String username, String usernameSource) {
      this.credentialId = credentialId;
      this.mechanism = mechanism;
      this.username = username;
      this.usernameSource = usernameSource;
    }
  }

  public static RequestRuleMatch defaultCredential(HttpRequestView request) {
    if (request == null || !request.active()) return null;
    DefaultCredential match = defaultCredential(request.uri(), request.parameters(), request.headerValue("authorization"));
    if (match == null) return null;
    return new RequestRuleMatch("request_default_credential", 88,
        "Request uses a known default administrative credential on a control path", "credential",
        abbreviate("uri=" + request.uri() + " credentialId=" + match.credentialId + " mechanism=" + match.mechanism
            + " usernameSource=" + match.usernameSource, 1200));
  }

  public static DefaultCredential defaultCredential(String uri, Map<String, List<String>> parameters, String authorization) {
    if (!DEFAULT_CREDENTIAL_CONTROL_PATH.matcher(uri).find()) return null;
    DefaultCredential basic = defaultBasicCredential(authorization.trim());
    if (basic != null) return basic;
    String[] username = firstNonBlankParameter(parameters, DEFAULT_CREDENTIAL_USERNAME_PARAMETERS);
    String[] password = firstNonBlankParameter(parameters, DEFAULT_CREDENTIAL_PASSWORD_PARAMETERS);
    if (username == null || password == null) return null;
    return matchDefaultCredentialPair(username[1], password[1], "form", username[0]);
  }

  private static DefaultCredential defaultBasicCredential(String authorization) {
    if (!authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
      return null;
    }
    String encoded = authorization.substring(6).trim();
    if (isBlank(encoded) || encoded.length() > 2048) {
      return null;
    }
    String decoded;
    try {
      decoded = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException e) {
      return null;
    }
    int separator = decoded.indexOf(':');
    if (separator <= 0) {
      return null;
    }
    return matchDefaultCredentialPair(
        decoded.substring(0, separator),
        decoded.substring(separator + 1),
        "basic",
        "authorization");
  }

  private static DefaultCredential matchDefaultCredentialPair(
      String username,
      String password,
      String mechanism,
      String usernameSource) {
    if (username == null || password == null) {
      return null;
    }
    String normUser = username.trim().toLowerCase(Locale.ROOT);
    String normPass = password.trim().toLowerCase(Locale.ROOT);
    if (normUser.length() == 0 || normPass.length() == 0) {
      return null;
    }
    String credentialId = DEFAULT_CREDENTIAL_PAIRS.get(normUser + "\n" + normPass);
    if (credentialId == null) {
      return null;
    }
    return new DefaultCredential(credentialId, mechanism, normUser, usernameSource);
  }

  private static boolean isCredentialPasswordName(String name) {
    return DEFAULT_CREDENTIAL_PASSWORD_PARAMETERS.contains(normalizeParameterName(name));
  }

  public static final class EmptyCredential {
    public final String usernameParameter, passwordParameter, bypassParameter;
    private EmptyCredential(String username, String password, String bypass) {
      usernameParameter = username;
      passwordParameter = password;
      bypassParameter = bypass;
    }
  }

  public static EmptyCredential emptyCredential(String uri, Map<String, List<String>> parameters) {
    if (parameters.isEmpty() || !EMPTY_CREDENTIAL_CONTROL_PATH.matcher(uri).find()) return null;
    String username = firstEmptyParameter(parameters, EMPTY_CREDENTIAL_USERNAME_PARAMETERS);
    String password = firstEmptyParameter(parameters, EMPTY_CREDENTIAL_PASSWORD_PARAMETERS);
    String bypass = firstPresentParameter(parameters, EMPTY_CREDENTIAL_BYPASS_PARAMETERS);
    return username != null && password != null && bypass != null ? new EmptyCredential(username, password, bypass) : null;
  }

  public static RequestRuleMatch emptyCredentialBypass(HttpRequestView request) {
    if (request == null || !request.active()) return null;
    EmptyCredential match = emptyCredential(request.uri(), request.parameters());
    if (match == null) return null;
    return new RequestRuleMatch("request_empty_credential_bypass", 90,
        "Request attempts control access with empty credentials and a bypass flag", "credential",
        abbreviate("uri=" + request.uri() + " usernameParameter=" + match.usernameParameter
            + " passwordParameter=" + match.passwordParameter + " bypassParameter=" + match.bypassParameter, 1200));
  }

  public static RequestRuleMatch javaBeanPollution(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    for (String name : request.parameters().keySet()) {
      if (looksLikeJavaBeanPollution(name)) {
        return new RequestRuleMatch(
            "request_java_bean_pollution",
            95,
            "Request parameter attempts to bind Java classloader metadata",
            "parameter",
            abbreviate(name, 1200), "parameter", abbreviate(name, 300));
      }
    }
    return null;
  }

  private static boolean looksLikeJavaBeanPollution(String parameterName) {
    if (isBlank(parameterName)) {
      return false;
    }
    String normalized = normalizeBindingPath(parameterName);
    boolean reachesClassLoader =
        normalized.indexOf("class.module.classloader") >= 0
            || normalized.indexOf("class.classloader") >= 0
            || normalized.startsWith("classloader.")
            || normalized.indexOf(".classloader.") >= 0;
    if (!reachesClassLoader) {
      return false;
    }
    for (String target : BEAN_POLLUTION_TARGETS) {
      if (normalized.indexOf(target) >= 0) {
        return true;
      }
    }
    return normalized.indexOf("pipeline.first.") >= 0
        && (normalized.endsWith(".pattern")
            || normalized.endsWith(".suffix")
            || normalized.endsWith(".directory")
            || normalized.endsWith(".prefix")
            || normalized.endsWith(".filedateformat"));
  }

  public static RequestRuleMatch setupStateReset(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    String path = request.uri();
    int q = path.indexOf('?');
    if (q >= 0) {
      path = path.substring(0, q);
    }
    boolean setupContext = SETUP_STATE_CONTROL_PATH.matcher(path).find();
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      String normalized = normalizeBindingPath(entry.getKey());
      if (!looksLikeSetupCompletionBinding(normalized, setupContext)) {
        continue;
      }
      String resetValue = setupResetValue(entry.getValue());
      if (resetValue != null) {
        return new RequestRuleMatch(
            "request_setup_state_reset",
            90,
            "Request parameter attempts to reset application setup completion state",
            "parameter",
            abbreviate("uri=" + request.uri() + " parameter=" + entry.getKey() + " value=" + resetValue, 1200),
            "parameter", abbreviate(entry.getKey(), 300), "value", resetValue);
      }
    }
    return null;
  }

  private static boolean looksLikeSetupCompletionBinding(String normalizedName, boolean setupContext) {
    if (!"setupcomplete".equals(normalizedName) && !normalizedName.endsWith(".setupcomplete")) {
      return false;
    }
    boolean chain =
        normalizedName.indexOf("bootstrap") >= 0
            || normalizedName.indexOf("statusprovider") >= 0
            || normalizedName.indexOf("applicationconfig") >= 0;
    return chain || setupContext;
  }

  private static String setupResetValue(List<String> values) {
    if (values == null) {
      return null;
    }
    for (int i = 0; i < values.size(); i++) {
      String normalized = lower(percentDecode(values.get(i))).trim();
      if ("false".equals(normalized)
          || "0".equals(normalized)
          || "off".equals(normalized)
          || "no".equals(normalized)) {
        return normalized;
      }
    }
    return null;
  }

  public static RequestRuleMatch serverSideScriptPut(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    String method = lower(request.method()).replaceAll("[^a-z]", "");
    if (!"put".equals(method)) {
      return null;
    }
    String rawPath = request.uri();
    int q = rawPath.indexOf('?');
    if (q >= 0) {
      rawPath = rawPath.substring(0, q);
    }
    List<String> variants = pathVariants(rawPath);
    for (int i = 0; i < variants.size(); i++) {
      String normalized = variants.get(i).replace('\\', '/').toLowerCase(Locale.ROOT);
      if (SCRIPT_FILE_REQUEST_PATH.matcher(normalized).matches()) {
        return new RequestRuleMatch(
            "request_server_side_script_put",
            90,
            "HTTP PUT targets a server-side script path",
            "path",
            abbreviate(normalized, 1200),
            "path", abbreviate(normalized, 300));
      }
    }
    return null;
  }

  public static RequestRuleMatch uploadFilenameOverride(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    String method = lower(request.method()).replaceAll("[^a-z]", "");
    if (!"post".equals(method) && !"put".equals(method) && !"patch".equals(method)) {
      return null;
    }
    String contentType = lower(request.headerValue("content-type"));
    if (contentType.indexOf("multipart/form-data") < 0) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!uploadFilenameOverrideParameter(entry.getKey())) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        String targetType = uploadFilenameOverrideTarget(value);
        if (targetType != null) {
          return new RequestRuleMatch(
              "request_upload_filename_override",
              90,
              "Multipart request overrides upload filename binding with an unsafe path",
              "parameter",
              abbreviate(
                  "uri="
                      + request.uri()
                      + " parameter="
                      + entry.getKey()
                      + " targetType="
                      + targetType
                      + " valueLength="
                      + (value == null ? 0 : value.length()),
                  1200),
            "parameter", entry.getKey(), "targetType", targetType, "valueLength", String.valueOf(value.length()));
        }
      }
    }
    return null;
  }

  private static boolean uploadFilenameOverrideParameter(String parameterName) {
    if (isBlank(parameterName)) {
      return false;
    }
    String normalized = normalizeBindingPath(parameterName).replace("_", "").replace("-", "");
    return "filename".equals(normalized)
        || normalized.endsWith(".filename")
        || normalized.endsWith("filename");
  }

  private static String uploadFilenameOverrideTarget(String value) {
    if (isBlank(value)) {
      return null;
    }
    List<String> variants = decodedVariants(value);
    for (int i = 0; i < variants.size(); i++) {
      String normalized = variants.get(i).trim().replace('\\', '/');
      if (normalized.length() == 0) {
        continue;
      }
      if (normalized.indexOf('\0') >= 0 || containsParentSegment(normalized)) {
        return "traversal";
      }
      if (normalized.startsWith("/")
          || normalized.startsWith("//")
          || isWindowsAbsolutePath(normalized)) {
        return "absolute";
      }
    }
    return null;
  }

  private static String firstEmptyParameter(
      Map<String, List<String>> parameters, Set<String> candidateNames) {
    for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
      if (!candidateNames.contains(normalizeParameterName(entry.getKey()))) {
        continue;
      }
      List<String> values = entry.getValue();
      boolean allBlank = true;
      if (values != null) {
        for (int i = 0; i < values.size(); i++) {
          if (!isBlank(values.get(i))) {
            allBlank = false;
            break;
          }
        }
      }
      if (allBlank) {
        return entry.getKey();
      }
    }
    return null;
  }

  private static String firstPresentParameter(
      Map<String, List<String>> parameters, Set<String> candidateNames) {
    for (String name : parameters.keySet()) {
      if (candidateNames.contains(normalizeParameterName(name))) {
        return name;
      }
    }
    return null;
  }

  private static boolean isClientStateParameterName(String name) {
    String normalized = normalizeParameterName(name);
    return CLIENT_STATE_PARAMETER_NAMES.contains(normalized) || normalized.endsWith(".viewstate");
  }

  public static final class StatePayload {
    final String encoding;
    final int length;
    StatePayload(String encoding, int length) { this.encoding = encoding; this.length = length; }
  }

  private static StatePayload serializedClientStatePayload(String value) {
    if (isBlank(value) || value.length() > 262144) {
      return null;
    }
    byte[] bytes = base64DecodeState(percentDecode(value.trim()));
    if (bytes == null) {
      return null;
    }
    if (startsWithJavaSerializationStream(bytes)) {
      return new StatePayload("base64", bytes.length);
    }
    if (!startsWithGzip(bytes)) {
      return null;
    }
    byte[] decompressed = gunzipBounded(bytes, 262144);
    if (decompressed != null && startsWithJavaSerializationStream(decompressed)) {
      return new StatePayload("base64+gzip", decompressed.length);
    }
    return null;
  }

  public static boolean startsWithJavaSerializationStream(byte[] plaintext) {
    return plaintext != null
        && plaintext.length >= 4
        && (plaintext[0] & 0xff) == 0xac
        && (plaintext[1] & 0xff) == 0xed
        && plaintext[2] == 0
        && plaintext[3] == 5;
  }

  private static byte[] base64DecodeState(String value) {
    if (value == null) {
      return null;
    }
    String compact = value.replaceAll("\\s+", "");
    if (compact.length() < 8) {
      return null;
    }
    int remainder = compact.length() % 4;
    if (remainder > 0) {
      StringBuilder padded = new StringBuilder(compact.length() + 4);
      padded.append(compact);
      for (int i = 0; i < 4 - remainder; i++) {
        padded.append('=');
      }
      compact = padded.toString();
    }
    try {
      return Base64.getDecoder().decode(compact);
    } catch (IllegalArgumentException first) {
      try {
        return Base64.getUrlDecoder().decode(compact);
      } catch (IllegalArgumentException second) {
        return null;
      }
    }
  }

  private static boolean startsWithGzip(byte[] bytes) {
    return bytes.length >= 2 && (bytes[0] & 0xff) == 0x1f && (bytes[1] & 0xff) == 0x8b;
  }

  private static byte[] gunzipBounded(byte[] bytes, int maxBytes) {
    GZIPInputStream gzip = null;
    try {
      gzip = new GZIPInputStream(new ByteArrayInputStream(bytes));
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      byte[] buffer = new byte[512];
      int read;
      while ((read = gzip.read(buffer)) >= 0) {
        if (output.size() + read > maxBytes) {
          return null;
        }
        output.write(buffer, 0, read);
      }
      return output.toByteArray();
    } catch (IOException e) {
      return null;
    } catch (RuntimeException e) {
      return null;
    } finally {
      if (gzip != null) {
        try {
          gzip.close();
        } catch (IOException ignored) {
        }
      }
    }
  }
}
