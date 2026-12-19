package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestCredentialRules;
import static io.ohmyrasp.agent.rules.request.RequestCredentialRules.looksLikeJavaBeanPollution;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizeBindingPath;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;
import static io.ohmyrasp.agent.detect.FilePaths.WINDOWS_ABSOLUTE_PATH;
import static io.ohmyrasp.agent.detect.FilePaths.containsParentSegment;
import static io.ohmyrasp.agent.detect.RequestDecoding.addLowByteVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.collapsePathDotSegments;
import static io.ohmyrasp.agent.detect.RequestDecoding.decodedPathVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.decodedVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.hasConfusingDotSegment;
import static io.ohmyrasp.agent.detect.RequestDecoding.pathVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.stripServletPathParameters;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The HTTP request chain. {@link #detectRequest} runs the request-level detectors in a fixed
 * first-match order that {@code DetectorEngineDispatchTest} pins; the checks below it are the
 * steps only this chain uses. Every other hook calls the detector class of its family directly.
 */
public final class DetectorEngine {

  private static final Pattern SENSITIVE_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:auth|admin|user|users|role|roles|permission|permissions|ops|manage|management|console)(?:/|$)");

  private static final Pattern INTERNAL_FORWARD_JSP_SUFFIX =
      Pattern.compile("(?i);\\s*\\.jspx?(?:$|[/?#])");

  private static final Pattern INTERNAL_FORWARD_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:auth|admin|user|users|role|roles|permission|permissions|token|tokens|debug|config|ops|manage|management|console)(?:/|$)");

  private static final Set<String> SCANNER_MARKERS =
      Set.of(
          "sqlmap",
          "nikto",
          "nessus",
          "arachni",
          "webinspect",
          "acunetix",
          "appscan",
          "w3af",
          "masscan",
          "nmap",
          "zgrab",
          "dirbuster");

  private static final Set<String> INTERNAL_SERVICE_USER_AGENTS =
      Set.of("nacos-server");

  private static final Set<String> INTERNAL_FORWARD_PARAMETERS =
      Set.of(
          "jsp", "view", "viewname", "forward", "forwardto", "dispatch", "dispatcher", "template");

  public Optional<Detection> detectRequest(RequestContext request) {
    for (Detection finding : detectRequestEntryChain(request)) {
      if (!alertOnly(finding)) {
        return Optional.of(finding);
      }
    }
    return Optional.empty();
  }

  /**
   * The entry chain's findings up to and including the first non-alert-only one, in chain order: every
   * leading alert-only finding (each owed its own log event) and then the finding that decides the request,
   * when there is one.
   */
  public List<Detection> detectRequestEntryChain(RequestContext request) {
    List<Detection> out = new ArrayList<>(2);
    requestChain(request, out, true);
    return out;
  }

  /**
   * Every finding of the request chain, in chain order: what {@link #detectRequest} would return first, then
   * what each later rule finds. For a decision that must not let an earlier finding hide a later one (the
   * request body's, where the first finding is often the request's own and already reported).
   */
  public List<Detection> requestChainFindings(RequestContext request) {
    List<Detection> out = new ArrayList<>(2);
    requestChain(request, out, false);
    return out;
  }

  /**
   * Adds {@code finding}; true when the chain stops at it. An alert-only finding (one whose OutsideRequest
   * scope is ALERT_ONLY, such as the default-credential rule) never ends the chain: it is collected for its
   * own log event and the evaluation continues exactly as if that rule had not matched.
   */
  private static boolean add(List<Detection> out, boolean firstOnly, Detection finding) {
    out.add(finding);
    return firstOnly && !alertOnly(finding);
  }

  /** Whether the finding's rule is alert-only: recorded wherever it is seen, never ending the chain. */
  public static boolean alertOnly(Detection finding) {
    return io.ohmyrasp.agent.rules.OutsideRequest.scope(
            finding.algorithm(), finding.details().get("decision_basis"))
        == io.ohmyrasp.agent.rules.OutsideRequest.ALERT_ONLY;
  }

  private void requestChain(RequestContext request, List<Detection> out, boolean firstOnly) {
    String userAgent = request.header("user-agent").orElse("").toLowerCase(Locale.ROOT);
    if (looksLikeInternalIdentityBypass(userAgent, request)) {
      if (add(out, firstOnly, 
          Detection.log(
              "request",
              "request_internal_identity",
              90,
              "Request presents an internal service identity on a sensitive control path",
              request,
              Map.of(
                  "userAgent", userAgent,
                  "uri", abbreviate(request.uri()),
                  "method", request.method())))) return;
    }
    Optional<Detection> jwtFinding = CredentialDetector.defaultSignedTokenFinding(request);
    if (jwtFinding.isPresent() && add(out, firstOnly, jwtFinding.orElseThrow())) return;
    Optional<Detection> cookieFinding = CredentialDetector.defaultEncryptedCookieFinding(request);
    if (cookieFinding.isPresent() && add(out, firstOnly, cookieFinding.orElseThrow())) return;
    Optional<Detection> stateFinding = SerializedRequestState.serializedClientStateFinding(request);
    if (stateFinding.isPresent() && add(out, firstOnly, stateFinding.orElseThrow())) return;
    Optional<Detection> credentialFinding = CredentialDetector.defaultCredentialFinding(request);
    if (credentialFinding.isPresent() && add(out, firstOnly, credentialFinding.orElseThrow())) return;
    Optional<Detection> emptyFinding = CredentialDetector.emptyCredentialFinding(request);
    if (emptyFinding.isPresent() && add(out, firstOnly, emptyFinding.orElseThrow())) return;
    var pollution = RequestCredentialRules.javaBeanPollution(request);
    if (pollution != null && add(out, firstOnly, RequestValues.finding(pollution, redactJavaBeanPollutionRequest(request)))) return;
    Optional<Detection> configurationFinding = RequestConfigurationDetector.configuration(request);
    if (configurationFinding.isPresent() && add(out, firstOnly, configurationFinding.orElseThrow())) return;
    Optional<Detection> loaderFinding = RequestTemplateDetector.loader(request);
    if (loaderFinding.isPresent() && add(out, firstOnly, loaderFinding.orElseThrow())) return;
    Optional<Detection> messageSelectorFinding = RequestConfigurationDetector.messageSelector(request);
    if (messageSelectorFinding.isPresent() && add(out, firstOnly, messageSelectorFinding.orElseThrow())) return;
    Optional<Detection> headerFinding = RequestExpressionDetector.header(request);
    if (headerFinding.isPresent() && add(out, firstOnly, headerFinding.orElseThrow())) return;
    Optional<Detection> namingFinding = RequestConfigurationDetector.naming(request);
    if (namingFinding.isPresent() && add(out, firstOnly, namingFinding.orElseThrow())) return;
    Optional<Detection> contentFinding = RequestTemplateDetector.content(request);
    if (contentFinding.isPresent() && add(out, firstOnly, contentFinding.orElseThrow())) return;
    Optional<Detection> parametersAndPathFinding = RequestExpressionDetector.parametersAndPath(request);
    if (parametersAndPathFinding.isPresent() && add(out, firstOnly, parametersAndPathFinding.orElseThrow())) return;
    Optional<Detection> bindingFinding = RequestPayloadDetector.binding(request);
    if (bindingFinding.isPresent() && add(out, firstOnly, bindingFinding.orElseThrow())) return;
    Optional<Detection> resourceFinding = RequestResourceDetector.resource(request);
    if (resourceFinding.isPresent() && add(out, firstOnly, resourceFinding.orElseThrow())) return;
    Optional<Detection> spatialFilterFinding = RequestExpressionDetector.spatialFilter(request);
    if (spatialFilterFinding.isPresent() && add(out, firstOnly, spatialFilterFinding.orElseThrow())) return;
    var reset = RequestCredentialRules.setupStateReset(request);
    if (reset != null && add(out, firstOnly, RequestValues.finding(reset, request))) return;
    var script = RequestCredentialRules.serverSideScriptPut(request);
    if (script != null && add(out, firstOnly, RequestValues.finding(script, request))) return;
    var upload = RequestCredentialRules.uploadFilenameOverride(request);
    if (upload != null && add(out, firstOnly, RequestValues.finding(upload, redactUploadFilenameOverrideRequest(request)))) return;
    Optional<Map.Entry<String, String>> internalForward = requestControlledInternalForward(request);
    if (internalForward.isPresent()) {
      Map.Entry<String, String> forward = internalForward.orElseThrow();
      if (add(out, firstOnly, 
          Detection.log(
              "request",
              "request_internal_forward",
              90,
              "Request parameter attempts internal forwarding to a sensitive control path",
              request,
              Map.of(
                  "parameter", forward.getKey(),
                  "target", abbreviate(forward.getValue()),
                  "uri", abbreviate(request.uri()),
                  "method", request.method())))) return;
    }
    Optional<Detection> sessionFileFinding = CredentialDetector.sessionFileCookieFinding(request);
    if (sessionFileFinding.isPresent() && add(out, firstOnly, sessionFileFinding.orElseThrow())) return;
    Optional<InternalResourceMatch> internalResource = protectedInternalResourceRequest(request);
    if (internalResource.isPresent()) {
      InternalResourceMatch match = internalResource.orElseThrow();
      if (add(out, firstOnly, 
          Detection.log(
              "request",
              "request_internal_resource",
              88,
              "Request target exposes a protected web application resource after decoding",
              request,
              Map.of(
                  "component", match.component(),
                  "resource", match.resource(),
                  "variant", match.variant(),
                  "uri", abbreviate(request.uri()),
                  "method", request.method())))) return;
    }
    // Only the client's own request line is judged: a relative forward or include is the application's own
    // code. When the request object cannot say (Servlet 2.5), only the outermost dispatch counts.
    boolean clientDispatch = request.dispatcherType() == null
        ? request.outermostDispatch() : "REQUEST".equals(request.dispatcherType());
    Optional<String> confusingPath = clientDispatch ? confusingRequestPath(request.uri()) : Optional.empty();
    if (confusingPath.isPresent()) {
      if (add(out, firstOnly, 
          Detection.log(
              "request",
              "request_path_confusion",
              90,
              "Request URI contains path normalization confusion",
              request,
              Map.of(
                  "uri", abbreviate(request.uri()),
                  "decoded", abbreviate(confusingPath.orElseThrow()))))) return;
    }
  }

  public Optional<Detection> detectScannerUserAgent(RequestContext request) {
    String userAgent = request.header("user-agent").orElse("").toLowerCase(Locale.ROOT);
    for (String marker : SCANNER_MARKERS) {
      if (userAgent.contains(marker)) {
        return Optional.of(
            Detection.log(
                "request",
                "request_scanner",
                90,
                "Scanner-like user agent detected: " + marker,
                request,
                Map.of("userAgent", userAgent)));
      }
    }
    return Optional.empty();
  }

  private static RequestContext redactJavaBeanPollutionRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      if (!looksLikeJavaBeanPollution(name)) {
        parameters.put(name, values);
        continue;
      }
      var redactedValues = new ArrayList<String>();
      for (int i = 0; i < values.size(); i++) {
        redactedValues.add("[redacted]");
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactJavaBeanPollutionQuery(request.query()),
        parameters,
        request.headers(),
        request.body());
  }

  private static String redactJavaBeanPollutionQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      String rawName = separator >= 0 ? parts[i].substring(0, separator) : parts[i];
      if (looksLikeJavaBeanPollution(percentDecode(rawName))) {
        parts[i] = rawName + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static boolean uploadFilenameOverrideParameter(String parameterName) {
    if (parameterName == null || parameterName.isBlank()) {
      return false;
    }
    String normalized = normalizeBindingPath(parameterName).replace("_", "").replace("-", "");
    return normalized.equals("filename")
        || normalized.endsWith(".filename")
        || normalized.endsWith("filename");
  }

  private static Optional<String> uploadFilenameOverrideTarget(String value) {
    if (value == null || value.isBlank()) {
      return Optional.empty();
    }
    for (String variant : decodedVariants(value)) {
      String normalized = variant.trim().replace('\\', '/');
      if (normalized.isBlank()) {
        continue;
      }
      if (normalized.indexOf('\0') >= 0 || containsParentSegment(normalized)) {
        return Optional.of("traversal");
      }
      if (normalized.startsWith("/")
          || normalized.startsWith("//")
          || WINDOWS_ABSOLUTE_PATH.matcher(normalized).matches()) {
        return Optional.of("absolute");
      }
    }
    return Optional.empty();
  }

  private static RequestContext redactUploadFilenameOverrideRequest(RequestContext request) {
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
            uploadFilenameOverrideParameter(name)
                    && uploadFilenameOverrideTarget(value).isPresent()
                ? "[redacted]"
                : value);
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactUploadFilenameOverrideQuery(request.query()),
        parameters,
        request.headers(),
        request.body());
  }

  private static String redactUploadFilenameOverrideQuery(String query) {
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
      if (uploadFilenameOverrideParameter(name)
          && uploadFilenameOverrideTarget(value).isPresent()) {
        parts[i] = rawName + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static boolean looksLikeInternalIdentityBypass(
      String userAgent, RequestContext request) {
    if (userAgent == null || userAgent.isBlank() || request == null) {
      return false;
    }
    String normalizedAgent = userAgent.trim().toLowerCase(Locale.ROOT);
    boolean internalIdentity = false;
    for (String agent : INTERNAL_SERVICE_USER_AGENTS) {
      if (normalizedAgent.equals(agent) || normalizedAgent.startsWith(agent + "/")) {
        internalIdentity = true;
        break;
      }
    }
    if (!internalIdentity) {
      return false;
    }
    String uri = request.uri() == null ? "" : request.uri();
    if (isBenignInternalServicePath(uri)) {
      return false;
    }
    return SENSITIVE_CONTROL_PATH.matcher(uri).find();
  }

  private static boolean isBenignInternalServicePath(String uri) {
    String normalized = lower(uri == null ? "" : uri);
    return normalized.equals("/nacos/v1/cs/ops/data/removal")
        || normalized.startsWith("/nacos/v1/cs/ops/data/removal/");
  }

  private record InternalResourceMatch(String component, String resource, String variant) {}

  private static Optional<Map.Entry<String, String>> requestControlledInternalForward(
      RequestContext request) {
    if (request == null || request.parameters().isEmpty()) {
      return Optional.empty();
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!internalForwardParameter(entry.getKey())) {
        continue;
      }
      for (String value : entry.getValue()) {
        Optional<String> target = internalForwardTarget(value);
        if (target.isPresent()) {
          return Optional.of(Map.entry(entry.getKey(), target.orElseThrow()));
        }
      }
    }
    return Optional.empty();
  }

  private static boolean internalForwardParameter(String name) {
    if (name == null || name.isBlank()) {
      return false;
    }
    String normalized =
        name.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "").replace(".", "");
    return INTERNAL_FORWARD_PARAMETERS.contains(normalized);
  }

  private static Optional<String> internalForwardTarget(String value) {
    if (value == null || value.isBlank()) {
      return Optional.empty();
    }
    for (String variant : pathVariants(value.trim())) {
      String normalized = variant.trim().replace('\\', '/');
      if (!normalized.startsWith("/") || !INTERNAL_FORWARD_JSP_SUFFIX.matcher(normalized).find()) {
        continue;
      }
      String path = normalized.split("[?#]", 2)[0];
      String stripped = stripServletPathParameters(path);
      if (INTERNAL_FORWARD_CONTROL_PATH.matcher(stripped).find()) {
        return Optional.of(normalized);
      }
    }
    return Optional.empty();
  }

  private static final io.ohmyrasp.agent.http.InternalResourcePathRules.VariantExpander INTERNAL_RESOURCE_EXPANDER =
      new io.ohmyrasp.agent.http.InternalResourcePathRules.VariantExpander() {
        @Override
        public List<String> expand(String value) {
          return pathVariants(value);
        }
      };

  private static Optional<InternalResourceMatch> protectedInternalResourceRequest(
      RequestContext request) {
    if (request == null || !request.active()) {
      return Optional.empty();
    }
    io.ohmyrasp.agent.http.InternalResourcePathRules.Match match =
        io.ohmyrasp.agent.http.InternalResourcePathRules.findMatch(
            request.uri(), request.query(), INTERNAL_RESOURCE_EXPANDER);
    if (match == null) {
      return Optional.empty();
    }
    return Optional.of(new InternalResourceMatch(match.component, match.resource, match.variant));
  }

  private static Optional<String> confusingRequestPath(String uri) {
    if (uri == null || uri.isBlank()) {
      return Optional.empty();
    }
    String path = uri.split("\\?", 2)[0];
    boolean sensitiveControlPath = SENSITIVE_CONTROL_PATH.matcher(path).find();
    List<String> variants = decodedPathVariants(path);
    int decodedCount = variants.size();
    addLowByteVariants(variants, path);
    for (int i = 0; i < variants.size(); i++) {
      String normalized = variants.get(i).replace('\\', '/');
      if (hasConfusingDotSegment(normalized)
          || (sensitiveControlPath && i < decodedCount && hasPathControlCharacter(normalized))) {
        return Optional.of(normalized);
      }
      Optional<String> canonicalControlPath = canonicalSensitiveControlPath(normalized);
      if (canonicalControlPath.isPresent()) {
        return canonicalControlPath;
      }
    }
    return Optional.empty();
  }

  private static Optional<String> canonicalSensitiveControlPath(String path) {
    if (path == null || path.isBlank()) {
      return Optional.empty();
    }
    String normalized = stripServletPathParameters(path.replace('\\', '/'));
    if (!hasSingleDotSegment(normalized) && !hasDuplicateSlash(normalized)) {
      return Optional.empty();
    }
    String canonical = collapsePathDotSegments(normalized);
    if (canonical.equals(normalized) || !SENSITIVE_CONTROL_PATH.matcher(canonical).find()) {
      return Optional.empty();
    }
    return Optional.of(canonical);
  }

  private static boolean hasSingleDotSegment(String path) {
    for (String segment : path.split("/", -1)) {
      if (segment.equals(".")) {
        return true;
      }
    }
    return false;
  }

  private static boolean hasDuplicateSlash(String path) {
    if (path == null) {
      return false;
    }
    int at = path.indexOf("//");
    if (at < 0) {
      return false;
    }
    int url = path.indexOf("://");
    // As on the backports: only a real scheme starting its path segment makes an embedded URL.
    if (url >= 0 && at == url + 1 && urlSchemeStartsSegment(path, url)) {
      return false;
    }
    return true;
  }

  private static boolean asciiLetter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  }

  private static boolean urlSchemeStartsSegment(String path, int colon) {
    int start = path.lastIndexOf('/', colon - 1) + 1;
    if (colon - start < 1) {
      return false;
    }
    char first = path.charAt(start);
    if (!asciiLetter(first)) {
      return false;
    }
    for (int i = start + 1; i < colon; i++) {
      char c = path.charAt(i);
      if (!asciiLetter(c) && !(c >= '0' && c <= '9') && c != '+' && c != '.' && c != '-') {
        return false;
      }
    }
    return true;
  }

  private static boolean hasPathControlCharacter(String path) {
    for (int i = 0; i < path.length(); i++) {
      if (Character.isISOControl(path.charAt(i))) {
        return true;
      }
    }
    return false;
  }

}
