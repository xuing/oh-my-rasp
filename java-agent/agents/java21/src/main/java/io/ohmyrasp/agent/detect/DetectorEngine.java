package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestCredentialRules;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.RequestDecoding.addLowByteVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.collapsePathDotSegments;
import static io.ohmyrasp.agent.detect.RequestDecoding.decodedPathVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.hasConfusingDotSegment;
import static io.ohmyrasp.agent.detect.RequestDecoding.pathVariants;
import static io.ohmyrasp.agent.detect.RequestDecoding.stripServletPathParameters;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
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
    Optional<Detection> credentialFinding = CredentialDetector.defaultCredentialFinding(request);
    if (credentialFinding.isPresent()) add(out, firstOnly, credentialFinding.orElseThrow());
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
