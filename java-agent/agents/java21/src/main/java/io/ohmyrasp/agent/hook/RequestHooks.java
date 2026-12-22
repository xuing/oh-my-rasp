package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.CredentialDetector;
import io.ohmyrasp.agent.detect.DetectorEngine;
import io.ohmyrasp.agent.detect.FileAccessDetector;
import io.ohmyrasp.agent.detect.RemoteJobDetector;
import io.ohmyrasp.agent.detect.ResponseContentDetector;
import io.ohmyrasp.agent.detect.SqlRequestIndicators;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.ServletContracts;
import io.ohmyrasp.agent.http.ServletDispatchScope;
import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.http.ServletSubmitRole;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.product.spark.SparkSubmitRole;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;

/**
 * HTTP request admission, thread-local request/response scope, request-body capture/settlement,
 * submit-role/job/auth-filter checks, and response-content hook internals delegated from
 * {@link OhMyRaspHooks}.
 */
final class RequestHooks {
  private static final int ORD_REQUEST_PATH_CONFUSION =
      RuleIds.ordinalOf("request_path_confusion");
  private static final int ORD_XSS_USERINPUT = RuleIds.ordinalOf("xss_userinput");
  private static final int ORD_REQUEST_SCANNER = RuleIds.ordinalOf("request_scanner");
  private static final int ORD_REQUEST_FORGED_INCLUDE =
      RuleIds.ordinalOf("request_forged_include_attribute");
  private static final int ORD_REQUEST_JWT_FAILURE =
      RuleIds.ordinalOf("request_jwt_verification_failure");
  private static final int ORD_REQUEST_REMOTE_JOB =
      RuleIds.ordinalOf("request_remote_job_submission");

  private static final DetectorEngine DETECTORS = new DetectorEngine();
  private static final ThreadLocal<RequestContext> REQUEST =
      ThreadLocal.withInitial(RequestContext::empty);
  private static final ThreadLocal<Object> RESPONSE = new ThreadLocal<>();
  private static final ServletDispatchScope<RequestContext, Object> DISPATCH =
      new ServletDispatchScope<>(REQUEST, RESPONSE, HookSupport.ARCHIVE_ENTRY);

  private RequestHooks() {}

  static ServletDispatchScope<RequestContext, Object> dispatch() {
    return DISPATCH;
  }

  static RequestContext currentRequestRaw() {
    RequestContext servlet = REQUEST.get();
    return servlet.active() ? servlet : WebFluxRequestScope.currentOr(servlet);
  }

  static Object currentResponse() {
    return RESPONSE.get();
  }

  static void enterHttpRequest(Object request, Object response, boolean genericService) {
    boolean outermost = !DISPATCH.inRequest();
    DISPATCH.enter(request, genericService);
    RequestBodyCapture.dispatchEntered();
    try {
      inspectHttpRequest(request, response);
      DISPATCH.enteredApplication();
      RequestBodyCapture.applicationEntered(outermost, request, !HookEmission.detectionDisabled());
    } catch (RuntimeException | Error failure) {
      forgetBody();
      DISPATCH.exit();
      RequestBodyCapture.dispatchExited(!DISPATCH.inRequest());
      throw failure;
    }
  }

  static boolean admitServletRequest(Object request, Object response, boolean genericService) {
    try {
      enterHttpRequest(request, response, genericService);
      return true;
    } catch (OhMyRaspBlockException blocked) {
      if (blocked.redirected()) return false;
      throw blocked;
    }
  }

  private static void inspectHttpRequest(Object request, Object response) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    // Time the full agent cost added to this request entry so the daemon's
    // business-latency panel reflects real (usually benign) traffic, not just
    // the rare attack path. Sampled inside sampleHookLatency.
    long started = System.nanoTime();
    try {
      RequestContext context = buildRequestContext(request);
      REQUEST.set(context);
      RESPONSE.set(response);
      inspectRequest(context);
      long includeStarted = System.nanoTime();
      HookEmission.emitTimed(
          FileAccessDetector.detectServletIncludeAttributes(
              readServletIncludeAttributes(request), context, HookSupport.stackTraceClassNames()),
          ORD_REQUEST_FORGED_INCLUDE, includeStarted);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("enterHttpRequest", throwable);
    }
    HookEmission.events().sampleHookLatency("http_request", HookEmission.elapsedMicros(started));
  }

  private static void inspectRequest(RequestContext request) {
    long reqStarted = System.nanoTime();
    var reqFinding = DETECTORS.detectRequest(request);
    HookEmission.emitTimed(reqFinding, ORD_REQUEST_PATH_CONFUSION, reqStarted);
    if ("MOVE".equalsIgnoreCase(request.method()) || "COPY".equalsIgnoreCase(request.method())) {
      String destination = headerIgnoreCase(request, "destination");
      if (destination != null && !destination.isBlank()) {
        FileHooks.beforeWebdavUpload(request.uri(), destination, request.method());
      }
    }
    if (reqFinding.isEmpty() && SemanticHooks.isActive()) {
      SemanticHooks.probeRequest("HttpServlet.service", request);
    }
    AgentPolicy policy = HookEmission.policy();
    if (policy.selectsAlgorithm("xss_userinput")) {
      long xssStarted = System.nanoTime();
      HookEmission.emitTimed(ResponseContentDetector.detectMarkupParameter(request), ORD_XSS_USERINPUT, xssStarted);
    }
    if (policy.selectsAlgorithm("request_scanner")) {
      long scannerStarted = System.nanoTime();
      HookEmission.emitTimed(DETECTORS.detectScannerUserAgent(request), ORD_REQUEST_SCANNER, scannerStarted);
    }
    if (policy.loaded() && !request.body().isBlank()) {
      long sqlReqStarted = System.nanoTime();
      for (Detection candidate : SqlRequestIndicators.sqlRequestMetadata(request, new SelectedBy(policy))) {
        HookEmission.emitTimed(Optional.of(candidate), ORD_REQUEST_PATH_CONFUSION, sqlReqStarted);
      }
    }
  }

  static void beforeSyntheticHttpRequest(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers);
      inspectRequest(context);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticHttpRequest", throwable);
    }
  }

  static void beforeSyntheticHttpRequestWithBody(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String body) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers, body);
      inspectRequest(context);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticHttpRequestWithBody", throwable);
    }
  }

  static void beforeSyntheticJwtVerificationFailure(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String mechanism,
      String exceptionClass,
      String message) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers);
      HookEmission.emitTimed(CredentialDetector.detectJwtVerificationFailure(mechanism, exceptionClass, message, context),
          ORD_REQUEST_JWT_FAILURE, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticJwtVerificationFailure", throwable);
    }
  }

  static void beforeServletIncludeAttributes(Map<String, String> attributes, List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(FileAccessDetector.detectServletIncludeAttributes(
          attributes, OhMyRaspHooks.currentRequest(), stackClassNames), ORD_REQUEST_FORGED_INCLUDE, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeServletIncludeAttributes", throwable);
    }
  }

  static void beforeSyntheticServletIncludeAttributes(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      Map<String, String> attributes,
      List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers);
      HookEmission.emitTimed(FileAccessDetector.detectServletIncludeAttributes(attributes, context, stackClassNames),
          ORD_REQUEST_FORGED_INCLUDE, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticServletIncludeAttributes", throwable);
    }
  }

  static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> requestApi) {
    if (HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    if (!SparkSubmitRole.denied(creation, request, requestApi)) {
      HookEmission.recordRuleTiming(ORD_REQUEST_REMOTE_JOB, false, started);
      return;
    }
    emitSubmitRoleDenial(request, "Spark", "SparkRest.handleSubmit", started);
  }

  static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> requestApi) {
    if (prepared == null || HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    if (!ServletSubmitRole.denied("ohmyrasp.yarn.submitRole", request, requestApi)) {
      HookEmission.recordRuleTiming(ORD_REQUEST_REMOTE_JOB, false, started);
      return;
    }
    emitSubmitRoleDenial(request, "YARN", "RMWebServices.submitApplication", started);
  }

  private static void emitSubmitRoleDenial(Object request, String service, String operation, long started) {
    try {
      RequestContext context = new RequestContext("POST", HookSupport.invokeString(request, "getRequestURI").orElse(""),
          "", Map.of(), Map.of()).withRemoteAddr(REQUEST.get().remoteAddr());
      HookEmission.emitTimed(Optional.of(Detection.log("request", "request_remote_job_submission", 95,
          service + " job submission lacks the deployment's required role", context,
          Map.of("decision_basis", "required_submit_role_denied", "operation", operation))),
          ORD_REQUEST_REMOTE_JOB, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet(operation, failure);
    }
  }

  static void beforeRemoteJobSubmission(String mechanism, String descriptor) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(RemoteJobDetector.detect(mechanism, descriptor, OhMyRaspHooks.currentRequest(),
          HookEmission.policy().selectsAlgorithm("request_remote_job_submission")), ORD_REQUEST_REMOTE_JOB, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeRemoteJobSubmission", throwable);
    }
  }

  static void beforeDataEaseFilterContinuation(String rejection, Object request) {
    if (rejection == null || HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      RequestContext context = new RequestContext(HookSupport.invokeString(request, "getMethod").orElse(""),
          HookSupport.invokeString(request, "getRequestURI").orElse(""), "", Map.of(), Map.of())
          .withRemoteAddr(REQUEST.get().remoteAddr());
      HookEmission.emitTimed(Optional.of(Detection.log("request", "request_jwt_verification_failure", 95,
          "Authentication filter continued the request after rejecting its credential", context,
          Map.of("exception", rejection, "decision_basis", "rejected_token_dispatch",
              "operation", "FilterChain.doFilter"))), ORD_REQUEST_JWT_FAILURE, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeDataEaseFilterContinuation", failure);
    }
  }

  private static final int MAX_RESPONSE_CAPTURE_CHARS = 65_536;
  private static final ThreadLocal<ResponseAccumulator> RESPONSE_ACCUMULATOR = new ThreadLocal<>();

  private static final class ResponseAccumulator {
    final StringBuilder buffer = new StringBuilder(1024);
    boolean skipped;
    boolean dataLeakChecked;
    boolean xssChecked;
    int lastInspectedLength;

    void append(CharSequence text, int off, int len) {
      if (skipped || text == null || len <= 0) return;
      int remaining = MAX_RESPONSE_CAPTURE_CHARS - buffer.length();
      if (remaining <= 0) return;
      int take = Math.min(len, remaining);
      buffer.append(text, off, off + take);
    }

    void appendChars(char[] chars, int off, int len) {
      if (skipped || chars == null || len <= 0) return;
      int remaining = MAX_RESPONSE_CAPTURE_CHARS - buffer.length();
      if (remaining <= 0) return;
      int take = Math.min(len, remaining);
      buffer.append(chars, off, take);
    }
  }

  static void observeResponseBytes(byte[] bytes, int off, int len) {
    if (!AgentRuntime.get().isResponseInspectionEnabled() || bytes == null || len <= 0 || off < 0 || off + len > bytes.length) {
      return;
    }
    ResponseAccumulator acc = activeResponseAccumulator();
    if (acc == null || acc.skipped || acc.buffer.length() >= MAX_RESPONSE_CAPTURE_CHARS) return;
    int take = Math.min(len, MAX_RESPONSE_CAPTURE_CHARS - acc.buffer.length());
    acc.buffer.append(new String(bytes, off, take, java.nio.charset.StandardCharsets.UTF_8));
  }

  static void observeResponseChars(char[] chars, int off, int len) {
    if (!AgentRuntime.get().isResponseInspectionEnabled() || chars == null || len <= 0 || off < 0 || off + len > chars.length) {
      return;
    }
    ResponseAccumulator acc = activeResponseAccumulator();
    if (acc == null || acc.skipped) return;
    acc.appendChars(chars, off, len);
  }

  static void observeResponseString(String text, int off, int len) {
    if (!AgentRuntime.get().isResponseInspectionEnabled() || text == null || len <= 0 || off < 0 || off + len > text.length()) {
      return;
    }
    ResponseAccumulator acc = activeResponseAccumulator();
    if (acc == null || acc.skipped) return;
    acc.append(text, off, len);
  }

  static void observeResponseByteBuffer(ByteBuffer buffer) {
    if (!AgentRuntime.get().isResponseInspectionEnabled() || buffer == null || !buffer.hasRemaining()) {
      return;
    }
    ResponseAccumulator acc = activeResponseAccumulator();
    if (acc == null || acc.skipped || acc.buffer.length() >= MAX_RESPONSE_CAPTURE_CHARS) return;
    int remaining = Math.min(buffer.remaining(), MAX_RESPONSE_CAPTURE_CHARS - acc.buffer.length());
    if (remaining <= 0) return;
    byte[] copy = new byte[remaining];
    int pos = buffer.position();
    buffer.duplicate().get(copy);
    if (pos != buffer.position()) {
      buffer.position(pos);
    }
    acc.buffer.append(new String(copy, java.nio.charset.StandardCharsets.UTF_8));
  }

  static void beforeResponseFlush() {
    if (!AgentRuntime.get().isResponseInspectionEnabled()) {
      return;
    }
    inspectBufferedResponse();
  }

  private static ResponseAccumulator activeResponseAccumulator() {
    Object response = RESPONSE.get();
    if (response == null) {
      return null;
    }
    ResponseAccumulator acc = RESPONSE_ACCUMULATOR.get();
    if (acc == null) {
      acc = new ResponseAccumulator();
      String type = responseContentType(response);
      if (isBinaryContentType(type)) {
        acc.skipped = true;
      }
      RESPONSE_ACCUMULATOR.set(acc);
    }
    return acc;
  }

  private static String responseContentType(Object response) {
    if (response == null) return "";
    return HookSupport.invokeString(ServletContracts.of(response), response, "getContentType").orElse("");
  }

  private static boolean isBinaryContentType(String contentType) {
    if (contentType == null || contentType.isBlank()) return false;
    String lower = contentType.toLowerCase(Locale.ROOT);
    return lower.startsWith("image/")
        || lower.startsWith("audio/")
        || lower.startsWith("video/")
        || lower.startsWith("font/")
        || lower.startsWith("application/octet-stream")
        || lower.startsWith("application/pdf")
        || lower.startsWith("application/zip")
        || lower.startsWith("application/gzip");
  }

  private static void inspectBufferedResponse() {
    ResponseAccumulator acc = RESPONSE_ACCUMULATOR.get();
    if (acc == null || acc.skipped || acc.buffer.length() == 0 || acc.buffer.length() == acc.lastInspectedLength) {
      return;
    }
    Object response = RESPONSE.get();
    if (response == null) {
      return;
    }
    String content = acc.buffer.toString();
    acc.lastInspectedLength = content.length();
    String contentType = responseContentType(response);
    if (!acc.dataLeakChecked) {
      beforeResponseDataLeak(contentType, content);
      acc.dataLeakChecked = true;
    }
    if (!acc.xssChecked) {
      beforeXssEcho(content);
      acc.xssChecked = true;
    }
  }

  static void beforeResponseDataLeak(String contentType, String content) {
    if (HookEmission.detectionDisabled() || !HookEmission.policy().selectsAlgorithm("response_dataLeak")) {
      return;
    }
    try {
      HookEmission.emit(ResponseContentDetector.detectResponseDataLeak(
          contentType, content, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeResponseDataLeak", throwable);
    }
  }

  static void beforeXssEcho(String content) {
    Object response = RESPONSE.get();
    if (HookEmission.detectionDisabled() || response == null || !HookEmission.policy().selectsAlgorithm("xss_echo")) {
      return;
    }
    try {
      String type = HookSupport.invokeString(ServletContracts.of(response), response, "getContentType").orElse("");
      int separator = type.indexOf(';');
      String mediaType = (separator < 0 ? type : type.substring(0, separator)).trim();
      if ("text/html".equalsIgnoreCase(mediaType) || "application/xhtml+xml".equalsIgnoreCase(mediaType)) {
        HookEmission.emit(ResponseContentDetector.detectXssEcho(content, OhMyRaspHooks.currentRequest()));
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeXssEcho", throwable);
    }
  }

  static void exitHttpRequest() {
    try {
      if (AgentRuntime.get().isResponseInspectionEnabled()) {
        inspectBufferedResponse();
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable ignored) {
      // Response exit inspection never disrupts request teardown.
    } finally {
      RESPONSE_ACCUMULATOR.remove();
      SqlHooks.clearRequestSql();
      forgetBody();
      DISPATCH.exit();
      RequestBodyCapture.dispatchExited(!DISPATCH.inRequest());
    }
  }

  private static void forgetBody() {
    RequestContext context = REQUEST.get();
    if (context != null) context.forgetBody();
  }

  static Object enterBodyRead(Object source) {
    try {
      return RequestBodyCapture.enter(source);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable ignored) {
      return null;
    }
  }

  static Object enterBodyRead(Object source, Buffer buffer) {
    try {
      return RequestBodyCapture.enter(source, buffer);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable ignored) {
      return null;
    }
  }

  static void abortBodyRead() {
    try {
      RequestBodyCapture.abort();
    } catch (Throwable ignored) {
      // The application's own exception goes on.
    }
  }

  static void exitBodyRead(int result, Object token) {
    if (RequestBodyCapture.exitByte(result, token)) bodyCompleted();
  }

  static void exitBodyRead(int result, Object token, byte[] buffer, int offset) {
    if (RequestBodyCapture.exitBytes(result, token, buffer, offset)) bodyCompleted();
  }

  static void exitBodyRead(int result, Object token, ByteBuffer buffer) {
    if (RequestBodyCapture.exitBuffer(result, token, buffer)) bodyCompleted();
  }

  static void exitBodyRead(byte[] result, Object token, boolean toEnd) {
    if (RequestBodyCapture.exitAll(result, token, toEnd)) bodyCompleted();
  }

  static void exitBodyChars(int result, Object token) {
    if (RequestBodyCapture.exitChar(result, token)) bodyCompleted();
  }

  static void exitBodyChars(int result, Object token, char[] buffer, int offset) {
    if (RequestBodyCapture.exitChars(result, token, buffer, offset)) bodyCompleted();
  }

  static void exitBodyChars(int result, Object token, CharBuffer buffer) {
    if (RequestBodyCapture.exitCharBuffer(result, token, buffer)) bodyCompleted();
  }

  static void exitBodyLine(String result, Object token) {
    if (RequestBodyCapture.exitLine(result, token)) bodyCompleted();
  }

  private static void bodyCompleted() {
    try {
      if (!HookEmission.detectionDisabled()) OhMyRaspHooks.currentRequest();
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quietBody(throwable);
    }
  }

  static void evaluateBody(RequestContext context, RequestBody body, RequestBodySnapshot snapshot) {
    int decided = context.bodyDecided();
    if (snapshot.version() == decided) return;
    if (HookEmission.detectionDisabled()) return;
    // In progress: a hook that this evaluation reaches does not start it again.
    context.bodyDecided(snapshot.version());
    if (!body.evaluate()) return;
    long started = System.nanoTime();
    try {
      SemanticHooks.probeRequestBody(context, snapshot.text());
      BodyFindings seen = BodyFindings.of(body, context);
      AgentPolicy policy = HookEmission.policy();
      // The request rules read the body's values where they read parameters: with the request's own, and alone,
      // so that a parameter's match does not hide a body field's inside one rule.
      RequestContext view = context.withBodyParameters();
      RequestContext bodyOnly = context.withOnlyBodyParameters();
      for (Detection found : DETECTORS.requestChainFindings(view)) seen.emitOnce(found, context, policy, started);
      for (Detection found : DETECTORS.requestChainFindings(bodyOnly)) seen.emitOnce(found, context, policy, started);
      if (policy.selectsAlgorithm("xss_userinput")) {
        seen.emitOnce(ResponseContentDetector.detectMarkupParameter(view), context, policy, started);
        seen.emitOnce(ResponseContentDetector.detectMarkupParameter(bodyOnly), context, policy, started);
      }
      if (policy.loaded()) {
        for (Detection candidate : SqlRequestIndicators.sqlRequestMetadata(view, new SelectedBy(policy))) {
          seen.emitOnce(candidate, context, policy, started);
        }
      }
    } catch (OhMyRaspBlockException blocked) {
      RequestBodyCapture.deny(blocked);
      throw blocked;
    } catch (Throwable throwable) {
      context.bodyDecided(decided); // not decided: the next hook decides it again, within the request's budget
      HookEmission.quietBody(throwable);
    }
    HookEmission.events().sampleHookLatency("http_request_body", HookEmission.elapsedMicros(started));
  }

  /** The algorithms a policy selects; a class, not a method reference, so that no call site links on a request. */
  static final class SelectedBy implements Predicate<String> {
    private final AgentPolicy policy;

    SelectedBy(AgentPolicy policy) {
      this.policy = policy;
    }

    @Override public boolean test(String algorithm) {
      return policy.selectsAlgorithm(algorithm);
    }
  }

  /**
   * The body findings one request has reported, per dispatch and policy, and the finding the servlet entry of a
   * dispatch reported for the request without its body: kept on the request's body recorder, which drops them
   * when the request ends.
   */
  private static final class BodyFindings {
    private final Set<List<Object>> reported = new HashSet<>();
    private final Map<RequestContext, List<Object>> admitted = new IdentityHashMap<>();

    static BodyFindings of(RequestBody body, RequestContext context) {
      BodyFindings seen = body.engineState instanceof BodyFindings kept ? kept : new BodyFindings();
      body.engineState = seen;
      if (!seen.admitted.containsKey(context)) {
        // What the servlet entry reported for this dispatch's request without its body: the chain's first finding,
        // when the policy and the runtime switches let it be reported.
        RequestContext withoutBody = new RequestContext(
            context.method(), context.uri(), context.query(), context.parameters(), context.headers());
        Optional<Detection> first = DETECTORS.detectRequest(withoutBody);
        seen.admitted.put(context,
            first.isPresent() && reportable(first.orElseThrow()) ? key(first.orElseThrow()) : List.of());
      }
      return seen;
    }

    void emitOnce(Optional<Detection> found, RequestContext context, AgentPolicy policy, long started) {
      if (found.isPresent()) emitOnce(found.orElseThrow(), context, policy, started);
    }

    void emitOnce(Detection found, RequestContext context, AgentPolicy policy, long started) {
      List<Object> finding = key(found);
      if (finding.equals(admitted.get(context))) return;
      List<Object> once = List.of(finding, new Identity(context), new Identity(policy));
      if (reported.contains(once)) return;
      try {
        HookEmission.emitTimed(Optional.of(found), -1, started);
      } finally {
        reported.add(once);
      }
    }

    private static boolean reportable(Detection found) {
      AgentRuntime.ControlState runtime = AgentRuntime.get().state();
      return runtime.detectionEnabled() && runtime.isAlgorithmEnabled(found.algorithm())
          && !runtime.policy().evaluate(found, runtime.policyAgentKey()).ignored();
    }

    private static List<Object> key(Detection found) {
      return List.of(found.algorithm(), found.details());
    }
  }

  /** An object compared by identity, inside a key compared by value (a class, not a record: no call site links). */
  private static final class Identity {
    private final Object of;

    Identity(Object of) {
      this.of = of;
    }

    @Override public boolean equals(Object other) {
      return other instanceof Identity identity && identity.of == of;
    }

    @Override public int hashCode() {
      return System.identityHashCode(of);
    }
  }

  private static RequestContext buildRequestContext(Object request) throws ReflectiveOperationException {
    if (request == null) {
      return RequestContext.empty();
    }
    String method = HookSupport.invokeString(ServletContracts.of(request), request, "getMethod").orElse("");
    String uri = HookSupport.invokeString(ServletContracts.of(request), request, "getRequestURI").orElse("");
    String query = HookSupport.invokeString(ServletContracts.of(request), request, "getQueryString").orElse("");
    Map<String, List<String>> parameters = readParameterMap(request, query);
    Map<String, String> headers = readHeaders(request);
    RequestContext context = new RequestContext(method, uri, query, parameters, headers).withRemoteAddr(
        HookSupport.invokeString(ServletContracts.of(request), request, "getRemoteAddr").orElse(""));
    return formContent(method, headers.get("content-type")) && parsedFromBody(parameters, query)
        ? context.withFormBody() : context;
  }

  private static boolean formContent(String method, String contentType) {
    if ("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method) || contentType == null) return false;
    String type = contentType.trim().toLowerCase(Locale.ROOT);
    return type.startsWith("application/x-www-form-urlencoded") || type.startsWith("multipart/");
  }

  private static boolean parsedFromBody(Map<String, List<String>> parameters, String query) {
    if (parameters.isEmpty()) return false;
    Map<String, List<String>> fromQuery = ServletQueryParameters.parse(query);
    for (Map.Entry<String, List<String>> parameter : parameters.entrySet()) {
      List<String> inQuery = fromQuery.get(parameter.getKey());
      if (inQuery == null || parameter.getValue().size() > inQuery.size()) return true;
    }
    return false;
  }

  private static Map<String, List<String>> readParameterMap(Object request, String query)
      throws ReflectiveOperationException {
    Object raw;
    try {
      raw = ServletContracts.of(request).getMethod("getParameterMap").invoke(request);
    } catch (InvocationTargetException failure) {
      if (failure.getCause() instanceof OhMyRaspBlockException blocked) throw blocked;
      if (!(failure.getCause() instanceof RuntimeException)) throw failure;
      // Containers may reject form parsing while request-line and header metadata are still available.
      return ServletQueryParameters.parse(query);
    }
    if (!(raw instanceof Map<?, ?> map)) return ServletQueryParameters.parse(query);
    var copy = new LinkedHashMap<String, List<String>>();
    for (var field : map.entrySet()) {
      copy.put(String.valueOf(field.getKey()), HookSupport.toStringList(field.getValue()));
    }
    return copy;
  }

  private static Map<String, String> readHeaders(Object request) {
    try {
      Method namesMethod = ServletContracts.of(request).getMethod("getHeaderNames");
      Object names = namesMethod.invoke(request);
      if (!(names instanceof Enumeration<?> enumeration)) {
        return Map.of();
      }
      Method headerMethod = ServletContracts.of(request).getMethod("getHeader", String.class);
      var headers = new LinkedHashMap<String, String>();
      while (enumeration.hasMoreElements()) {
        String name = String.valueOf(enumeration.nextElement());
        String value = String.valueOf(headerMethod.invoke(request, name));
        headers.put(name.toLowerCase(Locale.ROOT), value);
      }
      return headers;
    } catch (ReflectiveOperationException | RuntimeException e) {
      return Map.of();
    }
  }

  private static Map<String, String> readServletIncludeAttributes(Object request) {
    if (request == null) {
      return Map.of();
    }
    try {
      Method namesMethod = ServletContracts.of(request).getMethod("getAttributeNames");
      Object names = namesMethod.invoke(request);
      if (!(names instanceof Enumeration<?> enumeration)) {
        return Map.of();
      }
      Method attributeMethod = ServletContracts.of(request).getMethod("getAttribute", String.class);
      var attributes = new LinkedHashMap<String, String>();
      while (enumeration.hasMoreElements()) {
        String name = String.valueOf(enumeration.nextElement());
        String normalized = name.toLowerCase(Locale.ROOT);
        if (!normalized.startsWith("javax.servlet.include.")
            && !normalized.startsWith("jakarta.servlet.include.")) {
          continue;
        }
        Object value = attributeMethod.invoke(request, name);
        if (value != null) {
          attributes.put(name, String.valueOf(value));
        }
      }
      return attributes;
    } catch (ReflectiveOperationException | RuntimeException e) {
      return Map.of();
    }
  }

  private static String headerIgnoreCase(RequestContext request, String name) {
    if (request == null || name == null) return null;
    Map<String, String> headers = request.headers();
    String direct = headers.get(name);
    if (direct != null) return direct;
    for (Map.Entry<String, String> entry : headers.entrySet()) {
      if (name.equalsIgnoreCase(entry.getKey())) {
        return entry.getValue();
      }
    }
    return null;
  }
}
