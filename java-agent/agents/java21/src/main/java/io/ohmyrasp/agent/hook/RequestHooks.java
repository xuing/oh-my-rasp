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
import io.ohmyrasp.agent.http.TomcatDispatchUri;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Operations;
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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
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
  /** Finding keys each dispatch of this thread already emitted, one frame per dispatch: adoption re-runs the
   *  entry inspection, and a finding the same dispatch already emitted is not emitted twice, while a nested
   *  forward or include decides and emits its own. */
  private static final ThreadLocal<ArrayDeque<Set<List<Object>>>> EMITTED_REQUEST_FINDINGS =
      ThreadLocal.withInitial(
          () -> {
            ArrayDeque<Set<List<Object>>> stack = new ArrayDeque<>();
            stack.push(new HashSet<>());
            return stack;
          });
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

  static List<RequestContext> dispatchesOf(RequestContext context) {
    return context == REQUEST.get() && DISPATCH.inRequest() ? DISPATCH.requests() : List.of(context);
  }

  static Object currentResponse() {
    return RESPONSE.get();
  }

  /**
   * The request classification of this request's form-body parameters decided to block: the denial is sticky
   * for the request, because HEAD's entry block stopped the request before the application ran. Every later
   * instrumented parameter accessor call throws the same block (see beforeParameterAccess) and every later body
   * read throws it through the recorder's own denial, inside nested forwards and includes too. Outside a request
   * nothing is recorded, and the exit of the outermost dispatch of the thread clears it.
   */
  static void noteBlock(RuntimeException block) {
    try {
      if (DISPATCH.inRequest()) {
        RequestBodyCapture.rememberParameterDenial(DISPATCH, block);
      }
      io.ohmyrasp.agent.http.RequestBodyCapture.deny(block);
    } catch (Throwable ignored) {
      // Recording a denial never fails the operation that was blocked.
    }
  }

  /** What {@link #enterRequest} returns when the request was refused and has its answer. */
  static final Object REFUSED = new Object();

  /**
   * A server calls a valve, a filter or a servlet. The first of them on this thread is where the request comes in.
   *
   * @return what {@link #exitRequest} needs, or null when the request is in already
   */
  static Object enterRequest(Object request, Object response) {
    if (request == null || DISPATCH.inRequest()) return null;
    try {
      enter(request, response, true, true);
      return request;
    } catch (OhMyRaspBlockException blocked) {
      if (blocked.redirected()) return REFUSED;
      throw blocked;
    }
  }

  static void exitRequest(Object entered) {
    exitHttpRequest();
  }

  static void enterHttpRequest(Object request, Object response, boolean genericService) {
    enter(request, response, genericService, false);
  }

  /** @param early whether no filter has run yet. A filter may still say how the parameters are encoded, so nobody may read them. */
  private static void enter(Object request, Object response, boolean genericService, boolean early) {
    boolean outermost = !DISPATCH.inRequest();
    ArrayDeque<Set<List<Object>>> emitted = EMITTED_REQUEST_FINDINGS.get();
    if (outermost) {
      emitted.clear();
      emitted.push(new HashSet<>());
      RequestBodyCapture.clearParameterDenial();
    } else {
      emitted.push(new HashSet<>());
    }
    DISPATCH.enter(request, genericService);
    RequestBodyCapture.dispatchEntered();
    try {
      inspectHttpRequest(request, response, early);
      DISPATCH.enteredApplication();
      RequestBodyCapture.applicationEntered(outermost, request, !HookEmission.detectionDisabled());
    } catch (RuntimeException | Error failure) {
      forgetBody();
      DISPATCH.exit();
      popEmittedFrame();
      boolean ended = !DISPATCH.inRequest();
      RequestBodyCapture.dispatchExited(ended);
      if (ended) RequestBodyCapture.clearParameterDenial();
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

  private static void inspectHttpRequest(Object request, Object response, boolean early) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    // Time the full agent cost added to this request entry so the daemon's
    // business-latency panel reflects real (usually benign) traffic, not just
    // the rare attack path. Sampled inside sampleHookLatency.
    long started = System.nanoTime();
    try {
      RequestContext context = buildRequestContext(request, early);
      REQUEST.set(context);
      RESPONSE.set(response);
      // A later dispatch is the program's own doing. So is one that another thread takes up again.
      if (DISPATCH.outermost() && (context.dispatcherType() == null || context.dispatcherType().equals("REQUEST"))) {
        Operations.enter(context, includedPage(request));
      }
      inspectRequest(context);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("enterHttpRequest", throwable);
    }
    HookEmission.events().sampleHookLatency("http_request", HookEmission.elapsedMicros(started));
  }

  /** The page that this request says is being included, or null. */
  private static String includedPage(Object request) {
    Map<String, String> attributes = readServletIncludeAttributes(request);
    if (attributes.isEmpty()) return null;
    String page = "";
    for (String value : attributes.values()) if (value.length() > page.length()) page = value;
    return page;
  }

  /** Drops the closed dispatch's emission frame; the base frame of the thread always stays. */
  private static void popEmittedFrame() {
    ArrayDeque<Set<List<Object>>> stack = EMITTED_REQUEST_FINDINGS.get();
    if (stack.size() > 1) stack.pop();
    else EMITTED_REQUEST_FINDINGS.remove();
  }

  private static final Predicate<String> ALREADY_RECORDED = new Predicate<>() {
    @Override public boolean test(String algorithm) { return true; }
  };

  private static void emitRequestFinding(Optional<Detection> detection, int fallbackOrdinal, long started) {
    if (detection.isEmpty()) {
      HookEmission.emitTimed(detection, fallbackOrdinal, started);
      return;
    }
    Set<List<Object>> emitted = EMITTED_REQUEST_FINDINGS.get().peek();
    List<Object> key = findingKey(detection.orElseThrow());
    Predicate<String> duplicate = emitted.contains(key) ? ALREADY_RECORDED : null;
    try {
      if (HookEmission.emitTimed(detection, duplicate, fallbackOrdinal, started)) emitted.add(key);
    } catch (OhMyRaspBlockException blocked) {
      emitted.add(key);
      throw blocked;
    }
  }

  private static void inspectRequest(RequestContext request) {
    long reqStarted = System.nanoTime();
    // The alert-only findings of the chain are their own log events; the first other finding decides the
    // request. All of them go through the same emission path, which decides log or block by scope and control.
    Operations.request(request);
    List<Detection> entryChain = DETECTORS.detectRequestEntryChain(request);
    if (entryChain.isEmpty()) {
      emitRequestFinding(Optional.empty(), ORD_REQUEST_PATH_CONFUSION, reqStarted);
    } else {
      for (Detection chainFinding : entryChain) {
        emitRequestFinding(Optional.of(chainFinding), ORD_REQUEST_PATH_CONFUSION, reqStarted);
      }
    }
    if ("MOVE".equalsIgnoreCase(request.method()) || "COPY".equalsIgnoreCase(request.method())) {
      String destination = headerIgnoreCase(request, "destination");
      if (destination != null && !destination.isBlank()) {
        FileHooks.beforeWebdavUpload(request.uri(), destination, request.method());
      }
    }
    if (SemanticHooks.isActive()) {
      // An independent configured rule still decides after a built-in log. The model only handles misses.
      boolean modelOnMiss = entryChain.isEmpty() || DetectorEngine.alertOnly(entryChain.get(entryChain.size() - 1));
      SemanticHooks.probeRequest("HttpServlet.service", request, modelOnMiss);
    }
    AgentPolicy policy = HookEmission.policy();
    if (policy.selectsAlgorithm("xss_userinput")) {
      long xssStarted = System.nanoTime();
      emitRequestFinding(ResponseContentDetector.detectMarkupParameter(request), ORD_XSS_USERINPUT, xssStarted);
    }
    if (policy.selectsAlgorithm("request_scanner")) {
      long scannerStarted = System.nanoTime();
      emitRequestFinding(DETECTORS.detectScannerUserAgent(request), ORD_REQUEST_SCANNER, scannerStarted);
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
      EMITTED_REQUEST_FINDINGS.get().push(new HashSet<>());
      try {
        inspectRequest(context);
      } finally {
        popEmittedFrame();
      }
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
      EMITTED_REQUEST_FINDINGS.get().push(new HashSet<>());
      try {
        inspectRequest(context);
      } finally {
        popEmittedFrame();
      }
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
      // On Buffer: Java 8 has no ByteBuffer.position(int) returning ByteBuffer.
      ((java.nio.Buffer) buffer).position(pos);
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
      popEmittedFrame();
      boolean ended = !DISPATCH.inRequest();
      RequestBodyCapture.dispatchExited(ended);
      if (ended) RequestBodyCapture.clearParameterDenial();
    }
  }

  private static void forgetBody() {
    RequestContext context = REQUEST.get();
    if (context != null) context.forgetBody();
  }

  static Object enterBodyRead(Object source) {
    RuntimeException sticky = RequestBodyCapture.parameterDenial();
    if (sticky != null && DISPATCH.inRequest() && !DISPATCH.adoptingParameters()) throw sticky;
    try {
      return RequestBodyCapture.enter(source);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable ignored) {
      return null;
    }
  }

  static Object enterBodyRead(Object source, Buffer buffer) {
    RuntimeException sticky = RequestBodyCapture.parameterDenial();
    if (sticky != null && DISPATCH.inRequest() && !DISPATCH.adoptingParameters()) throw sticky;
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
    if (!snapshot.isText() || snapshot.version() == decided) return;
    if (HookEmission.detectionDisabled()) return;
    // In progress: a hook that this evaluation reaches does not start it again.
    context.bodyDecided(snapshot.version());
    if (!body.evaluate()) return;
    long started = System.nanoTime();
    try {
      boolean form = snapshot.kind() == RequestBody.FORM;
      if (!form) SemanticHooks.probeRequestBody(context, snapshot.text());
      BodyFindings seen = BodyFindings.of(body);
      AgentPolicy policy = HookEmission.policy();
      // The request rules read the body's values where they read parameters: with the request's own, and alone,
      // so that a parameter's match does not hide a body field's inside one rule.
      RequestContext view = context.withBodyParameters();
      RequestContext bodyOnly = context.withOnlyBodyParameters();
      for (Detection found : DETECTORS.requestChainFindings(view)) seen.emitOnce(found, context, policy, started);
      for (Detection found : DETECTORS.requestChainFindings(bodyOnly)) seen.emitOnce(found, context, policy, started);
      if (form) SemanticHooks.probeRequestBody(context, snapshot.text());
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
      if (snapshot.kind() == io.ohmyrasp.agent.http.RequestBody.FORM) {
        noteBlock(blocked);
      } else {
        RequestBodyCapture.deny(blocked);
      }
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
   * Body receipts are kept on the request's recorder, per dispatch and policy. Admission receipts belong
   * to the current dispatch frame. A receipt suppresses a repeated log after the current policy has decided.
   */
  private static final class BodyFindings {
    private final Set<List<Object>> reported = new HashSet<>();

    static BodyFindings of(RequestBody body) {
      if (body.engineState instanceof BodyFindings seen) return seen;
      BodyFindings seen = new BodyFindings();
      body.engineState = seen;
      return seen;
    }

    void emitOnce(Optional<Detection> found, RequestContext context, AgentPolicy policy, long started) {
      if (found.isPresent()) emitOnce(found.orElseThrow(), context, policy, started);
    }

    void emitOnce(Detection found, RequestContext context, AgentPolicy policy, long started) {
      List<Object> finding = findingKey(found);
      // The current policy can differ from the one used at admission. Only an actual receipt
      // in this dispatch can establish that admission already handled this finding.
      boolean admitted = DISPATCH.inRequest() && EMITTED_REQUEST_FINDINGS.get().peek().contains(finding);
      List<Object> once = List.of(finding, new Identity(context), new Identity(policy));
      Predicate<String> duplicate = admitted || reported.contains(once) ? ALREADY_RECORDED : null;
      try {
        if (HookEmission.emitTimed(Optional.of(found), duplicate, -1, started)) reported.add(once);
      } catch (OhMyRaspBlockException blocked) {
        reported.add(once);
        throw blocked;
      }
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

  /** The accessor receiver is also its scope token. Only the outermost return decides. */
  static Object beforeParameterAccess(Object access) {
    if (access == null || DISPATCH.adoptingParameters()) return null;
    RuntimeException sticky = RequestBodyCapture.parameterDenial(access);
    if (sticky != null && DISPATCH.inRequest()) throw sticky;
    return DISPATCH.beginParameterAccess(access);
  }

  static void afterParameterAccess(Object token) {
    if (token == null) return;
    DISPATCH.parametersAnswered(token);
    finishParameterAccess(DISPATCH.endParameterAccess(true, null, null));
  }

  static void afterParameterAccess(Object token, Object result) {
    if (token == null) return;
    DISPATCH.parametersAnswered(token);
    finishParameterAccess(DISPATCH.endParameterAccess(true, token, result));
  }

  /** Discard partial observations on an exceptional outer return. */
  static void afterParameterAccessExceptionally(Object token) {
    if (token != null) DISPATCH.endParameterAccess(false, null, null);
  }

  private static void finishParameterAccess(ServletDispatchScope.ParameterAccess access) {
    if (access == null) return;
    RequestContext before = REQUEST.get();
    Object source = before.bodyParametersPending() ? before.parameterSource() : access.owner;
    Map<?, ?> returned = access.returnedFor(source);
    if (!before.bodyParametersPending() && (returned == null
        || !formContent(before.method(), before.headers().get("content-type")))) return;
    adoptParameters(before, access.receivers, source, returned);
  }

  /**
   * The application's own {@code getParts()}/{@code getPart()} returned normally on {@code receiver}: the container
   * has parsed the parts, so the form fields of a multipart body are in its parameter map now. Adopts them under the
   * same connection rule a parameter accessor follows.
   */
  static void adoptAfterMultipartLookup(Object receiver) {
    if (DISPATCH.adoptingParameters()) return;
    DISPATCH.parametersAnswered(receiver);
    RequestContext before = REQUEST.get();
    if (!before.bodyParametersPending()) return;
    List<Object> receivers = new ArrayList<>(1);
    receivers.add(receiver);
    adoptParameters(before, receivers, before.parameterSource(), null);
  }

  /**
   * Use the map returned by the entry request itself. A different wrapper can expose a different view,
   * so connected accessors on other receivers and part lookups still consult the entry request.
   */
  private static void adoptParameters(RequestContext before, List<Object> receivers, Object source, Map<?, ?> returned) {
    if (source == null) return;
    DISPATCH.adoptingParameters(true);
    try {
      if (!io.ohmyrasp.agent.http.AccessorReceivers.connected(receivers, source)) return;
      Map<String, List<String>> parameters;
      try {
        parameters = returned == null ? readParameterMap(source, before.query()) : copyParameters(returned);
      } catch (OhMyRaspBlockException blocked) {
        throw blocked;
      } catch (Throwable failure) {
        // An unreadable returned view cannot supersede a previously observed form. A later
        // successful accessor can still supply the missing or changed values.
        if (returned != null) return;
        parameters = ServletQueryParameters.parse(before.query());
      }
      if (!before.bodyParametersPending() && before.parameters().equals(parameters)) return;
      RequestContext after = before.withParameters(parameters, parsedFromBody(parameters, before.query()));
      REQUEST.set(after);
      // The inspection the entry ran, with the adopted parameters: the deterministic chain, the declarative and
      // semantic request policies and the markup check alike. inspectRequest does not emit again what the entry
      // already emitted for this dispatch.
      inspectRequest(after);
    } catch (OhMyRaspBlockException blocked) {
      noteBlock(blocked);
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("afterParameterAccess", throwable);
    } finally {
      DISPATCH.adoptingParameters(false);
    }
  }

  private static List<Object> findingKey(Detection found) {
    return List.of(found.algorithm(), found.details());
  }

  private static String readWrapperUri(Object receiver) {
    String value = DISPATCH.observedUri(receiver);
    if (value != null) return value;
    return DISPATCH.rememberUri(receiver,
        HookSupport.invokeString(ServletContracts.of(receiver), receiver, "getRequestURI").orElse(""));
  }

  /** A policy installed during a live dispatch can observe its wrapper at the next check. Never revisit a retired request. */
  static String policyUri(RequestContext context) {
    String observed = context.observedWrapperUri();
    if (observed != null || !context.sharesServletUris(REQUEST.get())) return observed;
    Object receiver = DISPATCH.servletRequest();
    if (receiver == null) return null;
    observed = readWrapperUri(receiver);
    context.rememberWrapperUri(observed);
    return observed;
  }

  private static RequestContext buildRequestContext(Object request, boolean early) throws ReflectiveOperationException {
    if (request == null) {
      return RequestContext.empty();
    }
    String method = HookSupport.invokeString(ServletContracts.of(request), request, "getMethod").orElse("");
    AgentRuntime.ControlState state = AgentRuntime.get().state();
    String nativeUri = TomcatDispatchUri.forRequest(request);
    String classificationUri = nativeUri != null ? nativeUri
        : io.ohmyrasp.agent.http.InitialServletUri.forRequest(request);
    boolean wrapperNeeded = classificationUri == null || state.decisionModel().enabled || state.declarativeRules().needsWrapperUri();
    String wrapper = wrapperNeeded ? readWrapperUri(request) : DISPATCH.observedUri(request);
    String uri = wrapperNeeded ? wrapper : classificationUri;
    String query = HookSupport.invokeString(ServletContracts.of(request), request, "getQueryString").orElse("");
    Map<String, String> headers = readHeaders(request);
    boolean form = formContent(method, headers.get("content-type"));
    // Whoever asks first makes the container parse the parameters, with the encoding it knows by then, and gets the error
    // when it cannot. That is up to the program. Until it has asked, we read the address ourselves.
    boolean unread = early || DISPATCH.formUnread(request);
    Map<String, List<String>> parameters = unread ? ServletQueryParameters.parse(query) : readParameterMap(request, query);
    RequestContext context = new RequestContext(method, uri, query, parameters, headers)
        .withRemoteAddr(HookSupport.invokeString(ServletContracts.of(request), request, "getRemoteAddr").orElse(""))
        .withDispatch(HookSupport.invokeString(ServletContracts.of(request), request, "getDispatcherType").orElse(null),
            DISPATCH.outermost());
    if (classificationUri != null) context = context.withServletUris(nativeUri, wrapper, state.generation());
    if (unread && (form || ServletQueryParameters.dependOnEncoding(query))) return context.withBodyParametersPending(request);
    return form && parsedFromBody(parameters, query) ? context.withFormBody() : context;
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
    return raw instanceof Map<?, ?> map ? copyParameters(map) : ServletQueryParameters.parse(query);
  }

  private static Map<String, List<String>> copyParameters(Map<?, ?> map) {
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
