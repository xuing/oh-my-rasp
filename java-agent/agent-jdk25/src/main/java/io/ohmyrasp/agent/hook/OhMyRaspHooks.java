package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.decision.Decision;
import io.ohmyrasp.agent.decision.DecisionCore;
import io.ohmyrasp.agent.http.ServletContracts;
import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.file.HostReadPath;
import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.file.ArchiveEntryContext;
import io.ohmyrasp.agent.file.WindowsDataStream;
import io.ohmyrasp.agent.file.HostDirectory;
import io.ohmyrasp.agent.jmx.JmxDispatch;
import io.ohmyrasp.agent.jmx.JmxWriteScope;
import io.ohmyrasp.agent.detect.Base64DecodeDetector;
import io.ohmyrasp.agent.detect.CodeExecutionDetector;
import io.ohmyrasp.agent.detect.CredentialDetector;
import io.ohmyrasp.agent.detect.DeserializationDetector;
import io.ohmyrasp.agent.detect.DetectorEngine;
import io.ohmyrasp.agent.detect.FileAccessDetector;
import io.ohmyrasp.agent.detect.FileUploadDetector;
import io.ohmyrasp.agent.detect.HostFileMutationDetector;
import io.ohmyrasp.agent.detect.JdbcDetector;
import io.ohmyrasp.agent.detect.NetworkDestinationDetector;
import io.ohmyrasp.agent.detect.ProcessDetector;
import io.ohmyrasp.agent.detect.RemoteJobDetector;
import io.ohmyrasp.agent.detect.RemoteResourceDetector;
import io.ohmyrasp.agent.detect.ResponseContentDetector;
import io.ohmyrasp.agent.detect.SqlRequestIndicators;
import io.ohmyrasp.agent.http.ArchiveUploadPolicy;
import io.ohmyrasp.agent.http.BodyEvidence;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.MultipartFilename;
import io.ohmyrasp.agent.http.ServletDispatchScope;
import io.ohmyrasp.agent.net.HttpTransportObservation;
import io.ohmyrasp.agent.sql.MyBatisSqlTrace;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.policy.PolicyEvaluation;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.process.PosixShellCommand;
import io.ohmyrasp.agent.naming.LookupRoute;
import io.ohmyrasp.agent.loading.CodebaseUrls;
import io.ohmyrasp.agent.loading.ClassDefinitionOrigin;
import io.ohmyrasp.agent.rules.product.spark.SparkSubmitRole;
import io.ohmyrasp.agent.http.ServletSubmitRole;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.DetectionMode;
import io.ohmyrasp.agent.xml.XmlCatalogResolution;
import java.io.File;
import java.lang.StackWalker.StackFrame;
import java.lang.reflect.Array;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;

public final class OhMyRaspHooks {
  private static final DetectorEngine DETECTORS = new DetectorEngine();
  private static final ThreadLocal<RequestContext> REQUEST =
      ThreadLocal.withInitial(RequestContext::empty);
  private static final ThreadLocal<Object> RESPONSE = new ThreadLocal<>();
  private static final ArchiveEntryContext ARCHIVE_ENTRY = new ArchiveEntryContext();
  private static final ServletDispatchScope<RequestContext, Object> DISPATCH =
      new ServletDispatchScope<>(REQUEST, RESPONSE, ARCHIVE_ENTRY);
  private static final StackWalker STACK_WALKER =
      StackWalker.getInstance(
          Set.of(StackWalker.Option.RETAIN_CLASS_REFERENCE, StackWalker.Option.SHOW_REFLECT_FRAMES));

  // The logger emit reports to in place of the shared one; tests set it. The warm-up's thread needs none: events()
  // gives it a logger of its own that writes nothing.
  private static volatile JsonEventLogger reporter;

  private OhMyRaspHooks() {}

  /** Makes emit report to {@code logger}, or to the shared logger again when it is null. Tests. */
  static void reportTo(JsonEventLogger logger) {
    reporter = logger;
  }

  /** The logger emit reports to in place of the shared one, or null. */
  static JsonEventLogger reportingTo() {
    return reporter;
  }

  /**
   * The logger this thread's reports go to: the discarding one of the warm-up's own thread (and of that thread
   * only, whenever it still runs), else the replacement a test set, else the shared logger.
   */
  static JsonEventLogger events() {
    if (Thread.currentThread() instanceof Warmup.Worker warmUp) {
      return warmUp.sink();
    }
    JsonEventLogger replaced = reporter;
    return replaced != null ? replaced : JsonEventLogger.get();
  }

  /** Installs a policy programmatically; see {@link AgentRuntime#installPolicy}. */
  public static void installPolicy(AgentPolicy policy, String agentKey) {
    AgentRuntime.get().installPolicy(policy, agentKey);
  }

  /** The installed policy, part of the runtime's control state. */
  private static AgentPolicy policy() {
    return AgentRuntime.get().policy();
  }

  public static void enterHttpRequest(Object request, Object response) {
    if (HookActivation.inactive()) return;
    enterHttpRequest(request, response, false);
  }

  private static void enterHttpRequest(Object request, Object response, boolean genericService) {
    boolean outermost = !DISPATCH.inRequest();
    DISPATCH.enter(request, genericService);
    RequestBodyCapture.dispatchEntered();
    try {
      inspectHttpRequest(request, response);
      DISPATCH.enteredApplication();
      RequestBodyCapture.applicationEntered(outermost, request, !detectionDisabled());
    } catch (RuntimeException | Error failure) {
      forgetBody();
      DISPATCH.exit();
      RequestBodyCapture.dispatchExited(!DISPATCH.inRequest());
      throw failure;
    }
  }

  public static boolean admitServletRequest(Object request, Object response) {
    if (HookActivation.inactive()) return true;
    return admitServletRequest(request, response, false);
  }

  public static boolean admitServletRequest(Object request, Object response, boolean genericService) {
    if (HookActivation.inactive()) return true;
    try {
      enterHttpRequest(request, response, genericService);
      return true;
    } catch (OhMyRaspBlockException blocked) {
      if (blocked.redirected()) return false;
      throw blocked;
    }
  }

  private static void inspectHttpRequest(Object request, Object response) {
    if (detectionDisabled()) {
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
      emit(
          FileAccessDetector.detectServletIncludeAttributes(
              readServletIncludeAttributes(request), context, stackTraceClassNames()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("enterHttpRequest", throwable);
    }
    events().sampleHookLatency("http_request", elapsedMicros(started));
  }

  private static void inspectRequest(RequestContext request) {
    emit(DETECTORS.detectRequest(request));
    AgentPolicy policy = policy();
    if (policy.selectsAlgorithm("xss_userinput")) emit(ResponseContentDetector.detectMarkupParameter(request));
    if (policy.selectsAlgorithm("request_scanner")) emit(DETECTORS.detectScannerUserAgent(request));
    if (policy.loaded() && !request.body().isBlank()) {
      for (Detection candidate : SqlRequestIndicators.sqlRequestMetadata(request, policy::selectsAlgorithm)) {
        emit(Optional.of(candidate));
      }
    }
  }

  public static void beforeSyntheticHttpRequest(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers);
      inspectRequest(context);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSyntheticHttpRequest", throwable);
    }
  }

  public static void beforeSyntheticHttpRequestWithBody(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String body) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers, body);
      inspectRequest(context);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSyntheticHttpRequestWithBody", throwable);
    }
  }

  public static void beforeSyntheticJaasConfig(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String body,
      Object config,
      String mechanism) {
    if (HookActivation.inactive()) return;
    // Raw configuration does not establish a naming operation.
  }

  public static void beforeSyntheticJwtVerificationFailure(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String mechanism,
      String exceptionClass,
      String message) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers);
      emit(CredentialDetector.detectJwtVerificationFailure(mechanism, exceptionClass, message, context));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSyntheticJwtVerificationFailure", throwable);
    }
  }

  public static void beforeServletIncludeAttributes(
      Map<String, String> attributes, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(FileAccessDetector.detectServletIncludeAttributes(attributes, currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeServletIncludeAttributes", throwable);
    }
  }

  public static void beforeSyntheticServletIncludeAttributes(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      Map<String, String> attributes,
      List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers);
      emit(FileAccessDetector.detectServletIncludeAttributes(attributes, context, stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSyntheticServletIncludeAttributes", throwable);
    }
  }

  public static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> requestApi) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || !SparkSubmitRole.denied(creation, request, requestApi)) return;
    emitSubmitRoleDenial(request, "Spark", "SparkRest.handleSubmit");
  }

  public static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> requestApi) {
    if (HookActivation.inactive()) return;
    if (prepared == null || detectionDisabled()
        || !ServletSubmitRole.denied("ohmyrasp.yarn.submitRole", request, requestApi)) return;
    emitSubmitRoleDenial(request, "YARN", "RMWebServices.submitApplication");
  }

  private static void emitSubmitRoleDenial(Object request, String service, String operation) {
    try {
      RequestContext context = new RequestContext("POST", invokeString(request, "getRequestURI").orElse(""),
          "", Map.of(), Map.of());
      emit(Optional.of(Detection.log("request", "request_remote_job_submission", 95,
          service + " job submission lacks the deployment's required role", context,
          Map.of("decision_basis", "required_submit_role_denied", "operation", operation))));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet(operation, failure);
    }
  }

  public static void beforeRemoteJobSubmission(String mechanism, String descriptor) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(RemoteJobDetector.detect(mechanism, descriptor, currentRequest(),
          policy().selectsAlgorithm("request_remote_job_submission")));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeRemoteJobSubmission", throwable);
    }
  }

  public static void beforeRmiRegistryBind(String operation, String bindingName, Object remote) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    beforeRmiRegistryBind(operation, bindingName, remote, stackTraceClassNames());
  }

  public static void beforeRmiRegistryBind(
      String operation, String bindingName, Object remote, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      String remoteClassName = remote == null ? "" : remote.getClass().getName();
      emit(
          DeserializationDetector.detectRmiRegistryBind(
              operation, bindingName, remoteClassName, currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeRmiRegistryBind", throwable);
    }
  }

  public static void beforeSyntheticRmiRegistryBind(
      String operation, String bindingName, String remoteClassName, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(
          DeserializationDetector.detectRmiRegistryBind(
              operation, bindingName, remoteClassName, currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSyntheticRmiRegistryBind", throwable);
    }
  }

  public static void exitHttpRequest() {
    if (HookActivation.inactive()) return;
    forgetBody();
    DISPATCH.exit();
    RequestBodyCapture.dispatchExited(!DISPATCH.inRequest());
  }

  /**
   * The dispatch leaving this thread drops the body state its request context holds: a context that an
   * operation carried onto another thread (an HTTP exchange, a directory walk) keeps no body past the dispatch.
   */
  private static void forgetBody() {
    RequestContext context = REQUEST.get();
    if (context != null) context.forgetBody();
  }

  // ---- request body: what the application's own read calls returned (RequestBodyVisitor injects these) ----
  // None of these throws to the application but the block: a read after a block on its request's body throws
  // that block again, and a read whose recording completes a body state with a blocking finding throws it.

  public static Object enterBodyRead(Object source) {
    if (HookActivation.inactive()) return null;
    try {
      return RequestBodyCapture.enter(source);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable ignored) {
      return null;
    }
  }

  public static Object enterBodyRead(Object source, java.nio.Buffer buffer) {
    if (HookActivation.inactive()) return null;
    try {
      return RequestBodyCapture.enter(source, buffer);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable ignored) {
      return null;
    }
  }

  /** The read threw; the rewritten method throws the same throwable on after this returns (it never throws). */
  public static void abortBodyRead() {
    if (HookActivation.inactive()) return;
    try {
      RequestBodyCapture.abort();
    } catch (Throwable ignored) {
      // The application's own exception goes on.
    }
  }

  public static void exitBodyRead(int result, Object token) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitByte(result, token)) bodyCompleted();
  }

  public static void exitBodyRead(int result, Object token, byte[] buffer, int offset) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitBytes(result, token, buffer, offset)) bodyCompleted();
  }

  public static void exitBodyRead(int result, Object token, java.nio.ByteBuffer buffer) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitBuffer(result, token, buffer)) bodyCompleted();
  }

  public static void exitBodyRead(byte[] result, Object token, boolean toEnd) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitAll(result, token, toEnd)) bodyCompleted();
  }

  public static void exitBodyChars(int result, Object token) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitChar(result, token)) bodyCompleted();
  }

  public static void exitBodyChars(int result, Object token, char[] buffer, int offset) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitChars(result, token, buffer, offset)) bodyCompleted();
  }

  public static void exitBodyChars(int result, Object token, java.nio.CharBuffer buffer) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitCharBuffer(result, token, buffer)) bodyCompleted();
  }

  public static void exitBodyLine(String result, Object token) {
    if (HookActivation.inactive()) return;
    if (RequestBodyCapture.exitLine(result, token)) bodyCompleted();
  }

  /** The read completed the body: decide the rules that read it, inside the application's read call. */
  private static void bodyCompleted() {
    try {
      if (!detectionDisabled()) currentRequest();
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quietBody(throwable);
    }
  }

  /**
   * Gives the request context the body read so far and, when this dispatch has not decided that state yet,
   * decides the request rules on it first: so a body-only rule is decided before any other hook decides with the
   * new bytes. Every finding of the request chain on the body is reported once per request, dispatch and policy
   * (not only the chain's first, which an earlier, already reported or ignored finding would hide), except the
   * one finding the servlet entry reported for the request without its body. A state counts as decided once its
   * evaluation completed (or blocked); one that failed is decided again at the next hook. At most
   * {@link RequestBody#MAX_EVALUATIONS} evaluations per request. A block throws from here, and every later read
   * of the request's body stream throws it again.
   */
  private static void settleBody(RequestContext context, RequestBody body) {
    RequestBodySnapshot snapshot = body.snapshot();
    if (snapshot == null) return;
    context.observeBody(snapshot);
    int decided = context.bodyDecided();
    if (snapshot.version() == decided) return;
    if (detectionDisabled()) return;
    // In progress: a hook that this evaluation reaches does not start it again.
    context.bodyDecided(snapshot.version());
    if (!body.evaluate()) return;
    long started = System.nanoTime();
    try {
      BodyFindings seen = BodyFindings.of(body, context);
      AgentPolicy policy = policy();
      // The request rules read the body's values where they read parameters: with the request's own, and alone,
      // so that a parameter's match does not hide a body field's inside one rule.
      RequestContext view = context.withBodyParameters();
      RequestContext bodyOnly = context.withOnlyBodyParameters();
      for (Detection found : DETECTORS.requestChainFindings(view)) seen.emitOnce(found, context, policy);
      for (Detection found : DETECTORS.requestChainFindings(bodyOnly)) seen.emitOnce(found, context, policy);
      if (policy.selectsAlgorithm("xss_userinput")) {
        seen.emitOnce(ResponseContentDetector.detectMarkupParameter(view), context, policy);
        seen.emitOnce(ResponseContentDetector.detectMarkupParameter(bodyOnly), context, policy);
      }
      if (policy.loaded()) {
        for (Detection candidate : SqlRequestIndicators.sqlRequestMetadata(view, new SelectedBy(policy))) {
          seen.emitOnce(candidate, context, policy);
        }
      }
    } catch (OhMyRaspBlockException blocked) {
      RequestBodyCapture.deny(blocked);
      throw blocked;
    } catch (Throwable throwable) {
      context.bodyDecided(decided); // not decided: the next hook decides it again, within the request's budget
      quietBody(throwable);
    }
    events().sampleHookLatency("http_request_body", elapsedMicros(started));
  }

  /** The algorithms a policy selects; a class, not a method reference, so that no call site links on a request. */
  private static final class SelectedBy implements java.util.function.Predicate<String> {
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
    private final Set<List<Object>> reported = new java.util.HashSet<>();
    private final Map<RequestContext, List<Object>> admitted = new java.util.IdentityHashMap<>();

    static BodyFindings of(RequestBody body, RequestContext context) {
      BodyFindings seen = body.engineState instanceof BodyFindings kept ? kept : new BodyFindings();
      body.engineState = seen;
      if (!seen.admitted.containsKey(context)) {
        // What the servlet entry reported for this dispatch's request without its body: the chain's first finding,
        // when the policy and the runtime switches let it be reported.
        RequestContext withoutBody = new RequestContext(
            context.method(), context.uri(), context.query(), context.parameters(), context.headers());
        Optional<Detection> first = DETECTORS.detectRequest(withoutBody);
        seen.admitted.put(context, first.isPresent() && reportable(first.orElseThrow()) ? key(first.orElseThrow()) : List.of());
      }
      return seen;
    }

    /** Emits the finding unless the servlet entry reported it or this dispatch reported it under this policy. */
    void emitOnce(Optional<Detection> found, RequestContext context, AgentPolicy policy) {
      if (found.isPresent()) emitOnce(found.orElseThrow(), context, policy);
    }

    void emitOnce(Detection found, RequestContext context, AgentPolicy policy) {
      List<Object> finding = key(found);
      if (finding.equals(admitted.get(context))) return;
      List<Object> once = List.of(finding, new Identity(context), new Identity(policy));
      if (reported.contains(once)) return;
      try {
        emit(Optional.of(found));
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

  /**
   * The detection as it leaves the agent (event, cloud upload, block exception, block page). A detection on a
   * request with a body (one the agent recorded, a form the container parsed, or an operation carried from such
   * a request) is built from an allow-list ({@link BodyEvidence}): the rule's fields, a fixed message, the rule
   * constants among its details, the one input field it matched with its value, and its operands as a kind and a
   * length; the request as its method, URI, query and headers. Any other detection is as the rule made it, with
   * a copy of its request that holds no body state, so that a queued event keeps no live context. When this
   * fails, the details and message are dropped whole.
   */
  static Detection publicView(Detection event) {
    RequestContext request = event.request();
    try {
      RequestBody current = RequestBodyCapture.current();
      boolean bodied = (request != null && request.bodyDerived()) || (current != null && current.version() > 0);
      if (!bodied) {
        return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
            event.message(), request == null ? null : request.withoutBody(), event.details());
      }
      Map<String, String> details = new java.util.LinkedHashMap<>();
      List<String> operands = new java.util.ArrayList<>();
      for (Map.Entry<String, String> detail : event.details().entrySet()) {
        if (BodyEvidence.RULE_CONSTANTS.contains(detail.getKey())) details.put(detail.getKey(), detail.getValue());
        else if (!BodyEvidence.PARAMETER.equals(detail.getKey())) operands.add(detail.getValue());
      }
      String[] input = request == null ? null : BodyEvidence.matched(request.inputParameters(),
          event.details().get(BodyEvidence.PARAMETER), operands);
      if (input != null) {
        details.put(BodyEvidence.INPUT_FIELD, input[0]);
        if (input[1] != null) details.put(BodyEvidence.INPUT_VALUE, input[1]);
      }
      String operand = BodyEvidence.operand(event.hook(), operands);
      if (operand != null) details.put(BodyEvidence.OPERAND, operand);
      return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
          BodyEvidence.fixedMessage(event.algorithm()), request == null ? null : request.publicEnvelope(),
          Map.copyOf(details));
    } catch (Throwable failure) {
      return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
          BodyEvidence.fixedMessage(event.algorithm()), request == null ? null : RequestContext.empty(), Map.of());
    }
  }

  /** A failure on the body path is reported by its class alone: an exception message could quote the body. */
  private static void quietBody(Throwable throwable) {
    try {
      quiet("requestBody", new IllegalStateException(throwable.getClass().getName()));
    } catch (Throwable ignored) {
      // Reporting a failure never fails the application's read.
    }
  }

  public static void beforeSpringProcessStart(ProcessBuilder builder) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || !io.ohmyrasp.agent.rules.product.spring.SpringProcessInit.selects(builder)) return;
    emit(Optional.of(Detection.log("command", "command_spring_remote_init", 95,
        "Spring dispatched an HTTP-defined initializer to ProcessBuilder.start", currentRequest(),
        Map.of("decision_basis", "remote_bean_init_dispatch", "method", "ProcessBuilder.start"))));
  }

  public static void beforeProcessLaunch(String[] argv) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    try {
      var finding = ProcessDetector.detectCommand(java.util.Arrays.asList(argv), currentRequest(), stackTraceClassNames(),
          policy().selectsAlgorithm("command_reflect"));
      if (finding.isEmpty()) return;
      String api = io.ohmyrasp.agent.process.ProcessLaunch.api();
      if (api == null) return;
      Detection event = finding.get();
      var details = new java.util.LinkedHashMap<>(event.details());
      details.put("process_operation", "ProcessImpl.start");
      details.put("argument_count", Integer.toString(argv.length));
      details.put("process_api", api);
      emit(Optional.of(new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
          event.confidence(), event.message(), event.request(), details)));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet("beforeProcessLaunch", failure);
    }
  }

  public static void beforeProcessBuilderStart(ProcessBuilder processBuilder) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    beforeProcessBuilderStart(processBuilder, stackTraceClassNames());
  }

  public static void beforeProcessBuilderStart(
      ProcessBuilder processBuilder, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(ProcessDetector.detectCommand(processBuilder.command(), currentRequest(), stackClassNames, policy().selectsAlgorithm("command_reflect")));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeProcessBuilderStart", throwable);
    }
  }

  public static void beforeRuntimeExecString(String command) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      List<String> items = List.of(PosixShellCommand.runtimeArguments(command));
      emit(ProcessDetector.detectCommand(items, currentRequest(), stackTraceClassNames(), policy().selectsAlgorithm("command_reflect")));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeRuntimeExecString", throwable);
    }
  }

  public static void beforeRuntimeExecArray(String[] command) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      var items = new ArrayList<String>();
      if (command != null) {
        Collections.addAll(items, command);
      }
      emit(ProcessDetector.detectCommand(items, currentRequest(), stackTraceClassNames(), policy().selectsAlgorithm("command_reflect")));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeRuntimeExecArray", throwable);
    }
  }

  public static void observeMyBatisSubstitution(StringBuilder builder, String value, Object handler, String expression) {
    if (HookActivation.inactive()) return;
    if (!detectionDisabled()) MyBatisSqlTrace.substitution(builder, value, handler, expression);
  }

  public static void beforeSql(String query) {
    if (HookActivation.inactive()) return;
    inspectSql(null, query);
  }

  public static void beforeSql(Object jdbcReceiver, String query) {
    if (HookActivation.inactive()) return;
    if (jdbcReceiver != null) inspectSql(jdbcReceiver, query);
  }

  private static void inspectSql(Object jdbcReceiver, String query) {
    if (detectionDisabled()) {
      return;
    }
    try {
      RequestContext request = currentRequest();
      String reason = MyBatisSqlTrace.controlAtJdbc(query, jdbcReceiver);
      if (reason != null && AgentRuntime.get().isAlgorithmEnabled("sql_identifier_injection")) {
        var redacted = new RequestContext(request.method(), request.uri(), "", Map.of(), Map.of());
        var finding = Detection.log("sql", "sql_identifier_injection", 95,
            "A raw mapper substitution introduced SQL control at JDBC", redacted,
            Map.of("source", "MyBatis", "reason", reason, "decision_basis", "mapper_substitution_at_jdbc"));
        emit(Optional.of(finding), algorithm -> MyBatisSqlTrace.repeatedObservation(query, algorithm));
        // A managed policy may independently select the existing JDBC classifier.
        if (!policy().loaded()) return;
      }
      emit(JdbcDetector.detectSql(query, request, jdbcReceiver),
          algorithm -> MyBatisSqlTrace.repeatedObservation(query, algorithm));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSql", throwable);
    }
  }

  public static void beforeBase64Decode(
      byte[] src, int sp, int sl, boolean isURL, boolean isMIME) {
    if (HookActivation.inactive()) return;
    // Pure arithmetic fast path first so benign Base64 decoding never triggers
    // class initialization or allocates on the hot path.
    if (!Base64DecodeDetector.isBase64TailUnderflowCandidate(src, sp, sl, isURL, isMIME)) {
      return;
    }
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(Base64DecodeDetector.detectBase64Decode(src, sp, sl, isURL, isMIME, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeBase64Decode", throwable);
    }
  }

  public static void beforeJdbcConnect(String url) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(JdbcDetector.detectJdbcUrl(url, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeJdbcConnect", throwable);
    }
  }

  public static void beforeSyntheticJdbcConnect(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String body,
      String url) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      RequestContext context = new RequestContext(method, uri, query, parameters, headers, body);
      emit(JdbcDetector.detectJdbcUrl(url, context));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSyntheticJdbcConnect", throwable);
    }
  }

  public static void beforeSqlException(
      String server, String errorCode, String errorState, String errorMessage, String query) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(
          JdbcDetector.detectSqlException(
              server, errorCode, errorState, errorMessage, query, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSqlException", throwable);
    }
  }

  public static void beforeSqlRegex(String query, String regex) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(JdbcDetector.detectSqlRegex(query, regex, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSqlRegex", throwable);
    }
  }

  private static final HttpTransportObservation.Submissions<RequestContext> HTTP_SUBMISSIONS =
      new HttpTransportObservation.Submissions<>();

  public static void captureHttpSubmission(Object exchange, java.net.URI uri) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    RequestContext request = currentRequest();
    if (request.active()) {
      HTTP_SUBMISSIONS.capture(exchange, request);
      if (uri != null && NetworkDestinationDetector.requestSuppliesHttpUrl(uri, HttpTransportObservation.address(uri), uri.getHost(), request)) {
        HttpTransportObservation.selectedSubmission(exchange, uri);
      }
    }
  }

  public static void finishHttpSubmission(java.util.concurrent.CompletableFuture<?> future, Object exchange) {
    if (HookActivation.inactive()) return;
    HTTP_SUBMISSIONS.finishedWhen(future, exchange);
  }

  public static void beforeHttpExchange(Object exchange, Object requestObject, java.net.URI uri) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || uri == null || !("http".equalsIgnoreCase(uri.getScheme())
        || "https".equalsIgnoreCase(uri.getScheme()))) return;
    HttpTransportObservation.bindExchange(requestObject, exchange, uri);
    inspectHttpExchange(exchange, uri, null);
  }

  public static void beforeResolvedHttpExchange(Object requestObject, java.net.URI uri, java.net.InetSocketAddress address,
      java.net.InetSocketAddress proxy) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    String peer = HttpTransportObservation.directAddress(uri, address, proxy);
    if (peer != null) {
      Object exchange = HttpTransportObservation.submittedExchange(requestObject);
      if (exchange != null) inspectHttpExchange(exchange, uri, peer);
    }
  }

  private static void inspectHttpExchange(Object exchange, java.net.URI uri, String peer) {
    try {
      // The request that submitted the exchange, else the one this thread serves (as on the backports).
      RequestContext current = currentRequest();
      RequestContext origin = HTTP_SUBMISSIONS.origin(exchange);
      RequestContext request = origin == null ? current : origin;
      var finding = NetworkDestinationDetector.classifyHttpTransport(uri, request, policy().loaded(), peer, HttpTransportObservation.changedOrigin(exchange, uri));
      if (finding.isEmpty()) return;
      var observed = transportEvidence(finding.get(), peer == null ? "http_exchange_acquire" : "http_resolved_route", peer);
      emit(Optional.of(observed), null, request.active() && request == current);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet("beforeHttpExchange", failure);
    }
  }

  private static Detection transportEvidence(Detection value, String basis, String peer) {
    var details = new java.util.LinkedHashMap<>(value.details());
    details.put("decision_basis", basis);
    if (peer != null) details.put("resolved_address", peer);
    return new Detection(value.timestamp(), value.hook(), value.algorithm(), value.action(),
        value.confidence(), value.message(), value.request(), details);
  }

  public static void beforeUrlConnectionFactory(URL url) {
    if (HookActivation.inactive()) return;
    if (!HttpTransportObservation.isHttp(url)) beforeUrlOpen(url);
  }

  public static void captureHttpRedirect(Object connection, URL to, URL from) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || !HttpTransportObservation.isHttp(from) || !HttpTransportObservation.isHttp(to)) return;
    String source = HttpTransportObservation.address(from);
    boolean supplied = NetworkDestinationDetector.requestSuppliesHttpUrl(HttpTransportObservation.comparisonUri(from, source),
        source, from.getHost(), currentRequest());
    HttpTransportObservation.selectedRedirect(connection, from, to, supplied);
  }

  public static void beginHttpRoute(Object client, URL url, java.net.Proxy proxy) {
    if (HookActivation.inactive()) return;
    HttpTransportObservation.beginRoute(client, detectionDisabled() ? null : url, proxy);
  }

  public static void beforeHttpDial(Object client, java.net.SocketAddress destination) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    URL url = HttpTransportObservation.dialTarget(client, destination);
    if (url != null) inspectHttpTransport(client, url, false, HttpTransportObservation.peer(client, url), "http_direct_connect", HttpTransportObservation.dialingRedirect(url));
  }

  public static void beforeHttpWrite(Object client, Object connection, URL url) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    String peer = HttpTransportObservation.peer(client, url);
    inspectHttpTransport(peer == null ? connection : client, url, true, peer, "http_request_write",
        HttpTransportObservation.redirected(connection, url));
  }

  public static void beforeHttpTransport(Object connection, URL url, boolean write) {
    if (HookActivation.inactive()) return;
    inspectHttpTransport(connection, url, write, null, write ? "http_request_write" : "http_transport_acquire",
        HttpTransportObservation.redirected(connection, url));
  }

  private static void inspectHttpTransport(Object connection, URL url, boolean write, String peer, String basis, boolean redirected) {
    if (detectionDisabled() || url == null) return;
    try {
      RequestContext request = currentRequest();
      var finding = NetworkDestinationDetector.classifyHttpTransport(url, request, policy().loaded(), peer, redirected);
      if (finding.isEmpty()) return;
      Detection observed = transportEvidence(finding.get(), basis, peer);
      emit(Optional.of(observed),
          algorithm -> HttpTransportObservation.repeated(connection, url, request, algorithm, write));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet("beforeHttpTransport", failure);
    }
  }

  public static void beforeUrlOpen(Object url) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      String raw = url instanceof URL typed ? typed.toExternalForm() : String.valueOf(url);
      emit(NetworkDestinationDetector.detectUrl(raw, currentRequest(), policy().loaded()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeUrlOpen", throwable);
    }
  }

  public static void beforeDnsLookup(String host) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(NetworkDestinationDetector.detectDns(host, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeDnsLookup", throwable);
    }
  }

  /** Compatibility entry for callers that explicitly supply a lookup string. */
  public static void beforeJndiLookup(Object name) {
    if (HookActivation.inactive()) return;
    if (name instanceof String text) onJndiRoute(text, "declared_lookup");
  }

  public static void beforeJndiProviderLookup(String url, Object provider, String operation) {
    if (HookActivation.inactive()) return;
    if (!LookupRoute.observedAtSelection(provider, url)) onJndiRoute(url, operation);
  }

  public static void onJndiRoute(String url, String operation) {
    if (HookActivation.inactive()) return;
    if (operation == null || detectionDisabled()) return;
    try {
      RequestContext request = currentRequest();
      if (LookupRoute.LOGIN_LOOKUP.equals(operation)) {
        if (request.active() && AgentRuntime.get().isAlgorithmEnabled("jndi_jaas_config")) {
          emit(RemoteResourceDetector.detectJndi(url, request, operation));
          if (!policy().loaded()) return;
        }
        // A managed policy may enforce the general naming rule independently.
        operation = "InitialContext.lookup";
      }
      emit(RemoteResourceDetector.detectJndi(url, request, operation));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet("onJndiRoute", failure);
    }
  }

  public static void beforeJaasConfig(Object config) {}

  /** Compatibility entry for older agents instrumenting configuration declarations. */
  public static void beforeJaasConfigEntry(Object loginModuleName, Object options) {}

  /** Retained for older instrumentation. A configured classpath can serve ordinary resources. */
  public static void beforeClassLoaderUrl(Object url) {}
  public static void beforeClassLoaderUrls(Object urls) {}

  public static void onClassResourceRead(java.net.URLConnection connection, Object resource) {
    if (HookActivation.inactive()) return;
    if (!detectionDisabled()) ClassDefinitionOrigin.read(connection, resource);
  }

  public static void beforeClassDefinition(java.net.URL origin, Object handler, Object resource) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    String selected = ClassDefinitionOrigin.selected(resource, origin, handler);
    if (selected != null) onClassDefinitionSource(selected);
  }

  public static void onClassDefinitionSource(String source) {
    if (HookActivation.inactive()) return;
    if (!detectionDisabled()) emit(RemoteResourceDetector.detectClassLoaderUrl(source, "URLClassLoader", currentRequest()));
  }

  public static void beforeRmiClassLoaderCodebase(String codebase) {
    if (HookActivation.inactive()) return;
    // An annotation alone does not select a codebase loader.
  }

  public static void beforeRmiCodebaseLoader(java.net.URL[] urls) {
    if (HookActivation.inactive()) return;
    if (!detectionDisabled()) beforeClassLoaderSources("RMIClassLoader", urls);
  }

  public static void beforeSpringConfigLocation(Object location) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    beforeSpringConfigLocations("SpringConfig", location);
  }

  public static void beforeSpringConfigLocations(Object locations) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    beforeSpringConfigLocations("SpringConfig", locations);
  }

  private static void beforeSpringConfigLocations(String mechanism, Object locations) {
    try {
      for (String location : springConfigLocations(locations)) {
        emit(RemoteResourceDetector.detectSpringConfigLocation(location, mechanism, currentRequest()));
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSpringConfigLocations", throwable);
    }
  }

  private static void beforeClassLoaderSources(String mechanism, Object sources) {
    try {
      for (String source : CodebaseUrls.elements(sources)) {
        emit(RemoteResourceDetector.detectClassLoaderUrl(source, mechanism, currentRequest()));
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeClassLoaderSources", throwable);
    }
  }

  public static void beforeJmxStreamWrite(String path, int write) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    JmxWriteScope scope = write != 0 ? JmxWriteScope.current() : null;
    if (scope != null && !detectionDisabled())
      emit(HostFileMutationDetector.detectJmxFileWrite(path, scope, "stream_open", currentRequest()));
  }

  public static void beforeUnixChannelWrite(java.nio.file.Path path, int directoryFd, boolean write) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (!write) return;
    var open = ARCHIVE_ENTRY.atChannelOpen(path, directoryFd);
    if (open != null && !detectionDisabled()) emit(HostFileMutationDetector.detectArchiveExtraction(open, currentRequest()));
    beforeJmxChannelWrite(path, directoryFd, true);
  }

  public static void beforeJmxChannelWrite(java.nio.file.Path path, int directoryFd, boolean write) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    JmxWriteScope scope = write ? JmxWriteScope.current() : null;
    if (scope != null && !detectionDisabled() && (directoryFd < 0 || path.isAbsolute()))
      emit(HostFileMutationDetector.detectJmxFileWrite(path.toString(), scope, "channel_open", currentRequest()));
  }

  public static void beforeJmxMBeanInvoke(Object mbeanName, String operationName, Object arguments) {
    if (HookActivation.inactive()) return;
    inspectJmxInvoke(mbeanName, operationName, arguments, false);
  }

  public static void beforeResolvedJmxInvoke(Object mbeanName, String operationName, Object arguments) {
    if (HookActivation.inactive()) return;
    inspectJmxInvoke(mbeanName, operationName, arguments, true);
  }

  private static void inspectJmxInvoke(Object mbeanName, String operationName, Object arguments, boolean resolved) {
    if (detectionDisabled()) {
      return;
    }
    try {
      RequestContext request = currentRequest();
      if (!request.active()) return;
      String bean = JmxDispatch.name(mbeanName);
      List<String> text = JmxDispatch.strings(arguments);
      emit(RemoteResourceDetector.detectJmxMBeanInvoke(bean, operationName, text, request));
      if (resolved) JmxWriteScope.select(bean, operationName, text);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeJmxMBeanInvoke", throwable);
    }
  }

  public static void beforeArgumentFileExpansion(Object arguments) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(
          FileAccessDetector.detectArgumentFileExpansion(
              "args4j", toStringList(arguments), currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeArgumentFileExpansion", throwable);
    }
  }

  public static void beforeStreamFileRead(String path, String hook) {
    if (HookActivation.inactive()) return;
    inspectFileRead(path, HostReadPath.OpenPolicy.FOLLOW, hook);
  }

  public static void beforeFileRead(String path) {
    if (HookActivation.inactive()) return;
    inspectFileRead(path, HostReadPath.OpenPolicy.PATH_ONLY, null);
  }

  private static void inspectFileRead(String path, HostReadPath.OpenPolicy links, String operation) {
    if (detectionDisabled()) {
      return;
    }
    try {
      if (io.ohmyrasp.agent.xml.AttachmentFileRead.selected(path)) {
        Object origin = io.ohmyrasp.agent.xml.AttachmentFileRead.origin();
        RequestContext request = origin instanceof RequestContext source ? source : RequestContext.empty();
        emit(Optional.of(Detection.log("ssrf", "ssrf_protocol", 95, "External attachment reference opened a host file",
            request, Map.of("scheme", "file", "mechanism", "cxf-aegis-xop", "path", path,
                "decision_basis", "attachment_file_open"))), ignored -> io.ohmyrasp.agent.xml.AttachmentFileRead.repeated(),
            request.active() && request == currentRequest());
      } else {
        var finding = FileAccessDetector.detectFileRead(path, currentRequest(), OhMyRaspHooks::isXmlParserStack, policy().loaded(), links);
        if (finding.isPresent()) {
          Detection observed = finding.get();
          String basis = observed.details().getOrDefault("decision_basis", "");
          if (operation != null) {
            var details = new java.util.LinkedHashMap<>(observed.details());
            details.put("file_operation", operation);
            observed = new Detection(observed.timestamp(), observed.hook(), observed.algorithm(), observed.action(),
                observed.confidence(), observed.message(), observed.request(), details);
          }
          emit(Optional.of(observed), algorithm -> HostReadPath.repeated(path, algorithm + ":" + basis));
        }
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeFileRead", throwable);
    }
  }

  public static void beforeFileReadObject(Object file) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    beforeFileRead(pathFrom(file));
  }

  public static void beforeFileWrite(String path) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (detectionDisabled()) {
      return;
    }
    beforeFileWrite(path, stackTraceClassNames());
  }

  public static void beforeFileWrite(String path, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (detectionDisabled()) {
      return;
    }
    String archiveEntry = ARCHIVE_ENTRY.take();
    try {
      emit(HostFileMutationDetector.detectArchiveExtraction(archiveEntry, path, currentRequest()));
      if (java.io.File.separatorChar != '\\' || WindowsDataStream.parse(path) == null)
        emit(HostFileMutationDetector.detectFileWrite(path, currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeFileWrite", throwable);
    }
  }

  public static void beforeWindowsStreamWrite(String path, int writeAccess) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (writeAccess == 0 || java.io.File.separatorChar != '\\') return;
    WindowsDataStream stream = WindowsDataStream.parse(path);
    if (stream == null || detectionDisabled()) return;
    try {
      emit(HostFileMutationDetector.detectWindowsStreamWrite(stream, currentRequest(),
          stream.name().isEmpty() ? stackTraceClassNames() : List.of(), policy().selectsAlgorithm("writeFile_NTFS")));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet("beforeWindowsStreamWrite", failure);
    }
  }

  public static void beforeFileWriteObject(Object file) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (detectionDisabled()) {
      return;
    }
    if (ARCHIVE_ENTRY.hostDestination(file)) beforeFileWrite(pathFrom(file));
  }

  public static void beforeFileDelete(Object file) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    try {
      if (HostReadPath.isHostPath(file)) beforeFileDeletePath(pathFrom(file), "file_api_delete");
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      quiet("beforeFileDelete", failure);
    }
  }

  public static void beforeFileDeletePath(String value, String operation) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || value == null || value.isEmpty()) return;
    try {
      inspectDelete(java.nio.file.Paths.get(value), null, -1, false, operation);
    } catch (java.nio.file.InvalidPathException ignored) {
      // The JDK retains its normal failure behavior for invalid names.
    }
  }

  public static void captureDirectoryWalk(Object walker, java.nio.file.Path path) {
    if (HookActivation.inactive()) return;
    RequestContext request = currentRequest();
    if (!detectionDisabled() && request.active() && path != null && HostReadPath.isHostPath(path)) {
      HostDirectory.submitted(walker, request, FileAccessDetector.requestSelectsDirectory(path.toString(), request, false));
    }
  }

  /** Returns the visit it opened, the token the walker's exit passes to HostDirectory.visited, or null. */
  public static Object beginDirectoryVisit(Object walker, java.nio.file.Path path) {
    if (HookActivation.inactive()) return null;
    return HostDirectory.visiting(walker, path, currentRequest().active());
  }

  public static void beforeDirectoryList(Object file) {
    if (HookActivation.inactive()) return;
    if (!detectionDisabled() && HostReadPath.isHostPath(file))
      inspectDirectory(pathFrom(file), null, false, false, null, OhMyRaspHooks::stackTraceClassNames);
  }

  public static void beforeDirectoryList(Object file, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (!detectionDisabled() && HostReadPath.isHostPath(file))
      inspectDirectory(pathFrom(file), null, false, false, null, () -> stackClassNames);
  }

  public static void afterFileList(String[] entries, String path) {
    if (HookActivation.inactive()) return;
    if (entries != null && !detectionDisabled()) inspectDirectory(path, null, false, true, null, OhMyRaspHooks::stackTraceClassNames);
  }

  public static void afterDirectoryOpen(java.nio.file.DirectoryStream<?> opened, java.nio.file.Path path, boolean relativeApi) {
    if (HookActivation.inactive()) return;
    if (opened == null || detectionDisabled()) return;
    try {
      inspectDirectory(path.toString(), opened, relativeApi && !path.isAbsolute(), true, HostDirectory.origin(path), OhMyRaspHooks::stackTraceClassNames);
    } catch (OhMyRaspBlockException denied) {
      HostDirectory.closeDenied(opened, denied);
      throw denied;
    }
  }

  private static void inspectDirectory(String path, java.nio.file.DirectoryStream<?> opened, boolean relative,
      boolean observed, HostDirectory.Walk walk, java.util.function.Supplier<List<String>> stack) {
    try {
      RequestContext current = currentRequest();
      RequestContext origin = walk == null ? current : walk.origin instanceof RequestContext source ? source : RequestContext.empty();
      for (Detection finding : FileAccessDetector.directoryListings(path, origin, opened, relative, observed,
          walk != null && walk.selected, policy()::selectsAlgorithm, stack)) {
        if (observed) {
          var details = new java.util.LinkedHashMap<>(finding.details());
          details.put("directory_operation", opened == null ? "file_list" : relative ? "descriptor_relative_open" : "stream_open");
          finding = new Detection(finding.timestamp(), finding.hook(), finding.algorithm(), finding.action(),
              finding.confidence(), finding.message(), finding.request(), details);
        }
        emit(Optional.of(finding), null, origin == current);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet("inspectDirectory", failure);
    }
  }

  public static void beforeInclude(String url, String realPath, String function) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(FileAccessDetector.detectInclude(url, realPath, function, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeInclude", throwable);
    }
  }

  public static void afterMultipartAccess(Object source, Object result, boolean iterator) {
    if (HookActivation.inactive()) return;
    DISPATCH.multipartAccess(source, result, iterator);
  }

  public static void afterMultipartLookup(Object result, Object request, int kind, boolean bulk) {
    if (HookActivation.inactive()) return;
    DISPATCH.multipartResult(request, result, kind, bulk);
  }

  public static void inspectMultipartFilename(String filename, boolean archiveOnly) {
    if (HookActivation.inactive()) return;
    if (MultipartFilename.eligible() && (!archiveOnly || DISPATCH.deliveredPart(MultipartFilename.receiver()))) {
      inspectFileUpload(filename, archiveOnly);
    }
  }

  public static void beforeFileUpload(String filename) { if (HookActivation.inactive()) return; inspectFileUpload(filename, false); }

  private static void inspectFileUpload(String filename, boolean archiveOnly) {
    if (detectionDisabled() || DISPATCH.inspectingRequest()) {
      return;
    }
    try {
      ArchiveUploadPolicy.Evaluation evaluation = ArchiveUploadPolicy.isArchive(filename)
          ? ArchiveUploadPolicy.inspect(DISPATCH.servletRequest()) : ArchiveUploadPolicy.UNSPECIFIED;
      ArchiveUploadPolicy.Decision decision = evaluation.decision;
      var finding = archiveOnly ? FileUploadDetector.deniedArchiveUpload(filename, currentRequest(), decision)
          : FileUploadDetector.detectFileUpload(filename, currentRequest(), decision, policy().loaded());
      if (finding.isPresent()) {
        Detection event = finding.get();
        String basis = event.details().getOrDefault("decision_basis", "");
        if (evaluation.policyDigest != null && "fileUpload_java_archive".equals(event.algorithm())
            && basis.equals(decision.denialBasis())) {
          var details = new java.util.LinkedHashMap<>(event.details());
          details.put("archive_policy_sha256", evaluation.policyDigest);
          if (DISPATCH.deliveredPart(MultipartFilename.receiver())) details.put("multipart_source", "active_request_lookup");
          event = new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
              event.message(), event.request(), details);
        }
        emit(Optional.of(event), algorithm -> MultipartFilename.repeated(
            DISPATCH.servletRequest(), filename, algorithm, basis, evaluation.policyDigest));
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeFileUpload", throwable);
    }
  }

  public static void beforeWebdavUpload(String source, String destination, String method) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(FileUploadDetector.detectWebdavUpload(source, destination, method, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeWebdavUpload", throwable);
    }
  }

  public static void beforeRename(String source, String destination) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(HostFileMutationDetector.detectRename(source, destination, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeRename", throwable);
    }
  }

  public static void beforeLink(String source, String destination, String type) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(HostFileMutationDetector.detectLink(source, destination, type, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeLink", throwable);
    }
  }

  public static void beforeUnixFileOpen(java.nio.file.Path path, boolean read, int directoryFd) {
    if (HookActivation.inactive()) return;
    beforeUnixFileOpen(path, read, directoryFd, false, false);
  }

  public static void beforeUnixFileOpen(java.nio.file.Path path, boolean read, int directoryFd,
      boolean noFollowFinal, boolean creatingNew) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (HostReadPath.nativeRead(path, read && !creatingNew, directoryFd)) {
      inspectFileRead(path.toString(), noFollowFinal ? HostReadPath.OpenPolicy.NOFOLLOW_FINAL : HostReadPath.OpenPolicy.FOLLOW,
          "UnixChannelFactory.open");
    }
  }

  /** Returns the facade it opened, the token the facade's exit passes to HostReadPath.endFacade, or null. */
  public static Object beginNioRead(Object path) {
    if (HookActivation.inactive()) return null;
    Object facade = HostReadPath.beginFacade(path);
    try {
      if (!detectionDisabled() && HostReadPath.needsFacadeRead(path)) inspectFileRead(pathFrom(path), HostReadPath.OpenPolicy.PATH_ONLY, null);
    } catch (RuntimeException | Error failure) {
      HostReadPath.endFacade(facade);
      throw failure;
    }
    return facade;
  }

  public static void beforePathRead(Object path) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    if (HostReadPath.isHostPath(path)) inspectFileRead(pathFrom(path), HostReadPath.OpenPolicy.PATH_ONLY, null);
  }

  public static void beforePathWrite(Object path) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (detectionDisabled()) {
      return;
    }
    if (ARCHIVE_ENTRY.hostDestination(path)) beforeFileWrite(pathFrom(path));
  }

  public static void beforePathWrite(Object path, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (detectionDisabled()) {
      return;
    }
    if (ARCHIVE_ENTRY.hostDestination(path)) beforeFileWrite(pathFrom(path), stackClassNames);
  }

  public static GeneratedLineWrite beginGeneratedLines(Object target) {
    if (HookActivation.inactive()) return null;
    if (detectionDisabled() || !currentRequest().active() || !(target instanceof java.nio.file.Path) || !HostFileSystem.contains(target)) return null;
    try {
      String path = pathFrom(target);
      return HostFileMutationDetector.generatedScriptCandidate(path) ? new GeneratedLineWrite(path) : null;
    } catch (Throwable failure) {
      quiet("beginGeneratedLines", failure);
      return null;
    }
  }

  public static void beforeGeneratedLine(String line, GeneratedLineWrite output) {
    if (HookActivation.inactive()) return;
    if (output == null || detectionDisabled()) return;
    try {
      String content = output.append(line);
      if (content != null) emit(HostFileMutationDetector.detectGeneratedScriptFileWrite(output.path, content, currentRequest()), ignored -> output.repeated());
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      quiet("beforeGeneratedLine", failure);
    }
  }

  public static void beforeEncodedScriptWrite(byte[] bytes, Object target, String text, java.nio.charset.Charset charset) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    // The immediately following Files.write(byte[]) observes a complete small UTF-8 input itself.
    if (text == null || detectionDisabled() || (charset == StandardCharsets.UTF_8 && bytes.length <= 8192)
        || !HostFileSystem.contains(target)) return;
    try {
      String path = pathFrom(target);
      RequestContext request = currentRequest();
      var typed = HostFileMutationDetector.detectGeneratedScriptFileWrite(path, text, request);
      if (typed.isEmpty()) return;
      var raw = HostFileMutationDetector.detectGeneratedScriptFileWrite(path, contentFrom(bytes), request);
      if (raw.isEmpty() || !raw.get().details().equals(typed.get().details())) emit(typed);
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      quiet("beforeEncodedScriptWrite", failure);
    }
  }

  public static void beforeGeneratedScriptFileWrite(Object path, Object content) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any application state
    if (detectionDisabled() || !HostFileSystem.contains(path)) {
      return;
    }
    try {
      emit(
          HostFileMutationDetector.detectGeneratedScriptFileWrite(
              pathFrom(path), contentFrom(content), currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeGeneratedScriptFileWrite", throwable);
    }
  }

  public static void beforePortablePathDelete(Object value) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || !(value instanceof java.nio.file.Path path) || !HostReadPath.isHostPath(path)) return;
    if (!io.ohmyrasp.agent.file.UnixDeleteVisitor.usesNativeBoundary(path)) inspectDelete(path, null, -1, false, "file_api_delete");
  }

  public static void beforeHostDelete(java.nio.file.Path path) {
    if (HookActivation.inactive()) return;
    inspectDelete(path, null, -1, false, "host_entry_removal");
  }

  public static void beforeSecureDelete(int directoryFd, java.nio.file.SecureDirectoryStream<java.nio.file.Path> directory,
      java.nio.file.Path path, int flags) {
    if (HookActivation.inactive()) return;
    inspectDelete(path, directory, directoryFd, flags != 0, "descriptor_relative_unlink");
  }

  private static void inspectDelete(java.nio.file.Path path, java.nio.file.SecureDirectoryStream<java.nio.file.Path> directory,
      int directoryFd, boolean removeDirectory, String operation) {
    if (detectionDisabled()) return;
    try {
      RequestContext request = currentRequest();
      if (!request.active()) return;
      boolean relative = directory != null && !path.isAbsolute();
      var entry = new io.ohmyrasp.agent.file.HostDelete(path, directoryFd, relative, true);
      var finding = HostFileMutationDetector.detectFileDelete(entry, request, policy().selectsAlgorithm("deleteFile_userinput"));
      if (finding.isEmpty()) return;
      if (directory != null && !io.ohmyrasp.agent.file.HostDelete.hasEntry(directory, path, removeDirectory)) return;
      if ("file_api_delete".equals(operation) && !java.nio.file.Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
      Detection d = finding.get();
      var details = new java.util.LinkedHashMap<>(d.details());
      details.put("file_operation", operation);
      emit(Optional.of(new Detection(d.timestamp(), d.hook(), d.algorithm(), d.action(), d.confidence(), d.message(), d.request(), details)));
    } catch (OhMyRaspBlockException denied) {
      throw denied;
    } catch (Throwable failure) {
      quiet("beforeHostDelete", failure);
    }
  }

  public static void beforePathDelete(Object path) {
    if (HookActivation.inactive()) return;
    beforeFileDelete(path);
  }

  public static void afterArchiveEntry(Object entry) {
    if (HookActivation.inactive()) return;
    afterZipEntryRead(entry, null);
  }

  public static void afterZipEntryRead(Object entry, Object reader) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any bookkeeping of application state
    if (!(entry instanceof ZipEntry zip)) {
      ARCHIVE_ENTRY.remove();
      return;
    }
    // ZipEntry's copy constructor preserves the stored member metadata. An application's
    // getName override can have side effects or return a different display name.
    ZipEntry metadata = zip.getClass() == ZipEntry.class ? zip : new ZipEntry(zip);
    ARCHIVE_ENTRY.observe(reader, metadata.getName());
  }

  public static void afterZipLookup(Object stream, String selectedName, Object reader) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any bookkeeping of application state
    ARCHIVE_ENTRY.observe(reader, stream == null ? null : selectedName);
  }

  public static void closeArchiveReader(Object reader) {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any bookkeeping of application state
    ARCHIVE_ENTRY.closed(reader);
  }

  public static void clearArchiveEntry() {
    if (HookActivation.inactive()) return;
    if (AgentOwnIo.active()) return; // the agent's own I/O: before any bookkeeping of application state
    ARCHIVE_ENTRY.remove();
  }

  public static void beforeXmlEntityOpen(URL target, String name, Object parserInput, Object document, String literal) {
    if (HookActivation.inactive()) return;
    if (target == null || "[xml]".equals(name) || detectionDisabled()) {
      return;
    }
    try {
      if (!XmlCatalogResolution.consumesPackagedDtd(name, target, parserInput, document, literal)) {
        emit(NetworkDestinationDetector.detectXxeEntity(name, XmlCatalogResolution.transportId(target), currentRequest(), true));
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeXmlEntityOpen", throwable);
    }
  }

  public static void beforeXmlEntity(String name, Object source) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      if (source instanceof org.xml.sax.InputSource input
          && (input.getByteStream() != null || input.getCharacterStream() != null)) {
        return;
      }
      String systemId = source instanceof String text ? text
          : source instanceof URL target ? target.toExternalForm() : invokeString(source, "getSystemId").orElse("");
      emit(NetworkDestinationDetector.detectXxeEntity(name, systemId, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeXmlEntity", throwable);
    }
  }

  /** Returns the scope it opened, the token the reader's exit passes to AttachmentFileRead.endReference, or null. */
  public static Object beginAttachmentReference(String id) {
    if (HookActivation.inactive()) return null;
    return io.ohmyrasp.agent.xml.AttachmentFileRead.beginReference(detectionDisabled() ? null : id, currentRequest());
  }

  public static void beforeUrlDataSource(Object url) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      if (url instanceof URL file && "file".equalsIgnoreCase(file.getProtocol())) return;
      List<String> stackClassNames = stackTraceClassNames();
      String mechanism = stackLooksCxfAegisAttachment(stackClassNames) ? "cxf-aegis-xop" : "";
      String raw = url instanceof URL typed ? typed.toExternalForm() : String.valueOf(url);
      emit(NetworkDestinationDetector.detectXmlAttachmentReference(mechanism, raw, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeUrlDataSource", throwable);
    }
  }

  public static void beforeXmlAttachmentReference(String mechanism, String href) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(NetworkDestinationDetector.detectXmlAttachmentReference(mechanism, href, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeXmlAttachmentReference", throwable);
    }
  }

  public static void beforeXxeFileRead(String path) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(FileAccessDetector.detectFileRead(path, currentRequest(), true, policy().loaded()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeXxeFileRead", throwable);
    }
  }

  /** Previously transformed verifier frames have no downstream dispatch evidence. */
  public static void beforeJwtVerificationFailure(String mechanism, Object failure) {}

  public static void beforeDataEaseFilterContinuation(String rejection, Object request) {
    if (HookActivation.inactive()) return;
    if (rejection == null || detectionDisabled()) return;
    try {
      RequestContext context = new RequestContext(invokeString(request, "getMethod").orElse(""),
          invokeString(request, "getRequestURI").orElse(""), "", Map.of(), Map.of());
      emit(Optional.of(Detection.log("request", "request_jwt_verification_failure", 95,
          "Authentication filter continued the request after rejecting its credential", context,
          Map.of("exception", rejection, "decision_basis", "rejected_token_dispatch",
              "operation", "FilterChain.doFilter"))));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      quiet("beforeDataEaseFilterContinuation", failure);
    }
  }

  public static void beforeDeserializationClass(String className) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(DeserializationDetector.detectDeserialization(className, currentRequest(), stackTraceClassNames()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeDeserializationClass", throwable);
    }
  }

  static void beforeSerialFilterClass(String className, java.io.ObjectInputStream stream) {
    if (detectionDisabled()) {
      return;
    }
    var finding = DeserializationDetector.detectDeserialization(className, currentRequest(), stackTraceClassNames());
    if (finding.isEmpty()) return;
    boolean xmlRpc = XmlRpcReadScope.reads(stream);
    Detection event = finding.get();
    if (xmlRpc) {
      var details = new java.util.LinkedHashMap<>(event.details());
      details.put("stream_operation", "xmlrpc_extension_read");
      event = new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
          event.confidence(), event.message(), event.request(), details);
    }
    emit(Optional.of(event));
  }

  /**
   * Non-emitting check used by {@link DeserializationGuard}: {@code true} when
   * the class is a known-dangerous deserialization gadget. Fail-safe — any
   * internal error is treated as "not dangerous" so the guard never breaks the
   * deserializing application.
   */
  public static boolean isDangerousDeserialization(String className) {
    try {
      return DeserializationDetector.isDangerousDeserializationType(className);
    } catch (Throwable throwable) {
      return false;
    }
  }

  public static Object jmxAttributeDisplayReceiver(Object value) {
    if (HookActivation.inactive()) return value;
    return io.ohmyrasp.agent.jmx.JmxAttributeDisplay.receiver(value, runtimeRepairEnabled());
  }

  public static boolean enforceElasticLz4Bounds() { if (HookActivation.inactive()) return false; return runtimeRepairEnabled(); }

  private static boolean runtimeRepairEnabled() {
    return AgentRuntime.get().mode() == DetectionMode.BLOCK || blockingEnabled();
  }

  /**
   * {@code true} when the agent is currently allowed to actively block (as
   * opposed to monitor/off). Used by the serial-filter guard to reject dangerous
   * gadget classes even outside an active HTTP request (RMI, caches, …), where
   * the request-scoped {@link #emit} path cannot enforce.
   */
  public static boolean blockingEnabled() {
    return AgentRuntime.get().blockingAllowed()
        && (legacyBlockEnabled() || forceBlockEnabled());
  }

  public static void beforeSyntheticDeserializationClass(
      String className, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(DeserializationDetector.detectDeserialization(className, currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSyntheticDeserializationClass", throwable);
    }
  }

  public static void beforeObjectInputStream(Object inputStream) {}

  public static void afterObjectInputStreamConstruction(java.io.ObjectInputStream stream, Object input) {
    if (HookActivation.inactive()) return;
    ServletObjectStreams.constructed(stream, input);
  }

  public static void beforeServletObjectRead(java.io.ObjectInputStream stream) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || !policy().selectsAlgorithm("deserialization_http_object_stream")) return;
    String source = ServletObjectStreams.source(stream);
    if (source != null) emit(DeserializationDetector.detectHttpObjectStreamDeserialization(source, currentRequest()));
  }

  public static void beforeSessionDeserialization(String sessionId, String mechanism) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(DeserializationDetector.detectSessionDeserialization(sessionId, mechanism, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeSessionDeserialization", throwable);
    }
  }

  public static void beforePolymorphicType(String parser, String className) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(DeserializationDetector.detectPolymorphicType(parser, className, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforePolymorphicType", throwable);
    }
  }

  public static void beforeFastjsonClassResource(String resource) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(DeserializationDetector.detectFastjsonClassResource(resource, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeFastjsonClassResource", throwable);
    }
  }

  public static void beforeProtocolClassInstantiation(
      String protocol, String className, Object arguments) {
    if (HookActivation.inactive()) return;
    // A declared class name is not the type of a resolved constructor.
  }

  public static void beforeOpenWireThrowable(Class<?> selected) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    emit(DeserializationDetector.detectOpenWireThrowable(selected, currentRequest()));
  }

  public static void beforeHttpInvokerDeserialization(String mechanism) {}

  public static void beforeHttpInvokerRead(Object exporter) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || !policy().selectsAlgorithm("deserialization_http_invoker")) return;
    for (Class<?> c = exporter.getClass(); c != null; c = c.getSuperclass()) {
      if ("org.springframework.remoting.httpinvoker.HttpInvokerServiceExporter".equals(c.getName())
          || "org.springframework.remoting.httpinvoker.SimpleHttpInvokerServiceExporter".equals(c.getName())) {
        emit(DeserializationDetector.detectHttpInvokerDeserialization("SpringHttpInvoker", currentRequest()));
        return;
      }
    }
  }

  public static void beforeHessianType(String type) {}

  public static void beforeHessianAllocation(Class<?> selected, String basis) {
    if (HookActivation.inactive()) return;
    if (!detectionDisabled()) emit(DeserializationDetector.detectHessianAllocation(selected, basis, currentRequest()));
  }

  /** Compatibility entry for callers that only saw a declaration. */
  public static void beforeXmlRpcSerializableValue(String mechanism) {}

  public static void beforeXmlRpcObjectRead(java.io.ObjectInputStream stream) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) return;
    XmlRpcReadScope.reading(stream);
    if (!policy().selectsAlgorithm("deserialization_xmlrpc_serialized")) return;
    emit(DeserializationDetector.detectXmlRpcSerializableValue("ApacheXmlRpc", currentRequest()));
  }

  /**
   * {@code java.beans.Expression.getValue()} and {@code Statement.execute()}, which every bean framework calls, not
   * only XMLDecoder. The target type and the method name decide first whether any XMLDecoder rule can match; only
   * then are the arguments read (an ordinary statement's arguments never see a call from the agent) and the stack
   * walked for XMLDecoder.
   */
  public static void beforeJavaBeansStatement(Object statement) {
    if (HookActivation.inactive()) return;
    try {
      if (detectionDisabled()) return;
      Object target = invoke(statement, "getTarget").orElse(null);
      String methodName = invokeString(statement, "getMethodName").orElse("");
      String targetType = javaBeansTargetType(target);
      if (!DeserializationDetector.xmlDecoderCandidate(targetType, methodName)) return;
      Object arguments = invoke(statement, "getArguments").orElse(new Object[0]);
      emit(
          DeserializationDetector.detectXmlDecoderExpression(
              targetType,
              methodName,
              javaBeansArguments(target, arguments),
              currentRequest(),
              stackTraceClassNames()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeJavaBeansStatement", throwable);
    }
  }

  /**
   * XMLDecoder's {@code <method>} and {@code <property>} elements, just before the decoder's own {@code
   * MethodUtil.invoke(method, target, arguments)}: returns {@code arguments}, which that call then takes, also when
   * the hook fails. The caller is a class of the decoder itself, so no stack is walked to find XMLDecoder.
   */
  public static Object[] beforeXmlDecoderInvoke(Object[] arguments, Method method, Object target) {
    if (HookActivation.inactive()) return arguments;
    try {
      xmlDecoderOperation(target, method == null ? "" : method.getName(), arguments);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeXmlDecoderInvoke", throwable);
    }
    return arguments;
  }

  /** XMLDecoder's {@code <new class="...">} element, before it looks up the constructor (as above, no stack walk). */
  public static void beforeXmlDecoderNew(Class<?> type, Object[] arguments) {
    if (HookActivation.inactive()) return;
    try {
      xmlDecoderOperation(type, "new", arguments);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeXmlDecoderNew", throwable);
    }
  }

  /** Called inside its entry's protected region: the target and the method decide before the arguments are read. */
  private static void xmlDecoderOperation(Object target, String methodName, Object[] arguments) {
    if (detectionDisabled()) return;
    String targetType = javaBeansTargetType(target);
    if (!DeserializationDetector.xmlDecoderCandidate(targetType, methodName)) return;
    emit(
        DeserializationDetector.detectXmlDecoderOperation(
            targetType, methodName, javaBeansArguments(target, arguments), currentRequest()));
  }

  public static void rethrowIfOhMyRaspBlock(Object throwable) {
    if (HookActivation.inactive()) return;
    Throwable current = throwable instanceof Throwable value ? value : null;
    while (current != null) {
      if (current instanceof OhMyRaspBlockException blocked) {
        throw blocked;
      }
      current = current.getCause();
    }
  }

  public static void beforeOgnl(String expression) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(CodeExecutionDetector.detectOgnl(expression, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeOgnl", throwable);
    }
  }

  public static void beforeExpressionEvaluation(String engine, Object expression) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(CodeExecutionDetector.detectExpression(engine, expressionText(expression), currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeExpressionEvaluation", throwable);
    }
  }

  public static void beforeJavaCompilationSource(String compiler, Object source) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(CodeExecutionDetector.detectJavaCompilation(compiler, javaSourceText(source), currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeJavaCompilationSource", throwable);
    }
  }

  public static void beforeJavaCompilationUnits(Object units) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    beforeJavaCompilationUnits("javac", units);
  }

  public static void beforeJavaCompilationUnits(String compiler, Object units) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      for (String source : javaSourceTexts(units)) {
        emit(CodeExecutionDetector.detectJavaCompilation(compiler, source, currentRequest()));
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeJavaCompilationUnits", throwable);
    }
  }

  public static void beforeEval(String function, String code) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(CodeExecutionDetector.detectEval(function, code, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeEval", throwable);
    }
  }

  public static void beforeLoadLibrary(String function, String path, boolean windows) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(CodeExecutionDetector.detectLoadLibrary(function, path, windows, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeLoadLibrary", throwable);
    }
  }

  public static void beforeResponseDataLeak(String contentType, String content) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled() || !policy().selectsAlgorithm("response_dataLeak")) {
      return;
    }
    try {
      emit(ResponseContentDetector.detectResponseDataLeak(contentType, content, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeResponseDataLeak", throwable);
    }
  }

  public static void beforeXssEcho(String content) {
    if (HookActivation.inactive()) return;
    Object response = RESPONSE.get();
    if (detectionDisabled() || response == null || !policy().selectsAlgorithm("xss_echo")) return;
    try {
      String type = invokeString(ServletContracts.of(response), response, "getContentType").orElse("");
      int separator = type.indexOf(';');
      String mediaType = (separator < 0 ? type : type.substring(0, separator)).trim();
      if ("text/html".equalsIgnoreCase(mediaType) || "application/xhtml+xml".equalsIgnoreCase(mediaType))
        emit(ResponseContentDetector.detectXssEcho(content, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeXssEcho", throwable);
    }
  }

  public static void beforeWebshellEval(String function, String code) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(CodeExecutionDetector.detectWebshellEval(function, code, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeWebshellEval", throwable);
    }
  }

  public static void beforeWebshellCommand(String command) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(ProcessDetector.detectWebshellCommand(List.of(command), currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeWebshellCommand", throwable);
    }
  }

  public static void beforeWebshellFileWrite(String path, String content) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(HostFileMutationDetector.detectWebshellFileWrite(path, content, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeWebshellFileWrite", throwable);
    }
  }

  public static void beforeWebshellCallable(String function) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(CodeExecutionDetector.detectWebshellCallable(function, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeWebshellCallable", throwable);
    }
  }

  public static void beforeWebshellLdPreload(String name, String value) {
    if (HookActivation.inactive()) return;
    if (detectionDisabled()) {
      return;
    }
    try {
      emit(ProcessDetector.detectWebshellLdPreload(name, value, currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      quiet("beforeWebshellLdPreload", throwable);
    }
  }

  public static RequestContext currentRequest() {
    RequestContext context = REQUEST.get();
    RequestBody body = RequestBodyCapture.current();
    if (body != null && body.version() > 0 && context.active()) settleBody(context, body);
    return context;
  }

  private static RequestContext buildRequestContext(Object request) throws ReflectiveOperationException {
    if (request == null) {
      return RequestContext.empty();
    }
    String method = invokeString(ServletContracts.of(request), request, "getMethod").orElse("");
    String uri = invokeString(ServletContracts.of(request), request, "getRequestURI").orElse("");
    String query = invokeString(ServletContracts.of(request), request, "getQueryString").orElse("");
    Map<String, List<String>> parameters = readParameterMap(request, query);
    Map<String, String> headers = readHeaders(request);
    RequestContext context = new RequestContext(method, uri, query, parameters, headers);
    return formContent(method, headers.get("content-type")) && parsedFromBody(parameters, query)
        ? context.withFormBody() : context;
  }

  /** Whether a container parses this request's body into parameters: a form or multipart body, not on GET or HEAD. */
  private static boolean formContent(String method, String contentType) {
    if ("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method) || contentType == null) return false;
    String type = contentType.trim().toLowerCase(Locale.ROOT);
    return type.startsWith("application/x-www-form-urlencoded") || type.startsWith("multipart/");
  }

  /** Whether the container's parameters hold any name or value the query string does not: a parsed body's. */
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
    } catch (java.lang.reflect.InvocationTargetException failure) {
      if (failure.getCause() instanceof OhMyRaspBlockException blocked) throw blocked;
      if (!(failure.getCause() instanceof RuntimeException)) throw failure;
      // Containers may reject form parsing while request-line and header metadata are still available.
      return ServletQueryParameters.parse(query);
    }
    if (!(raw instanceof Map<?, ?> map)) return ServletQueryParameters.parse(query);
    var copy = new LinkedHashMap<String, List<String>>();
    map.forEach((key, value) -> copy.put(String.valueOf(key), toStringList(value)));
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

  private static List<String> toStringList(Object value) {
    if (value == null) {
      return List.of();
    }
    if (value instanceof String string) {
      return List.of(string);
    }
    if (value instanceof Iterable<?> iterable) {
      var items = new ArrayList<String>();
      for (Object item : iterable) {
        items.add(String.valueOf(item));
      }
      return items;
    }
    if (value.getClass().isArray()) {
      int length = Array.getLength(value);
      var items = new ArrayList<String>(length);
      for (int i = 0; i < length; i++) {
        items.add(String.valueOf(Array.get(value, i)));
      }
      return items;
    }
    return List.of(String.valueOf(value));
  }

  private static List<String> springConfigLocations(Object value) {
    var sources = new ArrayList<String>();
    for (String item : toStringList(value)) {
      if (item == null || item.isBlank()) {
        continue;
      }
      String trimmed = item.trim();
      for (String part : trimmed.split("\\s+")) {
        if (!part.isBlank()) {
          sources.add(part);
        }
      }
    }
    return sources;
  }

  private static Optional<String> invokeString(Object target, String methodName) {
    return target == null ? Optional.empty() : invokeString(target.getClass(), target, methodName);
  }

  private static Optional<String> invokeString(Class<?> api, Object target, String methodName) {
    try {
      Method method = accessibleMethod(api, methodName);
      Object value = method == null ? null : method.invoke(target);
      return value == null ? Optional.empty() : Optional.of(String.valueOf(value));
    } catch (ReflectiveOperationException | RuntimeException e) {
      return Optional.empty();
    }
  }

  private static Optional<Object> invoke(Object target, String methodName) {
    try {
      if (target == null) {
        return Optional.empty();
      }
      Method method = accessibleMethod(target.getClass(), methodName);
      return method == null ? Optional.empty() : Optional.ofNullable(method.invoke(target));
    } catch (ReflectiveOperationException | RuntimeException e) {
      return Optional.empty();
    }
  }

  private static String javaBeansTargetType(Object target) {
    if (target instanceof Class<?> clazz) {
      return clazz.getName();
    }
    return target == null ? "" : target.getClass().getName();
  }

  // The bounds of the XMLDecoder argument traversal, the backports' numbers: nesting below the arguments array, and
  // elements taken from any array or Iterable (a null, a skipped value or a nested container counts as one), so an
  // endless Iterable of empty values ends too.
  private static final int JAVA_BEANS_ARGUMENT_DEPTH = 3;
  private static final int JAVA_BEANS_ARGUMENT_ITEMS = 64;

  private static List<String> javaBeansArguments(Object target, Object arguments) {
    var items = new ArrayList<String>();
    int[] budget = {JAVA_BEANS_ARGUMENT_ITEMS};
    addJavaBeansArgument(items, arguments, 0, budget);
    if (target instanceof ProcessBuilder processBuilder) {
      // command() is the list the application gave the builder, so it is bounded as an argument is.
      for (String item : processBuilder.command()) {
        if (budget[0]-- <= 0) break;
        if (item != null) items.add(item);
      }
    }
    return items;
  }

  private static void addJavaBeansArgument(List<String> items, Object value, int depth, int[] budget) {
    if (value == null || depth > JAVA_BEANS_ARGUMENT_DEPTH || budget[0] <= 0) {
      return;
    }
    if (value instanceof Iterable<?> iterable) {
      for (Object item : iterable) {
        if (budget[0]-- <= 0) return;
        addJavaBeansArgument(items, item, depth + 1, budget);
      }
      return;
    }
    if (value.getClass().isArray()) {
      int length = Array.getLength(value);
      for (int i = 0; i < length; i++) {
        if (budget[0]-- <= 0) return;
        addJavaBeansArgument(items, Array.get(value, i), depth + 1, budget);
      }
      return;
    }
    items.add(String.valueOf(value));
  }

  private static String expressionText(Object expression) {
    if (expression == null) {
      return "";
    }
    if (expression instanceof CharSequence text) {
      return text.toString();
    }
    Optional<String> expressionString = invokeString(expression, "getExpressionString");
    if (expressionString.isPresent()) {
      return expressionString.orElseThrow();
    }
    Optional<String> ast = invokeString(expression, "toStringAST");
    if (ast.isPresent()) {
      return ast.orElseThrow();
    }
    return String.valueOf(expression);
  }

  private static List<String> javaSourceTexts(Object units) {
    if (units == null) {
      return List.of();
    }
    if (units instanceof Iterable<?> iterable) {
      var sources = new ArrayList<String>();
      for (Object unit : iterable) {
        String source = javaSourceText(unit);
        if (!source.isBlank()) {
          sources.add(source);
        }
      }
      return sources;
    }
    String source = javaSourceText(units);
    return source.isBlank() ? List.of() : List.of(source);
  }

  private static String javaSourceText(Object unit) {
    if (unit == null) {
      return "";
    }
    if (unit instanceof CharSequence text) {
      return text.toString();
    }
    try {
      Method getCharContent = accessibleMethod(unit.getClass(), "getCharContent", boolean.class);
      Object content = getCharContent == null ? null : getCharContent.invoke(unit, true);
      if (content != null) {
        return String.valueOf(content);
      }
    } catch (ReflectiveOperationException | RuntimeException e) {
      // Fall through to a conservative string representation.
    }
    return String.valueOf(unit);
  }

  /**
   * The public method {@code name} as declared by a public type this class can call into: {@code type} itself when it
   * qualifies, else the nearest superclass or interface that does. A method looked up on a non-public class, or one
   * in a package its module does not export (an anonymous {@code SimpleJavaFileObject}, Tomcat's package-private
   * {@code ApplicationHttpRequest}, a JDK proxy of a servlet request), fails to invoke when the class overrides it.
   * Null when no such type declares it.
   *
   * <p>No class is named here: this class is on the bootstrap path, where javax.tools and the servlet API are not
   * visible, so the types come from the object's own hierarchy, which is already loaded.
   */
  private static Method accessibleMethod(Class<?> type, String name, Class<?>... parameters) {
    var pending = new ArrayList<Class<?>>();
    pending.add(type);
    for (int i = 0; i < pending.size(); i++) {
      Class<?> candidate = pending.get(i);
      if (callable(candidate)) {
        try {
          Method method = candidate.getMethod(name, parameters);
          if (callable(method.getDeclaringClass())) {
            return method;
          }
        } catch (NoSuchMethodException e) {
          // A type that does not declare it: try what it extends.
        }
      }
      if (candidate.getSuperclass() != null && !pending.contains(candidate.getSuperclass())) {
        pending.add(candidate.getSuperclass());
      }
      for (Class<?> implemented : candidate.getInterfaces()) {
        if (!pending.contains(implemented)) {
          pending.add(implemented);
        }
      }
    }
    return null;
  }

  private static boolean callable(Class<?> type) {
    return Modifier.isPublic(type.getModifiers()) && type.getModule().isExported(type.getPackageName());
  }

  private static String pathFrom(Object value) {
    if (value == null) {
      return "";
    }
    if (value instanceof File file) {
      return file.getPath();
    }
    return String.valueOf(value);
  }

  private static String contentFrom(Object value) {
    if (value == null) {
      return "";
    }
    if (value instanceof CharSequence text) {
      return text.toString();
    }
    if (value instanceof byte[] bytes) {
      int length = Math.min(bytes.length, 8192);
      return new String(bytes, 0, length, StandardCharsets.UTF_8);
    }
    if (value instanceof char[] chars) {
      return new String(chars, 0, Math.min(chars.length, 8192));
    }
    if (value instanceof Iterable<?> iterable) {
      StringBuilder builder = new StringBuilder();
      for (Object item : iterable) {
        if (builder.length() > 8192) {
          break;
        }
        if (builder.length() > 0) {
          builder.append('\n');
        }
        builder.append(String.valueOf(item));
      }
      return builder.toString();
    }
    if (value.getClass().isArray()) {
      StringBuilder builder = new StringBuilder();
      int length = Math.min(Array.getLength(value), 256);
      for (int i = 0; i < length && builder.length() <= 8192; i++) {
        if (builder.length() > 0) {
          builder.append('\n');
        }
        builder.append(String.valueOf(Array.get(value, i)));
      }
      return builder.toString();
    }
    return String.valueOf(value);
  }

  private static boolean isXmlParserStack() {
    try {
      return STACK_WALKER.walk(OhMyRaspHooks::containsXmlParser);
    } catch (Throwable ignored) {
      return false;
    }
  }

  private static List<String> stackTraceClassNames() {
    try {
      return STACK_WALKER.walk(
          frames -> frames.map(frame -> frame.getDeclaringClass().getName()).limit(48).toList());
    } catch (Throwable ignored) {
      return Collections.emptyList();
    }
  }

  private static boolean containsXmlParser(Stream<StackFrame> frames) {
    return frames
        .map(frame -> frame.getDeclaringClass().getName())
        .anyMatch(name -> name.startsWith("com.sun.org.apache.xerces") || name.contains(".xerces."));
  }

  private static boolean stackLooksCxfAegisAttachment(List<String> classNames) {
    for (String className : classNames) {
      if ("org.apache.cxf.aegis.type.mtom.AttachmentUtil".equals(className)) {
        return true;
      }
    }
    return false;
  }

  private static void emit(Optional<Detection> detection) {
    emit(detection, null);
  }

  private static void emit(Optional<Detection> detection, java.util.function.Predicate<String> repeatedObservation) {
    emit(detection, repeatedObservation, true);
  }

  /**
   * Decides and records a finding. It blocks when blocking is permitted, the finding's action is block, and its
   * block scope allows it ({@link #blockScope}): the same decision as the backport lines make.
   */
  private static void emit(Optional<Detection> detection,
      java.util.function.Predicate<String> repeatedObservation, boolean mayRedirect) {
    // The agent's own event and control I/O is neither reported nor blocked.
    if (detection.isEmpty() || AgentOwnIo.active()) {
      return;
    }
    long started = System.nanoTime();
    Detection value = detection.orElseThrow();
    // Local runtime controls (mode + per-algorithm switches), hot-reloaded from
    // the daemon/operator control file. Unset mode keeps legacy behavior.
    // One snapshot for the whole decision: mode, switches and policy always belong together.
    AgentRuntime.ControlState runtime = AgentRuntime.get().state();
    ControlSnapshot control = runtime.snapshot();
    if (!control.detectionEnabled() || !control.isAlgorithmEnabled(value.algorithm())) {
      return;
    }
    long ruleEvaluationStarted = System.nanoTime();
    PolicyEvaluation policyEvaluation = runtime.policy().evaluate(value, runtime.policyAgentKey());
    long ruleEvaluationUs = elapsedMicros(ruleEvaluationStarted);
    DecisionCore.PolicyAction policyAction;
    if (policyEvaluation.ignored()) {
      policyAction = DecisionCore.PolicyAction.IGNORE;
    } else if (!policyEvaluation.controlled()) {
      policyAction = DecisionCore.PolicyAction.UNCONTROLLED;
    } else if ("block".equalsIgnoreCase(policyEvaluation.detection().action())) {
      policyAction = DecisionCore.PolicyAction.BLOCK;
    } else {
      policyAction = DecisionCore.PolicyAction.LOG;
    }
    Detection event = policyEvaluation.ignored() ? value : policyEvaluation.detection();
    Decision decision =
        DecisionCore.decide(
            new DecisionCore.Finding(
                event.algorithm(),
                event.details().get("decision_basis"),
                event.requiresExplicitRule(),
                policyAction),
            control,
            DecisionCore.RequestEvidence.forPrimary(
                activeRequest(event),
                AgentOwnIo.active(),
                legacyBlockEnabled(),
                forceBlockEnabled()));
    if (decision.suppressed()) {
      return;
    }
    boolean willBlock = decision.blocks();
    if (!willBlock && repeatedObservation != null && repeatedObservation.test(event.algorithm())) return;
    Detection recorded = decision.action.equals(event.action()) ? event : event.withAction(decision.action);
    if (!willBlock && "request".equals(recorded.hook()) && DISPATCH.inspectingRequest()) {
      RequestContext r = recorded.request();
      if (DISPATCH.repeatedAdmission(List.of(recorded.algorithm(), recorded.action(), recorded.details(),
          r.method(), r.uri(), r.query(), r.headers(), r.parameters(), r.body()))) return;
    }
    if (!willBlock) {
      report(recorded, started, ruleEvaluationUs);
      return;
    }
    // Blocking is decided. Nothing that fails while the event is redacted, scrubbed or recorded, or
    // while the response is redirected, stops the block: the block starts from the finding without
    // its evidence, which nothing can fail to build, and every step that reads the evidence runs
    // inside the try. A failure loses the event, or the evidence the block carries, or the redirect.
    Detection blocked = withoutEvidence(recorded);
    try {
      blocked = reportable(recorded);
      record(blocked, started, ruleEvaluationUs);
    } catch (Throwable reportingFailure) {
      // The block below stands.
    }
    boolean redirected = false;
    try {
      redirected = mayRedirect && redirectToBlockPage(blocked);
    } catch (Throwable redirectFailure) {
      // Block without the redirect.
    }
    throw new OhMyRaspBlockException(blocked, redirected);
  }

  /** Records {@code event} as {@link #reportable} makes it; returns what was recorded. */
  private static Detection report(Detection event, long started, long ruleEvaluationUs) {
    Detection recorded = reportable(event);
    record(recorded, started, ruleEvaluationUs);
    return recorded;
  }

  private static void record(Detection reportable, long started, long ruleEvaluationUs) {
    events().record(redactHttpObservation(reportable), elapsedMicros(started), ruleEvaluationUs);
  }

  /**
   * {@code event} as it leaves the agent, in the event and in the block exception: as its public view
   * ({@link #publicView}), then without the URL credentials in its details ({@link #withoutUrlCredentials}), and
   * without the evidence a response finding must not carry. On a request without a body the view keeps the
   * details as the rule wrote them, and the credentials are removed from those. On a request with a body the view
   * matches the operands to the inputs as the application built them and replaces the details with an allow-list;
   * {@link BodyEvidence} removes the credentials from the one name and value it shows, before it cuts them.
   */
  private static Detection reportable(Detection event) {
    java.util.function.UnaryOperator<Detection> replaced = scrubberForTesting;
    Detection recorded = replaced != null ? replaced.apply(event) : withoutUrlCredentials(publicView(event));
    if ("response_dataLeak".equals(recorded.algorithm()) || "xss_echo".equals(recorded.algorithm())) {
      Map<String, String> evidence = "response_dataLeak".equals(recorded.algorithm())
          ? Map.of("kind", recorded.details().get("kind")) : Map.of("decision_basis", "verbatim_request_markup");
      recorded = new Detection(recorded.timestamp(), recorded.hook(), recorded.algorithm(), recorded.action(),
          recorded.confidence(), recorded.message(), RequestContext.empty(), evidence);
    }
    return recorded;
  }

  /** Replaces the redaction and scrubbing of {@link #reportable} in a test; null in production. */
  static volatile java.util.function.UnaryOperator<Detection> scrubberForTesting;

  /**
   * {@code event} with none of its evidence: no details, no request, and a message of the agent's own words. What a
   * block carries when the evidence could not be made safe; building it reads nothing the application supplied.
   */
  static Detection withoutEvidence(Detection event) {
    return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
        "OhMyRasp blocked a " + event.algorithm() + " finding", RequestContext.empty(), Map.of());
  }

  /**
   * The finding with the credentials of every URL in its details removed (user information, Oracle's
   * {@code user/password@}, password-like parameters: {@link io.ohmyrasp.agent.util.Redaction#redactedUrls}), so a
   * JDBC URL a pool configured never reaches the spool or the cloud with its password. The backports do the same.
   */
  private static Detection withoutUrlCredentials(Detection event) {
    String cleanMessage = io.ohmyrasp.agent.redact.EventRedactor.redactMessage(event.message());
    boolean messageChanged = cleanMessage != event.message() && !java.util.Objects.equals(cleanMessage, event.message());
    java.util.LinkedHashMap<String, String> details = null;
    for (Map.Entry<String, String> entry : event.details().entrySet()) {
      String value = entry.getValue();
      String redacted = io.ohmyrasp.agent.redact.EventRedactor.redactDetail(entry.getKey(), value);
      if (redacted != value && !java.util.Objects.equals(redacted, value)) {
        if (details == null) details = new java.util.LinkedHashMap<>(event.details());
        details.put(entry.getKey(), redacted);
      }
    }
    if (!messageChanged && details == null) return event;
    return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
        event.confidence(), cleanMessage, event.request(), details == null ? event.details() : details);
  }

  private static Detection redactHttpObservation(Detection event) {
    if (!"ssrf".equals(event.hook())) return event;
    String basis = event.details().get("decision_basis");
    if (!"http_transport_acquire".equals(basis) && !"http_request_write".equals(basis)
        && !"http_exchange_acquire".equals(basis) && !"http_resolved_route".equals(basis)
        && !"http_direct_connect".equals(basis)) return event;
    var details = new java.util.LinkedHashMap<>(event.details());
    details.computeIfPresent("url", (key, value) -> HttpTransportObservation.recordedAddress(value));
    var request = new RequestContext(event.request().method(), event.request().uri(), "", Map.of(), Map.of());
    return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
        event.confidence(), event.message(), request, details);
  }

  /**
   * Whether {@code finding} may block, by the one definition both engines use ({@link OutsideRequest}): always when it
   * carries request evidence (an active request context, which a hook may have carried from the request that started
   * the operation onto the thread doing it); outside a request, by its class ({@link OutsideRequest#scopeHere}):
   * intrinsic always, request-only never, context-dependent when {@code outsideRequestBlocks}.
   */
  static boolean blockScope(Detection finding, boolean outsideRequestBlocks) {
    if (finding == null) return false;
    boolean requestEvidence = activeRequest(finding);
    int scope = OutsideRequest.scopeHere(finding.algorithm(), finding.details().get("decision_basis"), requestEvidence);
    return OutsideRequest.mayBlock(scope, requestEvidence, outsideRequestBlocks);
  }

  private static boolean activeRequest(Detection detection) {
    return detection != null && detection.request() != null && detection.request().active();
  }

  /**
   * True when detection is turned OFF. A single volatile read, used to
   * short-circuit hook entry points before any detector runs — so OFF mode
   * actually removes the hot-path cost rather than just suppressing the result.
   * Cleanup/accessor hooks intentionally do not consult this.
   */
  /** True when detection is OFF, and during the agent's own I/O on this thread. */
  private static boolean detectionDisabled() {
    return AgentRuntime.get().mode() == DetectionMode.OFF || AgentOwnIo.active();
  }

  private static long elapsedMicros(long startedNanos) {
    return Math.max(0, (System.nanoTime() - startedNanos) / 1_000);
  }

  private static boolean legacyBlockEnabled() {
    return Boolean.getBoolean("ohmyrasp.block")
        || "true".equalsIgnoreCase(System.getenv("OHMYRASP_BLOCK"));
  }

  private static boolean forceBlockEnabled() {
    return Boolean.getBoolean("ohmyrasp.force_block")
        || "true".equalsIgnoreCase(System.getenv("OHMYRASP_FORCE_BLOCK"));
  }

  private static boolean redirectToBlockPage(Detection detection) {
    Object response = RESPONSE.get();
    if (response == null) {
      return false;
    }
    String location =
        "/rasp/blocked?hook="
            + encode(detection.hook())
            + "&algorithm="
            + encode(detection.algorithm())
            + "&message="
            + encode(detection.message());
    try {
      Method sendRedirect = ServletContracts.of(response).getMethod("sendRedirect", String.class);
      sendRedirect.invoke(response, location);
      return true;
    } catch (ReflectiveOperationException | RuntimeException e) {
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        System.err.println("[OHMYRASP] redirect failed: " + e);
      }
    }
    return false;
  }

  private static String encode(String value) {
    return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
  }

  /**
   * Reports a hook's own failure, and never throws: the failure is the application's object as often as not (an
   * exception from its {@code toString()}), and its {@code toString()} or {@code getMessage()} may throw in turn.
   * Every hook's catch calls this, so nothing but the block leaves a hook through it.
   */
  static void quiet(String hook, Throwable throwable) {
    try {
      JsonEventLogger events = events();
      if (events.discards()) {
        return; // the warm-up's logger: nothing is reported anywhere
      }
      // A failure on a request with a body may quote it (a sink's exception message): its class alone.
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        Throwable shown = requestBodyMayBeIn() ? new IllegalStateException(throwable.getClass().getName()) : throwable;
        System.err.println("[OHMYRASP] hook failure in " + hook + ": " + shown);
      }
    } catch (Throwable unreportable) {
      // Reporting a failure never fails the application's call.
    }
  }

  /** Whether the request this thread serves has a body, recorded or parsed by the container (see publicView). */
  private static boolean requestBodyMayBeIn() {
    try {
      RequestBody current = RequestBodyCapture.current();
      if (current != null && current.version() > 0) return true;
      RequestContext context = REQUEST.get();
      return context != null && context.bodyDerived();
    } catch (Throwable unknown) {
      return true;
    }
  }
}
