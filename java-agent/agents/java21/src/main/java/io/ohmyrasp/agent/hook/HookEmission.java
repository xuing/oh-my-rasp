package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.decision.BackgroundObservation;
import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.decision.Decision;
import io.ohmyrasp.agent.decision.DecisionCore;
import io.ohmyrasp.agent.file.ModuleCache;
import io.ohmyrasp.agent.http.BodyEvidence;
import io.ohmyrasp.agent.http.MultipartFilename;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.ServletContracts;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.net.HttpTransportObservation;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.policy.PolicyEvaluation;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.DetectionMode;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.lang.reflect.Method;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;

/**
 * Shared decision, redaction, event reporting, block redirect, and failure-isolation pipeline
 * invoked by all hook families behind {@link OhMyRaspHooks}.
 */
final class HookEmission {
  // The logger emit reports to in place of the shared one; tests set it. The warm-up's thread needs
  // none: events() gives it a logger of its own that writes nothing.
  private static volatile JsonEventLogger reporter;

  private HookEmission() {}

  static void reportTo(JsonEventLogger logger) {
    reporter = logger;
  }

  static JsonEventLogger reportingTo() {
    return reporter;
  }

  static JsonEventLogger events() {
    if (Thread.currentThread() instanceof Warmup.Worker warmUp) {
      return warmUp.sink();
    }
    JsonEventLogger replaced = reporter;
    return replaced != null ? replaced : JsonEventLogger.get();
  }

  static AgentPolicy policy() {
    return AgentRuntime.get().policy();
  }

  static boolean detectionDisabled() {
    return AgentRuntime.get().mode() == DetectionMode.OFF || AgentOwnIo.active();
  }

  static boolean runtimeRepairEnabled() {
    return AgentRuntime.get().mode() == DetectionMode.BLOCK || blockingEnabled();
  }

  static boolean blockingEnabled() {
    return AgentRuntime.get().blockingAllowed()
        && (legacyBlockEnabled() || forceBlockEnabled());
  }

  static long elapsedMicros(long startedNanos) {
    return Math.max(0, (System.nanoTime() - startedNanos) / 1_000);
  }

  static void recordRuleTiming(int ordinal, boolean blocked, long startedNanos) {
    if (ordinal < 0 || Thread.currentThread() instanceof Warmup.Worker) {
      return;
    }
    RuleTimer.record(ordinal, blocked, Math.max(0L, System.nanoTime() - startedNanos));
  }

  static void recordRuleTiming(String algorithm, boolean blocked, long startedNanos) {
    if (algorithm == null || Thread.currentThread() instanceof Warmup.Worker) {
      return;
    }
    RuleTimer.record(algorithm, blocked, Math.max(0L, System.nanoTime() - startedNanos));
  }

  static boolean emitTimed(Optional<Detection> detection, int fallbackOrdinal, long startedNanos) {
    return emitTimed(detection, null, true, fallbackOrdinal, startedNanos);
  }

  static boolean emitTimed(
      Optional<Detection> detection,
      Predicate<String> repeatedObservation,
      int fallbackOrdinal,
      long startedNanos) {
    return emitTimed(detection, repeatedObservation, true, fallbackOrdinal, startedNanos);
  }

  static boolean emitTimed(
      Optional<Detection> detection,
      Predicate<String> repeatedObservation,
      boolean mayRedirect,
      int fallbackOrdinal,
      long startedNanos) {
    if (detection.isEmpty()) {
      recordRuleTiming(fallbackOrdinal, false, startedNanos);
      return false;
    }
    return emitInternal(detection.orElseThrow(), repeatedObservation, mayRedirect, startedNanos);
  }

  static void emit(Optional<Detection> detection) {
    emit(detection, null);
  }

  static void emit(Optional<Detection> detection, Predicate<String> repeatedObservation) {
    emit(detection, repeatedObservation, true);
  }

  /**
   * Decides and records a finding. It blocks when blocking is permitted, the finding's action is
   * block, and its block scope allows it ({@link #blockScope}): the same decision as the backport
   * lines make.
   */
  static void emit(
      Optional<Detection> detection, Predicate<String> repeatedObservation, boolean mayRedirect) {
    if (detection.isEmpty()) {
      return;
    }
    emitInternal(detection.orElseThrow(), repeatedObservation, mayRedirect, -1L, false);
  }

  /** Emits an advisory log-only finding (never blocks, even in BLOCK mode). */
  static void emitAdvisoryLog(Detection value) {
    if (value == null) {
      return;
    }
    emitInternal(value, null, false, -1L, true);
  }

  /**
   * Emits a finding from a hot-updatable {@link io.ohmyrasp.agent.decision.DeclarativeRule},
   * respecting {@code mode}, per-rule switches, {@code outside_request}, and {@code BodyEvidence}.
   */
  static void emitDeclarative(
      Detection value, boolean blockRequested, boolean allowOutsideRequest, boolean mayRedirect, long started) {
    if (value == null || AgentOwnIo.active()) {
      return;
    }
    AgentRuntime.ControlState runtime = AgentRuntime.get().state();
    ControlSnapshot control = runtime.snapshot();
    if (!control.detectionEnabled() || !control.isAlgorithmEnabled(value.algorithm())) {
      return;
    }
    boolean inReq = activeRequest(value);
    int scope =
        OutsideRequest.scopeHere(
            OutsideRequest.family(value.algorithm()), value.details().get("decision_basis"), inReq);
    boolean willBlock =
        blockRequested
            && runtime.blockingAllowed()
            && (runtime.mode() == DetectionMode.BLOCK || legacyBlockEnabled() || forceBlockEnabled())
            && (inReq || (allowOutsideRequest && control.outsideRequestBlocks))
            && OutsideRequest.mayBlock(scope, inReq, control.outsideRequestBlocks);
    RuleTimer.recordDeclarative(value.algorithm(), willBlock, System.nanoTime() - started);
    Detection recorded = value.withAction(willBlock ? "block" : "log");
    if (!willBlock) {
      report(recorded, started, 0L);
      return;
    }
    Detection blocked = withoutEvidence(recorded);
    try {
      blocked = reportable(recorded);
      record(blocked, started, 0L);
    } catch (Throwable reportingFailure) {
      // The block below stands.
    }
    boolean redirected = false;
    try {
      redirected = mayRedirect && redirectToBlockPage(blocked);
    } catch (Throwable redirectFailure) {
      // Block without the redirect.
    }
    OhMyRaspBlockException block = new OhMyRaspBlockException(blocked, redirected);
    throw block;
  }

  private static boolean emitInternal(
      Detection value,
      Predicate<String> repeatedObservation,
      boolean mayRedirect,
      long hookStartedNanos) {
    return emitInternal(value, repeatedObservation, mayRedirect, hookStartedNanos, false);
  }

  private static boolean emitInternal(
      Detection value,
      Predicate<String> repeatedObservation,
      boolean mayRedirect,
      long hookStartedNanos,
      boolean forceLogOnly) {
    // The agent's own event and control I/O is neither reported nor blocked.
    if (AgentOwnIo.active()) {
      return false;
    }
    long started = System.nanoTime();
    long timingStart = hookStartedNanos >= 0L ? hookStartedNanos : started;
    // Local runtime controls (mode + per-algorithm switches), hot-reloaded from
    // the daemon/operator control file. Unset mode keeps legacy behavior.
    // One snapshot for the whole decision: mode, switches and policy always belong together.
    AgentRuntime.ControlState runtime = AgentRuntime.get().state();
    ControlSnapshot control = runtime.snapshot();
    if (!control.detectionEnabled() || !control.isAlgorithmEnabled(value.algorithm())) {
      return false;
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
                policyAction,
                "block".equalsIgnoreCase(value.action())),
            control,
            DecisionCore.RequestEvidence.forPrimary(
                activeRequest(event),
                AgentOwnIo.active(),
                legacyBlockEnabled(),
                forceBlockEnabled()));
    if (decision.suppressed()) {
      recordRuleTiming(event.algorithm(), false, timingStart);
      return false;
    }
    boolean willBlock = !forceLogOnly && decision.blocks();
    SemanticHooks.AdjudicationResult adjudicated =
        SemanticHooks.adjudicate(event, willBlock, runtime.generation(), mayRedirect);
    if (adjudicated != null) {
      if (adjudicated.superseded) {
        // Control state changed while semantic adjudication was in flight: re-validate current
        // enforcement eligibility against the latest immutable snapshot before taking action.
        AgentRuntime.ControlState latest = AgentRuntime.get().state();
        ControlSnapshot latestControl = latest.snapshot();
        if (!latestControl.detectionEnabled()
            || !latestControl.isAlgorithmEnabled(event.algorithm())) {
          recordRuleTiming(event.algorithm(), false, timingStart);
          return false;
        }
        PolicyEvaluation latestPolicyEval =
            latest.policy().evaluate(value, latest.policyAgentKey());
        DecisionCore.PolicyAction latestPolicyAction;
        if (latestPolicyEval.ignored()) {
          latestPolicyAction = DecisionCore.PolicyAction.IGNORE;
        } else if (!latestPolicyEval.controlled()) {
          latestPolicyAction = DecisionCore.PolicyAction.UNCONTROLLED;
        } else if ("block".equalsIgnoreCase(latestPolicyEval.detection().action())) {
          latestPolicyAction = DecisionCore.PolicyAction.BLOCK;
        } else {
          latestPolicyAction = DecisionCore.PolicyAction.LOG;
        }
        event = latestPolicyEval.ignored() ? value : latestPolicyEval.detection();
        decision =
            DecisionCore.decide(
                new DecisionCore.Finding(
                    event.algorithm(),
                    event.details().get("decision_basis"),
                    event.requiresExplicitRule(),
                    latestPolicyAction,
                    "block".equalsIgnoreCase(value.action())),
                latestControl,
                DecisionCore.RequestEvidence.forPrimary(
                    activeRequest(event),
                    AgentOwnIo.active(),
                    legacyBlockEnabled(),
                    forceBlockEnabled()));
        if (decision.suppressed()) {
          recordRuleTiming(event.algorithm(), false, timingStart);
          return false;
        }
        willBlock = !forceLogOnly && decision.blocks();
      } else {
        event = adjudicated.detection;
        willBlock = adjudicated.shouldBlock;
      }
    }
    recordRuleTiming(event.algorithm(), willBlock, timingStart);
    if (!willBlock && repeatedObservation != null && repeatedObservation.test(event.algorithm())) {
      return false;
    }
    String finalAction =
        forceLogOnly
            ? "log"
            : (willBlock ? "block" : (decision.blocks() ? "log" : decision.action));
    Detection recorded = finalAction.equals(event.action()) ? event : event.withAction(finalAction);
    if (!willBlock) {
      if ("fileUpload_multipart_html".equals(event.algorithm()) && "log".equals(finalAction)
          && MultipartFilename.HTML_NAME.equals(event.details().get("decision_basis"))
          && !forceLogOnly && !policyEvaluation.controlled() && !runtime.policy().loaded()
          && adjudicated == null && control.usesDefaultRules()) {
        recorded = new Detection(event.timestamp(), event.hook(), event.algorithm(), "observe", event.confidence(),
            "HTML document name submitted", event.request(), event.details());
      } else if ("writeFile_script".equals(event.algorithm()) && "log".equals(finalAction)
          && ModuleCache.MESSAGE.equals(event.message()) && "deployment_artifact".equals(event.details().get("decision_basis"))
          && event.details().containsKey("member") && !forceLogOnly && !policyEvaluation.controlled()
          && !runtime.policy().loaded() && adjudicated == null && control.usesDefaultRules() && outsideRequest(event.request())) {
        recorded = new Detection(event.timestamp(), event.hook(), event.algorithm(), "observe", event.confidence(),
            event.message(), event.request(), Map.of("decision_basis", ModuleCache.BASIS,
                "path", event.details().get("path"), "member", event.details().get("member")));
      }
      List<Object> admission = null;
      if ("request".equals(recorded.hook()) && RequestHooks.dispatch().inspectingRequest()) {
        RequestContext r = recorded.request();
        admission = List.of(recorded.algorithm(), recorded.action(), recorded.details(),
            r.method(), r.uri(), r.query(), r.headers(), r.parameters(), r.body());
        // The generic service frame already delivered this exact observation. Carry its
        // receipt into the typed frame so later form adoption also knows it was reported.
        if (RequestHooks.dispatch().consumeRepeatedAdmission(admission)) return true;
      }
      boolean background = decision.scope == OutsideRequest.REQUEST_ONLY
          && !forceLogOnly && !policyEvaluation.controlled() && !runtime.policy().loaded() && adjudicated == null
          && backgroundObservation(recorded, control);
      boolean accepted = events().tryRecord(redactHttpObservation(reportable(recorded)),
          elapsedMicros(started), ruleEvaluationUs, background);
      if (accepted && admission != null) RequestHooks.dispatch().recordAdmission(admission);
      return accepted;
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
    OhMyRaspBlockException block = new OhMyRaspBlockException(blocked, redirected);
    throw block;
  }

  private static boolean report(Detection event, long started, long ruleEvaluationUs) {
    return record(reportable(event), started, ruleEvaluationUs);
  }

  private static boolean outsideRequest(RequestContext request) {
    return request != null && !request.active() && !request.bodyDerived()
        && request.query().isEmpty() && request.headers().isEmpty() && request.parameters().isEmpty()
        && !RequestHooks.dispatch().inRequest() && !RequestBodyCapture.active();
  }

  static boolean defaultBackground(RequestContext request) {
    var state = AgentRuntime.get().state();
    return outsideRequest(request) && !state.policy().loaded() && state.snapshot().usesDefaultRules();
  }

  /** Capture context on the originating thread before any redaction or transfer to the writer. */
  private static boolean backgroundObservation(Detection event, ControlSnapshot control) {
    RequestContext request = event.request();
    Map<String, String> details = event.details();
    if (details == null || !outsideRequest(request)
        || details.containsKey("policy_basis") || "true".equals(details.get("requestControlled"))) return false;
    String basis = details.get("decision_basis");
    String value = switch (basis == null ? "" : basis) {
      case "local_entity" -> details.get("systemId");
      case "jmx_connector_lookup" -> details.get("name");
      case "script_evaluation" -> details.get("command");
      default -> null;
    };
    String count = details.get("argument_count");
    int argc = count != null && count.length() == 1 ? count.charAt(0) - '0' : -1;
    return BackgroundObservation.eligible(control, false, event.action(), event.algorithm(), basis, value, argc);
  }

  private static boolean record(Detection reportable, long started, long ruleEvaluationUs) {
    return events().tryRecord(redactHttpObservation(reportable), elapsedMicros(started), ruleEvaluationUs);
  }

  private static Detection reportable(Detection event) {
    UnaryOperator<Detection> replaced = OhMyRaspHooks.scrubberForTesting;
    Detection recorded = replaced != null ? replaced.apply(event) : withoutUrlCredentials(publicView(event));
    if ("response_dataLeak".equals(recorded.algorithm()) || "xss_echo".equals(recorded.algorithm())) {
      Map<String, String> evidence = "response_dataLeak".equals(recorded.algorithm())
          ? Map.of("kind", recorded.details().get("kind")) : Map.of("decision_basis", "verbatim_request_markup");
      recorded = new Detection(recorded.timestamp(), recorded.hook(), recorded.algorithm(), recorded.action(),
          recorded.confidence(), recorded.message(), RequestContext.empty(), evidence);
    }
    return recorded;
  }

  static Detection publicView(Detection event) {
    RequestContext request = event.request();
    try {
      RequestBody current = RequestBodyCapture.current();
      boolean bodied = (request != null && request.bodyDerived()) || (current != null && current.version() > 0);
      // The name of an uploaded file is what its rule decided on, and all that the agent knows of an unread form.
      boolean uploadName = request != null && request.bodyParametersPending() && "fileUpload".equals(event.hook());
      if (!bodied || uploadName) {
        return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
            event.message(), request == null ? null : request.withoutBody(), event.details());
      }
      Map<String, String> details = new LinkedHashMap<>();
      List<String> operands = new ArrayList<>();
      for (Map.Entry<String, String> detail : event.details().entrySet()) {
        if (BodyEvidence.SHOWN.contains(detail.getKey())) details.put(detail.getKey(), detail.getValue());
        else if (isOperand(detail.getKey())) operands.add(detail.getValue());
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

  // A field name, API label or derived measurement is not the value the application used.
  // Matching it can wrongly identify a form field and disclose its value in the event.
  private static boolean isOperand(String key) {
    return switch (key) {
      case BodyEvidence.PARAMETER, "file_operation", "requestControlled", "length", "filenameLength",
          "expressionLength", "valueLength", "commandLength", "descriptorLength", "padding", "remainder" -> false;
      default -> true;
    };
  }

  static Detection withoutEvidence(Detection event) {
    return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(), event.confidence(),
        "OhMyRasp blocked a " + event.algorithm() + " finding", RequestContext.empty(), Map.of());
  }

  private static Detection withoutUrlCredentials(Detection event) {
    String cleanMessage = EventRedactor.redactMessage(event.message());
    boolean messageChanged = cleanMessage != event.message() && !Objects.equals(cleanMessage, event.message());
    LinkedHashMap<String, String> details = null;
    for (Map.Entry<String, String> entry : event.details().entrySet()) {
      String value = entry.getValue();
      String redacted = EventRedactor.redactDetail(entry.getKey(), value);
      if (redacted != value && !Objects.equals(redacted, value)) {
        if (details == null) details = new LinkedHashMap<>(event.details());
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
    var details = new LinkedHashMap<>(event.details());
    String url = details.get("url");
    if (url != null) details.put("url", HttpTransportObservation.recordedAddress(url));
    var request = event.request().rewritten("", Map.of(), Map.of());
    return new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
        event.confidence(), event.message(), request, details);
  }

  static boolean blockScope(Detection finding, boolean outsideRequestBlocks) {
    if (finding == null) return false;
    boolean requestEvidence = activeRequest(finding);
    int scope = OutsideRequest.scopeHere(finding.algorithm(), finding.details().get("decision_basis"), requestEvidence);
    return OutsideRequest.mayBlock(scope, requestEvidence, outsideRequestBlocks);
  }

  private static boolean activeRequest(Detection detection) {
    return detection != null && detection.request() != null && detection.request().active();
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
    Object response = RequestHooks.currentResponse();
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

  static void quietBody(Throwable throwable) {
    try {
      quiet("requestBody", new IllegalStateException(throwable.getClass().getName()));
    } catch (Throwable ignored) {
      // Reporting a failure never fails the application's read.
    }
  }

  private static boolean requestBodyMayBeIn() {
    try {
      RequestBody current = RequestBodyCapture.current();
      if (current != null && current.version() > 0) return true;
      RequestContext context = RequestHooks.currentRequestRaw();
      return context != null && context.bodyDerived();
    } catch (Throwable unknown) {
      return true;
    }
  }
}
