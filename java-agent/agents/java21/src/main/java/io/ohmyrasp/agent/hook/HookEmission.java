package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.decision.Decision;
import io.ohmyrasp.agent.decision.DecisionCore;
import io.ohmyrasp.agent.hookmiss.HookMisses;
import io.ohmyrasp.agent.http.BodyEvidence;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.ServletContracts;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.policy.PolicyEvaluation;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.DetectionMode;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.UnaryOperator;

/**
 * What becomes of a finding. The mode and the policy of this installation say whether the operation stops. The event tells
 * nothing that is secret, and an exception ends the call. Our own failures stay here and never reach the program.
 */
final class HookEmission {
  /** Where events go in place of the log; only tests set it. */
  private static volatile JsonEventLogger reporter;

  private HookEmission() {}

  static void reportTo(JsonEventLogger logger) {
    reporter = logger;
  }

  static JsonEventLogger reportingTo() {
    return reporter;
  }

  static JsonEventLogger events() {
    // The warm-up runs the hooks for nothing, and nobody is to hear of it.
    Warmup.Worker warmUp = Warmup.Worker.current();
    if (warmUp != null) return warmUp.sink();
    JsonEventLogger replaced = reporter;
    return replaced != null ? replaced : JsonEventLogger.get();
  }

  static AgentPolicy policy() {
    return AgentRuntime.get().policy();
  }

  /** Whether nothing is to be looked at now, also for what goes on after the agent was taken out in the middle of it. */
  static boolean detectionDisabled() {
    return HookActivation.inactive() || AgentRuntime.get().mode() == DetectionMode.OFF || AgentOwnIo.active();
  }

  static boolean runtimeRepairEnabled() {
    return AgentRuntime.get().mode() == DetectionMode.BLOCK || blockingEnabled();
  }

  static boolean blockingEnabled() {
    return AgentRuntime.get().blockingAllowed() && (legacyBlockEnabled() || forceBlockEnabled());
  }

  static long elapsedMicros(long started) {
    return Math.max(0, (System.nanoTime() - started) / 1_000);
  }

  static void recordRuleTiming(int ordinal, boolean blocked, long started) {
    if (ordinal >= 0 && Warmup.Worker.current() == null) RuleTimer.record(ordinal, blocked, Math.max(0L, System.nanoTime() - started));
  }

  private static void recordRuleTiming(String rule, boolean blocked, long started) {
    if (Warmup.Worker.current() == null) RuleTimer.record(rule, blocked, Math.max(0L, System.nanoTime() - started));
  }

  /**
   * Reports a finding, and stops the operation where this installation wants that.
   *
   * @param started when we began to look at the operation, in {@link System#nanoTime}
   * @throws OhMyRaspBlockException when the operation must not happen
   */
  static void emit(Detection finding, long started) {
    emit(finding, started, true, false);
  }

  /** @param mayRedirect whether this is the thread that answers the request of the finding */
  static void emit(Detection finding, long started, boolean mayRedirect) {
    emit(finding, started, mayRedirect, false);
  }

  /** Reports a finding that is worth knowing and never stops anything. */
  static void emitAdvisoryLog(Detection finding) {
    emit(finding, System.nanoTime(), false, true);
  }

  /** What the mode, the switches and the policy say about a finding. */
  private record Ruling(Detection event, Decision decision) {}

  /** @return null when nobody wants to hear of {@code finding} */
  private static Ruling rule(Detection finding, AgentRuntime.ControlState runtime) {
    PolicyEvaluation policy = runtime.policy().evaluate(finding, runtime.policyAgentKey());
    DecisionCore.PolicyAction action = policy.ignored() ? DecisionCore.PolicyAction.IGNORE
        : !policy.controlled() ? DecisionCore.PolicyAction.UNCONTROLLED
        : "block".equalsIgnoreCase(policy.detection().action()) ? DecisionCore.PolicyAction.BLOCK : DecisionCore.PolicyAction.LOG;
    Detection event = policy.ignored() ? finding : policy.detection();
    Decision decision = DecisionCore.decide(
        new DecisionCore.Finding(event.algorithm(), event.requiresExplicitRule(), action, "block".equalsIgnoreCase(finding.action())), runtime.snapshot(),
        DecisionCore.RequestEvidence.forPrimary(hasRequest(event), AgentOwnIo.active(), legacyBlockEnabled(), forceBlockEnabled()));
    return decision.suppressed() ? null : new Ruling(event, decision);
  }

  private static void emit(Detection finding, long started, boolean mayRedirect, boolean logOnly) {
    // What the agent itself reads and writes is no finding.
    if (AgentOwnIo.active()) return;
    long found = System.nanoTime();
    // One state for the whole decision, so that the mode, the switches and the policy belong together.
    AgentRuntime.ControlState runtime = AgentRuntime.get().state();
    if (!isWanted(finding, runtime.snapshot())) return;
    Ruling ruling = rule(finding, runtime);
    long ruleMicros = elapsedMicros(found);
    if (ruling == null) {
      recordRuleTiming(finding.algorithm(), false, started);
      return;
    }
    Detection event = ruling.event();
    boolean blocks = !logOnly && ruling.decision().blocks();
    SemanticHooks.AdjudicationResult second = SemanticHooks.adjudicate(event, blocks, runtime.generation(), mayRedirect);
    if (second != null && second.superseded) {
      // Somebody changed the settings while the model was thinking.
      runtime = AgentRuntime.get().state();
      ruling = isWanted(finding, runtime.snapshot()) ? rule(finding, runtime) : null;
      if (ruling == null) return;
      event = ruling.event();
      blocks = !logOnly && ruling.decision().blocks();
    } else if (second != null) {
      event = second.detection;
      blocks = second.shouldBlock;
    }
    recordRuleTiming(event.algorithm(), blocks, started);
    if (blocks) throw refusal(event.withAction("block"), mayRedirect, found, ruleMicros);
    log(event.withAction(logOnly || ruling.decision().blocks() ? "log" : ruling.decision().action), found, ruleMicros);
  }

  /** Reports what a rule found that a customer wrote. */
  static void emitDeclarative(Detection finding, boolean blockRequested, boolean allowOutsideRequest, boolean mayRedirect, long started) {
    if (AgentOwnIo.active()) return;
    AgentRuntime.ControlState runtime = AgentRuntime.get().state();
    ControlSnapshot control = runtime.snapshot();
    if (!isWanted(finding, control)) return;
    boolean mayBlock = blockRequested && (hasRequest(finding) || allowOutsideRequest && control.outsideRequestBlocks) && blockScope(finding, control.outsideRequestBlocks);
    boolean blocks = mayBlock && runtime.blockingAllowed() && (runtime.mode() == DetectionMode.BLOCK || legacyBlockEnabled() || forceBlockEnabled());
    RuleTimer.recordDeclarative(finding.algorithm(), blocks, System.nanoTime() - started);
    if (blocks) throw refusal(finding.withAction("block"), mayRedirect, started, 0L);
    log(finding.withAction(mayBlock && runtime.mode() == DetectionMode.MONITOR ? "monitor" : "log"), started, 0L);
  }

  private static boolean isWanted(Detection finding, ControlSnapshot control) {
    return control.detectionEnabled() && control.isAlgorithmEnabled(finding.algorithm());
  }

  /** A program does the same thing again and again for one request, and what a pool tells us its driver tells us once more. */
  private static void log(Detection event, long found, long ruleMicros) {
    if (event.request() != null && !event.request().isNew(List.of(event.algorithm(), event.details()))) return;
    events().tryRecord(reportable(event), elapsedMicros(found), ruleMicros);
  }

  /** What ends the call. Nothing that goes wrong while we report it or redirect the client may let the operation happen. */
  private static OhMyRaspBlockException refusal(Detection event, boolean mayRedirect, long found, long ruleMicros) {
    Detection told = withoutEvidence(event);
    try {
      told = reportable(event);
      events().tryRecord(told, elapsedMicros(found), ruleMicros);
    } catch (Throwable unreported) {
      // It is refused all the same.
    }
    boolean redirected = false;
    try {
      redirected = mayRedirect && redirectToBlockPage(told);
    } catch (Throwable notRedirected) {
      // It is refused without the page.
    }
    return new OhMyRaspBlockException(told, redirected);
  }

  static boolean blockScope(Detection finding, boolean outsideRequestBlocks) {
    return finding != null && OutsideRequest.mayBlock(OutsideRequest.scope(finding.algorithm()), hasRequest(finding), outsideRequestBlocks);
  }

  private static boolean hasRequest(Detection finding) {
    return finding.request() != null && finding.request().active();
  }

  private static Detection reportable(Detection event) {
    UnaryOperator<Detection> replaced = OhMyRaspHooks.scrubberForTesting;
    Detection shown = replaced != null ? replaced.apply(event) : withoutUrlCredentials(publicView(event));
    if (!"response_dataLeak".equals(shown.algorithm())) return shown;
    // The event must not leak what the answer was not to leak.
    return new Detection(shown.timestamp(), shown.hook(), shown.algorithm(), shown.action(), shown.confidence(), shown.message(),
        RequestContext.empty(), Map.of("kind", shown.details().get("kind")));
  }

  static Detection publicView(Detection event) {
    RequestContext request = event.request();
    try {
      RequestBody current = RequestBodyCapture.current();
      boolean bodied = (request != null && request.bodyDerived()) || (current != null && current.version() > 0);
      if (!bodied) {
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

  private static boolean legacyBlockEnabled() {
    return Boolean.getBoolean("ohmyrasp.block") || "true".equalsIgnoreCase(System.getenv("OHMYRASP_BLOCK"));
  }

  private static boolean forceBlockEnabled() {
    return Boolean.getBoolean("ohmyrasp.force_block") || "true".equalsIgnoreCase(System.getenv("OHMYRASP_FORCE_BLOCK"));
  }

  private static boolean redirectToBlockPage(Detection event) {
    RequestScope scope = RequestScope.current();
    if (scope == null || scope.response == null) return false;
    String page = "/rasp/blocked?hook=" + encode(event.hook()) + "&algorithm=" + encode(event.algorithm()) + "&message=" + encode(event.message());
    try {
      ServletContracts.of(scope.response).getMethod("sendRedirect", String.class).invoke(scope.response, page);
      return true;
    } catch (ReflectiveOperationException | RuntimeException failure) {
      if (Boolean.getBoolean("ohmyrasp.debug")) System.err.println("[OHMYRASP] redirect failed: " + failure);
      return false;
    }
  }

  private static String encode(String value) {
    return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
  }

  static void rethrowIfBlocked(Throwable thrown) {
    Throwable cause = thrown;
    // Two exceptions may name each other as the cause.
    for (int depth = 0; cause != null && depth < 32; depth++, cause = cause.getCause()) if (cause instanceof OhMyRaspBlockException refused) throw refused;
  }

  /** Tells of a failure of ours. The program goes on as if the hook were not there, unless {@code throwable} is the program's. */
  static void quiet(String hook, Throwable throwable) {
    NotOurs.passOn(throwable);
    try {
      JsonEventLogger events = events();
      if (events.discards()) {
        return; // the warm-up's logger: nothing is reported anywhere
      }
      HookMisses.failed(hook, throwable);
      // A failure on a request with a body may quote it (a sink's exception message): its class alone.
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        Throwable shown = requestBodyMayBeIn() ? new IllegalStateException(throwable.getClass().getName()) : throwable;
        System.err.println("[OHMYRASP] hook failure in " + hook + ": " + shown);
      }
    } catch (Throwable unreportable) {
      // Reporting a failure never fails the application's call.
    }
  }

  private static boolean requestBodyMayBeIn() {
    try {
      RequestBody current = RequestBodyCapture.current();
      if (current != null && current.version() > 0) return true;
      RequestScope scope = RequestScope.current();
      return scope != null && scope.context.bodyDerived();
    } catch (Throwable unknown) {
      return true;
    }
  }
}
