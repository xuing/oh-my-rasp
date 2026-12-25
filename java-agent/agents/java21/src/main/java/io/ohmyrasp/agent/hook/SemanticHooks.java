package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.decision.DeclarativeRule;
import io.ohmyrasp.agent.decision.DeclarativeRuleEngine;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.policy.PolicyEvaluation;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.semantic.SemanticBrokerClient;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import io.ohmyrasp.agent.semantic.SemanticContext;
import io.ohmyrasp.agent.semantic.SemanticDecisionEngine;
import io.ohmyrasp.agent.semantic.SemanticHookSupport;
import io.ohmyrasp.agent.semantic.SemanticRequestTrace;
import io.ohmyrasp.agent.util.ThreadMark;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What customers add to the rules: rules of their own, and a model that is asked about what the rules let pass. Each kind of
 * operation has a rule id of its own for what the model finds. Without either, a hook reads one volatile field and goes on.
 */
final class SemanticHooks {
  private static final SemanticBrokerClient.OwnIoGuard OWN_IO_GUARD =
      new SemanticBrokerClient.OwnIoGuard() {
        @Override
        public ThreadMark enter() {
          return AgentOwnIo.enter();
        }

        @Override
        public void exit(ThreadMark entered) {
          AgentOwnIo.exit(entered);
        }
      };

  /** The operation of a rule that looks at the body of a request, which no event may quote. */
  private static final String BODY = "HttpServlet.requestBody";

  private SemanticHooks() {}

  /** Single volatile-read fast check so disabled hooks avoid any payload string allocations. */
  static boolean isActive() {
    AgentRuntime.ControlState state = AgentRuntime.get().state();
    return state.decisionModel().enabled || state.declarativeRules().isActive();
  }

  static void probeCommand(String operation, String command, RequestContext request) {
    probe(SemanticConfig.HOOK_COMMAND, "command", "command_semantic_decision", operation, command, request, true);
  }

  static void probeDeserialization(String operation, String type, RequestContext request) {
    probe(SemanticConfig.HOOK_DESERIALIZATION, "deserialization", "deserialization_semantic_decision", operation, type, request, true);
  }

  static void probeExpression(String operation, String expression, RequestContext request) {
    probe(SemanticConfig.HOOK_EXPRESSION, "expression", "expression_semantic_decision", operation, expression, request, true);
  }

  static void probeFileUpload(String operation, String file, RequestContext request) {
    probe(SemanticConfig.HOOK_FILEUPLOAD, "fileupload", "fileUpload_semantic_decision", operation, file, request, true);
  }

  static void probeJndi(String operation, String name, RequestContext request) {
    probe(SemanticConfig.HOOK_JNDI, "jndi", "jndi_semantic_decision", operation, name, request, true);
  }

  static void probeReadFile(String operation, String path, RequestContext request) {
    probe(SemanticConfig.HOOK_READFILE, "readfile", "readFile_semantic_decision", operation, path, request, true);
  }

  static void probeSql(String operation, String query, RequestContext request) {
    probe(SemanticConfig.HOOK_SQL, "sql", "sql_semantic_decision", operation, query, request, true);
  }

  static void probeSsrf(String operation, String url, RequestContext request) {
    // An HTTP client may be at work for a request that another thread answers.
    probe(SemanticConfig.HOOK_SSRF, "ssrf", "ssrf_semantic_decision", operation, url, request, request == OhMyRaspHooks.currentRequest());
  }

  static void probeWriteFile(String operation, String path, RequestContext request) {
    probe(SemanticConfig.HOOK_WRITEFILE, "writefile", "writeFile_semantic_decision", operation, path, request, true);
  }

  static void probeXxe(String operation, String location, RequestContext request) {
    probe(SemanticConfig.HOOK_XXE, "xxe", "xxe_semantic_decision", operation, location, request, true);
  }

  /** @param askModel whether the request just came in. A model is asked once, and the rules again whenever we know more. */
  static void probeRequest(String operation, RequestContext request, boolean askModel) {
    AgentRuntime.ControlState state = AgentRuntime.get().state();
    boolean rules = state.declarativeRules().hasHook(SemanticConfig.HOOK_REQUEST);
    if (!rules && !(askModel && state.decisionModel().enabled)) return;
    String line = SemanticHookSupport.buildRequestPayload(request.method(), request.uri(), request.query());
    if (askModel) probe(SemanticConfig.HOOK_REQUEST, "request", "request_semantic_decision", operation, line, request, true);
    else evaluateDeclarative(state.declarativeRules(), state, SemanticConfig.HOOK_REQUEST, "request", operation, line, request, true);
  }

  static void probeRequestBody(RequestContext request, String body) {
    AgentRuntime.ControlState state = AgentRuntime.get().state();
    if (state.declarativeRules().hasHook(SemanticConfig.HOOK_REQUEST)) {
      evaluateDeclarative(state.declarativeRules(), state, SemanticConfig.HOOK_REQUEST, "request", BODY, body, request, false);
    }
  }

  /**
   * Optional second-opinion adjudication for deterministic findings when {@code trigger_mode} is
   * {@code adjudicate_findings} or {@code both}. Returns an updated detection (or {@code null} when
   * skipped), annotating {@code decision_probability} and downgrading a deterministic block to an
   * advisory log when the calibrated decision model scores the request below {@code log_threshold}.
   */
  static AdjudicationResult adjudicate(
      Detection finding, boolean willBlock, long stateGenBefore, boolean mayRedirect) {
    // Fast path: single atomic snapshot read before touching any ThreadLocal or finding fields.
    AgentRuntime runtime = AgentRuntime.get();
    AgentRuntime.ControlState stateBefore = runtime.state();
    SemanticConfig cfg = stateBefore.decisionModel();
    if (!cfg.enabled) {
      return null;
    }
    if (finding == null
        || finding.algorithm().endsWith("_semantic_decision")
        || AgentOwnIo.active()
        || SemanticBrokerClient.inEvaluation()) {
      return null;
    }
    int hookIdx = SemanticHookSupport.hookIndexForAlgorithm(finding.algorithm());
    if (hookIdx < 0) {
      return null;
    }
    // Enforce hook and URI eligibility BEFORE retaining breadcrumbs or sending to the broker so
    // findings from disabled families or excluded routes never leak into another hook's chain.
    String reqUri =
        finding.request() != null && finding.request().active() ? finding.request().uri() : null;
    if (!cfg.isHookEnabled(hookIdx) || !cfg.uriPermitted(reqUri)) {
      return null;
    }
    // Bind breadcrumbs ONLY when this finding belongs to the current servlet dispatch thread
    // (mayRedirect == true); carried async HTTP exchanges must never contaminate another request.
    SemanticRequestTrace trace = currentRequestTrace(stateBefore.generation(), mayRedirect);
    if (!cfg.runsOnAdjudicateFindings()) {
      if (trace != null) {
        trace.recordBreadcrumb(
            stateBefore.generation(),
            hookIdx,
            finding.algorithm(),
            willBlock ? SemanticRequestTrace.VERDICT_BLOCK : SemanticRequestTrace.VERDICT_LOG,
            null);
      }
      return null;
    }
    // Project through HookEmission.publicView BEFORE semantic serialization so body-derived
    // form parameters and unprojected operands withheld from events never leave the JVM.
    Detection projected = HookEmission.publicView(finding);
    SemanticContext.FindingInfo info =
        new SemanticContext.FindingInfo(
            hookIdx,
            projected.algorithm(),
            projected.message(),
            projected.confidence() >= 90 ? "high" : "medium",
            projected.details());
    // When willBlock is false (monitor mode or advisory rule), adjudication cannot alter the
    // immediate action: route to non-blocking async observe (202) off the remote model RTT.
    SemanticDecisionEngine.Outcome outcome =
        SemanticDecisionEngine.adjudicateFinding(
            cfg,
            hookIdx,
            projected.algorithm(),
            toRequestInfo(projected.request()),
            projected.request() == null ? "" : projected.request().remoteAddr(),
            info,
            OWN_IO_GUARD,
            willBlock,
            trace,
            stateBefore.generation());
    // Discard superseded outcome if ANY control state (mode, switches, policy, or decision_model)
    // changed while the broker call was in flight, signalling caller to re-check current state.
    long genAfter = runtime.state().generation();
    if (genAfter != stateBefore.generation() || genAfter != stateGenBefore) {
      return AdjudicationResult.SUPERSEDED;
    }
    if (outcome.verdict == SemanticDecisionEngine.VERDICT_SKIPPED
        || outcome.verdict == SemanticDecisionEngine.VERDICT_OBSERVED) {
      return null;
    }
    Map<String, String> details = new LinkedHashMap<>(finding.details());
    details.put("decision_probability", outcome.formattedProbability());
    if (!outcome.provider.isEmpty()) {
      details.put("decision_provider", outcome.provider);
    }
    if (!outcome.model.isEmpty()) {
      details.put("decision_model", outcome.model);
    }
    details.put("semantic_adjudication", SemanticHookSupport.verdictLabel(outcome.verdict));
    boolean nextBlock = willBlock;
    if (willBlock && !outcome.degraded && outcome.verdict == SemanticDecisionEngine.VERDICT_ALLOW) {
      nextBlock = false;
    }
    Detection annotated =
        new Detection(
            finding.timestamp(),
            finding.hook(),
            finding.algorithm(),
            nextBlock ? "block" : "log",
            finding.confidence(),
            finding.message(),
            finding.request(),
            details);
    return new AdjudicationResult(annotated, nextBlock, false);
  }

  static final class AdjudicationResult {
    static final AdjudicationResult SUPERSEDED = new AdjudicationResult(null, false, true);
    final Detection detection;
    final boolean shouldBlock;
    final boolean superseded;

    AdjudicationResult(Detection detection, boolean shouldBlock, boolean superseded) {
      this.detection = detection;
      this.shouldBlock = shouldBlock;
      this.superseded = superseded;
    }
  }

  /** @return whether a rule matched */
  private static boolean evaluateDeclarative(DeclarativeRuleEngine rules, AgentRuntime.ControlState state, int hook, String hookName, String operation,
      String argument, RequestContext request, boolean mayRedirect) {
    if (AgentOwnIo.active() || !state.detectionEnabled() || Warmup.Worker.current() != null) return false;
    long started = System.nanoTime();
    boolean inRequest = request.active();
    var context = new DeclarativeRule.Context(argument, inRequest, request.method(), request.uri(), request.query(), request.headers(),
        request.inputParameters(), request.body(), null, null);
    DeclarativeRule.Match match = rules.evaluate(hook, context, state.snapshot());
    if (match == null) return false;
    // We look at a request again whenever the program has read more of it.
    if (hook == SemanticConfig.HOOK_REQUEST && !request.isNew(List.of("declarative", state.generation(), match.ruleId))) return true;
    Map<String, String> details = new LinkedHashMap<>();
    details.put("decision_basis", "declarative_rule");
    boolean isBody = BODY.equals(operation);
    if (inRequest && !isBody && (match.rule.needsUri || match.rule.containerUri)) {
      details.put("uri_source", match.rule.containerUri ? "container" : "wrapper");
      details.put("container_uri", EventRedactor.requestPath(request.uri()));
      details.put("request_uri", EventRedactor.requestPath(request.uri()));
    }
    details.put("operation", operation);
    if (!isBody && !argument.isEmpty()) details.put("payload", argument.substring(0, Math.min(argument.length(), 1200)));
    HookEmission.emitDeclarative(new Detection(Instant.now(), hookName, match.ruleId, match.blocksByRule ? "block" : "log", match.confidence, match.message,
        request, details), match.blocksByRule, match.outsideRequest, mayRedirect, started);
    return true;
  }

  private static void probe(
      int hookIndex,
      String hookName,
      String ruleId,
      String operation,
      String sinkPayload,
      RequestContext request,
      boolean mayRedirect) {
    // Fast path: single atomic snapshot read before ANY ThreadLocal.get() or Thread.currentThread().
    AgentRuntime runtime = AgentRuntime.get();
    AgentRuntime.ControlState state = runtime.state();
    DeclarativeRuleEngine declarative = state.declarativeRules();
    if (declarative.hasHook(hookIndex)) {
      if (evaluateDeclarative(
          declarative, state, hookIndex, hookName, operation, sinkPayload, request, mayRedirect)) {
        return;
      }
    }
    SemanticConfig cfg = state.decisionModel();
    if (!cfg.enabled || !cfg.isHookEnabled(hookIndex) || !cfg.runsOnSuspiciousMiss()) {
      return;
    }
    if (AgentOwnIo.active()
        || SemanticBrokerClient.inEvaluation()
        || Warmup.Worker.current() != null) {
      return;
    }
    if (!state.detectionEnabled() || !state.isAlgorithmEnabled(ruleId)) {
      return;
    }
    long genBefore = state.generation();
    boolean inReq = request.active();
    // Evaluate operator policy (allowlists, ignore rules, and per-rule log overrides) BEFORE
    // calling /observe or /evaluate so ignored findings are never persisted by the daemon and
    // policy-demoted log-only rules take the non-blocking async observe path even in BLOCK mode.
    Detection probeTemplate =
        new Detection(
            Instant.EPOCH,
            hookName,
            ruleId,
            "block",
            85,
            "",
            request,
            Map.of("decision_basis", "semantic_decision_model"));
    PolicyEvaluation policyEval =
        state.policy().evaluate(probeTemplate, state.policyAgentKey());
    if (policyEval.ignored()) {
      return;
    }
    boolean policyAllowsBlock =
        !policyEval.controlled() || "block".equalsIgnoreCase(policyEval.detection().action());
    // Only bind breadcrumbs to the current servlet dispatch when this hook runs on the originating
    // request thread (mayRedirect == true); never mix unrelated worker-thread histories.
    SemanticRequestTrace trace = currentRequestTrace(genBefore, mayRedirect);
    // Establish whether this hook can block BEFORE calling the broker: in monitor mode,
    // policy-configured log-only rules, or outside-request log-only scope, route to non-blocking
    // async observe (202) instead of paying remote upstream model latency on the business thread.
    boolean canBlock =
        policyAllowsBlock
            && state.blockingAllowed()
            && OutsideRequest.mayBlock(OutsideRequest.CONTEXT, inReq, state.outsideRequestBlocks());
    SemanticDecisionEngine.Outcome outcome =
        SemanticDecisionEngine.evaluateSuspiciousMiss(
            cfg,
            hookIndex,
            operation,
            sinkPayload,
            toRequestInfo(request),
            request.remoteAddr(),
            OWN_IO_GUARD,
            canBlock,
            trace,
            genBefore);
    // Discard superseded outcome (including fail-closed transport errors) on any state change.
    if (runtime.state().generation() != genBefore) {
      return;
    }
    if (!outcome.shouldEmit()) {
      return;
    }
    Map<String, String> details = new LinkedHashMap<>();
    details.put("decision_basis", "semantic_decision_model");
    details.put("decision_probability", outcome.formattedProbability());
    if (!outcome.provider.isEmpty()) {
      details.put("decision_provider", outcome.provider);
    }
    if (!outcome.model.isEmpty()) {
      details.put("decision_model", outcome.model);
    }
    details.put("decision_cached", Boolean.toString(outcome.cached));
    details.put("decision_degraded", Boolean.toString(outcome.degraded));
    if (!outcome.reason.isEmpty()) {
      details.put("decision_reason", outcome.reason);
    }
    if (operation != null && !operation.isEmpty()) {
      details.put("operation", operation);
    }
    if (!outcome.suspiciousSignals.isEmpty()) {
      details.put("suspicious_signals", String.join(",", outcome.suspiciousSignals));
    }
    int confidence = SemanticHookSupport.confidenceOf(outcome);
    String message = SemanticHookSupport.messageOf(hookName, outcome);
    Detection detection =
        new Detection(
            Instant.now(),
            hookName,
            ruleId,
            outcome.shouldBlock() ? "block" : "log",
            confidence,
            message,
            request,
            details);
    if (outcome.shouldBlock()) {
      HookEmission.emit(detection, System.nanoTime(), mayRedirect);
    } else {
      HookEmission.emitAdvisoryLog(detection);
    }
  }

  /** What the model was told about the request before, or null when another thread answers it. */
  private static SemanticRequestTrace currentRequestTrace(long generation, boolean isThisThread) {
    RequestScope scope = isThisThread ? RequestScope.current() : null;
    if (scope == null) return null;
    if (scope.trace == null) scope.trace = new SemanticRequestTrace(generation);
    else scope.trace.ensureGeneration(generation);
    return scope.trace;
  }

  /** What the model is told of a request. Parameters that may be from its body stay here, as they do in events. */
  private static SemanticContext.RequestInfo toRequestInfo(RequestContext request) {
    if (request == null || !request.active()) return null;
    RequestBody body = RequestBodyCapture.current();
    Map<String, String> parameters = new LinkedHashMap<>();
    if (!request.bodyDerived() && (body == null || body.version() == 0)) {
      request.parameters().forEach((name, values) -> parameters.put(name, String.join(",", values)));
    }
    return new SemanticContext.RequestInfo(
        request.method(), request.uri(), request.query(), request.headerValue("content-type"), request.headers(), parameters);
  }
}
