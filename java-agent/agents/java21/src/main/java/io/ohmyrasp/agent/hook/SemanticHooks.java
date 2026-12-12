package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.decision.DeclarativeRule;
import io.ohmyrasp.agent.decision.DeclarativeRuleEngine;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.ServletDispatchScope;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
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
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Optional semantic decision-model hook delegates across all 11 semantic entry points on the
 * primary (JDK 21/25) agent.
 *
 * <p>When {@code decision_model.enabled} is {@code false} (the default), every entry point returns
 * after a single volatile read with zero allocations. Each hook method explicitly references its
 * canonical {@code *_semantic_decision} rule ID so static wiring analysis ({@code rule_wiring.py})
 * verifies reachability.
 */
final class SemanticHooks {
  private static final SemanticBrokerClient.OwnIoGuard OWN_IO_GUARD =
      new SemanticBrokerClient.OwnIoGuard() {
        @Override
        public boolean enter() {
          return AgentOwnIo.enter();
        }

        @Override
        public void exit(boolean entered) {
          AgentOwnIo.exit(entered);
        }
      };

  private SemanticHooks() {}

  /** Single volatile-read fast check so disabled hooks avoid any payload string allocations. */
  static boolean isActive() {
    AgentRuntime.ControlState state = AgentRuntime.get().state();
    return state.decisionModel().enabled || state.declarativeRules().isActive();
  }

  static void probeCommand(String operation, String command, RequestContext request) {
    probe(SemanticConfig.HOOK_COMMAND, "command", "command_semantic_decision", operation, command, request);
  }

  static void probeDeserialization(String operation, String target, RequestContext request) {
    probe(
        SemanticConfig.HOOK_DESERIALIZATION,
        "deserialization",
        "deserialization_semantic_decision",
        operation,
        target,
        request);
  }

  static void probeExpression(String operation, String expression, RequestContext request) {
    probe(
        SemanticConfig.HOOK_EXPRESSION,
        "expression",
        "expression_semantic_decision",
        operation,
        expression,
        request);
  }

  static void probeFileUpload(String operation, String filename, RequestContext request) {
    probe(
        SemanticConfig.HOOK_FILEUPLOAD,
        "fileupload",
        "fileUpload_semantic_decision",
        operation,
        filename,
        request);
  }

  static void probeJndi(String operation, String lookup, RequestContext request) {
    probe(SemanticConfig.HOOK_JNDI, "jndi", "jndi_semantic_decision", operation, lookup, request);
  }

  static void probeReadFile(String operation, String path, RequestContext request) {
    probe(
        SemanticConfig.HOOK_READFILE,
        "readfile",
        "readFile_semantic_decision",
        operation,
        path,
        request);
  }

  static void probeRequest(String operation, RequestContext request, boolean modelOnMiss) {
    AgentRuntime.ControlState state = AgentRuntime.get().state();
    boolean model = modelOnMiss && state.decisionModel().enabled;
    if (!model && !state.declarativeRules().hasHook(SemanticConfig.HOOK_REQUEST)) return;
    boolean useWrapper = model || state.declarativeRules().needsWrapperUri(SemanticConfig.HOOK_REQUEST);
    String payload = request == null ? "" : SemanticHookSupport.buildRequestPayload(request.method(),
        useWrapper ? RequestHooks.policyUri(request) : request.uri(), request.query());
    if (!modelOnMiss) {
      evaluateDeclarative(state.declarativeRules(), state, SemanticConfig.HOOK_REQUEST, "request",
          operation, payload, request, true);
      return;
    }
    probe(
        SemanticConfig.HOOK_REQUEST,
        "request",
        "request_semantic_decision",
        operation,
        payload,
        request);
  }

  static void probeRequestBody(RequestContext request, String body) {
    AgentRuntime.ControlState state = AgentRuntime.get().state();
    if (state.declarativeRules().hasHook(SemanticConfig.HOOK_REQUEST)) {
      evaluateDeclarative(state.declarativeRules(), state, SemanticConfig.HOOK_REQUEST,
          "request", "HttpServlet.requestBody", body, request, false);
    }
  }

  static void probeSql(String operation, String query, RequestContext request) {
    probe(SemanticConfig.HOOK_SQL, "sql", "sql_semantic_decision", operation, query, request);
  }

  static void probeSsrf(String operation, String target, RequestContext request) {
    probe(
        SemanticConfig.HOOK_SSRF,
        "ssrf",
        "ssrf_semantic_decision",
        operation,
        target,
        request,
        true);
  }

  static void probeSsrf(
      String operation, String target, RequestContext request, boolean mayRedirect) {
    probe(
        SemanticConfig.HOOK_SSRF,
        "ssrf",
        "ssrf_semantic_decision",
        operation,
        target,
        request,
        mayRedirect);
  }

  static void probeWriteFile(String operation, String path, RequestContext request) {
    probe(
        SemanticConfig.HOOK_WRITEFILE,
        "writefile",
        "writeFile_semantic_decision",
        operation,
        path,
        request);
  }

  static void probeXxe(String operation, String target, RequestContext request) {
    probe(SemanticConfig.HOOK_XXE, "xxe", "xxe_semantic_decision", operation, target, request);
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
    int hookIdx =
        SemanticHookSupport.hookIndexForAlgorithm(
            finding.algorithm(), finding.details().get("decision_basis"));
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
            projected.algorithm(),
            projected.message(),
            projected.confidence() >= 90 ? "high" : "medium");
    String sinkPayload = redactFindingDetails(projected.details());
    // When willBlock is false (monitor mode or advisory rule), adjudication cannot alter the
    // immediate action: route to non-blocking async observe (202) off the remote model RTT.
    SemanticDecisionEngine.Outcome outcome =
        SemanticDecisionEngine.adjudicateFinding(
            cfg,
            hookIdx,
            projected.algorithm(),
            sinkPayload,
            toRequestInfo(projected.request()),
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

  private static boolean evaluateDeclarative(
      DeclarativeRuleEngine engine,
      AgentRuntime.ControlState state,
      int hookIndex,
      String hookName,
      String operation,
      String sinkPayload,
      RequestContext request,
      boolean mayRedirect) {
    if (AgentOwnIo.active()
        || !state.detectionEnabled()
        || Thread.currentThread() instanceof Warmup.Worker) {
      return false;
    }
    long started = System.nanoTime();
    RequestContext effectiveRequest = request != null ? request : OhMyRaspHooks.currentRequest();
    boolean inReq = effectiveRequest != null && effectiveRequest.active();
    DeclarativeRule.Context ctx =
        new DeclarativeRule.Context(
            sinkPayload,
            inReq,
            inReq ? effectiveRequest.method() : "",
            inReq ? effectiveRequest.uri() : "",
            inReq ? effectiveRequest.query() : "",
            inReq ? effectiveRequest.headers() : Map.of(),
            inReq ? effectiveRequest.inputParameters() : Map.of(),
            inReq ? effectiveRequest.body() : "",
            null,
            null);
    String nativeUri = inReq ? effectiveRequest.containerUri() : null;
    boolean requestLine = hookIndex == SemanticConfig.HOOK_REQUEST && !"HttpServlet.requestBody".equals(operation);
    DeclarativeRule.Context container = nativeUri == null ? null : ctx.withUri(nativeUri, requestLine);
    if (nativeUri != null && engine.needsWrapperUri(hookIndex)) {
      ctx = ctx.withUri(RequestHooks.policyUri(effectiveRequest), requestLine, effectiveRequest.uriCaptureGeneration());
    }
    DeclarativeRule.Match match = engine.evaluate(hookIndex, ctx, container, state.snapshot());
    if (match == null) {
      return false;
    }
    if (hookIndex == SemanticConfig.HOOK_REQUEST && inReq
        && !RequestHooks.dispatch().firstRequestRule(state.generation(), match.ruleId, RequestHooks.dispatch().servletRequest())) return true;
    Map<String, String> details = new LinkedHashMap<>();
    details.put("decision_basis", "declarative_rule");
    if (inReq && nativeUri != null && (match.rule.needsUri || match.rule.containerUri)
        && !"HttpServlet.requestBody".equals(operation)) {
      details.put("uri_source", match.rule.containerUri ? "container" : "wrapper");
      details.put("container_uri", io.ohmyrasp.agent.http.TomcatDispatchUri.eventPath(nativeUri));
      if (engine.needsWrapperUri(hookIndex) && ctx.uriObserved) {
        details.put("request_uri", io.ohmyrasp.agent.http.TomcatDispatchUri.eventPath(ctx.requestUri));
      }
    }
    sinkPayload = match.rule.containerUri ? container.argument : ctx.argument;
    details.put("operation", operation == null ? "" : operation);
    if (!"HttpServlet.requestBody".equals(operation) && sinkPayload != null && !sinkPayload.isEmpty()) {
      details.put(
          "payload",
          sinkPayload.length() <= 1200 ? sinkPayload : sinkPayload.substring(0, 1200));
    }
    Detection detection =
        new Detection(
            Instant.now(),
            hookName,
            match.ruleId,
            match.blocksByRule ? "block" : "log",
            match.confidence,
            match.message,
            effectiveRequest,
            details);
    HookEmission.emitDeclarative(detection, match.blocksByRule, match.outsideRequest, mayRedirect, started);
    return true;
  }

  private static void probe(
      int hookIndex,
      String hookName,
      String ruleId,
      String operation,
      String sinkPayload,
      RequestContext request) {
    probe(hookIndex, hookName, ruleId, operation, sinkPayload, request, true);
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
        || Thread.currentThread() instanceof Warmup.Worker) {
      return;
    }
    if (!state.detectionEnabled() || !state.isAlgorithmEnabled(ruleId)) {
      return;
    }
    long genBefore = state.generation();
    RequestContext effectiveRequest = request != null ? request : OhMyRaspHooks.currentRequest();
    boolean inReq = effectiveRequest != null && effectiveRequest.active();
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
            effectiveRequest,
            Map.of("decision_basis", "semantic_decision_model"));
    io.ohmyrasp.agent.policy.PolicyEvaluation policyEval =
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
            toRequestInfo(effectiveRequest),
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
            effectiveRequest,
            details);
    if (outcome.shouldBlock()) {
      HookEmission.emit(Optional.of(detection), null, mayRedirect);
    } else {
      HookEmission.emitAdvisoryLog(detection);
    }
  }

  private static SemanticRequestTrace currentRequestTrace(
      long stateGeneration, boolean sameRequestAsCurrentThread) {
    if (!sameRequestAsCurrentThread) {
      return null;
    }
    ServletDispatchScope<RequestContext, Object> dispatch = RequestHooks.dispatch();
    if (!dispatch.inRequest()) {
      return null;
    }
    Object existing = dispatch.semanticTrace();
    if (existing instanceof SemanticRequestTrace trace) {
      trace.ensureGeneration(stateGeneration);
      return trace;
    }
    SemanticRequestTrace created = new SemanticRequestTrace(stateGeneration);
    dispatch.setSemanticTrace(created);
    return created;
  }

  private static SemanticContext.RequestInfo toRequestInfo(RequestContext req) {
    if (req == null || !req.active()) {
      return null;
    }
    // Enforce the same body-derived redaction boundary as HookEmission.publicView: if the request
    // carried a body or form-body-derived parameters, project to publicEnvelope() so body-derived
    // parameter values never leave the JVM to an external scorer.
    RequestBody currentBody = RequestBodyCapture.current();
    boolean bodied = req.bodyDerived() || (currentBody != null && currentBody.version() > 0);
    RequestContext safeReq = bodied ? req.publicEnvelope() : req;
    Map<String, String> flatParams = new LinkedHashMap<>();
    if (!bodied) {
      for (Map.Entry<String, List<String>> e : safeReq.parameters().entrySet()) {
        if (e.getKey() == null) {
          continue;
        }
        List<String> vals = e.getValue();
        if (vals != null && !vals.isEmpty()) {
          flatParams.put(e.getKey(), String.join(",", vals));
        }
      }
    }
    String contentType = "";
    for (Map.Entry<String, String> h : safeReq.headers().entrySet()) {
      if ("content-type".equalsIgnoreCase(h.getKey())) {
        contentType = h.getValue();
        break;
      }
    }
    return new SemanticContext.RequestInfo(
        safeReq.method(),
        safeReq.uri(),
        safeReq.query(),
        contentType,
        "",
        safeReq.headers(),
        flatParams);
  }

  private static String redactFindingDetails(Map<String, String> details) {
    if (details == null || details.isEmpty()) {
      return "";
    }
    StringBuilder sb = new StringBuilder(128);
    sb.append('{');
    boolean first = true;
    for (Map.Entry<String, String> e : details.entrySet()) {
      if (e.getKey() == null) {
        continue;
      }
      if (!first) {
        sb.append(", ");
      }
      first = false;
      String key = e.getKey();
      String val = EventRedactor.redactDetail(key, e.getValue());
      sb.append(key).append('=').append(val == null ? "" : val);
    }
    sb.append('}');
    return sb.toString();
  }
}
