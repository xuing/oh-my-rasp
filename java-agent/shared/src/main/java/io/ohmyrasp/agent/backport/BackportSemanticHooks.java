package io.ohmyrasp.agent.backport;

import static io.ohmyrasp.agent.backport.BackportEventWriter.appendEvent;
import static io.ohmyrasp.agent.backport.BackportEventWriter.decide;
import static io.ohmyrasp.agent.backport.BackportEventWriter.line;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.CURRENT_REQUEST;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.DISPATCH;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.requestHeader;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.requestQuery;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.requestUri;
import static io.ohmyrasp.agent.backport.BackportEventWriter.invokeServlet;
import static io.ohmyrasp.agent.backport.BackportEventWriter.stringValue;

import io.ohmyrasp.agent.backport.BackportHooks.Finding;
import io.ohmyrasp.agent.backport.BackportRequestHooks.RequestSnapshot;
import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.decision.Decision;
import io.ohmyrasp.agent.decision.DecisionCore;
import io.ohmyrasp.agent.decision.DeclarativeRule;
import io.ohmyrasp.agent.decision.DeclarativeRuleEngine;
import io.ohmyrasp.agent.http.BodyEvidence;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.semantic.SemanticBrokerClient;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import io.ohmyrasp.agent.semantic.SemanticContext;
import io.ohmyrasp.agent.semantic.SemanticDecisionEngine;
import io.ohmyrasp.agent.semantic.SemanticHookSupport;
import io.ohmyrasp.agent.semantic.SemanticRequestTrace;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Optional semantic decision-model hook delegates across all 11 semantic entry points on the
 * backport (JDK 8/11/17) lines.
 *
 * <p>Uses explicit unprefixed {@code new Finding("<id>", ...)} calls so {@code rule_catalogue.py}
 * discovers all 11 canonical rule IDs consistently with the primary engine. Plain Java 8 with zero
 * {@code invokedynamic}.
 */
final class BackportSemanticHooks {
  private static final SemanticBrokerClient.OwnIoGuard OWN_IO_GUARD =
      new SemanticBrokerClient.OwnIoGuard() {
        @Override
        public boolean enter() {
          return RaspRuntime.enterOwnIo();
        }

        @Override
        public void exit(boolean entered) {
          RaspRuntime.exitOwnIo(entered);
        }
      };

  private BackportSemanticHooks() {}

  /** Single volatile-read fast check so disabled hooks allocate nothing and touch no servlet APIs. */
  static boolean isActive() {
    ControlSnapshot control = RaspRuntime.controlSnapshot();
    return control.decisionModel.enabled || control.declarativeRules.isActive();
  }

  static void probeCommand(String operation, String command) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(SemanticConfig.HOOK_COMMAND, "command_semantic_decision", operation, command);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "command_semantic_decision",
            confidenceOf(outcome),
            messageOf("command", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "command execution");
  }

  static void probeDeserialization(String operation, String target) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(
            SemanticConfig.HOOK_DESERIALIZATION,
            "deserialization_semantic_decision",
            operation,
            target);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "deserialization_semantic_decision",
            confidenceOf(outcome),
            messageOf("deserialization", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "deserialization");
  }

  static void probeExpression(String operation, String expression) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(
            SemanticConfig.HOOK_EXPRESSION,
            "expression_semantic_decision",
            operation,
            expression);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "expression_semantic_decision",
            confidenceOf(outcome),
            messageOf("expression", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "expression evaluation");
  }

  static void probeFileUpload(String operation, String filename) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(
            SemanticConfig.HOOK_FILEUPLOAD,
            "fileUpload_semantic_decision",
            operation,
            filename);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "fileUpload_semantic_decision",
            confidenceOf(outcome),
            messageOf("fileupload", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "file upload");
  }

  static void probeJndi(String operation, String lookup) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(SemanticConfig.HOOK_JNDI, "jndi_semantic_decision", operation, lookup);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "jndi_semantic_decision",
            confidenceOf(outcome),
            messageOf("jndi", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "JNDI lookup");
  }

  static void probeReadFile(String operation, String path) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(SemanticConfig.HOOK_READFILE, "readFile_semantic_decision", operation, path);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "readFile_semantic_decision",
            confidenceOf(outcome),
            messageOf("readfile", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "file read");
  }

  static void probeRequestBody(String payload, Object servletRequest, boolean formBody) {
    ControlSnapshot control = RaspRuntime.controlSnapshot();
    if (control.declarativeRules.hasHook(SemanticConfig.HOOK_REQUEST)) {
      // A form body's fields are the request's parameters: the declarative match reports and blocks exactly as
      // the deterministic form-body findings of the same route do (HttpServlet.service, sticky denial).
      evaluateDeclarative(control, SemanticConfig.HOOK_REQUEST,
          formBody ? "HttpServlet.service" : "HttpServlet.requestBody", payload, servletRequest,
          formBody ? FORM_BODY_ARGUMENT : SUPPLIED_ARGUMENT);
    }
  }

  static void probeRequest(String operation, Object servletRequest, boolean modelOnMiss) {
    // Fast path: single atomic snapshot read before ANY ThreadLocal.get() or servlet access.
    ControlSnapshot control = RaspRuntime.controlSnapshot();
    if (control.declarativeRules.hasHook(SemanticConfig.HOOK_REQUEST)) {
      if (evaluateDeclarative(
          control, SemanticConfig.HOOK_REQUEST, operation, "", servletRequest,
          servletRequest == null ? SUPPLIED_ARGUMENT : REQUEST_LINE_ARGUMENT)) {
        return;
      }
    }
    SemanticConfig cfg = control.decisionModel;
    if (!modelOnMiss || !cfg.enabled
        || !cfg.isHookEnabled(SemanticConfig.HOOK_REQUEST)
        || !cfg.runsOnSuspiciousMiss()) {
      return;
    }
    if (RaspRuntime.inOwnIo() || SemanticBrokerClient.inEvaluation()) {
      return;
    }
    if (!control.detectionEnabled()
        || !DecisionCore.isAlgorithmEnabled(
            control, "request_semantic_decision", "semantic_decision_model")) {
      return;
    }
    long genBefore = control.generation;
    SemanticContext.RequestInfo reqInfo = buildRequestInfoSafe(servletRequest);
    String payload =
        reqInfo == null
            ? ""
            : SemanticHookSupport.buildRequestPayload(reqInfo.method, reqInfo.uri, reqInfo.query);
    boolean inReq = DISPATCH.inRequest();
    boolean canBlock =
        control.blockingAllowed(RaspRuntime.legacyBlockFlag())
            && OutsideRequest.mayBlock(OutsideRequest.CONTEXT, inReq, control.outsideRequestBlocks);
    SemanticRequestTrace trace = currentRequestTrace(genBefore);
    SemanticDecisionEngine.Outcome outcome =
        SemanticDecisionEngine.evaluateSuspiciousMiss(
            cfg,
            SemanticConfig.HOOK_REQUEST,
            operation,
            payload,
            reqInfo,
            OWN_IO_GUARD,
            canBlock,
            trace,
            genBefore);
    if (RaspRuntime.controlSnapshot().generation != genBefore) {
      return;
    }
    if (!outcome.shouldEmit()) {
      return;
    }
    Finding finding =
        new Finding(
            "request_semantic_decision",
            confidenceOf(outcome),
            messageOf("request", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "HTTP request");
  }

  static void probeSql(String operation, String sql) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(SemanticConfig.HOOK_SQL, "sql_semantic_decision", operation, sql);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "sql_semantic_decision",
            confidenceOf(outcome),
            messageOf("sql", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "SQL statement");
  }

  static void probeSsrf(String operation, String target) {
    probeSsrf(operation, target, true);
  }

  static void probeSsrf(String operation, String target, boolean allowWorkerRequestLookup) {
    if (!allowWorkerRequestLookup) {
      // Async HTTP exchange whose originating request cannot be established on this worker thread:
      // skip request-dependent evaluation so another request's URI/attribution is never mixed in.
      return;
    }
    SemanticDecisionEngine.Outcome outcome =
        evaluate(SemanticConfig.HOOK_SSRF, "ssrf_semantic_decision", operation, target);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "ssrf_semantic_decision",
            confidenceOf(outcome),
            messageOf("ssrf", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "outbound network request");
  }

  static void probeWriteFile(String operation, String path) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(SemanticConfig.HOOK_WRITEFILE, "writeFile_semantic_decision", operation, path);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "writeFile_semantic_decision",
            confidenceOf(outcome),
            messageOf("writefile", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "file write");
  }

  static void probeXxe(String operation, String target) {
    SemanticDecisionEngine.Outcome outcome =
        evaluate(SemanticConfig.HOOK_XXE, "xxe_semantic_decision", operation, target);
    if (outcome == null) {
      return;
    }
    Finding finding =
        new Finding(
            "xxe_semantic_decision",
            confidenceOf(outcome),
            messageOf("xxe", outcome),
            "decision_probability",
            outcome.formattedProbability(),
            "semantic_decision_model");
    emitSemanticFinding(finding, outcome, operation, "XML entity resolution");
  }

  static Decision adjudicate(Finding finding, Decision base) {
    return adjudicate(finding, base, false, true);
  }

  static Decision adjudicate(
      Finding finding, Decision base, boolean heldRequest, boolean sameThreadRequest) {
    // Fast path: single atomic snapshot read before ANY ThreadLocal.get() or servlet access.
    ControlSnapshot control = RaspRuntime.controlSnapshot();
    SemanticConfig cfg = control.decisionModel;
    if (!cfg.enabled) {
      return base;
    }
    if (finding == null
        || base == null
        || base.suppressed()
        || finding.algorithm.endsWith("_semantic_decision")
        || RaspRuntime.inOwnIo()
        || SemanticBrokerClient.inEvaluation()) {
      return base;
    }
    int hookIdx = hookIndexForAlgorithm(finding.algorithm, finding.decisionBasis);
    if (hookIdx < 0 || !cfg.isHookEnabled(hookIdx)) {
      return base;
    }
    // Never read another request's servlet context or trace when adjudicating an operation carried
    // asynchronously from an earlier request on a worker thread.
    SemanticContext.RequestInfo reqInfo =
        sameThreadRequest ? buildRequestInfoSafe(DISPATCH.servletRequest()) : null;
    String reqUri = reqInfo == null ? null : reqInfo.uri;
    if (!cfg.uriPermitted(reqUri)) {
      return base;
    }
    long genBefore = control.generation;
    SemanticRequestTrace trace = sameThreadRequest ? currentRequestTrace(genBefore) : null;
    if (!cfg.runsOnAdjudicateFindings()) {
      if (trace != null) {
        trace.recordBreadcrumb(
            genBefore,
            hookIdx,
            finding.algorithm,
            base.blocks() ? SemanticRequestTrace.VERDICT_BLOCK : SemanticRequestTrace.VERDICT_LOG,
            null);
      }
      return base;
    }
    // Project body-derived findings cleanly before semantic egress (matching BackportEventWriter
    // publicFinding, including CARRIED_BODY for async exchanges originating from a bodied request).
    boolean hasBody =
        BackportProcessNetworkHooks.requestHasBody() || BackportEventWriter.CARRIED_BODY.get() != null;
    String safeMessage = hasBody ? BodyEvidence.fixedMessage(finding.algorithm) : finding.message;
    String redactedDetail =
        hasBody ? "" : EventRedactor.redactDetail(finding.detailKey, finding.detailValue);
    SemanticContext.FindingInfo info =
        new SemanticContext.FindingInfo(
            finding.algorithm,
            safeMessage,
            finding.confidence >= 90 ? "high" : "medium");
    boolean canBlock = base.blocks();
    SemanticDecisionEngine.Outcome outcome =
        SemanticDecisionEngine.adjudicateFinding(
            cfg,
            hookIdx,
            finding.algorithm,
            redactedDetail,
            reqInfo,
            info,
            OWN_IO_GUARD,
            canBlock,
            trace,
            genBefore);
    // Discard superseded adjudication and re-validate directly via DecisionCore against the latest
    // snapshot on any state change (preserving heldRequest evidence without re-entering adjudicate).
    ControlSnapshot latest = RaspRuntime.controlSnapshot();
    if (latest.generation != genBefore) {
      return DecisionCore.decide(
          DecisionCore.Finding.uncontrolled(finding.algorithm, finding.decisionBasis),
          latest,
          DecisionCore.RequestEvidence.forBackport(
              heldRequest || (sameThreadRequest && DISPATCH.inRequest()),
              RaspRuntime.inOwnIo(),
              RaspRuntime.legacyBlockFlag()));
    }
    if (canBlock && outcome.verdict == SemanticDecisionEngine.VERDICT_ALLOW && !outcome.degraded) {
      return Decision.log(base.canonicalAlgorithm, base.scope);
    }
    return base;
  }

  static int hookIndexForAlgorithm(String algorithm, String decisionBasis) {
    return SemanticHookSupport.hookIndexForAlgorithm(algorithm, decisionBasis);
  }

  private static SemanticDecisionEngine.Outcome evaluate(
      int hookIndex, String ruleId, String operation, String sinkPayload) {
    // Fast path: single atomic snapshot read before ANY ThreadLocal.get() or DISPATCH access.
    ControlSnapshot control = RaspRuntime.controlSnapshot();
    if (control.declarativeRules.hasHook(hookIndex)) {
      if (evaluateDeclarative(control, hookIndex, operation, sinkPayload, null, SUPPLIED_ARGUMENT)) {
        return null;
      }
    }
    SemanticConfig cfg = control.decisionModel;
    if (!cfg.enabled || !cfg.isHookEnabled(hookIndex) || !cfg.runsOnSuspiciousMiss()) {
      return null;
    }
    if (RaspRuntime.inOwnIo() || SemanticBrokerClient.inEvaluation()) {
      return null;
    }
    if (!control.detectionEnabled()
        || !DecisionCore.isAlgorithmEnabled(control, ruleId, "semantic_decision_model")) {
      return null;
    }
    long genBefore = control.generation;
    boolean inReq = DISPATCH.inRequest();
    boolean canBlock =
        control.blockingAllowed(RaspRuntime.legacyBlockFlag())
            && OutsideRequest.mayBlock(OutsideRequest.CONTEXT, inReq, control.outsideRequestBlocks);
    SemanticRequestTrace trace = currentRequestTrace(genBefore);
    SemanticContext.RequestInfo reqInfo = buildRequestInfoSafe(DISPATCH.servletRequest());
    SemanticDecisionEngine.Outcome outcome =
        SemanticDecisionEngine.evaluateSuspiciousMiss(
            cfg,
            hookIndex,
            operation,
            sinkPayload,
            reqInfo,
            OWN_IO_GUARD,
            canBlock,
            trace,
            genBefore);
    if (RaspRuntime.controlSnapshot().generation != genBefore) {
      return null;
    }
    return outcome.shouldEmit() ? outcome : null;
  }

  private static SemanticRequestTrace currentRequestTrace(long stateGeneration) {
    if (!DISPATCH.inRequest()) {
      return null;
    }
    Object existing = DISPATCH.semanticTrace();
    if (existing instanceof SemanticRequestTrace) {
      SemanticRequestTrace trace = (SemanticRequestTrace) existing;
      trace.ensureGeneration(stateGeneration);
      return trace;
    }
    SemanticRequestTrace created = new SemanticRequestTrace(stateGeneration);
    DISPATCH.setSemanticTrace(created);
    return created;
  }

  /**
   * Collects request metadata inside both {@code IN_EVAL} and {@code RaspRuntime.ownIo} so any
   * instrumented servlet getters invoked reflectively never trigger recursive hook evaluations.
   */
  private static SemanticContext.RequestInfo buildRequestInfoSafe(Object servletRequest) {
    boolean enteredEval = SemanticBrokerClient.enterEvaluation();
    if (!enteredEval) {
      return null;
    }
    boolean enteredOwnIo = RaspRuntime.enterOwnIo();
    try {
      return buildRequestInfo(servletRequest);
    } finally {
      RaspRuntime.exitOwnIo(enteredOwnIo);
      SemanticBrokerClient.exitEvaluation(true);
    }
  }

  private static void emitSemanticFinding(
      Finding finding, SemanticDecisionEngine.Outcome outcome, String operation, String label) {
    Decision decision = decide(finding, DISPATCH.inRequest());
    if (decision.suppressed()) {
      return;
    }
    boolean willBlock = outcome.shouldBlock() && decision.blocks();
    appendEvent(finding, operation, willBlock ? "block" : "log");
    if (willBlock) {
      throw line().block(
          "OhMyRASP " + line().displayName + " semantic decision model blocked " + label);
    }
  }

  private static SemanticContext.RequestInfo buildRequestInfo(Object servletRequest) {
    RequestSnapshot snap = CURRENT_REQUEST.get();
    if (servletRequest == null && snap == null) {
      return null;
    }
    String method = servletRequest == null ? "" : stringValue(invokeServlet(servletRequest, "getMethod"));
    String uri = servletRequest == null ? "" : requestUri(servletRequest);
    String query = servletRequest == null ? "" : requestQuery(servletRequest);
    String contentType = servletRequest == null ? "" : requestHeader(servletRequest, "Content-Type");
    String remoteAddr = servletRequest == null ? "" : stringValue(invokeServlet(servletRequest, "getRemoteAddr"));
    Map<String, String> params = new LinkedHashMap<String, String>();
    // Omit form-body-derived parameters when the request carried a body (matching primary publicEnvelope).
    boolean hasBody = BackportProcessNetworkHooks.requestHasBody();
    if (!hasBody && snap != null && snap.entryParameters != null) {
      for (Map.Entry<?, ?> e : snap.entryParameters.entrySet()) {
        if (e.getKey() == null) {
          continue;
        }
        String k = String.valueOf(e.getKey());
        Object v = e.getValue();
        if (v instanceof String[]) {
          String[] arr = (String[]) v;
          if (arr.length > 0 && arr[0] != null) {
            params.put(k, arr[0]);
          }
        } else if (v != null) {
          params.put(k, String.valueOf(v));
        }
      }
    }
    return new SemanticContext.RequestInfo(
        method, uri, query, contentType, remoteAddr, null, params);
  }

  private static final int SUPPLIED_ARGUMENT = 0;
  private static final int REQUEST_LINE_ARGUMENT = 1;
  private static final int FORM_BODY_ARGUMENT = 2;

  private static boolean evaluateDeclarative(
      ControlSnapshot control,
      int hookIndex,
      String operation,
      String sinkPayload,
      Object explicitServletRequest,
      int operand) {
    DeclarativeRuleEngine engine = control.declarativeRules;
    if (!engine.hasHook(hookIndex) || RaspRuntime.inOwnIo() || !control.detectionEnabled()) {
      return false;
    }
    long started = System.nanoTime();
    boolean inReq = explicitServletRequest != null || DISPATCH.inRequest();
    Object receiver = explicitServletRequest != null ? explicitServletRequest : DISPATCH.servletRequest();
    String nativeUri = io.ohmyrasp.agent.http.TomcatDispatchUri.forRequest(receiver);
    boolean needWrapper = engine.needsWrapperUri(hookIndex);
    DeclarativeRule.Context observed = buildDeclarativeContextSafe(
        sinkPayload, inReq, receiver, operand, needWrapper);
    DeclarativeRule.Context container = nativeUri == null ? null
        : observed.withUri(nativeUri, operand == REQUEST_LINE_ARGUMENT);
    DeclarativeRule.Match match = engine.evaluate(hookIndex, observed, container, control);
    if (match == null) {
      return false;
    }
    if (hookIndex == SemanticConfig.HOOK_REQUEST && !DISPATCH.firstRequestRule(
        control.generation, match.ruleId, explicitServletRequest)) return true;
    int scope = OutsideRequest.scopeHere(OutsideRequest.family(match.ruleId), "declarative_rule", inReq);
    boolean willBlock =
        match.blocksByRule
            && control.blockingAllowed(RaspRuntime.legacyBlockFlag())
            && (inReq || (match.outsideRequest && control.outsideRequestBlocks))
            && OutsideRequest.mayBlock(scope, inReq, control.outsideRequestBlocks);
    boolean formBodyStream = operand == FORM_BODY_ARGUMENT;
    DeclarativeRule.Context ctx = match.rule.containerUri ? container : observed;
    String[] paths = null;
    if (inReq && nativeUri != null && (match.rule.needsUri || match.rule.containerUri)
        && !formBodyStream && !"HttpServlet.requestBody".equals(operation)) {
      String source = match.rule.containerUri ? "container" : "wrapper";
      String path = io.ohmyrasp.agent.http.TomcatDispatchUri.eventPath(nativeUri);
      paths = needWrapper ? new String[] {"uri_source", source, "container_uri", path,
          "request_uri", io.ohmyrasp.agent.http.TomcatDispatchUri.eventPath(observed.requestUri)}
          : new String[] {"uri_source", source, "container_uri", path};
    }
    Finding finding =
        new Finding(
            match.ruleId,
            match.confidence,
            match.message,
            "payload",
            BackportEventWriter.abbreviate(
                formBodyStream || "HttpServlet.requestBody".equals(operation) ? "" : ctx.argument, 1200),
            "declarative_rule", null, paths);
    io.ohmyrasp.agent.telemetry.RuleTimer.recordDeclarative(match.ruleId, willBlock, System.nanoTime() - started);
    appendEvent(finding, operation, willBlock ? "block" : "log");
    if (willBlock) {
      RuntimeException block = line().block(formBodyStream
          ? "OhMyRASP " + line().displayName + " blocked suspicious request path"
          : "OhMyRASP "
              + line().displayName
              + " declarative rule "
              + match.ruleId
              + " blocked "
              + match.hookName);
      if (formBodyStream) {
        BackportRequestHooks.noteBlock(block);
      }
      throw block;
    }
    return true;
  }

  private static DeclarativeRule.Context buildDeclarativeContextSafe(
      String sinkPayload, boolean inReq, Object servletRequest, int operand, boolean needWrapper) {
    boolean enteredOwnIo = RaspRuntime.enterOwnIo();
    try {
      String method = "";
      String uri = "";
      String query = "";
      Map<String, String> headers = Collections.<String, String>emptyMap();
      Map<String, List<String>> params = Collections.<String, List<String>>emptyMap();
      List<String> flatValues = null;
      String rawBody = "";
      if (inReq) {
        if (servletRequest != null) {
          method = stringValue(invokeServlet(servletRequest, "getMethod"));
          uri = needWrapper ? requestUri(servletRequest) : null;
          query = requestQuery(servletRequest);
          headers = BackportRequestClassifier.readRequestHeaders(servletRequest);
        }
        RequestBodySnapshot body = BackportRequestBody.current();
        RequestSnapshot snap = CURRENT_REQUEST.get();
        if (snap != null) {
          flatValues = snap.inputValues();
          Map<?, ?> inputs = body == null ? snap.entryParameters
              : BackportRequestBody.withParameters(snap.entryParameters, body.values());
          if (inputs != null && !inputs.isEmpty()) {
            params = new LinkedHashMap<String, List<String>>();
            for (Map.Entry<?, ?> entry : inputs.entrySet()) {
              if (entry.getKey() == null) {
                continue;
              }
              List<String> values = new ArrayList<String>();
              BackportRequestHooks.collectParameterValues(values, entry.getValue());
              params.put(String.valueOf(entry.getKey()), values);
            }
          }
        }
        if (body != null && body.text() != null) {
          rawBody = body.text();
        }
      }
      // The combined argument and the field predicates must describe the same servlet observation.
      String argument = operand == REQUEST_LINE_ARGUMENT
          ? SemanticHookSupport.buildRequestPayload(method, uri, query)
          : sinkPayload;
      return new DeclarativeRule.Context(
          argument, inReq, method, uri, query, headers, params, rawBody, flatValues, null);
    } finally {
      RaspRuntime.exitOwnIo(enteredOwnIo);
    }
  }

  private static int confidenceOf(SemanticDecisionEngine.Outcome outcome) {
    return SemanticHookSupport.confidenceOf(outcome);
  }

  private static String messageOf(String hookName, SemanticDecisionEngine.Outcome outcome) {
    return SemanticHookSupport.messageOf(hookName, outcome);
  }
}
