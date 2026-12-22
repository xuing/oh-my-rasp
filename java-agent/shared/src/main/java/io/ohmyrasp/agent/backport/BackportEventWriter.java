package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.decision.BackgroundObservation;
import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.decision.Decision;
import io.ohmyrasp.agent.decision.DecisionCore;
import io.ohmyrasp.agent.file.ModuleCache;
import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.http.ServletContracts;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import io.ohmyrasp.agent.http.BodyEvidence;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.MultipartFilename;
import java.lang.reflect.Method;
import java.net.URL;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.*;
import static io.ohmyrasp.agent.backport.BackportRequestClassifier.*;
import static io.ohmyrasp.agent.backport.BackportSqlHooks.*;
import static io.ohmyrasp.agent.backport.BackportFileHooks.*;
import static io.ohmyrasp.agent.backport.BackportProcessNetworkHooks.*;
import static io.ohmyrasp.agent.backport.BackportDeserExpressionHooks.*;
import io.ohmyrasp.agent.backport.BackportRequestHooks.RequestOrigin;
import io.ohmyrasp.agent.backport.BackportRequestHooks.RequestSnapshot;

/** Shared event formatting, dedup state, redaction, and tiny utilities for the backport hooks. */
final class BackportEventWriter {
  // When this thread last logged a finding (System.nanoTime), in slot 0: outside a request a repeat is
  // suppressed only within REPEAT_WINDOW_NANOS of it. One array per thread, so the hot path allocates nothing.
  static final ThreadLocal<long[]> LAST_LOGGED_AT =
      new ThreadLocal<long[]>() {
        @Override
        protected long[] initialValue() {
          return new long[1];
        }
      };

  static {
    BackportLine.initialise(
        BackportSemanticHooks.class,
        io.ohmyrasp.agent.semantic.SemanticConfig.class,
        io.ohmyrasp.agent.semantic.SuspiciousPrefilter.class,
        io.ohmyrasp.agent.semantic.SemanticContext.class,
        io.ohmyrasp.agent.semantic.SemanticContext.RequestInfo.class,
        io.ohmyrasp.agent.semantic.SemanticContext.FindingInfo.class,
        io.ohmyrasp.agent.semantic.SemanticBrokerClient.class,
        io.ohmyrasp.agent.semantic.SemanticBrokerClient.BrokerResponse.class,
        io.ohmyrasp.agent.semantic.SemanticDecisionEngine.class,
        io.ohmyrasp.agent.semantic.SemanticDecisionEngine.Outcome.class,
        io.ohmyrasp.agent.decision.DeclarativeRule.class,
        io.ohmyrasp.agent.decision.DeclarativeRule.Condition.class,
        io.ohmyrasp.agent.decision.DeclarativeRule.Context.class,
        io.ohmyrasp.agent.decision.DeclarativeRule.Match.class,
        io.ohmyrasp.agent.decision.DeclarativeRuleEngine.class,
        io.ohmyrasp.agent.sql.JdbcCodeLoadingRules.class,
        io.ohmyrasp.agent.rules.general.SessionIdRules.class,
        io.ohmyrasp.agent.rules.general.CallbackDomain.class,
        io.ohmyrasp.agent.rules.general.CommandDestination.class,
        io.ohmyrasp.agent.net.OutboundUrlRules.class,
        io.ohmyrasp.agent.rules.general.ExpressionSyntax.class,
        io.ohmyrasp.agent.file.GeneratedScriptRules.class,
        io.ohmyrasp.agent.http.InputCorrelation.class,
        io.ohmyrasp.agent.rules.request.HttpRequestInput.class,
        io.ohmyrasp.agent.rules.request.RequestRuleMatch.class,
        io.ohmyrasp.agent.rules.request.RequestTextUtil.class,
        io.ohmyrasp.agent.rules.request.RequestTextUtil.JsonStringField.class,
        io.ohmyrasp.agent.rules.request.RequestTextUtil.JsonStringToken.class,
        io.ohmyrasp.agent.rules.request.RequestCredentialRules.class,
        io.ohmyrasp.agent.rules.request.RequestExpressionRules.class,
        io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules.class,
        io.ohmyrasp.agent.rules.request.SharedRequestEvaluator.class);
  }

  private BackportEventWriter() {}

  static final ThreadLocal<String> LAST_LOGGED_REQUEST = new ThreadLocal<String>();

  static final long REPEAT_WINDOW_NANOS = 1000000000L;

  static final ThreadLocal<String> LAST_LOGGED_COMMAND = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_FILE_READ = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_FILE_WRITE = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_FILE_UPLOAD = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_URL = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_ARCHIVE = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_JDBC = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_SQL_IDENTIFIER = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_BASE64 = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_SCRIPT = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_JEXL = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_EL = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_XPATH = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_JAVA_COMPILE = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_JMX = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_XML_DECODER = new ThreadLocal<String>();

  static final ThreadLocal<String> LAST_LOGGED_XXE = new ThreadLocal<String>();

  /**
   * Whether a monitored finding repeats the last value its kind logged on this thread and is not written again.
   * Inside a request it does until the request ends. Outside a request, where nothing ever clears the values (a
   * background worker), it does only within a second of the thread's last logged finding.
   */
  static boolean repeats(String value, String previous) {
    if (!value.equals(previous)) {
      return false;
    }
    return DISPATCH.inRequest() || System.nanoTime() - LAST_LOGGED_AT.get()[0] < REPEAT_WINDOW_NANOS;
  }

  /**
   * Forgets the last value this thread logged for each kind of finding. A monitored finding is logged once until a
   * different value is logged, which suppresses an immediate repeat inside one request; across requests, which a
   * worker thread serves one after another, the same attack is logged again. Called when the outermost request
   * enters and when it exits.
   */
  static void forgetLoggedValues() {
    LAST_LOGGED_REQUEST.remove();
    LAST_LOGGED_COMMAND.remove();
    LAST_LOGGED_FILE_READ.remove();
    LAST_LOGGED_FILE_WRITE.remove();
    LAST_LOGGED_FILE_UPLOAD.remove();
    LAST_LOGGED_URL.remove();
    LAST_LOGGED_ARCHIVE.remove();
    LAST_LOGGED_JDBC.remove();
    LAST_LOGGED_SQL_IDENTIFIER.remove();
    LAST_LOGGED_BASE64.remove();
    LAST_LOGGED_SCRIPT.remove();
    LAST_LOGGED_JEXL.remove();
    LAST_LOGGED_EL.remove();
    LAST_LOGGED_XPATH.remove();
    LAST_LOGGED_JAVA_COMPILE.remove();
    LAST_LOGGED_JMX.remove();
    LAST_LOGGED_XML_DECODER.remove();
    LAST_LOGGED_XXE.remove();
  }

  static String uriScheme(String value) {
    int colon = value.indexOf(':');
    if (colon <= 0 || colon > 24) {
      return "";
    }
    String scheme = value.substring(0, colon).toLowerCase(Locale.ROOT);
    for (int i = 0; i < scheme.length(); i++) {
      char ch = scheme.charAt(i);
      if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.')) {
        return "";
      }
    }
    return scheme;
  }

  static Object invoke(Object target, String methodName) {
    if (target == null) {
      return null;
    }
    try {
      return target.getClass().getMethod(methodName).invoke(target);
    } catch (Exception ignored) {
      try {
        Method method = target.getClass().getDeclaredMethod(methodName);
        method.setAccessible(true);
        return method.invoke(target);
      } catch (Exception alsoIgnored) {
        return null;
      }
    }
  }

  static Object invokeServlet(Object request, String methodName) {
    if (request == null) return null;
    Class<?> api = ServletContracts.of(request);
    if (api == request.getClass()) return invoke(request, methodName);
    try {
      return api.getMethod(methodName).invoke(request);
    } catch (java.lang.reflect.InvocationTargetException failure) {
      Throwable cause = failure.getCause();
      if (line().isBlock(cause)) throw (RuntimeException) cause;
      return null;
    } catch (ReflectiveOperationException | SecurityException ignored) {
      return null;
    }
  }

  static String invokeString(Object target, String methodName) {
    return stringValue(invoke(target, methodName));
  }

  static String stringValue(Object value) {
    return value == null ? "" : String.valueOf(value);
  }

  static byte[] decodeBase64OrEmpty(String value) {
    try {
      return Base64.getDecoder().decode(value);
    } catch (IllegalArgumentException ignored) {
      return new byte[0];
    }
  }

  static byte[] decodeBase64UrlOrEmpty(String value) {
    try {
      return Base64.getUrlDecoder().decode(value);
    } catch (IllegalArgumentException ignored) {
      return new byte[0];
    }
  }

  static List<String> stackTraceClassNames() {
    StackTraceElement[] stack = Thread.currentThread().getStackTrace();
    List<String> names = new ArrayList<String>(stack.length);
    for (int i = 0; i < stack.length; i++) {
      names.add(stack[i].getClassName());
    }
    return names;
  }

  static String joinList(List<String> values) {
    StringBuilder builder = new StringBuilder();
    if (values == null) {
      return "";
    }
    for (String value : values) {
      if (value == null || value.trim().length() == 0) {
        continue;
      }
      if (builder.length() > 0) {
        builder.append(' ');
      }
      builder.append(value.trim());
    }
    return builder.toString();
  }

  static String abbreviate(String value, int maxLength) {
    if (value == null) {
      return "";
    }
    if (value.length() <= maxLength) {
      return value;
    }
    return value.substring(0, maxLength) + "...";
  }

  static String lower(String value) {
    return value == null ? "" : value.toLowerCase(Locale.ROOT);
  }

  /** The line's id of a rule family: {@code java8_} and the family on the Java 8 line. */
  static String rule(String family) {
    return line().rulePrefix.concat(family);
  }

  /** The installed line. Read where used, not while this class initialises: a hook may run before the line starts. */
  static BackportLine line() {
    return BackportLine.current();
  }

  /**
   * True until the line's start has committed (its entry class turns {@link HookActivation} on after the start line
   * is written), and again from the first step of undoing a start that failed. Every hook entry returns at once while
   * it is true, doing nothing and throwing nothing: an instrumented class, or code that reaches these classes before
   * the line's entry class has started them, must never see an exception from the agent. The runtime is always
   * started before the flag turns on, and its configuration stays readable after an undo stopped it, so a hook that
   * passed this check while an undo runs finishes with the configuration it started with.
   */
  static boolean inactive() {
    return HookActivation.inactive();
  }

  static void recordRuleTiming(String algorithm, boolean blocked, long startedNanos) {
    if (algorithm != null) {
      RuleTimer.record(algorithm, blocked, Math.max(0L, System.nanoTime() - startedNanos));
    }
  }

  static void recordRuleTiming(int ordinal, boolean blocked, long startedNanos) {
    if (ordinal >= 0) {
      RuleTimer.record(ordinal, blocked, Math.max(0L, System.nanoTime() - startedNanos));
    }
  }

  /**
   * Whether {@code finding} blocks, with the thread's request as its only request evidence: see
   * {@link #shouldBlock(Finding, boolean)}.
   */
  static boolean shouldBlock(Finding finding) {
    return shouldBlock(finding, false);
  }

  /**
   * Computes the unified enforcement decision for {@code finding} via {@link DecisionCore},
   * combining mode, per-algorithm switches (canonical ID or alias), own I/O, and
   * {@link OutsideRequest} scope in one read of the active control snapshot.
   */
  static Decision decide(Finding finding, boolean heldRequest) {
    if (finding == null) {
      return Decision.suppress("", OutsideRequest.CONTEXT);
    }
    ControlSnapshot control = RaspRuntime.controlSnapshot();
    boolean requestEvidence = heldRequest || (onItsRequest() && DISPATCH.inRequest());
    Decision decision =
        DecisionCore.decide(
            DecisionCore.Finding.uncontrolled(finding.algorithm, finding.decisionBasis),
            control,
            DecisionCore.RequestEvidence.forBackport(
                requestEvidence, RaspRuntime.inOwnIo(), RaspRuntime.legacyBlockFlag()));
    return BackportSemanticHooks.adjudicate(finding, decision, heldRequest);
  }

  /**
   * Whether {@code finding} blocks: blocking is allowed, the algorithm is enabled, and its block
   * scope allows it, by the one definition both engines use ({@link DecisionCore} /
   * {@link OutsideRequest}).
   */
  static boolean shouldBlock(Finding finding, boolean heldRequest) {
    return decide(finding, heldRequest).blocks();
  }

  /**
   * Whether a runtime repair (a bounds check, a safe display) applies: whenever blocking is
   * allowed. A repair is no finding, so {@code outside_request} does not apply to it.
   */
  static boolean repairEnabled() {
    return RaspRuntime.blockingAllowed(RaspRuntime.legacyBlockFlag());
  }

  static void appendEvent(Finding finding, String hook, String action) {
    appendEvent(finding, hook, action, null);
  }

  static void appendEvent(Finding finding, String hook, String action, String resolvedAddress) {
    appendEvent(finding, hook, action, resolvedAddress, -1);
  }

  /**
   * Records a detection. Nothing that fails while the event is built or written leaves this method,
   * so a caller that has decided to block always reaches its throw; only the event is lost.
   */
  static void appendEvent(Finding finding, String hook, String action, String resolvedAddress, int argc) {
    if (finding == null
        || !DecisionCore.isAlgorithmEnabled(
            RaspRuntime.controlSnapshot(), finding.algorithm, finding.decisionBasis)) {
      return;
    }
    LAST_LOGGED_AT.get()[0] = System.nanoTime();
    try {
      writeDetection(finding, hook, action, resolvedAddress, argc);
    } catch (Throwable reportingFailure) {
      // The caller's decision stands.
    }
  }

  static boolean defaultBackground() {
    return !DISPATCH.inRequest() && CURRENT_REQUEST.get() == null && CARRIED.get() == null
        && !RequestBodyCapture.active() && RaspRuntime.controlSnapshot().usesDefaultRules();
  }

  static void writeDetection(Finding finding, String hook, String action, String resolvedAddress, int argc) {
    if (RaspRuntime.detectionOff()) return;
    ControlSnapshot control = RaspRuntime.controlSnapshot();
    if (!DecisionCore.isAlgorithmEnabled(control, finding.algorithm, finding.decisionBasis)) {
      return;
    }
    // The public finding first, then the URL credentials in its detail (a JDBC URL a pool configured). Without a
    // body the detail is as the rule wrote it and the credentials are removed from it. With a body publicFinding
    // matches the operand to the inputs as the application built it and replaces the detail with an allow-list;
    // BodyEvidence removes the credentials from the one name and value it shows, before it cuts them.
    finding = withoutUrlCredentials(publicFinding(finding));
    boolean module = "log".equals(action) && "deployment_artifact".equals(finding.decisionBasis)
        && "file_script_write".equals(OutsideRequest.family(finding.algorithm)) && defaultBackground()
        && finding.extra != null && finding.extra.length == 2 && "member".equals(finding.extra[0])
        && "path".equals(finding.detailKey) && ModuleCache.MESSAGE.equals(finding.message);
    boolean observation = module || ("log".equals(action) && "fileUpload_multipart_html".equals(finding.algorithm)
        && MultipartFilename.HTML_NAME.equals(finding.decisionBasis) && control.usesDefaultRules());
    boolean copy = finding.extra != null && finding.extra.length == 2 && "file_operation".equals(finding.extra[0])
        && "Files.copy".equals(finding.extra[1]) && "path".equals(finding.detailKey);
    // An unverified local archive still generates a detection. Its operation metadata
    // describes a background file sink and must not turn it into a request finding.
    boolean localArchive = ModuleCache.LOCAL_MESSAGE.equals(finding.message)
        && "path".equals(finding.detailKey) && "deployment_artifact".equals(finding.decisionBasis)
        && "file_script_write".equals(OutsideRequest.family(finding.algorithm))
        && finding.extra != null && finding.extra.length == 4 && "member".equals(finding.extra[0])
        && "file_operation".equals(finding.extra[2]) && ModuleCache.LOCAL_OPERATION.equals(finding.extra[3]);
    boolean background = BackgroundObservation.eligible(control,
        (finding.extra != null && !copy && !localArchive) || DISPATCH.inRequest() || CURRENT_REQUEST.get() != null
            || CARRIED.get() != null || RequestBodyCapture.active(),
        action, finding.algorithm, finding.decisionBasis, finding.detailValue, argc);
    if (finding.extra != null) resolvedAddress = null; // derived from an operand a body may have supplied
    String logPath = RaspRuntime.resolveLogPath();
    String remoteAddr = remoteAddr();
    String event =
        "{"
            + (observation ? "\"event\":\"ohmyrasp-observation\"," : "\"event\":\"ohmyrasp-detection\",")
            + "\"timestamp\":"
            + System.currentTimeMillis()
            + ","
            + "\"hook\":\""
            + json(hook)
            + "\","
            + "\"algorithm\":\""
            + json(finding.algorithm)
            + "\","
            + "\"action\":\""
            + (observation ? "observe" : json(action))
            + "\","
            + (background ? "\"evidence_scope\":\"background\"," : "")
            + "\"confidence\":"
            + finding.confidence
            + ","
            + "\"message\":\""
            + json(finding.message)
            + "\","
            + (remoteAddr.isEmpty() ? "" : "\"request\":{\"remote_addr\":\"" + json(remoteAddr) + "\"},")
            + "\"details\":{\""
            + json(finding.detailKey)
            + "\":\""
            + json(finding.detailValue)
            + "\""
            + extraDetails(finding.extra)
            + (argc < 0 ? "" : ",\"process_operation\":\"ProcessImpl.start\",\"argument_count\":\"" + argc + "\"")
            + (resolvedAddress == null ? "" : ",\"resolved_address\":\"" + json(resolvedAddress) + "\"")
            + (finding.policyDigest != null && DISPATCH.deliveredPart(MultipartFilename.receiver())
                ? ",\"multipart_source\":\"active_request_lookup\"" : "")
            + (finding.policyDigest == null ? "" : ",\"archive_policy_sha256\":\"" + finding.policyDigest + "\"")
            + (finding.decisionBasis == null ? "" : ",\"decision_basis\":\"" + json(module ? ModuleCache.BASIS : finding.decisionBasis) + "\"")
            + "}"
            + "}";
    RaspRuntime.writeEvent(logPath, event);
  }

  /** Scrubs URL/JNDI/JDBC credentials, SQL literal passwords, and OS command secrets from a finding. */
  static Finding withoutUrlCredentials(Finding finding) {
    String cleanMessage = EventRedactor.redactMessage(finding.message);
    String cleanDetail = EventRedactor.redactDetail(finding.detailKey, finding.detailValue);
    String[] cleanExtra = finding.extra;
    if (finding.extra != null && finding.extra.length > 0) {
      for (int i = 0; i + 1 < finding.extra.length; i += 2) {
        String key = finding.extra[i];
        String val = finding.extra[i + 1];
        String scrubbed = EventRedactor.redactDetail(key, val);
        if (scrubbed != val && (val == null || !val.equals(scrubbed))) {
          if (cleanExtra == finding.extra) {
            cleanExtra = finding.extra.clone();
          }
          cleanExtra[i + 1] = scrubbed;
        }
      }
    }
    boolean messageSame = cleanMessage == finding.message
        || (cleanMessage != null && cleanMessage.equals(finding.message));
    boolean detailSame = cleanDetail == finding.detailValue
        || (cleanDetail != null && cleanDetail.equals(finding.detailValue));
    if (messageSame && detailSame && cleanExtra == finding.extra) {
      return finding;
    }
    return new Finding(finding.algorithm, finding.confidence, cleanMessage, finding.detailKey, cleanDetail,
        finding.decisionBasis, finding.policyDigest, cleanExtra, finding.parameter);
  }

  /** {@code finding} with its operand as a kind and a length: that of a compiler task a request left to another thread. */
  static Finding detachedOperand(Finding finding) {
    String operand = BodyEvidence.operand(finding.detailKey, Collections.singletonList(finding.detailValue));
    return new Finding(finding.algorithm, finding.confidence, BodyEvidence.fixedMessage(finding.algorithm),
        BodyEvidence.OPERAND, operand == null ? "" : operand, finding.decisionBasis, finding.policyDigest, new String[0],
        finding.parameter);
  }

  /**
   * The finding as an event carries it. On a request with a body (see requestHasBody) or
   * an operation carried from one, it is built from an allow-list (see BodyEvidence): the rule's fields and
   * decision basis, a fixed message, the one input field it matched (with its value when the detail holds it), and
   * its detail as a kind and a length; any other finding is as the rule made it. When this fails, the detail and message are dropped.
   */
  static Finding publicFinding(Finding finding) {
    try {
      RequestOrigin carried = CARRIED.get();
      if (!requestHasBody() && (carried == null || !carried.bodied)) return finding;
      // The name of an uploaded file is what its rule decided on, and all that the agent knows of an unread form.
      RequestSnapshot request = CURRENT_REQUEST.get();
      if (request != null && request.parameterSource != null && "filename".equals(finding.detailKey)) return finding;
      List<String> operands = finding.detailValue == null ? Collections.<String>emptyList()
          : Collections.singletonList(finding.detailValue);
      List<String> extra = new ArrayList<String>();
      for (int i = 0; finding.extra != null && i + 1 < finding.extra.length; i += 2) {
        if (BodyEvidence.SHOWN.contains(finding.extra[i])) Collections.addAll(extra, finding.extra[i], finding.extra[i + 1]);
      }
      String[] input = BodyEvidence.matched(onItsRequest() ? requestFields() : null, finding.parameter, operands);
      if (input != null) {
        Collections.addAll(extra, BodyEvidence.INPUT_FIELD, input[0]);
        if (input[1] != null) Collections.addAll(extra, BodyEvidence.INPUT_VALUE, input[1]);
      }
      String operand = BodyEvidence.operand(finding.detailKey, operands);
      return new Finding(finding.algorithm, finding.confidence, BodyEvidence.fixedMessage(finding.algorithm),
          BodyEvidence.OPERAND, operand == null ? "" : operand, finding.decisionBasis, finding.policyDigest,
          extra.toArray(new String[0]), null);
    } catch (Throwable failure) {
      return new Finding(finding.algorithm, finding.confidence, BodyEvidence.fixedMessage(finding.algorithm),
          BodyEvidence.OPERAND, "", finding.decisionBasis, finding.policyDigest, new String[0], null);
    }
  }

  /** The inputs of this thread's request, the fields of the body it has read so far among them, or null. */
  static Map<?, ?> requestFields() {
    RequestSnapshot request = CURRENT_REQUEST.get();
    if (request == null) return null;
    RequestBody body = RequestBodyCapture.current();
    RequestBodySnapshot snapshot = body == null ? null : body.lastSnapshot();
    return snapshot == null ? request.entryParameters
        : BackportRequestBody.withParameters(request.entryParameters, snapshot.values());
  }

  /** The details of a public finding by name, as {@link #writeDetection} writes them. */
  static Map<String, String> details(Finding finding) {
    Map<String, String> details = new HashMap<String, String>();
    details.put(finding.detailKey, finding.detailValue);
    for (int i = 0; finding.extra != null && i + 1 < finding.extra.length; i += 2) {
      details.put(finding.extra[i], finding.extra[i + 1]);
    }
    if (finding.policyDigest != null) details.put("archive_policy_sha256", finding.policyDigest);
    if (finding.decisionBasis != null) details.put("decision_basis", finding.decisionBasis);
    return details;
  }

  /** The extra detail pairs of a public finding, as JSON members after the first. */
  static String extraDetails(String[] extra) {
    if (extra == null || extra.length == 0) return "";
    StringBuilder out = new StringBuilder();
    for (int i = 0; i + 1 < extra.length; i += 2) {
      out.append(",\"").append(json(extra[i])).append("\":\"").append(json(extra[i + 1])).append('"');
    }
    return out.toString();
  }

  /**
   * Set while a finding of an operation a request started is decided and recorded, on whatever thread runs it: its
   * event is built as on that request.
   */
  static final ThreadLocal<RequestOrigin> CARRIED = new ThreadLocal<RequestOrigin>();

  /**
   * Whether the finding this thread decides or records belongs to the request the thread serves. That of an operation
   * another request started does not, and nothing of this request may be read for it.
   */
  static boolean onItsRequest() {
    RequestOrigin carried = CARRIED.get();
    return carried == null || carried.startedIn(CURRENT_REQUEST.get());
  }

  /** The peer of the request a finding belongs to, or "": the carried request's before this thread's. */
  static String remoteAddr() {
    RequestOrigin carried = CARRIED.get();
    if (carried != null) return carried.remoteAddr;
    RequestSnapshot request = CURRENT_REQUEST.get();
    return request == null ? "" : request.remoteAddr;
  }

  static boolean hasText(String value) {
    return value != null && value.trim().length() > 0;
  }

  static String json(String value) {
    StringBuilder builder = new StringBuilder(value.length() + 16);
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      switch (ch) {
        case '"':
          builder.append("\\\"");
          break;
        case '\\':
          builder.append("\\\\");
          break;
        case '\b':
          builder.append("\\b");
          break;
        case '\f':
          builder.append("\\f");
          break;
        case '\n':
          builder.append("\\n");
          break;
        case '\r':
          builder.append("\\r");
          break;
        case '\t':
          builder.append("\\t");
          break;
        default:
          if (ch < 0x20) {
            builder.append(String.format("\\u%04x", Integer.valueOf(ch)));
          } else {
            builder.append(ch);
          }
      }
    }
    return builder.toString();
  }
}
