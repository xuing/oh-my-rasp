package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.http.ServletContracts;
import io.ohmyrasp.agent.file.ArchiveEntryContext;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.product.spark.SparkSubmitRole;
import io.ohmyrasp.agent.http.ServletSubmitRole;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.ServletDispatchScope;
import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.net.HttpTransportObservation;
import io.ohmyrasp.agent.sql.SqlStatement;
import java.lang.reflect.Array;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import io.ohmyrasp.agent.backport.BackportHooks.Finding;
import static io.ohmyrasp.agent.backport.BackportHooks.LAST_LOGGED_AT;
import static io.ohmyrasp.agent.backport.BackportHooks.REMOTE_JNDI_LOOKUP;
import static io.ohmyrasp.agent.backport.BackportEventWriter.*;
import static io.ohmyrasp.agent.backport.BackportRequestClassifier.*;
import static io.ohmyrasp.agent.backport.BackportSqlHooks.*;
import static io.ohmyrasp.agent.backport.BackportFileHooks.*;
import static io.ohmyrasp.agent.backport.BackportProcessNetworkHooks.*;
import static io.ohmyrasp.agent.backport.BackportDeserExpressionHooks.*;

/** HTTP request admission, dispatch scope, request-body tracking, and Spark/YARN/DataEase hooks. */
final class BackportRequestHooks {
  private static final int ORD_REQUEST_PATH_CONFUSION =
      RuleIds.ordinalOf("request_path_confusion");
  private static final int ORD_REQUEST_REMOTE_JOB =
      RuleIds.ordinalOf("request_remote_job_submission");
  private static final int ORD_REQUEST_JWT_FAILURE =
      RuleIds.ordinalOf("request_jwt_verification_failure");

  private BackportRequestHooks() {}

  static final ThreadLocal<List<String>> CURRENT_REQUEST_URLS =
      new ThreadLocal<List<String>>();

  static final ThreadLocal<RequestSnapshot> CURRENT_REQUEST =
      new ThreadLocal<RequestSnapshot>();

  /** Set while the deferred parameter hook itself reads the parameter map: its return is not another access. */
  static final ThreadLocal<Object> READING_DEFERRED_PARAMETERS = new ThreadLocal<Object>();
  static final ThreadLocal<java.util.List<Object>> PARAMETER_RECEIVERS =
      new ThreadLocal<java.util.List<Object>>() {
        @Override
        protected java.util.List<Object> initialValue() {
          return io.ohmyrasp.agent.http.AccessorReceivers.newList();
        }
      };
  /**
   * The sticky denial of the servlet request being classified: set only by the request classification of
   * form-body parameters (the accessor-adoption route and the form-body stream route), thrown into every later
   * instrumented parameter accessor and body read of the dispatch, nested forwards and includes included, and
   * dropped when the outermost dispatch exits.
   */
  static final ThreadLocal<int[]> PARAMETER_ACCESS_DEPTH =
      new ThreadLocal<int[]>() {
        @Override
        protected int[] initialValue() {
          return new int[1];
        }
      };

  static final ArchiveEntryContext ARCHIVE_ENTRY = new ArchiveEntryContext();

  static final ServletDispatchScope<RequestSnapshot, List<String>> DISPATCH =
      new ServletDispatchScope<RequestSnapshot, List<String>>(CURRENT_REQUEST, CURRENT_REQUEST_URLS, ARCHIVE_ENTRY);

  static void beforeHttpRequest(Object request) {
    if (inactive()) return;
    beforeHttpRequest(request, false, false);
  }

  static void beforeContainerRequest(Object request) {
    if (inactive()) return;
    beforeHttpRequest(request, true, false);
  }

  static void beforeHttpRequest(Object request, boolean beforeServlet, boolean genericService) {
    long started = System.nanoTime();
    boolean outermost = !DISPATCH.inRequest();
    if (outermost) {
      PARAMETER_ACCESS_DEPTH.get()[0] = 0;
      PARAMETER_RECEIVERS.get().clear();
      RequestBodyCapture.clearParameterDenial();
      forgetLoggedValues();
    }
    if (beforeServlet) DISPATCH.enterContainer(request);
    else DISPATCH.enter(request, genericService);
    RequestBodyCapture.dispatchEntered();
    try {
      try {
        beforeHttpRequestImpl(request, beforeServlet);
        DISPATCH.enteredApplication();
        RequestBodyCapture.applicationEntered(outermost, request, !RaspRuntime.detectionOff());
      } finally {
        RaspRuntime.sampleLatency((System.nanoTime() - started) / 1000L);
      }
    } catch (RuntimeException | Error failure) {
      exitRequest();
      throw failure;
    }
  }

  /** Leaves one servlet dispatch; leaving the outermost one forgets what this thread logged during the request. */
  static void exitRequest() {
    DISPATCH.exit();
    boolean ended = !DISPATCH.inRequest();
    RequestBodyCapture.dispatchExited(ended);
    if (ended) {
      RequestBodyCapture.clearParameterDenial();
      forgetLoggedValues();
    }
  }

  // ---- request body: what the application's own read calls returned (RequestBodyVisitor injects these) ----
  // None of these throws to the application but the line's block: a read after a block on its request's body
  // throws that block again, and a read whose recording completes a body state with a blocking finding throws it.

  static Object enterBodyRead(Object source) {
    if (inactive()) return null;
    RuntimeException sticky = RequestBodyCapture.parameterDenial();
    if (sticky != null && READING_DEFERRED_PARAMETERS.get() == null) throw sticky;
    try {
      return RequestBodyCapture.enter(source);
    } catch (RuntimeException denied) {
      if (line().isBlock(denied)) throw denied;
      return null;
    } catch (Throwable ignored) {
      return null;
    }
  }

  static Object enterBodyRead(Object source, java.nio.Buffer buffer) {
    if (inactive()) return null;
    RuntimeException sticky = RequestBodyCapture.parameterDenial();
    if (sticky != null && READING_DEFERRED_PARAMETERS.get() == null) throw sticky;
    try {
      return RequestBodyCapture.enter(source, buffer);
    } catch (RuntimeException denied) {
      if (line().isBlock(denied)) throw denied;
      return null;
    } catch (Throwable ignored) {
      return null;
    }
  }

  /** The read threw; the rewritten method throws the same throwable on after this returns (it never throws). */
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

  static void exitBodyRead(int result, Object token, java.nio.ByteBuffer buffer) {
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

  static void exitBodyChars(int result, Object token, java.nio.CharBuffer buffer) {
    if (RequestBodyCapture.exitCharBuffer(result, token, buffer)) bodyCompleted();
  }

  static void exitBodyLine(String result, Object token) {
    if (RequestBodyCapture.exitLine(result, token)) bodyCompleted();
  }

  /** The read completed the body: decide the request rules on it, inside the application's read call. */
  static void bodyCompleted() {
    try {
      settleBody();
    } catch (RuntimeException failure) {
      if (line().isBlock(failure)) throw failure;
    } catch (Throwable ignored) {
      // Recording and deciding never fail the application's read.
    }
  }

  /**
   * The URLs the current request supplies, its body's included, after deciding a body state no decision has seen.
   * The body's are derived from the current body state each time (cached per state), not kept in the dispatch's
   * slot, so that a nested dispatch's exit does not restore a list without them.
   */
  static List<String> requestUrls() {
    settleBody();
    List<String> own = CURRENT_REQUEST_URLS.get();
    RequestBody body = RequestBodyCapture.current();
    RequestBodySnapshot snapshot = body == null ? null : body.lastSnapshot();
    if (snapshot == null) return own;
    BodyState state = BodyState.of(body);
    if (state.urlsOf != snapshot) {
      state.urls = requestControlledUrls(BackportRequestBody.withParameters(null, snapshot.values()));
      state.urlsOf = snapshot;
    }
    if (state.urls.isEmpty()) return own;
    if (own == null || own.isEmpty()) return state.urls;
    List<String> joined = new ArrayList<String>(own);
    for (String url : state.urls) {
      if (joined.size() >= 16) break;
      if (!joined.contains(url)) joined.add(url);
    }
    return joined;
  }

  /** The request input of the current request, after deciding a body state no decision has seen yet. */
  static RequestSnapshot currentRequest() {
    settleBody();
    return CURRENT_REQUEST.get();
  }

  /**
   * Decides the request rules on a body state this dispatch has not decided: the rules that read parameters read
   * the body's names and values with the request's own (and the body's alone, so that a parameter's match does
   * not hide a body field's), as on the primary line. Every new finding is reported once per request and
   * dispatch; the one finding the servlet entry reported for the request without its body is not reported again.
   * A state counts as decided once its evaluation completed (or blocked); one that failed is decided again at the
   * next hook, within the request's budget of {@link RequestBody#MAX_EVALUATIONS} evaluations. The event is built
   * from structured evidence only (see publicFinding). A block throws from here, and every later read of the
   * request's body stream throws it again.
   */
  static void settleBody() {
    RequestBody body = RequestBodyCapture.current();
    if (body == null || body.version() == 0) return;
    RequestSnapshot request = CURRENT_REQUEST.get();
    if (request == null) return;
    RequestBodySnapshot snapshot = body.snapshot();
    int decided = request.bodyDecided;
    if (snapshot == null || snapshot.version() == decided) return;
    if (RaspRuntime.detectionOff()) return;
    // In progress: a hook that this evaluation reaches does not start it again.
    request.bodyDecided = snapshot.version();
    if (!body.evaluate()) return;
    long started = System.nanoTime();
    try {
      Object servletRequest = DISPATCH.servletRequest() != null ? DISPATCH.servletRequest() : body.servletRequest();
      boolean form = snapshot.kind() == RequestBody.FORM;
      if (!form) BackportSemanticHooks.probeRequestBody(snapshot.text(), servletRequest, false);
      BodyState state = BodyState.of(body);
      Map<Object, Object> merged = BackportRequestBody.withParameters(request.entryParameters, snapshot.values());
      Map<Object, Object> bodyOnly = BackportRequestBody.withParameters(null, snapshot.values());
      List<Finding> findings = bodyFindings(servletRequest, merged, bodyOnly, snapshot.text(), request.admitted);
      if (findings.isEmpty()) {
        recordRuleTiming(ORD_REQUEST_PATH_CONFUSION, false, started);
      }
      for (Finding finding : findings) {
        if (request.hasParameterFinding(finding)) continue;
        String once = finding.algorithm + '\0' + finding.detailValue + '\0' + System.identityHashCode(request);
        if (state.reported.contains(once)) continue;
        boolean block = shouldBlock(finding);
        recordRuleTiming(finding.algorithm, block, started);
        String action = block ? "block" : "log";
        appendEvent(finding, bodyHookName(snapshot), action);
        state.reported.add(once);
        if (block) {
          RuntimeException blockEx = line().block("OhMyRASP " + line().displayName
              + (form ? " blocked suspicious request path" : " blocked a suspicious request body"));
          if (form) {
            noteBlock(blockEx);
          } else {
            RequestBodyCapture.deny(blockEx);
          }
          throw blockEx;
        }
      }
      if (form) BackportSemanticHooks.probeRequestBody(snapshot.text(), servletRequest, true);
    } catch (RuntimeException failure) {
      if (line().isBlock(failure)) {
        RequestBodyCapture.deny(failure);
        throw failure;
      }
      request.bodyDecided = decided; // not decided: the next hook decides it again, within the budget
    } catch (Throwable failure) {
      request.bodyDecided = decided;
    }
  }

  /** The hook a body's finding reports: a form body's fields are the request's parameters, which the entry
   * hook would have read had the application not read them from the stream; every other body keeps its own. */
  static String bodyHookName(io.ohmyrasp.agent.http.RequestBodySnapshot snapshot) {
    return snapshot.kind() == io.ohmyrasp.agent.http.RequestBody.FORM ? "HttpServlet.service" : "HttpServlet.requestBody";
  }

  /** What one request's body decisions keep: the findings reported, and the body's URLs for one state. */
  static final class BodyState {
    final Set<String> reported = new HashSet<String>();
    RequestBodySnapshot urlsOf;
    List<String> urls = Collections.<String>emptyList();

    static BodyState of(RequestBody body) {
      Object kept = body.engineState;
      if (kept instanceof BodyState) return (BodyState) kept;
      BodyState state = new BodyState();
      body.engineState = state;
      return state;
    }
  }

  /**
   * The findings of the request rules that read parameters, on the request's parameters with the body's and on
   * the body's alone, in the chain's order, without the one the servlet entry reported ({@code admitted}).
   * The rules that read only the request line, cookies or headers decided at the servlet entry.
   */
  static List<Finding> bodyFindings(Object request, Map<?, ?> merged, Map<?, ?> bodyOnly, Finding admitted) {
    return bodyFindings(request, merged, bodyOnly, "", admitted);
  }

  static List<Finding> bodyFindings(
      Object request, Map<?, ?> merged, Map<?, ?> bodyOnly, String bodyText, Finding admitted) {
    List<Finding> found = new ArrayList<Finding>(2);
    if (request == null) return found;
    String uri = classificationUri(request);
    if (uri.length() == 0) return found;
    String query = requestQuery(request);
    for (int rule = 0; rule < PARAMETER_RULES; rule++) {
      Finding withBody = parameterRule(rule, request, uri, query, merged);
      if (withBody != null && !sameFinding(admitted, withBody)) found.add(withBody);
      Finding ofBody = parameterRule(rule, request, uri, query, bodyOnly);
      if (ofBody != null && !sameFinding(admitted, ofBody) && !sameFinding(withBody, ofBody)) found.add(ofBody);
    }
    String safeBody = bodyText == null ? "" : bodyText;
    List<io.ohmyrasp.agent.rules.request.RequestRuleMatch> sharedMerged =
        io.ohmyrasp.agent.rules.request.SharedRequestEvaluator.evaluateAll(
            buildHttpRequestInput(request, uri, query, merged, safeBody));
    for (int i = 0; i < sharedMerged.size(); i++) {
      Finding candidate = toFinding(sharedMerged.get(i));
      if (!sameFinding(admitted, candidate) && !containsFinding(found, candidate)) {
        found.add(candidate);
      }
    }
    List<io.ohmyrasp.agent.rules.request.RequestRuleMatch> sharedBody =
        io.ohmyrasp.agent.rules.request.SharedRequestEvaluator.evaluateAll(
            buildHttpRequestInput(request, uri, query, bodyOnly, safeBody));
    for (int i = 0; i < sharedBody.size(); i++) {
      Finding candidate = toFinding(sharedBody.get(i));
      if (!sameFinding(admitted, candidate) && !containsFinding(found, candidate)) {
        found.add(candidate);
      }
    }
    return found;
  }

  private static boolean containsFinding(List<Finding> found, Finding candidate) {
    for (int i = 0; i < found.size(); i++) {
      if (sameFinding(found.get(i), candidate)) {
        return true;
      }
    }
    return false;
  }

  static final int PARAMETER_RULES = 5;

  /** The rules of classifyHttpRequest that read parameters, in its order. */
  static Finding parameterRule(int rule, Object request, String uri, String query, Map<?, ?> parameters) {
    switch (rule) {
      case 0: return classifyTypedPayloadDeserializationRequest(parameters, uri);
      case 1: return classifyDebugProcessLaunchRequest(request, uri, query, parameters);
      case 2: return classifyOgcFilterSqlInjectionRequest(parameters, uri);
      case 3: return classifyTemplateSourceRequest(parameters, uri);
      default: return classifyInternalForwardRequest(parameters, uri);
    }
  }

  static boolean sameFinding(Finding left, Finding right) {
    return left != null && right != null && left.algorithm.equals(right.algorithm)
        && left.detailValue.equals(right.detailValue);
  }

  static void beforeHttpRequestImpl(Object request, boolean beforeServlet) {
    String method = stringValue(invokeServlet(request, "getMethod"));
    String contentType = requestHeader(request, "Content-Type");
    boolean deferBodyParameters = formContent(method, contentType);
    Object raw = deferBodyParameters ? null : invokeServlet(request, "getParameterMap");
    Map<?, ?> parameters = raw instanceof Map<?, ?> ? (Map<?, ?>) raw : ServletQueryParameters.parse(requestQuery(request));
    RequestSnapshot snapshot = new RequestSnapshot(parameters);
    snapshot.formBody = raw instanceof Map<?, ?> && formContent(method, contentType)
        && parsedFromBody(parameters, requestQuery(request));
    if (deferBodyParameters) {
      snapshot.bodyParametersPending = true;
      snapshot.parameterSource = request;
    }
    CURRENT_REQUEST.set(snapshot);
    captureRequestControlledUrls(parameters);
    if (RaspRuntime.detectionOff()) {
      return;
    }
    long started = System.nanoTime();
    Finding finding = classifyHttpRequest(request, parameters);
    if (finding == null) {
      recordRuleTiming(ORD_REQUEST_PATH_CONFUSION, false, started);
      if (BackportSemanticHooks.isActive()) {
        BackportSemanticHooks.probeRequest("HttpServlet.service", request, true);
      }
      return;
    }
    boolean block = shouldBlock(finding, request != null);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_REQUEST.get();
    snapshot.admitted = finding;
    if (block || !repeats(finding.detailValue, previous)) {
      LAST_LOGGED_REQUEST.set(finding.detailValue);
      appendEvent(finding, "HttpServlet.service", action);
    }
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious request path");
    }
    if (BackportSemanticHooks.isActive()) BackportSemanticHooks.probeRequest("HttpServlet.service", request, false);
  }

  /**
   * An alert-only request-chain match is its own log event: it never ends the first-match chain, so it is
   * emitted where the chain is consumed, with the entry's own de-duplication. It blocks only when a control
   * or an explicit rule makes it, the same decision the chain's deciding match gets.
   */
  static void logAlertOnlyRequestFinding(Finding finding) {
    if (finding == null || RaspRuntime.detectionOff()) {
      return;
    }
    long started = System.nanoTime();
    boolean block = shouldBlock(finding, true);
    recordRuleTiming(finding.algorithm, block, started);
    String previous = LAST_LOGGED_REQUEST.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_REQUEST.set(finding.detailValue);
    appendEvent(finding, "HttpServlet.service", block ? "block" : "log");
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious request path");
    }
  }

  /**
   * The request classification of this request's form-body parameters decided to block: the denial is sticky
   * for the request, because the entry block of the un-deferred agent stopped the request before the application
   * ran. Every later parameter accessor on that request or its wrapper throws the same block (see beforeParameterAccess) and
   * every later body read throws it through the recorder's own denial. Nothing is recorded outside a request,
   * and the snapshot that carries the block is dropped when the request ends, so the next request on the thread
   * is not affected.
   */
  public static void noteBlock(RuntimeException block) {
    try {
      if (DISPATCH.inRequest()) {
        RequestBodyCapture.rememberParameterDenial(DISPATCH, block);
      }
      io.ohmyrasp.agent.http.RequestBodyCapture.deny(block);
    } catch (Throwable ignored) {
      // Recording a denial never fails the operation that was blocked.
    }
  }

  /** The token of one opened accessor scope; the exits pair with it, never with the current state. */
  private static final Object PARAMETER_ACCESS_TOKEN = new Object();

  /** One application parameter-accessor call is starting. Nested container calls count until their own return. */
  static Object beforeParameterAccess(Object access) {
    if (READING_DEFERRED_PARAMETERS.get() != null) return null;
    RuntimeException sticky = RequestBodyCapture.parameterDenial(access);
    if (sticky != null) throw sticky;
    PARAMETER_ACCESS_DEPTH.get()[0]++;
    io.ohmyrasp.agent.http.AccessorReceivers.record(PARAMETER_RECEIVERS.get(), access);
    return PARAMETER_ACCESS_TOKEN;
  }

  /** The normal exit of one accessor scope: restores the depth and adopts when the outermost call closes. */
  static void afterParameterAccess(Object token) {
    exitParameterAccess(token, true);
  }

  /** The exceptional exit of one accessor scope: restores the depth only; nothing was parsed to adopt. */
  static void afterParameterAccessExceptionally(Object token) {
    exitParameterAccess(token, false);
  }

  private static void exitParameterAccess(Object token, boolean normal) {
    if (token == null) {
      return;
    }
    int[] depth = PARAMETER_ACCESS_DEPTH.get();
    if (depth[0] > 0) {
      depth[0]--;
    }
    if (depth[0] == 0 && !normal) {
      PARAMETER_RECEIVERS.get().clear();
      return;
    }
    if (depth[0] != 0 || READING_DEFERRED_PARAMETERS.get() != null) {
      return;
    }
    java.util.List<Object> receivers = new java.util.ArrayList<Object>(PARAMETER_RECEIVERS.get());
    PARAMETER_RECEIVERS.get().clear();
    // The application asked the container for this request's parameters. For a form or multipart request the entry
    // hook did not ask, because that first access consumes the body; now that the application asked, adopt the map
    // the container has just parsed and decide the request rules that read parameters.
    RequestSnapshot snapshot = CURRENT_REQUEST.get();
    if (snapshot == null || !snapshot.bodyParametersPending) {
      return;
    }
    adoptParameters(snapshot, receivers);
  }

  /**
   * Adopts the deferred body parameters of {@code snapshot}: the container has parsed them (a parameter accessor
   * the application called, or the application's own {@code getParts()}/{@code getPart()}, whose return means every
   * supported container has the form fields in its parameter map), so reading the map reads nothing new.
   */
  private static void adoptParameters(RequestSnapshot snapshot, List<Object> receivers) {
    Object source = snapshot.parameterSource;
    if (source == null) {
      return;
    }
    READING_DEFERRED_PARAMETERS.set(source);
    try {
      if (!io.ohmyrasp.agent.http.AccessorReceivers.connected(receivers, source)) return;
      snapshot.bodyParametersPending = false;
      snapshot.parameterSource = null;
      Object raw = invokeServlet(source, "getParameterMap");
      Map<?, ?> parameters = raw instanceof Map<?, ?> ? (Map<?, ?>) raw : ServletQueryParameters.parse(requestQuery(source));
      snapshot.replaceParameters(parameters);
      snapshot.formBody = formContent(stringValue(invokeServlet(source, "getMethod")), requestHeader(source, "Content-Type"))
          && parsedFromBody(parameters, requestQuery(source));
      captureRequestControlledUrls(parameters);
      if (RaspRuntime.detectionOff()) {
        return;
      }
      long started = System.nanoTime();
      List<Finding> findings = bodyFindings(source, parameters, parameters, "", snapshot.admitted);
      boolean decidingFinding = snapshot.admitted != null;
      for (int i = 0; i < findings.size(); i++) {
        Finding finding = findings.get(i);
        if (io.ohmyrasp.agent.rules.OutsideRequest.scope(
            io.ohmyrasp.agent.rules.OutsideRequest.family(finding.algorithm), finding.decisionBasis)
            != io.ohmyrasp.agent.rules.OutsideRequest.ALERT_ONLY) decidingFinding = true;
        boolean block = shouldBlock(finding, true);
        recordRuleTiming(finding.algorithm, block, started);
        String action = block ? "block" : "log";
        String previous = LAST_LOGGED_REQUEST.get();
        if (!block && repeats(finding.detailValue, previous)) {
          continue;
        }
        LAST_LOGGED_REQUEST.set(finding.detailValue);
        snapshot.parameterFinding(finding);
        appendEvent(finding, "HttpServlet.service", action);
        if (block) {
          RuntimeException denial = line().block("OhMyRASP " + line().displayName + " blocked suspicious request path");
          noteBlock(denial);
          throw denial;
        }
      }
      if (BackportSemanticHooks.isActive()) {
        BackportSemanticHooks.probeRequest("HttpServlet.service", source, !decidingFinding);
      }
    } catch (RuntimeException failure) {
      if (line().isBlock(failure)) {
        noteBlock(failure);
        throw failure;
      }
    } catch (Throwable ignored) {
      // A container or reflection failure of the agent's own lookup must not fail the application's call.
    } finally {
      READING_DEFERRED_PARAMETERS.remove();
    }
  }

  /**
   * The application's own {@code getParts()}/{@code getPart()} returned normally on {@code receiver}: the container
   * has parsed the parts, so the form fields of a multipart body are in its parameter map now. Adopts them under the
   * same connection rule a parameter accessor follows.
   */
  static void adoptAfterMultipartLookup(Object receiver) {
    if (inactive()) return;
    if (READING_DEFERRED_PARAMETERS.get() != null) {
      return;
    }
    RequestSnapshot snapshot = CURRENT_REQUEST.get();
    if (snapshot == null || !snapshot.bodyParametersPending) {
      return;
    }
    java.util.List<Object> receivers = new java.util.ArrayList<Object>(1);
    receivers.add(receiver);
    adoptParameters(snapshot, receivers);
  }

  /** Whether a container parses this request's body into parameters: a form or multipart body, not on GET or HEAD. */
  static boolean formContent(String method, String contentType) {
    if ("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method) || contentType == null) return false;
    String type = contentType.trim().toLowerCase(Locale.ROOT);
    return type.startsWith("application/x-www-form-urlencoded") || type.startsWith("multipart/");
  }

  /** Whether the container's parameters hold any name or value the query string does not: a parsed body's. */
  static boolean parsedFromBody(Map<?, ?> parameters, String query) {
    if (parameters == null || parameters.isEmpty()) return false;
    Map<String, List<String>> fromQuery = ServletQueryParameters.parse(query);
    for (Map.Entry<?, ?> parameter : parameters.entrySet()) {
      List<String> inQuery = fromQuery.get(String.valueOf(parameter.getKey()));
      List<String> values = new ArrayList<String>();
      collectParameterValues(values, parameter.getValue());
      if (inQuery == null || values.size() > inQuery.size()) return true;
    }
    return false;
  }

  static void afterHttpRequest() {
    // A dispatch entered while the runtime ran is left even when the runtime has stopped since: its request
    // state, the body recorded among it, does not stay on the thread.
    if (inactive() && !DISPATCH.inRequest()) return;
    exitRequest();
  }

  static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> requestApi) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    if (!SparkSubmitRole.denied(creation, request, requestApi)) {
      recordRuleTiming(ORD_REQUEST_REMOTE_JOB, false, started);
      return;
    }
    Finding finding = new Finding(rule("request_remote_job_submission"), 95,
        "Spark job submission lacks the deployment's required role", "operation", "handleSubmit", "required_submit_role_denied");
    // The handler holds the HTTP request: inside a request with or without a servlet frame, as on the primary.
    boolean block = shouldBlock(finding, request != null);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, "SparkRest.handleSubmit", block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked unauthorized Spark submission");
  }

  static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> requestApi) {
    if (inactive()) return;
    if (prepared == null || RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    if (!ServletSubmitRole.denied("ohmyrasp.yarn.submitRole", request, requestApi)) {
      recordRuleTiming(ORD_REQUEST_REMOTE_JOB, false, started);
      return;
    }
    Finding finding = new Finding(rule("request_remote_job_submission"), 95,
        "YARN job submission lacks the deployment's required role", "operation", "SubmitApplicationRequest.newInstance",
        "required_submit_role_denied");
    boolean block = shouldBlock(finding, request != null);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, "RMWebServices.submitApplication", block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked unauthorized YARN submission");
  }

  static void beforeDataEaseFilterContinuation(String rejection, Object request) {
    if (inactive()) return;
    if (rejection == null || RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = new Finding(rule("request_jwt_verification_failure"), 95,
        "Authentication filter continued the request after rejecting its credential",
        "exception", rejection, "rejected_token_dispatch");
    boolean block = shouldBlock(finding, request != null);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, "FilterChain.doFilter", block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked continuation after credential rejection");
  }

  static String normalizeParameterName(String name) {
    String value = lower(name == null ? "" : name);
    StringBuilder normalized = new StringBuilder(value.length());
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
        normalized.append(c);
      }
    }
    return normalized.toString();
  }

  static void collectParameterValues(List<String> values, Object value) {
    if (value == null || values.size() >= 32) {
      return;
    }
    if (value instanceof Iterable<?>) {
      for (Object item : (Iterable<?>) value) {
        if (values.size() >= 32) {
          break;
        }
        collectParameterValues(values, item);
      }
      return;
    }
    Class<?> valueClass = value.getClass();
    if (valueClass.isArray()) {
      int length = Array.getLength(value);
      for (int i = 0; i < length && values.size() < 32; i++) {
        collectParameterValues(values, Array.get(value, i));
      }
      return;
    }
    values.add(String.valueOf(value));
  }

  /** Built-in classification uses the current container route. Explicit policies retain the servlet view. */
  static String classificationUri(Object request) {
    String nativeUri = io.ohmyrasp.agent.http.TomcatDispatchUri.forRequest(request);
    if (nativeUri == null) nativeUri = io.ohmyrasp.agent.http.JettyRequestUri.forInitialRequest(request);
    return nativeUri != null ? nativeUri : requestUri(request);
  }

  static String requestUri(Object request) {
    String prior = DISPATCH.observedUri(request);
    if (prior != null) return prior;
    String uri = stringValue(invokeServlet(request, "getRequestURI"));
    if (uri.length() > 0) {
      return DISPATCH.rememberUri(request, uri);
    }
    Object requestUri = invoke(request, "getRequestUri");
    if (requestUri == null) {
      return "";
    }
    String rawPath = invokeString(requestUri, "getRawPath");
    if (rawPath.length() > 0) {
      return rawPath;
    }
    String path = invokeString(requestUri, "getPath");
    return path.length() > 0 ? path : String.valueOf(requestUri);
  }

  static String requestQuery(Object request) {
    String query = stringValue(invokeServlet(request, "getQueryString"));
    if (query.length() > 0) {
      return query;
    }
    Object requestUri = invoke(request, "getRequestUri");
    if (requestUri == null) {
      return "";
    }
    return invokeString(requestUri, "getRawQuery");
  }

  static String requestHeader(Object request, String headerName) {
    if (request == null || headerName == null) {
      return "";
    }
    Class<?> api = ServletContracts.of(request);
    try {
      Object value = api.getMethod("getHeader", String.class).invoke(request, headerName);
      return value == null ? "" : String.valueOf(value);
    } catch (Exception ignored) {
      if (api != request.getClass()) return "";
      try {
        Object value =
            request.getClass().getMethod("getHeaderString", String.class).invoke(request, headerName);
        return value == null ? "" : String.valueOf(value);
      } catch (Exception alsoIgnored) {
        try {
          Method method = request.getClass().getDeclaredMethod("getHeader", String.class);
          method.setAccessible(true);
          Object value = method.invoke(request, headerName);
          return value == null ? "" : String.valueOf(value);
        } catch (Exception thirdIgnored) {
          return "";
        }
      }
    }
  }

  static String requestAttribute(Object request, String attributeName) {
    if (request == null || attributeName == null) {
      return "";
    }
    Class<?> api = ServletContracts.of(request);
    try {
      Object value = api.getMethod("getAttribute", String.class).invoke(request, attributeName);
      return value == null ? "" : String.valueOf(value);
    } catch (Exception ignored) {
      if (api != request.getClass()) return "";
      try {
        Method method = request.getClass().getDeclaredMethod("getAttribute", String.class);
        method.setAccessible(true);
        Object value = method.invoke(request, attributeName);
        return value == null ? "" : String.valueOf(value);
      } catch (Exception alsoIgnored) {
        return "";
      }
    }
  }

  static void captureRequestControlledUrls(Map<?, ?> parameters) {
    List<String> values = requestControlledUrls(parameters);
    if (values.isEmpty()) {
      CURRENT_REQUEST_URLS.remove();
    } else {
      CURRENT_REQUEST_URLS.set(values);
    }
  }

  static List<String> requestControlledUrls(Map<?, ?> parameters) {
    List<String> urls = new ArrayList<String>();
    if (parameters == null) {
      return urls;
    }
    for (Map.Entry<?, ?> entry : parameters.entrySet()) {
      collectRequestControlledUrl(urls, String.valueOf(entry.getKey()), entry.getValue());
      if (urls.size() >= 16) {
        break;
      }
    }
    return urls;
  }

  static void collectRequestControlledUrl(List<String> urls, String name, Object value) {
    if (!isUrlParameterName(name) || value == null || urls.size() >= 16) {
      return;
    }
    Class<?> type = value.getClass();
    if (type.isArray()) {
      int length = Array.getLength(value);
      for (int i = 0; i < length && urls.size() < 16; i++) {
        addRequestControlledUrl(urls, Array.get(value, i));
      }
      return;
    }
    if (value instanceof Iterable<?>) {
      for (Object element : (Iterable<?>) value) {
        addRequestControlledUrl(urls, element);
        if (urls.size() >= 16) {
          return;
        }
      }
      return;
    }
    addRequestControlledUrl(urls, value);
  }

  static boolean isUrlParameterName(String name) {
    String lower = lower(name == null ? "" : name);
    return lower.indexOf("url") >= 0
        || lower.indexOf("uri") >= 0
        || lower.indexOf("href") >= 0
        || lower.indexOf("endpoint") >= 0
        || lower.indexOf("target") >= 0
        || lower.indexOf("callback") >= 0
        || lower.indexOf("webhook") >= 0 || lower.equals("path") || lower.equals("route");
  }

  static void addRequestControlledUrl(List<String> urls, Object value) {
    if (value instanceof String) {
      String path = (String) value;
      if (path.startsWith("/") && !path.startsWith("//") && LOOPBACK_ADMIN_PATH.matcher(path).find()) {
        if (!urls.contains(path)) urls.add(path);
        return;
      }
    }
    String archive = value instanceof String ? HttpTransportObservation.archiveAddress((String) value) : null;
    String key = urlComparisonKey(archive == null ? value : archive);
    if (key.length() > 0 && !urls.contains(key)) {
      urls.add(key);
    }
  }

  static String requestControlledUrlMatch(String key, List<String> urls) {
    if (key == null || key.length() == 0) {
      return "";
    }
    if (urls == null || urls.isEmpty()) {
      return "";
    }
    return urls.contains(key) ? key : "";
  }

  static final class RequestSnapshot {
    String lastUpload;
    // The container parsed some of the parameters from the request's body (a form or multipart body).
    boolean formBody;
    // The finding the servlet entry reported for the request, or null.
    Finding admitted;
    // The version of the body state this dispatch decided last (one snapshot per dispatch: a state decided under
    // an include is decided again for the route it returns to).
    int bodyDecided;
    Map<?, ?> entryParameters;
    List<String> sqlInputs;
    List<String> parameterValues;
    // The entry hook did not read this form or multipart body into parameters yet; the request object to read when
    // the application itself first asks for them. Cleared before the agent reads the map.
    boolean bodyParametersPending;
    Object parameterSource;
    // The block one hook of this request decided; every later parameter accessor call and body read of the
    // request throws it again. Cleared with the snapshot when the request ends.
    RuntimeException stickyBlock;
    final List<Finding> parameterFindings = new ArrayList<Finding>();
    // The parameter values with the body's added, for the body state of bodyVersion.
    private int bodyVersion = -1;
    private List<String> inputs;
    private List<String> sqlInputsWithBody;

    /** The parameter values, and the values of the body the request has read so far. */
    List<String> inputValues() {
      refresh();
      return inputs == null ? parameterValues : inputs;
    }

    /** Whether {@code sinkValue} correlates with this request's parameters or body via shared {@code InputCorrelation}. */
    boolean hasParameterIn(String sinkValue) {
      if (sinkValue == null || sinkValue.trim().isEmpty()) {
        return false;
      }
      if (io.ohmyrasp.agent.http.InputCorrelation.matchesValues(sinkValue, inputValues())) {
        return true;
      }
      RequestBodySnapshot body = BackportRequestBody.current();
      String bodyText = body == null ? "" : body.text();
      return io.ohmyrasp.agent.http.InputCorrelation.matchesAny(sinkValue, null, bodyText);
    }

    /** The inputs that may carry SQL structure, from the parameters and the body. */
    List<String> sqlInputs() {
      refresh();
      return sqlInputsWithBody == null ? sqlInputs : sqlInputsWithBody;
    }

    private void refresh() {
      RequestBodySnapshot body = BackportRequestBody.current();
      if (body == null) {
        inputs = null;
        sqlInputsWithBody = null;
        bodyVersion = -1;
        return;
      }
      if (body.version() == bodyVersion) return;
      bodyVersion = body.version();
      inputs = BackportRequestBody.withValues(parameterValues, body.values());
      sqlInputsWithBody = new ArrayList<String>(sqlInputs);
      for (String value : body.values().values()) {
        if (SqlStatement.mayControlStructure(value)) sqlInputsWithBody.add(value);
      }
    }

    RequestSnapshot(Map<?, ?> parameters) {
      replaceParameters(parameters);
    }

    /** Replaces the query-only parameters with the container's parsed map after the application asked for them. */
    void replaceParameters(Map<?, ?> parameters) {
      entryParameters = parameters;
      sqlInputs = new ArrayList<String>();
      parameterValues = new ArrayList<String>();
      if (parameters != null) {
        // Snapshot values when they reach the agent. Framework-owned parameter arrays can change later.
        for (Object value : parameters.values()) {
          if (value instanceof String[]) {
            java.util.Collections.addAll(parameterValues, (String[]) value);
          } else {
            List<String> items = new ArrayList<String>();
            collectParameterValues(items, value);
            parameterValues.addAll(items);
          }
        }
        for (String item : parameterValues) {
          if (SqlStatement.mayControlStructure(item)) {
            sqlInputs.add(item);
          }
        }
      }
      inputs = null;
      sqlInputsWithBody = null;
      bodyVersion = -1;
    }

    void parameterFinding(Finding finding) {
      if (finding != null) parameterFindings.add(finding);
    }

    boolean hasParameterFinding(Finding finding) {
      for (int i = 0; i < parameterFindings.size(); i++) {
        if (sameFinding(parameterFindings.get(i), finding)) return true;
      }
      return false;
    }
  }
}
