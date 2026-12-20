package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.decision.Decision;
import io.ohmyrasp.agent.naming.LookupRoute;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.net.HttpTransportObservation;
import io.ohmyrasp.agent.net.NetworkHost;
import io.ohmyrasp.agent.net.OutboundUrlRules;
import io.ohmyrasp.agent.process.PosixShellCommand;
import io.ohmyrasp.agent.process.WindowsShellCommand;
import io.ohmyrasp.agent.process.ProcessLaunchIndicators;
import io.ohmyrasp.agent.process.ShellControlSource;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.general.BuildActivity;
import io.ohmyrasp.agent.rules.general.CallbackDomain;
import io.ohmyrasp.agent.rules.general.CommandDestination;
import io.ohmyrasp.agent.rules.product.solr.SolrExecutableListener;
import java.net.URL;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import static io.ohmyrasp.agent.backport.BackportEventWriter.*;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.*;
import static io.ohmyrasp.agent.backport.BackportRequestClassifier.*;
import static io.ohmyrasp.agent.backport.BackportSqlHooks.*;
import static io.ohmyrasp.agent.backport.BackportFileHooks.*;
import static io.ohmyrasp.agent.backport.BackportDeserExpressionHooks.*;
import io.ohmyrasp.agent.backport.BackportRequestHooks.RequestSnapshot;

/** Process launch, JNDI, HTTP/SSRF transport, and Base64 hooks for the backport lines. */
final class BackportProcessNetworkHooks {
  static final Pattern REMOTE_JNDI_LOOKUP =
      Pattern.compile(
          "(?is)^(?:(ldap|ldaps|rmi|iiop|iiopname|corbaname|corbaloc|dns|nis)://[^\\s\\u0000]{1,2048}"
              + "|(dns|iiopname):[^/\\s\\u0000][^\\s\\u0000]{0,2047})");

  private static final int ORD_COMMAND_EXPLOIT =
      RuleIds.ordinalOf("command_execution_exploit_primitive");
  private static final int ORD_JNDI_DISABLE_ALL = RuleIds.ordinalOf("jndi_disable_all");
  private static final int ORD_SSRF_COMMON = RuleIds.ordinalOf("ssrf_common");

  private BackportProcessNetworkHooks() {}

  private static String joinArgs(String[] args) {
    if (args == null || args.length == 0) {
      return "";
    }
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < args.length; i++) {
      if (i > 0) {
        sb.append(' ');
      }
      if (args[i] != null) {
        sb.append(args[i]);
      }
    }
    return sb.toString();
  }

  static final Pattern SHELL =
      Pattern.compile(
          "(?i)(?:^|[/\\\\])(?:sh|bash|dash|ash|zsh|ksh|cmd(?:\\.exe)?|powershell(?:\\.exe)?|pwsh(?:\\.exe)?)$");

  static final Pattern EXPLOIT_COMMAND =
      Pattern.compile(
          "(?is)(?:cat\\s+/etc/(?:passwd|shadow)|/proc/self/environ|bash\\s+-i\\b|/dev/tcp/|nc\\b.{0,60}\\s-e\\s+/bin/(?:ba)?sh|curl\\b.{0,160}\\|\\s*(?:sh|bash)|wget\\b.{0,160}\\|\\s*(?:sh|bash)|\\{echo,.{10,500}\\}\\|\\{base64,-d\\})|(?:^|\\s)(?:cat|more|less|head|tail)\\s+/(?:etc/(?:passwd|shadow)|proc/self/environ)(?:\\s|$)");

  static final List<String> FILE_READERS = java.util.Arrays.asList("cat", "more", "less", "head", "tail");

  static final List<String> SENSITIVE_PATHS = java.util.Arrays.asList("/etc/passwd", "/etc/shadow", "/proc/self/environ");

  static final Pattern LOOPBACK_ADMIN_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:actuator|jolokia|manager|host-manager|admin|console|webtools|solr/admin|_cat|debug|server-status)(?:[/?#;]|$)");

  static void beforeSpringProcessStart(ProcessBuilder builder) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    if (!io.ohmyrasp.agent.rules.product.spring.SpringProcessInit.selects(builder)) {
      recordRuleTiming(ORD_COMMAND_EXPLOIT, false, started);
      return;
    }
    Finding finding = new Finding(rule("command_execution_exploit_primitive"), 95,
        "Spring dispatched an HTTP-defined initializer to ProcessBuilder.start",
        "method", "ProcessBuilder.start", "remote_bean_init_dispatch");
    Decision decision = decide(finding, false);
    if (decision.suppressed()) {
      recordRuleTiming(finding.algorithm, false, started);
      return;
    }
    recordRuleTiming(finding.algorithm, decision.blocks(), started);
    appendEvent(finding, "Spring.initMethod", decision.action);
    if (decision.blocks()) throw line().block("OhMyRASP blocked a Spring process initializer");
  }

  static void beforeProcessLaunch(String[] argv) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifyCommand(argv);
    if (finding == null) {
      recordRuleTiming(ORD_COMMAND_EXPLOIT, false, started);
      if (BackportSemanticHooks.isActive()) {
        BackportSemanticHooks.probeCommand("ProcessImpl.start", joinArgs(argv));
      }
      return;
    }
    String api = io.ohmyrasp.agent.process.ProcessLaunch.api();
    if (api == null) {
      recordRuleTiming(ORD_COMMAND_EXPLOIT, false, started);
      return;
    }
    Decision decision = decide(finding, false);
    if (decision.suppressed()) {
      recordRuleTiming(finding.algorithm, false, started);
      return;
    }
    recordRuleTiming(finding.algorithm, decision.blocks(), started);
    appendEvent(finding, api, decision.action, null, argv.length);
    if (decision.blocks()) throw line().block("OhMyRASP blocked a process launch");
  }

  static void beforeProcessEnv(java.util.Map<?, ?> environment) {
    if (inactive() || environment == null || environment.isEmpty() || RaspRuntime.detectionOff()) {
      return;
    }
    long started = System.nanoTime();
    for (java.util.Map.Entry<?, ?> entry : environment.entrySet()) {
      if (!(entry.getKey() instanceof String) || !(entry.getValue() instanceof String)) {
        continue;
      }
      String key = (String) entry.getKey();
      String value = (String) entry.getValue();
      if (value.trim().length() == 0 || !isDangerousLoaderEnv(key)) {
        continue;
      }
      String inherited = System.getenv(key);
      if (inherited == null) {
        inherited = System.getenv(key.toUpperCase(java.util.Locale.ROOT));
      }
      if (value.equals(inherited)) {
        continue;
      }
      Finding finding = new Finding(
          rule("command_execution_exploit_primitive"),
          90,
          "Dangerous dynamic loader environment variable selected for process launch",
          "env",
          abbreviate(key + "=" + value, 600),
          "loader_env_injection");
      Decision decision = decide(finding, false);
      if (decision.suppressed()) {
        recordRuleTiming(finding.algorithm, false, started);
        continue;
      }
      recordRuleTiming(finding.algorithm, decision.blocks(), started);
      appendEvent(finding, "ProcessImpl.start", decision.action);
      if (decision.blocks()) {
        throw line().block("OhMyRASP blocked a dangerous loader environment variable");
      }
    }
  }

  private static boolean isDangerousLoaderEnv(String name) {
    return "LD_PRELOAD".equalsIgnoreCase(name)
        || "LD_AUDIT".equalsIgnoreCase(name)
        || "GCONV_PATH".equalsIgnoreCase(name)
        || "DYLD_INSERT_LIBRARIES".equalsIgnoreCase(name);
  }

  static void beforeProcessBuilderStart(ProcessBuilder processBuilder) {
    if (inactive()) return;
    if (processBuilder == null) {
      return;
    }
    inspectCommand(toArray(processBuilder.command()), "ProcessBuilder.start");
  }

  static void beforeRuntimeExecString(String command) {
    if (inactive()) return;
    if (command == null) {
      return;
    }
    inspectCommand(PosixShellCommand.runtimeArguments(command), "Runtime.exec(String)");
  }

  static void beforeRuntimeExecArray(String[] command) {
    if (inactive()) return;
    inspectCommand(command, "Runtime.exec(String[])");
  }

  /** Compatibility entry for callers that explicitly supply a lookup string. */
  static void beforeJndiLookup(Object name) {
    if (inactive()) return;
    if (name instanceof String) onJndiRoute((String) name, "declared_lookup");
  }

  static void beforeJndiProviderLookup(String url, Object provider, String operation) {
    if (inactive()) return;
    if (LookupRoute.observedAtSelection(provider, url)) return;
    if (LookupRoute.isLoopbackRegistryContextInit(url, operation, DISPATCH.inRequest())) return;
    onJndiRoute(url, operation);
  }

  static void onJndiRoute(String url, String operation) {
    if (inactive()) return;
    if (url == null || operation == null || RaspRuntime.detectionOff()) return;
    if (LookupRoute.isStartupLocalJavaNamespaceFallback(url, operation, DISPATCH.inRequest())) return;
    long started = System.nanoTime();
    Finding finding = classifyJndiLookup(url, operation);
    if (finding == null) {
      recordRuleTiming(ORD_JNDI_DISABLE_ALL, false, started);
      BackportSemanticHooks.probeJndi(operation, url);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, "declared_lookup".equals(operation) ? "InitialContext.lookup" : operation, block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked a remote JNDI lookup");
  }

  static final HttpTransportObservation.Submissions<List<String>> HTTP_SUBMISSIONS =
      new HttpTransportObservation.Submissions<List<String>>();

  static void captureHttpSubmission(Object exchange, java.net.URI uri) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    List<String> urls = requestUrls();
    // A submission inside a request carries that request onto the thread that runs the exchange, whether or not
    // the request supplied a URL, as on the primary: the exchange's finding is then inside a request. One from a
    // request with a body carries that too (BodyOrigin), so the exchange's event is built as on the request.
    List<String> origin = urls != null ? urls : DISPATCH.inRequest() ? java.util.Collections.<String>emptyList() : null;
    if (origin != null && requestHasBody()) origin = new BodyOrigin(origin);
    HTTP_SUBMISSIONS.capture(exchange, origin);
    if (urls != null && uri != null && urls.contains(urlParts(uri).comparisonKey)) {
      HttpTransportObservation.selectedSubmission(exchange, uri);
    }
  }

  static void finishHttpSubmission(java.util.concurrent.CompletableFuture<?> future, Object exchange) {
    if (inactive()) return;
    HTTP_SUBMISSIONS.finishedWhen(future, exchange);
  }

  static void beforeHttpExchange(Object exchange, Object requestObject, java.net.URI uri) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff() || uri == null || !("http".equalsIgnoreCase(uri.getScheme())
        || "https".equalsIgnoreCase(uri.getScheme()))) return;
    HttpTransportObservation.bindExchange(requestObject, exchange, uri);
    inspectHttpExchange(exchange, uri, null);
  }

  static void beforeResolvedHttpExchange(Object requestObject, java.net.URI uri, java.net.InetSocketAddress address,
      java.net.InetSocketAddress proxy) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    String peer = HttpTransportObservation.directAddress(uri, address, proxy);
    if (peer != null) {
      Object exchange = HttpTransportObservation.submittedExchange(requestObject);
      if (exchange != null) inspectHttpExchange(exchange, uri, peer);
    }
  }

  static void inspectHttpExchange(Object exchange, java.net.URI uri, String peer) {
    long started = System.nanoTime();
    List<String> origin = HTTP_SUBMISSIONS.origin(exchange);
    Finding finding = classifyUrlOpen(uri, origin, peer, HttpTransportObservation.changedOrigin(exchange, uri));
    if (finding == null) {
      recordRuleTiming(ORD_SSRF_COMMON, false, started);
      if (BackportSemanticHooks.isActive()) {
        // When `origin != null`, this exchange was submitted asynchronously by a request whose
        // servlet object may not match this worker thread; never read the worker's request.
        BackportSemanticHooks.probeSsrf(
            "HTTP.acquireExchange", uri == null ? "" : uri.toString(), origin == null);
      }
      return;
    }
    // An exchange submitted inside a request carries it (origin): inside a request on whatever thread runs it.
    boolean carried = origin instanceof BodyOrigin && CARRIED_BODY.get() == null;
    if (carried) CARRIED_BODY.set(Boolean.TRUE);
    try {
      boolean block = shouldBlockCarried(finding, origin != null);
      recordRuleTiming(finding.algorithm, block, started);
      emitHttpDestination(finding, "HTTP.acquireExchange",
          peer == null ? "http_exchange_acquire" : "http_resolved_route", block, peer);
    } finally {
      if (carried) CARRIED_BODY.remove();
    }
  }

  /** Whether the request this thread serves has a body, recorded or parsed by the container. */
  static boolean requestHasBody() {
    RequestBody body = RequestBodyCapture.current();
    if (body != null && body.version() > 0) return true;
    RequestSnapshot request = CURRENT_REQUEST.get();
    return request != null && request.formBody;
  }

  /** The URLs a request with a body supplied, carried with an operation it submitted to another thread. */
  static final class BodyOrigin extends ArrayList<String> {
    private static final long serialVersionUID = 1L;

    BodyOrigin(List<String> urls) {
      super(urls);
    }
  }

  static void beforeUrlConnectionFactory(URL url) {
    if (inactive()) return;
    if (url != null && !HttpTransportObservation.isHttp(url)) beforeUrlOpen(url);
  }

  static void captureHttpRedirect(Object connection, URL to, URL from) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff() || !HttpTransportObservation.isHttp(from) || !HttpTransportObservation.isHttp(to)) return;
    List<String> inputs = requestUrls();
    HttpTransportObservation.selectedRedirect(connection, from, to, inputs != null && inputs.contains(urlComparisonKey(from)));
  }

  static void beginHttpRoute(Object client, URL url, java.net.Proxy proxy) {
    if (inactive()) return;
    HttpTransportObservation.beginRoute(client, RaspRuntime.detectionOff() ? null : url, proxy);
  }

  static void beforeHttpDial(Object client, java.net.SocketAddress destination) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    URL url = HttpTransportObservation.dialTarget(client, destination);
    if (url != null) inspectHttpTransport(client, url, false, HttpTransportObservation.peer(client, url), "http_direct_connect", HttpTransportObservation.dialingRedirect(url));
  }

  static void beforeHttpWrite(Object client, Object connection, URL url) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    String peer = HttpTransportObservation.peer(client, url);
    inspectHttpTransport(peer == null ? connection : client, url, true, peer, "http_request_write",
        HttpTransportObservation.redirected(connection, url));
  }

  static void beforeHttpTransport(Object connection, URL url, boolean write) {
    if (inactive()) return;
    inspectHttpTransport(connection, url, write, null, write ? "http_request_write" : "http_transport_acquire",
        HttpTransportObservation.redirected(connection, url));
  }

  static void inspectHttpTransport(Object connection, URL url, boolean write, String peer, String basis, boolean redirected) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifyUrlOpen(url, requestUrls(), peer, redirected);
    if (finding == null) {
      recordRuleTiming(ORD_SSRF_COMMON, false, started);
      if (BackportSemanticHooks.isActive()) {
        BackportSemanticHooks.probeSsrf(
            write ? "HTTP.writeRequest" : "HTTP.connect", url == null ? "" : url.toExternalForm());
      }
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    if (!block && HttpTransportObservation.repeated(connection, url, CURRENT_REQUEST.get(), finding.algorithm, write)) return;
    emitHttpDestination(finding, write ? "HTTP.writeRequest" : (peer == null ? "HTTP.acquireTransport" : "HTTP.connect"), basis, block, peer);
  }

  static void emitHttpDestination(Finding finding, String hook, String basis, boolean block, String peer) {
    Finding observed = new Finding(finding.algorithm, finding.confidence, finding.message,
        finding.detailKey, HttpTransportObservation.recordedAddress(finding.detailValue), basis);
    appendEvent(observed, hook, block ? "block" : "log", peer);
    if (block) throw line().block("OhMyRASP blocked an outbound HTTP destination");
  }

  static void beforeUrlOpen(Object url) {
    if (url == null || inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    boolean connecting = url instanceof java.net.URLConnection;
    String operation = connecting ? "FTP.connect" : "URL.openConnection";
    if (connecting) url = ((java.net.URLConnection) url).getURL();
    Finding finding = classifyUrlOpen(url);
    if (finding == null) {
      recordRuleTiming(ORD_SSRF_COMMON, false, started);
      if (BackportSemanticHooks.isActive()) {
        BackportSemanticHooks.probeSsrf(operation, String.valueOf(url));
      }
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_URL.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_URL.set(finding.detailValue);
    appendEvent(finding, operation, action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious URL access");
    }
  }

  static void beforeBase64Decode(
      byte[] src, int sp, int sl, boolean isURL, boolean isMIME) {
    if (inactive()) return;
    // Pure arithmetic fast path first so benign Base64 decoding never triggers
    // class initialization or allocates on the hot path.
    if (!isBase64TailUnderflowCandidate(src, sp, sl, isURL, isMIME)) {
      return;
    }
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    int length = sl - sp;
    int remainder = length & 63;
    int padding = 0;
    while (padding < 3 && src[sl - 1 - padding] == '=') {
      padding++;
    }
    Finding finding =
        new Finding(
            rule("base64_avx512_tail_underflow"),
            99,
            "Base64.Decoder.decode0 rejected x64 AVX-512 tail-underflow candidate (CVE-2026-114938)",
            "candidate",
            "length="
                + length
                + ",padding="
                + padding
                + ",remainder="
                + remainder
                + ",alphabet="
                + (isURL ? "URL-safe" : "standard")
                + ",cve=CVE-2026-114938");
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_BASE64.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_BASE64.set(finding.detailValue);
    appendEvent(finding, "Base64.Decoder.decode0", action);
    if (block) {
      throw line().block(
          "OhMyRASP " + line().displayName + " blocked Base64 x64 tail-underflow candidate");
    }
  }

  static boolean isBase64TailUnderflowCandidate(
      byte[] src, int sp, int sl, boolean isURL, boolean isMIME) {
    if (isMIME || src == null || sp < 0 || sl < sp || sl > src.length) {
      return false;
    }
    int length = sl - sp;
    if (length < 65) {
      return false;
    }
    int remainder = length & 63;
    if (remainder < 1 || remainder > 3) {
      return false;
    }
    int padding = 0;
    while (padding < 3 && src[sl - 1 - padding] == '=') {
      padding++;
    }
    if (padding < 1 || padding > 2 || padding > remainder) {
      return false;
    }
    for (int i = sp; i < sl - padding; i++) {
      int c = src[i] & 0xff;
      if (!((c >= 'A' && c <= 'Z')
          || (c >= 'a' && c <= 'z')
          || (c >= '0' && c <= '9')
          || (isURL ? (c == '-' || c == '_') : (c == '+' || c == '/')))) {
        return false;
      }
    }
    return true;
  }

  static void inspectCommand(String[] command, String hook) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifyCommand(command);
    if (finding == null) {
      recordRuleTiming(ORD_COMMAND_EXPLOIT, false, started);
      if (BackportSemanticHooks.isActive()) {
        BackportSemanticHooks.probeCommand(hook, joinArgs(command));
      }
      return;
    }
    Decision decision = decide(finding, false);
    if (decision.suppressed()) {
      recordRuleTiming(finding.algorithm, false, started);
      return;
    }
    recordRuleTiming(finding.algorithm, decision.blocks(), started);
    String action = decision.action;
    String previous = LAST_LOGGED_COMMAND.get();
    if (!decision.blocks() && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_COMMAND.set(finding.detailValue);
    appendEvent(finding, hook, action);
    if (decision.blocks()) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious command execution");
    }
  }

  static Finding classifyCommand(String[] command) {
    if (command == null || command.length == 0) {
      return null;
    }
    String joined = join(command);
    if (joined.length() == 0) {
      return null;
    }
    StackTraceElement[] stack = Thread.currentThread().getStackTrace();
    // Intrinsic stack evidence decides at once: an expression language or a deserializer reaching the process API.
    if (isExpressionLanguageRuntimeStack(stack)) {
      return new Finding(
          rule("command_execution_exploit_primitive"),
          93,
          "Dynamic expression evaluation reached a " + line().displayName + " process sink",
          "command",
          joined, "expression_evaluation");
    }
    if (isJiffleRuntimeCommandStack(stack)) {
      return new Finding(
          rule("command_execution_exploit_primitive"),
          94,
          "Jiffle runtime reached a " + line().displayName + " process sink",
          "command",
          joined, "expression_evaluation");
    }
    if (isJavaDeserializationCommandStack(stack)) {
      return new Finding(
          rule("command_execution_exploit_primitive"),
          95,
          "Java deserialization reached a " + line().displayName + " process sink",
          "command",
          joined, "object_deserialization");
    }
    if (isXStreamDeserializationCommandStack(stack)) {
      return new Finding(
          rule("command_execution_exploit_primitive"),
          94,
          "XML polymorphic deserialization reached a " + line().displayName + " process sink",
          "command",
          joined, "xml_deserialization");
    }
    // Context-dependent stack evidence (Solr's configured listener, a Groovy script, a database routine, a scheduled
    // shell job) is held: exploit-shaped arguments on the same launch are intrinsic and win, so log only cannot let
    // them through.
    String executable = command[0] == null ? "" : command[0].trim();
    boolean shell = SHELL.matcher(executable).matches();
    String firstArgument = command.length > 1 ? command[1] : "";
    Finding held = null;
    if (SolrExecutableListener.onStack(stack)) {
      held = new Finding(
          rule("command_execution_exploit_primitive"),
          93,
          "Solr RunExecutableListener reached a " + line().displayName + " process sink",
          "command",
          joined, "configured_listener");
    } else if (isGroovyScriptStack(stack)) {
      // A general-purpose script engine starts processes on purpose too: script_evaluation follows outside_request.
      // Elasticsearch's script service is the attack surface itself, so its scripts keep the context class.
      held = new Finding(
          rule("command_execution_exploit_primitive"),
          93,
          "Script evaluation reached a " + line().displayName + " process sink",
          "command",
          joined, isElasticsearchScriptStack(stack) ? "search_script_evaluation" : "script_evaluation");
    } else if (isDatabaseJavaRoutineCommandStack(stack)) {
      held = new Finding(
          rule("command_execution_exploit_primitive"),
          93,
          "Database Java routine reached a " + line().displayName + " process sink",
          "command",
          joined, "database_stack");
    } else if (shell && isSchedulerScriptExecutionStack(stack) && isScriptFilePath(firstArgument)) {
      held = new Finding(
          rule("command_execution_shell_meta"),
          90,
          "Scheduler script job reached a " + line().displayName + " shell script process sink",
          "command",
          joined, "scheduled_script");
    }
    List<String> argv = java.util.Arrays.asList(command);
    PosixShellCommand posix = PosixShellCommand.from(argv);
    WindowsShellCommand windows = WindowsShellCommand.from(argv);
    if (ProcessLaunchIndicators.matches(argv, posix, windows, EXPLOIT_COMMAND, FILE_READERS, SENSITIVE_PATHS)) {
      return new Finding(
          rule("command_execution_exploit_primitive"),
          95,
          "Suspicious command execution reached a " + line().displayName + " process sink",
          "command",
          joined, "command_arguments");
    }
    if (held != null) {
      if ("script_evaluation".equals(held.decisionBasis) && defaultBackground()) {
        List<String> frames = new ArrayList<String>(stack.length);
        for (StackTraceElement frame : stack) frames.add(frame.getClassName());
        if (BuildActivity.gitMetadata(argv, frames)) return null;
      }
      return held;
    }
    if (posix != null) {
      RequestSnapshot request = currentRequest();
      ShellControlSource source = ShellControlSource.classify(
          posix, request == null ? null : request.inputValues(), stack);
      if (source != null) {
        return new Finding(rule("command_execution_shell_meta"), 85, source.message,
            "command", joined, source.basis);
      }
    } else if (windows != null) {
      RequestSnapshot request = currentRequest();
      if (request != null && windows.controlsFrom(request.inputValues())) {
        return new Finding(rule("command_execution_shell_meta"), 85,
            "Request input matches control syntax in the inline command", "command", joined, "request_shell_syntax");
      }
    }
    String callbackHost = CommandDestination.callbackHost(argv);
    if (callbackHost != null) {
      return new Finding(
          rule("command_dnslog"),
          95,
          "Network tool has a callback domain as a destination argument",
          "command",
          joined);
    }
    if (posix != null && posix.hasUnclosedQuote()) {
      return new Finding(
          rule("command_error"),
          75,
          "Command contains suspicious shell syntax",
          "command",
          joined);
    }
    return null;
  }

  static boolean isExpressionLanguageRuntimeStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      String className = element.getClassName();
      if (className.startsWith("org.mvel2.")
          || className.startsWith("org.elasticsearch.common.mvel2.")
          || className.startsWith("org.elasticsearch.script.mvel.")
          || className.startsWith("ognl.")
          || (className.startsWith("org.apache.commons.jexl.") || className.startsWith("org.apache.commons.jexl2.")
              || className.startsWith("org.apache.commons.jexl3."))
          || className.startsWith("org.springframework.expression.")
          || className.startsWith("org.springframework.webflow.expression.")) {
        return true;
      }
    }
    return false;
  }

  static boolean isGroovyScriptStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      String className = element.getClassName();
      if (className.startsWith("groovy.") || className.startsWith("org.codehaus.groovy.")) {
        return true;
      }
    }
    return false;
  }

  static boolean isElasticsearchScriptStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      if (element.getClassName().startsWith("org.elasticsearch.script.")) {
        return true;
      }
    }
    return false;
  }

  static boolean isJiffleRuntimeCommandStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      String className = element.getClassName();
      if (className.startsWith("it.geosolutions.jaiext.jiffle.")
          || className.startsWith("it.geosolutions.jaiext.jiffleop.")
          || className.startsWith("org.jaitools.jiffle.")
          || "org.geotools.process.raster.JiffleProcess".equals(className)) {
        return true;
      }
    }
    return false;
  }

  static boolean isDatabaseJavaRoutineCommandStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      String className = element.getClassName();
      if (className.startsWith("org.apache.derby.")
          || className.startsWith("org.h2.")
          || className.startsWith("org.hsqldb.")) {
        return true;
      }
    }
    return false;
  }

  static boolean isJavaDeserializationCommandStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      String className = element.getClassName();
      if ("java.io.ObjectInputStream".equals(className)
          || "org.apache.axis2.context.externalize.SafeObjectInputStream".equals(className)
          || className.startsWith("flex.messaging.io.amf.")
          || className.startsWith("flex.messaging.endpoints.amf.")) {
        return true;
      }
    }
    return false;
  }

  static boolean isXStreamDeserializationCommandStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      String className = element.getClassName();
      if (className.startsWith("com.thoughtworks.xstream.")
          || "org.apache.struts2.rest.handler.XStreamHandler".equals(className)
          || "org.apache.struts2.rest.ContentTypeInterceptor".equals(className)) {
        return true;
      }
    }
    return false;
  }

  static boolean isSchedulerScriptExecutionStack(StackTraceElement[] stack) {
    for (StackTraceElement element : stack) {
      String className = element.getClassName();
      if ("com.xxl.job.core.handler.impl.ScriptJobHandler".equals(className)
          || "com.xxl.job.core.util.ScriptUtil".equals(className)) {
        return true;
      }
    }
    return false;
  }

  static Finding classifyJndiLookup(String lookup, String operation) {
    if (lookup.length() == 0) {
      return null;
    }
    Matcher matcher = REMOTE_JNDI_LOOKUP.matcher(lookup);
    if (!matcher.find()) {
      return null;
    }
    String matchedScheme = matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
    String scheme = matchedScheme.toLowerCase(Locale.ROOT);
    int confidence = "ldap".equals(scheme) || "rmi".equals(scheme) ? 92 : 88;
    if (LookupRoute.LOGIN_LOOKUP.equals(operation)) {
      return new Finding(rule("jaas_jndi_remote_provider"), confidence,
          "JDK login module lookup selected a listed naming scheme", "lookup", lookup, LookupRoute.basis(operation));
    }
    String basis = LookupRoute.basis(operation);
    if ("rmi".equals(scheme) && io.ohmyrasp.agent.naming.JmxConnectorLookup.onStack()) {
      if (LookupRoute.isLocalJmxRegistry(lookup) && defaultBackground()) return null;
      basis = "jmx_connector_lookup";
    }
    return new Finding(
        rule("jndi_remote_lookup"),
        confidence,
        "Remote JNDI lookup reached a " + line().displayName + " naming sink",
        "lookup",
        lookup, basis);
  }

  static Finding classifyUrlOpen(Object url) {
    return classifyUrlOpen(url, requestUrls(), null, false);
  }

  static Finding classifyUrlOpen(Object url, List<String> requestUrls, String peer, boolean redirected) {
    UrlParts parts = urlParts(url);
    if (parts == null) {
      return null;
    }
    if (OutboundUrlRules.isDangerousProtocol(parts.scheme)
        && !"file".equals(parts.scheme)
        && !OutboundUrlRules.isLocalArchiveUrl(parts.fullUrl, parts.scheme)
        && (!"jar".equals(parts.scheme)
            || (DISPATCH.inRequest() && HttpTransportObservation.archiveAddress(parts.fullUrl) == null))) {
      return new Finding(
          rule("ssrf_protocol"),
          90,
          "Outbound request uses a dangerous protocol: " + parts.scheme,
          "url",
          abbreviate(parts.fullUrl, 1200));
    }
    if (parts.host.length() == 0) {
      return null;
    }
    if (NetworkHost.isMetadata(parts.host) || (peer != null && NetworkHost.isMetadata(peer))) {
      return new Finding(
          rule("ssrf_cloud_metadata"),
          95,
          "Cloud metadata URL reached a " + line().displayName + " URL sink",
          "url",
          parts.fullUrl);
    }
    boolean supplied = redirected || !requestControlledUrlMatch(parts.comparisonKey, requestUrls).isEmpty();
    if ((isLoopbackHost(parts.host) || (peer != null && isLoopbackHost(peer))) && LOOPBACK_ADMIN_PATH.matcher(parts.path).find()
        && (supplied || (requestUrls != null && requestUrls.contains(parts.path)))) {
      return new Finding(
          rule("ssrf_loopback_admin"),
          88,
          "Loopback administrative URL reached a " + line().displayName + " URL sink",
          "url",
          parts.fullUrl);
    }
    if (supplied && (NetworkHost.isInternal(parts.host) || (peer != null && NetworkHost.isInternal(peer)))) {
      return new Finding(
          rule("ssrf_request_parameter_url"),
          92,
          "Request parameter controlled outbound URL reached a " + line().displayName + " URL sink",
          "url",
          abbreviate(parts.fullUrl, 1200));
    }
    if (CallbackDomain.matches(parts.host)) {
      return new Finding(
          rule("ssrf_common"),
          90,
          "Outbound request targets a callback collection domain",
          "url",
          abbreviate(parts.fullUrl, 1200));
    }
    if (OutboundUrlRules.looksObfuscatedHost(parts.host)) {
      return new Finding(
          rule("ssrf_obfuscate"),
          80,
          "Outbound request host appears obfuscated",
          "url",
          abbreviate(parts.fullUrl, 1200));
    }
    return null;
  }

  static UrlParts urlParts(Object value) {
    if (value == null) {
      return null;
    }
    if (value instanceof java.net.URI) {
      java.net.URI uri = (java.net.URI) value;
      String protocol = lower(uri.getScheme());
      String host = normalizeHost(uri.getHost());
      String rawPath = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
      int port = uri.getPort() < 0 ? ("https".equals(protocol) ? 443 : 80) : uri.getPort();
      String query = uri.getRawQuery();
      return new UrlParts(protocol, host, rawPath, HttpTransportObservation.address(uri),
          protocol + "://" + NetworkHost.destinationKey(host) + ":" + port + rawPath + (query == null ? "" : "?" + query));
    }
    if (value instanceof URL) {
      URL url = (URL) value;
      return new UrlParts(
          lower(url.getProtocol()),
          normalizeHost(url.getHost()),
          url.getPath() == null || url.getPath().length() == 0 ? "/" : url.getPath(),
          HttpTransportObservation.isHttp(url) ? HttpTransportObservation.address(url) : String.valueOf(url),
          urlComparisonKey(url));
    }
    try {
      URL url = new URL(String.valueOf(value));
      return new UrlParts(
          lower(url.getProtocol()),
          normalizeHost(url.getHost()),
          url.getPath() == null || url.getPath().length() == 0 ? "/" : url.getPath(),
          HttpTransportObservation.isHttp(url) ? HttpTransportObservation.address(url) : String.valueOf(url),
          urlComparisonKey(url));
    } catch (Exception ignored) {
      return null;
    }
  }

  static String urlComparisonKey(Object value) {
    if (value == null) {
      return "";
    }
    try {
      URL url = value instanceof URL ? (URL) value : new URL(String.valueOf(value).trim());
      String protocol = lower(url.getProtocol());
      if (!"http".equals(protocol) && !"https".equals(protocol)) {
        return "";
      }
      String host = NetworkHost.destinationKey(url.getHost());
      if (host.length() == 0) {
        return "";
      }
      int port = url.getPort();
      if (port < 0) {
        port = "https".equals(protocol) ? 443 : 80;
      }
      String path = url.getPath() == null || url.getPath().length() == 0 ? "/" : url.getPath();
      String query = url.getQuery();
      return protocol + "://" + host + ":" + port + path + (query == null ? "" : "?" + query);
    } catch (Exception ignored) {
      return "";
    }
  }

  static String normalizeHost(String host) {
    return NetworkHost.normalize(host);
  }

  static boolean isLoopbackHost(String host) {
    return NetworkHost.isLoopback(host);
  }

  static final class UrlParts {
    final String scheme;
    final String host;
    final String path;
    final String fullUrl;
    final String comparisonKey;

    UrlParts(String scheme, String host, String path, String fullUrl, String comparisonKey) {
      this.scheme = scheme == null ? "" : scheme;
      this.host = host;
      this.path = path;
      this.fullUrl = fullUrl;
      this.comparisonKey = comparisonKey;
    }
  }

  static String[] toArray(List<String> command) {
    if (command == null) {
      return new String[0];
    }
    List<String> values = new ArrayList<String>(command.size());
    for (String item : command) {
      values.add(item);
    }
    return values.toArray(new String[values.size()]);
  }

  static String join(String[] command) {
    StringBuilder builder = new StringBuilder();
    for (int i = 0; i < command.length; i++) {
      if (command[i] == null || command[i].trim().length() == 0) {
        continue;
      }
      if (builder.length() > 0) {
        builder.append(' ');
      }
      builder.append(command[i].trim());
    }
    return builder.toString();
  }
}
