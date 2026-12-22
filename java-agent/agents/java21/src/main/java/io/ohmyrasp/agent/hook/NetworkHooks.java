package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.NetworkDestinationDetector;
import io.ohmyrasp.agent.detect.RemoteResourceDetector;
import io.ohmyrasp.agent.jmx.JmxDispatch;
import io.ohmyrasp.agent.jmx.JmxWriteScope;
import io.ohmyrasp.agent.loading.ClassDefinitionOrigin;
import io.ohmyrasp.agent.loading.CodebaseUrls;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.naming.LookupRoute;
import io.ohmyrasp.agent.net.HttpTransportObservation;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * Outbound HTTP/URL/DNS, JNDI, classloader/codebase, Spring remote config, and JMX MBean invoke
 * hook internals delegated from {@link OhMyRaspHooks}.
 */
final class NetworkHooks {
  private static final int ORD_SSRF_COMMON = RuleIds.ordinalOf("ssrf_common");
  private static final int ORD_DNS_BLACKLIST = RuleIds.ordinalOf("dns_blacklist");
  private static final int ORD_JNDI_DISABLE_ALL = RuleIds.ordinalOf("jndi_disable_all");
  private static final int ORD_JNDI_JAAS_CONFIG = RuleIds.ordinalOf("jndi_jaas_config");
  private static final int ORD_CLASSLOADER_REMOTE = RuleIds.ordinalOf("classloader_remote");
  private static final int ORD_SPRING_REMOTE_CONFIG = RuleIds.ordinalOf("spring_remote_config");
  private static final int ORD_JMX_REMOTE_CONFIG = RuleIds.ordinalOf("jmx_remote_config");

  private static final HttpTransportObservation.Submissions<RequestContext> HTTP_SUBMISSIONS =
      new HttpTransportObservation.Submissions<>();

  private record TransportObservation(Object connection, URL url, RequestContext request, boolean write)
      implements java.util.function.Predicate<String> {
    public boolean test(String algorithm) { return HttpTransportObservation.repeated(connection, url, request, algorithm, write); }
  }

  private NetworkHooks() {}

  static void captureHttpSubmission(Object exchange, URI uri) {
    if (HookEmission.detectionDisabled()) return;
    RequestContext request = OhMyRaspHooks.currentRequest();
    if (request.active()) {
      HTTP_SUBMISSIONS.capture(exchange, request);
      if (uri != null && NetworkDestinationDetector.requestSuppliesHttpUrl(
          uri, HttpTransportObservation.address(uri), uri.getHost(), request)) {
        HttpTransportObservation.selectedSubmission(exchange, uri);
      }
    }
  }

  static void finishHttpSubmission(CompletableFuture<?> future, Object exchange) {
    HTTP_SUBMISSIONS.finishedWhen(future, exchange);
  }

  static void beforeHttpExchange(Object exchange, Object requestObject, URI uri) {
    if (HookEmission.detectionDisabled() || uri == null || !("http".equalsIgnoreCase(uri.getScheme())
        || "https".equalsIgnoreCase(uri.getScheme()))) return;
    HttpTransportObservation.bindExchange(requestObject, exchange, uri);
    inspectHttpExchange(exchange, uri, null);
  }

  static void beforeResolvedHttpExchange(
      Object requestObject, URI uri, InetSocketAddress address, InetSocketAddress proxy) {
    if (HookEmission.detectionDisabled()) return;
    String peer = HttpTransportObservation.directAddress(uri, address, proxy);
    if (peer != null) {
      Object exchange = HttpTransportObservation.submittedExchange(requestObject);
      if (exchange != null) inspectHttpExchange(exchange, uri, peer);
    }
  }

  private static void inspectHttpExchange(Object exchange, URI uri, String peer) {
    long started = System.nanoTime();
    try {
      // The request that submitted the exchange, else the one this thread serves (as on the backports).
      RequestContext current = OhMyRaspHooks.currentRequest();
      RequestContext origin = HTTP_SUBMISSIONS.origin(exchange);
      RequestContext request = origin == null ? current : origin;
      var finding = NetworkDestinationDetector.classifyHttpTransport(
          uri, request, HookEmission.policy().loaded(), peer, HttpTransportObservation.changedOrigin(exchange, uri));
      if (finding.isEmpty()) {
        HookEmission.recordRuleTiming(ORD_SSRF_COMMON, false, started);
        if (SemanticHooks.isActive()) {
          SemanticHooks.probeSsrf(
              "HTTP.exchange", uri.toString(), request, request.active() && request == current);
        }
        return;
      }
      var observed = transportEvidence(finding.get(), peer == null ? "http_exchange_acquire" : "http_resolved_route", peer);
      HookEmission.emitTimed(Optional.of(observed), null, request.active() && request == current,
          ORD_SSRF_COMMON, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeHttpExchange", failure);
    }
  }

  private static Detection transportEvidence(Detection value, String basis, String peer) {
    var details = new LinkedHashMap<>(value.details());
    details.put("decision_basis", basis);
    if (peer != null) details.put("resolved_address", peer);
    return new Detection(value.timestamp(), value.hook(), value.algorithm(), value.action(),
        value.confidence(), value.message(), value.request(), details);
  }

  static void beforeUrlConnectionFactory(URL url) {
    if (url != null && !HttpTransportObservation.isHttp(url)) beforeUrlOpen(url);
  }

  static void captureHttpRedirect(Object connection, URL to, URL from) {
    if (HookEmission.detectionDisabled() || !HttpTransportObservation.isHttp(from) || !HttpTransportObservation.isHttp(to)) return;
    String source = HttpTransportObservation.address(from);
    boolean supplied = NetworkDestinationDetector.requestSuppliesHttpUrl(
        HttpTransportObservation.comparisonUri(from, source), source, from.getHost(), OhMyRaspHooks.currentRequest());
    HttpTransportObservation.selectedRedirect(connection, from, to, supplied);
  }

  static void beginHttpRoute(Object client, URL url, Proxy proxy) {
    HttpTransportObservation.beginRoute(client, HookEmission.detectionDisabled() ? null : url, proxy);
  }

  static void beforeHttpDial(Object client, SocketAddress destination) {
    if (HookEmission.detectionDisabled()) return;
    URL url = HttpTransportObservation.dialTarget(client, destination);
    if (url != null) {
      inspectHttpTransport(client, url, false, HttpTransportObservation.peer(client, url),
          "http_direct_connect", HttpTransportObservation.dialingRedirect(url));
    }
  }

  static void beforeHttpWrite(Object client, Object connection, URL url) {
    if (HookEmission.detectionDisabled()) return;
    String peer = HttpTransportObservation.peer(client, url);
    inspectHttpTransport(peer == null ? connection : client, url, true, peer, "http_request_write",
        HttpTransportObservation.redirected(connection, url));
  }

  static void beforeHttpTransport(Object connection, URL url, boolean write) {
    inspectHttpTransport(connection, url, write, null, write ? "http_request_write" : "http_transport_acquire",
        HttpTransportObservation.redirected(connection, url));
  }

  private static void inspectHttpTransport(
      Object connection, URL url, boolean write, String peer, String basis, boolean redirected) {
    if (HookEmission.detectionDisabled() || url == null) return;
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      var finding = NetworkDestinationDetector.classifyHttpTransport(
          url, request, HookEmission.policy().loaded(), peer, redirected);
      if (finding.isEmpty()) {
        HookEmission.recordRuleTiming(ORD_SSRF_COMMON, false, started);
        if (SemanticHooks.isActive()) {
          SemanticHooks.probeSsrf(write ? "HTTP.writeRequest" : "HTTP.connect", url.toExternalForm(), request);
        }
        return;
      }
      Detection observed = transportEvidence(finding.get(), basis, peer);
      HookEmission.emitTimed(Optional.of(observed),
          new TransportObservation(connection, url, request, write),
          ORD_SSRF_COMMON, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeHttpTransport", failure);
    }
  }

  static void beforeUrlOpen(Object url) {
    if (url == null || HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      boolean connecting = url instanceof java.net.URLConnection;
      if (connecting) url = ((java.net.URLConnection) url).getURL();
      String raw = url instanceof URL typed ? typed.toExternalForm() : String.valueOf(url);
      var urlFinding = NetworkDestinationDetector.detectUrl(
          raw, OhMyRaspHooks.currentRequest(), HookEmission.policy().loaded());
      HookEmission.emitTimed(urlFinding, ORD_SSRF_COMMON, started);
      if (urlFinding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeSsrf(connecting ? "FTP.connect" : "URL.openConnection", raw, OhMyRaspHooks.currentRequest());
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeUrlOpen", throwable);
    }
  }

  static void beforeDnsLookup(String host) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(NetworkDestinationDetector.detectDns(host, OhMyRaspHooks.currentRequest()),
          ORD_DNS_BLACKLIST, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeDnsLookup", throwable);
    }
  }

  static void beforeJndiLookup(Object name) {
    if (name instanceof String text) onJndiRoute(text, "declared_lookup");
  }

  static void beforeJndiProviderLookup(String url, Object provider, String operation) {
    if (LookupRoute.observedAtSelection(provider, url)) return;
    if (LookupRoute.isLoopbackRegistryContextInit(url, operation, OhMyRaspHooks.currentRequest().active())) return;
    onJndiRoute(url, operation);
  }

  static void onJndiRoute(String url, String operation) {
    if (operation == null || HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      if (LookupRoute.isStartupLocalJavaNamespaceFallback(url, operation, request.active())) return;
      if (LookupRoute.LOGIN_LOOKUP.equals(operation)) {
        var policy = HookEmission.policy();
        boolean policySelectsGeneral =
            policy.loaded()
                && policy.selectsAlgorithm("jndi_disable_all")
                && AgentRuntime.get().isAlgorithmEnabled("jndi_disable_all");
        boolean deferToGeneralPolicy = policySelectsGeneral && !policy.selectsAlgorithm("jndi_jaas_config");
        if (!deferToGeneralPolicy && request.active() && AgentRuntime.get().isAlgorithmEnabled("jndi_jaas_config")) {
          HookEmission.emitTimed(RemoteResourceDetector.detectJndi(url, request, operation),
              ORD_JNDI_JAAS_CONFIG, started);
          if (!policySelectsGeneral) return;
        }
        // A managed policy may enforce the general naming rule independently.
        operation = "InitialContext.lookup";
      }
      var jndiFinding = RemoteResourceDetector.detectJndi(url, request, operation);
      if (jndiFinding.isPresent()
          && "jmx_connector_lookup".equals(jndiFinding.get().details().get("decision_basis"))
          && LookupRoute.isLocalJmxRegistry(url) && HookEmission.defaultBackground(request)) {
        HookEmission.recordRuleTiming(ORD_JNDI_DISABLE_ALL, false, started);
        return;
      }
      HookEmission.emitTimed(jndiFinding, ORD_JNDI_DISABLE_ALL, started);
      if (jndiFinding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeJndi(operation, url, request);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("onJndiRoute", failure);
    }
  }

  static void onClassResourceRead(URLConnection connection, Object resource) {
    if (!HookEmission.detectionDisabled()) ClassDefinitionOrigin.read(connection, resource);
  }

  static void beforeClassDefinition(URL origin, Object handler, Object resource) {
    if (HookEmission.detectionDisabled()) return;
    String selected = ClassDefinitionOrigin.selected(resource, origin, handler);
    if (selected != null) onClassDefinitionSource(selected);
  }

  static void onClassDefinitionSource(String source) {
    if (!HookEmission.detectionDisabled()) {
      long started = System.nanoTime();
      HookEmission.emitTimed(RemoteResourceDetector.detectClassLoaderUrl(
          source, "URLClassLoader", OhMyRaspHooks.currentRequest()), ORD_CLASSLOADER_REMOTE, started);
    }
  }

  static void beforeRmiCodebaseLoader(URL[] urls) {
    if (!HookEmission.detectionDisabled()) beforeClassLoaderSources("RMIClassLoader", urls);
  }

  static void beforeSpringConfigLocation(Object location) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    beforeSpringConfigLocations("SpringConfig", location);
  }

  static void beforeSpringConfigLocations(Object locations) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    beforeSpringConfigLocations("SpringConfig", locations);
  }

  private static void beforeSpringConfigLocations(String mechanism, Object locations) {
    long started = System.nanoTime();
    try {
      for (String location : HookSupport.springConfigLocations(locations)) {
        HookEmission.emitTimed(RemoteResourceDetector.detectSpringConfigLocation(
            location, mechanism, OhMyRaspHooks.currentRequest()), ORD_SPRING_REMOTE_CONFIG, started);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSpringConfigLocations", throwable);
    }
  }

  private static void beforeClassLoaderSources(String mechanism, Object sources) {
    long started = System.nanoTime();
    try {
      for (String source : CodebaseUrls.elements(sources)) {
        HookEmission.emitTimed(RemoteResourceDetector.detectClassLoaderUrl(
            source, mechanism, OhMyRaspHooks.currentRequest()), ORD_CLASSLOADER_REMOTE, started);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeClassLoaderSources", throwable);
    }
  }

  static void beforeJmxMBeanInvoke(Object mbeanName, String operationName, Object arguments) {
    inspectJmxInvoke(mbeanName, operationName, arguments, false);
  }

  static void beforeResolvedJmxInvoke(Object mbeanName, String operationName, Object arguments) {
    inspectJmxInvoke(mbeanName, operationName, arguments, true);
  }

  private static void inspectJmxInvoke(
      Object mbeanName, String operationName, Object arguments, boolean resolved) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      if (!request.active()) return;
      String bean = JmxDispatch.name(mbeanName);
      List<String> text = JmxDispatch.strings(arguments);
      HookEmission.emitTimed(RemoteResourceDetector.detectJmxMBeanInvoke(bean, operationName, text, request),
          ORD_JMX_REMOTE_CONFIG, started);
      if (resolved) JmxWriteScope.select(bean, operationName, text);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeJmxMBeanInvoke", throwable);
    }
  }
}
