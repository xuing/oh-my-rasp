package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.io.ObjectInputStream;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.file.DirectoryStream;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.UnaryOperator;

/**
 * Stable injected bytecode facade for the primary JDK agent. Every public entry method keeps its
 * exact name, descriptor, and leading {@link HookActivation#inactive()} guard while delegating
 * implementation internals to cohesive package-private per-family classes in this package:
 * {@link HookEmission}, {@link HookSupport}, {@link RequestHooks}, {@link ProcessHooks},
 * {@link SqlHooks}, {@link NetworkHooks}, {@link FileHooks}, {@link DeserializationHooks}, and
 * {@link ExpressionHooks}.
 */
public final class OhMyRaspHooks {
  /** Replaces the redaction and scrubbing of {@link HookEmission} in a test; null in production. */
  static volatile UnaryOperator<Detection> scrubberForTesting;

  private OhMyRaspHooks() {}

  static void reportTo(JsonEventLogger logger) { HookEmission.reportTo(logger); }
  static JsonEventLogger reportingTo() { return HookEmission.reportingTo(); }
  static JsonEventLogger events() { return HookEmission.events(); }

  /** Installs a policy programmatically; see {@link AgentRuntime#installPolicy}. */
  public static void installPolicy(AgentPolicy policy, String agentKey) {
    AgentRuntime.get().installPolicy(policy, agentKey);
  }

  // ---- HTTP request lifecycle, admission, body capture, and response inspection ----

  public static void enterHttpRequest(Object request, Object response) {
    if (HookActivation.inactive()) return;
    RequestHooks.enterHttpRequest(request, response, false);
  }

  public static boolean admitServletRequest(Object request, Object response) {
    if (HookActivation.inactive()) return true;
    return RequestHooks.admitServletRequest(request, response, false);
  }

  public static boolean admitServletRequest(Object request, Object response, boolean genericService) {
    if (HookActivation.inactive()) return true;
    return RequestHooks.admitServletRequest(request, response, genericService);
  }

  public static void beforeSyntheticHttpRequest(
      String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeSyntheticHttpRequest(method, uri, query, parameters, headers);
  }

  public static void beforeSyntheticHttpRequestWithBody(
      String method, String uri, String query, Map<String, List<String>> parameters,
      Map<String, String> headers, String body) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeSyntheticHttpRequestWithBody(method, uri, query, parameters, headers, body);
  }

  public static void beforeSyntheticJaasConfig(
      String method, String uri, String query, Map<String, List<String>> parameters,
      Map<String, String> headers, String body, Object config, String mechanism) {
    if (HookActivation.inactive()) return;
    // Raw configuration does not establish a naming operation.
  }

  public static void beforeSyntheticJwtVerificationFailure(
      String method, String uri, String query, Map<String, List<String>> parameters,
      Map<String, String> headers, String mechanism, String exceptionClass, String message) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeSyntheticJwtVerificationFailure(
        method, uri, query, parameters, headers, mechanism, exceptionClass, message);
  }

  public static void beforeServletIncludeAttributes(Map<String, String> attributes, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeServletIncludeAttributes(attributes, stackClassNames);
  }

  public static void beforeSyntheticServletIncludeAttributes(
      String method, String uri, String query, Map<String, List<String>> parameters,
      Map<String, String> headers, Map<String, String> attributes, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeSyntheticServletIncludeAttributes(
        method, uri, query, parameters, headers, attributes, stackClassNames);
  }

  public static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> requestApi) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeSparkSubmitDispatch(creation, request, requestApi);
  }

  public static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> requestApi) {
    if (HookActivation.inactive()) return;
    RequestHooks.afterYarnSubmitPrepared(prepared, request, requestApi);
  }

  public static void beforeRemoteJobSubmission(String mechanism, String descriptor) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeRemoteJobSubmission(mechanism, descriptor);
  }

  public static void exitHttpRequest() {
    if (HookActivation.inactive()) return;
    RequestHooks.exitHttpRequest();
  }

  public static Object enterBodyRead(Object source) {
    if (HookActivation.inactive()) return null;
    return RequestHooks.enterBodyRead(source);
  }

  public static Object enterBodyRead(Object source, Buffer buffer) {
    if (HookActivation.inactive()) return null;
    return RequestHooks.enterBodyRead(source, buffer);
  }

  public static void abortBodyRead() { if (HookActivation.inactive()) return; RequestHooks.abortBodyRead(); }
  public static void exitBodyRead(int result, Object token) { if (HookActivation.inactive()) return; RequestHooks.exitBodyRead(result, token); }
  public static void exitBodyRead(int result, Object token, byte[] buffer, int offset) { if (HookActivation.inactive()) return; RequestHooks.exitBodyRead(result, token, buffer, offset); }
  public static void exitBodyRead(int result, Object token, ByteBuffer buffer) { if (HookActivation.inactive()) return; RequestHooks.exitBodyRead(result, token, buffer); }
  public static void exitBodyRead(byte[] result, Object token, boolean toEnd) { if (HookActivation.inactive()) return; RequestHooks.exitBodyRead(result, token, toEnd); }
  public static void exitBodyChars(int result, Object token) { if (HookActivation.inactive()) return; RequestHooks.exitBodyChars(result, token); }
  public static void exitBodyChars(int result, Object token, char[] buffer, int offset) { if (HookActivation.inactive()) return; RequestHooks.exitBodyChars(result, token, buffer, offset); }
  public static void exitBodyChars(int result, Object token, CharBuffer buffer) { if (HookActivation.inactive()) return; RequestHooks.exitBodyChars(result, token, buffer); }
  public static void exitBodyLine(String result, Object token) { if (HookActivation.inactive()) return; RequestHooks.exitBodyLine(result, token); }

  public static RequestContext currentRequest() {
    RequestContext context = RequestHooks.currentRequestRaw();
    RequestBody body = RequestBodyCapture.current();
    if (body != null && body.version() > 0 && context.active()) settleBody(context, body);
    return context;
  }

  private static void settleBody(RequestContext context, RequestBody body) {
    RequestBodySnapshot snapshot = body.snapshot();
    if (snapshot == null) return;
    context.observeBody(snapshot);
    RequestHooks.evaluateBody(context, body, snapshot);
  }

  public static void beforeDataEaseFilterContinuation(String rejection, Object request) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeDataEaseFilterContinuation(rejection, request);
  }

  public static void beforeResponseDataLeak(String contentType, String content) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeResponseDataLeak(contentType, content);
  }

  public static void beforeXssEcho(String content) {
    if (HookActivation.inactive()) return;
    RequestHooks.beforeXssEcho(content);
  }

  // ---- Process launch and OS command execution ----

  public static void beforeSpringProcessStart(ProcessBuilder builder) { if (HookActivation.inactive()) return; ProcessHooks.beforeSpringProcessStart(builder); }
  public static void beforeProcessLaunch(String[] argv) { if (HookActivation.inactive()) return; ProcessHooks.beforeProcessLaunch(argv); }

  public static void beforeProcessBuilderStart(ProcessBuilder processBuilder) {
    if (HookActivation.inactive()) return;
    if (HookEmission.detectionDisabled()) return;
    beforeProcessBuilderStart(processBuilder, HookSupport.stackTraceClassNames());
  }

  public static void beforeProcessBuilderStart(ProcessBuilder processBuilder, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    ProcessHooks.beforeProcessBuilderStart(processBuilder, stackClassNames);
  }

  public static void beforeRuntimeExecString(String command) { if (HookActivation.inactive()) return; ProcessHooks.beforeRuntimeExecString(command); }
  public static void beforeRuntimeExecArray(String[] command) { if (HookActivation.inactive()) return; ProcessHooks.beforeRuntimeExecArray(command); }
  public static void beforeWebshellCommand(String command) { if (HookActivation.inactive()) return; ProcessHooks.beforeWebshellCommand(command); }
  public static void beforeWebshellLdPreload(String name, String value) { if (HookActivation.inactive()) return; ProcessHooks.beforeWebshellLdPreload(name, value); }

  // ---- SQL, JDBC, MyBatis, and Base64 ----

  public static void observeMyBatisSubstitution(StringBuilder builder, String value, Object handler, String expression) {
    if (HookActivation.inactive()) return;
    SqlHooks.observeMyBatisSubstitution(builder, value, handler, expression);
  }

  public static void beforeSql(String query) { if (HookActivation.inactive()) return; SqlHooks.beforeSql(null, query); }
  public static void beforeSql(Object jdbcReceiver, String query) { if (HookActivation.inactive()) return; if (jdbcReceiver != null) SqlHooks.beforeSql(jdbcReceiver, query); }

  public static void beforeBase64Decode(byte[] src, int sp, int sl, boolean isURL, boolean isMIME) {
    if (HookActivation.inactive()) return;
    SqlHooks.beforeBase64Decode(src, sp, sl, isURL, isMIME);
  }

  public static void beforeJdbcConnect(String url) { if (HookActivation.inactive()) return; SqlHooks.beforeJdbcConnect(url); }

  public static void beforeSyntheticJdbcConnect(
      String method, String uri, String query, Map<String, List<String>> parameters,
      Map<String, String> headers, String body, String url) {
    if (HookActivation.inactive()) return;
    SqlHooks.beforeSyntheticJdbcConnect(method, uri, query, parameters, headers, body, url);
  }

  public static void beforeSqlException(
      String server, String errorCode, String errorState, String errorMessage, String query) {
    if (HookActivation.inactive()) return;
    SqlHooks.beforeSqlException(server, errorCode, errorState, errorMessage, query);
  }

  public static void beforeSqlRegex(String query, String regex) { if (HookActivation.inactive()) return; SqlHooks.beforeSqlRegex(query, regex); }

  // ---- Outbound HTTP/URL/DNS, JNDI, classloader, Spring config, and JMX invoke ----

  public static void captureHttpSubmission(Object exchange, URI uri) { if (HookActivation.inactive()) return; NetworkHooks.captureHttpSubmission(exchange, uri); }
  public static void finishHttpSubmission(CompletableFuture<?> future, Object exchange) { if (HookActivation.inactive()) return; NetworkHooks.finishHttpSubmission(future, exchange); }
  public static void beforeHttpExchange(Object exchange, Object requestObject, URI uri) { if (HookActivation.inactive()) return; NetworkHooks.beforeHttpExchange(exchange, requestObject, uri); }

  public static void beforeResolvedHttpExchange(
      Object requestObject, URI uri, InetSocketAddress address, InetSocketAddress proxy) {
    if (HookActivation.inactive()) return;
    NetworkHooks.beforeResolvedHttpExchange(requestObject, uri, address, proxy);
  }

  public static void beforeUrlConnectionFactory(URL url) { if (HookActivation.inactive()) return; NetworkHooks.beforeUrlConnectionFactory(url); }
  public static void captureHttpRedirect(Object connection, URL to, URL from) { if (HookActivation.inactive()) return; NetworkHooks.captureHttpRedirect(connection, to, from); }
  public static void beginHttpRoute(Object client, URL url, Proxy proxy) { if (HookActivation.inactive()) return; NetworkHooks.beginHttpRoute(client, url, proxy); }
  public static void beforeHttpDial(Object client, SocketAddress destination) { if (HookActivation.inactive()) return; NetworkHooks.beforeHttpDial(client, destination); }
  public static void beforeHttpWrite(Object client, Object connection, URL url) { if (HookActivation.inactive()) return; NetworkHooks.beforeHttpWrite(client, connection, url); }
  public static void beforeHttpTransport(Object connection, URL url, boolean write) { if (HookActivation.inactive()) return; NetworkHooks.beforeHttpTransport(connection, url, write); }
  public static void beforeUrlOpen(Object url) { if (HookActivation.inactive()) return; NetworkHooks.beforeUrlOpen(url); }
  public static void beforeDnsLookup(String host) { if (HookActivation.inactive()) return; NetworkHooks.beforeDnsLookup(host); }
  public static void beforeJndiLookup(Object name) { if (HookActivation.inactive()) return; NetworkHooks.beforeJndiLookup(name); }
  public static void beforeJndiProviderLookup(String url, Object provider, String operation) { if (HookActivation.inactive()) return; NetworkHooks.beforeJndiProviderLookup(url, provider, operation); }
  public static void onJndiRoute(String url, String operation) { if (HookActivation.inactive()) return; NetworkHooks.onJndiRoute(url, operation); }
  public static void beforeJaasConfig(Object config) {}
  public static void beforeJaasConfigEntry(Object loginModuleName, Object options) {}
  public static void beforeClassLoaderUrl(Object url) {}
  public static void beforeClassLoaderUrls(Object urls) {}
  public static void onClassResourceRead(URLConnection connection, Object resource) { if (HookActivation.inactive()) return; NetworkHooks.onClassResourceRead(connection, resource); }
  public static void beforeClassDefinition(URL origin, Object handler, Object resource) { if (HookActivation.inactive()) return; NetworkHooks.beforeClassDefinition(origin, handler, resource); }
  public static void onClassDefinitionSource(String source) { if (HookActivation.inactive()) return; NetworkHooks.onClassDefinitionSource(source); }
  public static void beforeRmiClassLoaderCodebase(String codebase) { if (HookActivation.inactive()) return; }
  public static void beforeRmiCodebaseLoader(URL[] urls) { if (HookActivation.inactive()) return; NetworkHooks.beforeRmiCodebaseLoader(urls); }
  public static void beforeSpringConfigLocation(Object location) { if (HookActivation.inactive()) return; NetworkHooks.beforeSpringConfigLocation(location); }
  public static void beforeSpringConfigLocations(Object locations) { if (HookActivation.inactive()) return; NetworkHooks.beforeSpringConfigLocations(locations); }
  public static void beforeJmxMBeanInvoke(Object mbeanName, String operationName, Object arguments) { if (HookActivation.inactive()) return; NetworkHooks.beforeJmxMBeanInvoke(mbeanName, operationName, arguments); }
  public static void beforeResolvedJmxInvoke(Object mbeanName, String operationName, Object arguments) { if (HookActivation.inactive()) return; NetworkHooks.beforeResolvedJmxInvoke(mbeanName, operationName, arguments); }

  // ---- File access, mutation, upload, directory listing, archive, and XML/XXE ----

  public static void beforeJmxStreamWrite(String path, int write) { if (HookActivation.inactive()) return; FileHooks.beforeJmxStreamWrite(path, write); }
  public static void beforeUnixChannelWrite(Path path, int directoryFd, boolean write) { if (HookActivation.inactive()) return; FileHooks.beforeUnixChannelWrite(path, directoryFd, write); }
  public static void beforeJmxChannelWrite(Path path, int directoryFd, boolean write) { if (HookActivation.inactive()) return; FileHooks.beforeJmxChannelWrite(path, directoryFd, write); }
  public static void beforeArgumentFileExpansion(Object arguments) { if (HookActivation.inactive()) return; FileHooks.beforeArgumentFileExpansion(arguments); }
  public static void beforeStreamFileRead(String path, String hook) { if (HookActivation.inactive()) return; FileHooks.beforeStreamFileRead(path, hook); }
  public static void beforeFileRead(String path) { if (HookActivation.inactive()) return; FileHooks.beforeFileRead(path); }
  public static void beforeFileReadObject(Object file) { if (HookActivation.inactive()) return; FileHooks.beforeFileReadObject(file); }
  public static void beforeFileWrite(String path) { if (HookActivation.inactive()) return; FileHooks.beforeFileWrite(path); }
  public static void beforeFileWrite(String path, List<String> stackClassNames) { if (HookActivation.inactive()) return; FileHooks.beforeFileWrite(path, stackClassNames); }
  public static void beforeWindowsStreamWrite(String path, int writeAccess) { if (HookActivation.inactive()) return; FileHooks.beforeWindowsStreamWrite(path, writeAccess); }
  public static void beforeFileWriteObject(Object file) { if (HookActivation.inactive()) return; FileHooks.beforeFileWriteObject(file); }
  public static void beforeFileDelete(Object file) { if (HookActivation.inactive()) return; FileHooks.beforeFileDelete(file); }
  public static void beforeFileDeletePath(String value, String operation) { if (HookActivation.inactive()) return; FileHooks.beforeFileDeletePath(value, operation); }
  public static void captureDirectoryWalk(Object walker, Path path) { if (HookActivation.inactive()) return; FileHooks.captureDirectoryWalk(walker, path); }
  public static Object beginDirectoryVisit(Object walker, Path path) { if (HookActivation.inactive()) return null; return FileHooks.beginDirectoryVisit(walker, path); }
  public static void beforeDirectoryList(Object file) { if (HookActivation.inactive()) return; FileHooks.beforeDirectoryList(file); }
  public static void beforeDirectoryList(Object file, List<String> stackClassNames) { if (HookActivation.inactive()) return; FileHooks.beforeDirectoryList(file, stackClassNames); }
  public static void afterFileList(String[] entries, String path) { if (HookActivation.inactive()) return; FileHooks.afterFileList(entries, path); }
  public static void afterDirectoryOpen(DirectoryStream<?> opened, Path path, boolean relativeApi) { if (HookActivation.inactive()) return; FileHooks.afterDirectoryOpen(opened, path, relativeApi); }
  public static void beforeInclude(String url, String realPath, String function) { if (HookActivation.inactive()) return; FileHooks.beforeInclude(url, realPath, function); }
  public static void afterMultipartAccess(Object source, Object result, boolean iterator) { if (HookActivation.inactive()) return; FileHooks.afterMultipartAccess(source, result, iterator); }
  public static void afterMultipartLookup(Object result, Object request, int kind, boolean bulk) { if (HookActivation.inactive()) return; FileHooks.afterMultipartLookup(result, request, kind, bulk); }
  public static void inspectMultipartFilename(String filename, boolean archiveOnly) { if (HookActivation.inactive()) return; FileHooks.inspectMultipartFilename(filename, archiveOnly); }
  public static void beforeFileUpload(String filename) { if (HookActivation.inactive()) return; FileHooks.beforeFileUpload(filename); }
  public static void beforeWebdavUpload(String source, String destination, String method) { if (HookActivation.inactive()) return; FileHooks.beforeWebdavUpload(source, destination, method); }
  public static void beforeRename(String source, String destination) { if (HookActivation.inactive()) return; FileHooks.beforeRename(source, destination); }
  public static void beforeLink(String source, String destination, String type) { if (HookActivation.inactive()) return; FileHooks.beforeLink(source, destination, type); }
  public static void beforeUnixFileOpen(Path path, boolean read, int directoryFd) { if (HookActivation.inactive()) return; FileHooks.beforeUnixFileOpen(path, read, directoryFd, false, false); }

  public static void beforeUnixFileOpen(
      Path path, boolean read, int directoryFd, boolean noFollowFinal, boolean creatingNew) {
    if (HookActivation.inactive()) return;
    FileHooks.beforeUnixFileOpen(path, read, directoryFd, noFollowFinal, creatingNew);
  }

  public static Object beginNioRead(Object path) { if (HookActivation.inactive()) return null; return FileHooks.beginNioRead(path); }
  public static void beforePathRead(Object path) { if (HookActivation.inactive()) return; FileHooks.beforePathRead(path); }
  public static void beforePathWrite(Object path) { if (HookActivation.inactive()) return; FileHooks.beforePathWrite(path); }
  public static void beforePathWrite(Object path, List<String> stackClassNames) { if (HookActivation.inactive()) return; FileHooks.beforePathWrite(path, stackClassNames); }
  public static GeneratedLineWrite beginGeneratedLines(Object target) { if (HookActivation.inactive()) return null; return FileHooks.beginGeneratedLines(target); }
  public static void beforeGeneratedLine(String line, GeneratedLineWrite output) { if (HookActivation.inactive()) return; FileHooks.beforeGeneratedLine(line, output); }

  public static void beforeEncodedScriptWrite(byte[] bytes, Object target, String text, Charset charset) {
    if (HookActivation.inactive()) return;
    FileHooks.beforeEncodedScriptWrite(bytes, target, text, charset);
  }

  public static void beforeGeneratedScriptFileWrite(Object path, Object content) { if (HookActivation.inactive()) return; FileHooks.beforeGeneratedScriptFileWrite(path, content); }
  public static void beforePortablePathDelete(Object value) { if (HookActivation.inactive()) return; FileHooks.beforePortablePathDelete(value); }
  public static void beforeHostDelete(Path path) { if (HookActivation.inactive()) return; FileHooks.beforeHostDelete(path); }

  public static void beforeSecureDelete(
      int directoryFd, SecureDirectoryStream<Path> directory, Path path, int flags) {
    if (HookActivation.inactive()) return;
    FileHooks.beforeSecureDelete(directoryFd, directory, path, flags);
  }

  public static void beforePathDelete(Object path) { if (HookActivation.inactive()) return; FileHooks.beforePathDelete(path); }
  public static void afterArchiveEntry(Object entry) { if (HookActivation.inactive()) return; FileHooks.afterArchiveEntry(entry); }
  public static void afterZipEntryRead(Object entry, Object reader) { if (HookActivation.inactive()) return; FileHooks.afterZipEntryRead(entry, reader); }
  public static void afterZipLookup(Object stream, String selectedName, Object reader) { if (HookActivation.inactive()) return; FileHooks.afterZipLookup(stream, selectedName, reader); }
  public static void closeArchiveReader(Object reader) { if (HookActivation.inactive()) return; FileHooks.closeArchiveReader(reader); }
  public static void clearArchiveEntry() { if (HookActivation.inactive()) return; FileHooks.clearArchiveEntry(); }

  public static void beforeXmlEntityOpen(
      URL target, String name, Object parserInput, Object document, String literal) {
    if (HookActivation.inactive()) return;
    FileHooks.beforeXmlEntityOpen(target, name, parserInput, document, literal);
  }

  public static void beforeXmlEntity(String name, Object source) { if (HookActivation.inactive()) return; FileHooks.beforeXmlEntity(name, source); }
  public static Object beginAttachmentReference(String id) { if (HookActivation.inactive()) return null; return FileHooks.beginAttachmentReference(id); }
  public static void beforeUrlDataSource(Object url) { if (HookActivation.inactive()) return; FileHooks.beforeUrlDataSource(url); }
  public static void beforeXmlAttachmentReference(String mechanism, String href) { if (HookActivation.inactive()) return; FileHooks.beforeXmlAttachmentReference(mechanism, href); }
  public static void beforeXxeFileRead(String path) { if (HookActivation.inactive()) return; FileHooks.beforeXxeFileRead(path); }
  public static void beforeWebshellFileWrite(String path, String content) { if (HookActivation.inactive()) return; FileHooks.beforeWebshellFileWrite(path, content); }

  // ---- Deserialization, XMLDecoder, RMI bind, and runtime repairs ----

  public static void beforeRmiRegistryBind(String operation, String bindingName, Object remote) { if (HookActivation.inactive()) return; DeserializationHooks.beforeRmiRegistryBind(operation, bindingName, remote); }

  public static void beforeRmiRegistryBind(
      String operation, String bindingName, Object remote, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    DeserializationHooks.beforeRmiRegistryBind(operation, bindingName, remote, stackClassNames);
  }

  public static void beforeSyntheticRmiRegistryBind(
      String operation, String bindingName, String remoteClassName, List<String> stackClassNames) {
    if (HookActivation.inactive()) return;
    DeserializationHooks.beforeSyntheticRmiRegistryBind(operation, bindingName, remoteClassName, stackClassNames);
  }

  public static void beforeJwtVerificationFailure(String mechanism, Object failure) {}
  public static void beforeDeserializationClass(String className) { if (HookActivation.inactive()) return; DeserializationHooks.beforeDeserializationClass(className); }
  static void beforeSerialFilterClass(String className, ObjectInputStream stream) { DeserializationHooks.beforeSerialFilterClass(className, stream); }
  public static boolean isDangerousDeserialization(String className) { return DeserializationHooks.isDangerousDeserialization(className); }
  public static Object jmxAttributeDisplayReceiver(Object value) { if (HookActivation.inactive()) return value; return DeserializationHooks.jmxAttributeDisplayReceiver(value); }
  public static boolean enforceElasticLz4Bounds() { if (HookActivation.inactive()) return false; return DeserializationHooks.enforceElasticLz4Bounds(); }
  public static boolean blockingEnabled() { return HookEmission.blockingEnabled(); }
  public static void beforeSyntheticDeserializationClass(String className, List<String> stackClassNames) { if (HookActivation.inactive()) return; DeserializationHooks.beforeSyntheticDeserializationClass(className, stackClassNames); }
  public static void beforeObjectInputStream(Object inputStream) {}
  public static void afterObjectInputStreamConstruction(ObjectInputStream stream, Object input) { if (HookActivation.inactive()) return; DeserializationHooks.afterObjectInputStreamConstruction(stream, input); }
  public static void beforeServletObjectRead(ObjectInputStream stream) { if (HookActivation.inactive()) return; DeserializationHooks.beforeServletObjectRead(stream); }
  public static void beforeSessionDeserialization(String sessionId, String mechanism) { if (HookActivation.inactive()) return; DeserializationHooks.beforeSessionDeserialization(sessionId, mechanism); }
  public static void beforePolymorphicType(String parser, String className) { if (HookActivation.inactive()) return; DeserializationHooks.beforePolymorphicType(parser, className); }
  public static void beforeFastjsonClassResource(String resource) { if (HookActivation.inactive()) return; DeserializationHooks.beforeFastjsonClassResource(resource); }
  public static void beforeProtocolClassInstantiation(String protocol, String className, Object arguments) { if (HookActivation.inactive()) return; }
  public static void beforeOpenWireThrowable(Class<?> selected) { if (HookActivation.inactive()) return; DeserializationHooks.beforeOpenWireThrowable(selected); }
  public static void beforeHttpInvokerDeserialization(String mechanism) {}
  public static void beforeHttpInvokerRead(Object exporter) { if (HookActivation.inactive()) return; DeserializationHooks.beforeHttpInvokerRead(exporter); }
  public static void beforeHessianType(String type) {}
  public static void beforeHessianAllocation(Class<?> selected, String basis) { if (HookActivation.inactive()) return; DeserializationHooks.beforeHessianAllocation(selected, basis); }
  public static void beforeXmlRpcSerializableValue(String mechanism) {}
  public static void beforeXmlRpcObjectRead(ObjectInputStream stream) { if (HookActivation.inactive()) return; DeserializationHooks.beforeXmlRpcObjectRead(stream); }
  public static void beforeJavaBeansStatement(Object statement) { if (HookActivation.inactive()) return; DeserializationHooks.beforeJavaBeansStatement(statement); }
  public static Object[] beforeXmlDecoderInvoke(Object[] arguments, Method method, Object target) { if (HookActivation.inactive()) return arguments; return DeserializationHooks.beforeXmlDecoderInvoke(arguments, method, target); }
  public static void beforeXmlDecoderNew(Class<?> type, Object[] arguments) { if (HookActivation.inactive()) return; DeserializationHooks.beforeXmlDecoderNew(type, arguments); }
  public static void rethrowIfOhMyRaspBlock(Object throwable) { if (HookActivation.inactive()) return; DeserializationHooks.rethrowIfOhMyRaspBlock(throwable); }

  // ---- Expression evaluation, Java compilation, script eval, and native libraries ----

  public static void beforeOgnl(String expression) { if (HookActivation.inactive()) return; ExpressionHooks.beforeOgnl(expression); }
  public static void beforeExpressionEvaluation(String engine, Object expression) { if (HookActivation.inactive()) return; ExpressionHooks.beforeExpressionEvaluation(engine, expression); }
  public static void beforeJavaCompilationSource(String compiler, Object source) { if (HookActivation.inactive()) return; ExpressionHooks.beforeJavaCompilationSource(compiler, source); }
  public static void beforeJavaCompilationUnits(Object units) { if (HookActivation.inactive()) return; ExpressionHooks.beforeJavaCompilationUnits("javac", units); }
  public static void beforeJavaCompilationUnits(String compiler, Object units) { if (HookActivation.inactive()) return; ExpressionHooks.beforeJavaCompilationUnits(compiler, units); }
  public static void beforeEval(String function, String code) { if (HookActivation.inactive()) return; ExpressionHooks.beforeEval(function, code); }
  public static void beforeLoadLibrary(String function, String path, boolean windows) { if (HookActivation.inactive()) return; ExpressionHooks.beforeLoadLibrary(function, path, windows); }
  public static void beforeWebshellEval(String function, String code) { if (HookActivation.inactive()) return; ExpressionHooks.beforeWebshellEval(function, code); }
  public static void beforeWebshellCallable(String function) { if (HookActivation.inactive()) return; ExpressionHooks.beforeWebshellCallable(function); }

  // ---- Package-private helpers kept on OhMyRaspHooks for tests and Warmup ----

  static Detection publicView(Detection event) { return HookEmission.publicView(event); }
  static Detection withoutEvidence(Detection event) { return HookEmission.withoutEvidence(event); }
  static boolean blockScope(Detection finding, boolean outsideRequestBlocks) { return HookEmission.blockScope(finding, outsideRequestBlocks); }
  static void quiet(String hook, Throwable throwable) { HookEmission.quiet(hook, throwable); }
}
