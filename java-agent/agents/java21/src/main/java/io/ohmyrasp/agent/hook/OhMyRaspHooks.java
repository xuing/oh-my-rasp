package io.ohmyrasp.agent.hook;

import static io.ohmyrasp.agent.hook.HookActivation.inactive;
import io.ohmyrasp.agent.http.RequestBody;
import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.jmx.JmxDispatch;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Lookups;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.rules.general.PlotWrite;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.io.ObjectInputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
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
  private static boolean respOff() { return !AgentRuntime.get().isResponseInspectionEnabled(); }

  static void reportTo(JsonEventLogger logger) { HookEmission.reportTo(logger); }
  static JsonEventLogger reportingTo() { return HookEmission.reportingTo(); }
  static JsonEventLogger events() { return HookEmission.events(); }

  /** Installs a policy programmatically; see {@link AgentRuntime#installPolicy}. */
  public static void installPolicy(AgentPolicy p, String k) {
    AgentRuntime.get().installPolicy(p, k);
  }

  // ---- HTTP request lifecycle, admission, body capture, and response inspection ----

  public static void enterHttpRequest(Object request, Object response) { if (inactive()) return; RequestHooks.enterHttpRequest(request, response, false); }
  public static boolean admitServletRequest(Object request, Object response) { if (inactive()) return true; return RequestHooks.admitServletRequest(request, response, false); }
  public static boolean admitServletRequest(Object request, Object response, boolean genericService) { if (inactive()) return true; return RequestHooks.admitServletRequest(request, response, genericService); }

  public static void beforeSyntheticHttpRequest(String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers) { if (inactive()) return; RequestHooks.beforeSyntheticHttpRequest(method, uri, query, parameters, headers); }
  public static void beforeSyntheticHttpRequestWithBody(String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers, String body) { if (inactive()) return; RequestHooks.beforeSyntheticHttpRequestWithBody(method, uri, query, parameters, headers, body); }
  public static void beforeSyntheticJaasConfig(String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers, String body, Object config, String mechanism) { if (inactive()) return; }
  public static void beforeSyntheticJwtVerificationFailure(String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers, String mechanism, String exceptionClass, String message) { if (inactive()) return; RequestHooks.beforeSyntheticJwtVerificationFailure(method, uri, query, parameters, headers, mechanism, exceptionClass, message); }
  public static void beforeServletIncludeAttributes(Map<String, String> attributes, List<String> stackClassNames) { if (inactive()) return; RequestHooks.beforeServletIncludeAttributes(attributes, stackClassNames); }
  public static void beforeSyntheticServletIncludeAttributes(String method, String uri, String query, Map<String, List<String>> parameters, Map<String, String> headers, Map<String, String> attributes, List<String> stackClassNames) { if (inactive()) return; RequestHooks.beforeSyntheticServletIncludeAttributes(method, uri, query, parameters, headers, attributes, stackClassNames); }
  public static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> requestApi) { if (inactive()) return; RequestHooks.beforeSparkSubmitDispatch(creation, request, requestApi); }
  public static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> requestApi) { if (inactive()) return; RequestHooks.afterYarnSubmitPrepared(prepared, request, requestApi); }
  public static void beforeRemoteJobSubmission(String mechanism, String descriptor) { if (inactive()) return; RequestHooks.beforeRemoteJobSubmission(mechanism, descriptor); }
  public static Object beforeParameterAccess(Object request) { if (inactive()) return null; return RequestHooks.beforeParameterAccess(request); }
  public static void afterParameterAccess(Object token) { if (token == null) return; RequestHooks.afterParameterAccess(token); }
  public static void afterParameterAccess(Object token, Object result) { if (token == null) return; RequestHooks.afterParameterAccess(token, result); }
  public static void afterParameterAccessExceptionally(Object token) { if (token == null) return; RequestHooks.afterParameterAccessExceptionally(token); }
  public static Object enterRequest(Object request, Object response) { if (inactive()) return null; return RequestHooks.enterRequest(request, response); }
  public static boolean isRefused(Object entered) { return entered == RequestHooks.REFUSED; }
  public static void exitRequest(Object entered) { if (entered == null) return; RequestHooks.exitRequest(entered); }
  public static void exitHttpRequest() { if (inactive()) return; RequestHooks.exitHttpRequest(); }
  public static Object enterBodyRead(Object source) { if (inactive()) return null; return RequestHooks.enterBodyRead(source); }
  public static Object enterBodyRead(Object source, Buffer buffer) { if (inactive()) return null; return RequestHooks.enterBodyRead(source, buffer); }

  public static void abortBodyRead() { if (inactive()) return; RequestHooks.abortBodyRead(); }
  public static void exitBodyRead(int result, Object token) { if (inactive()) return; RequestHooks.exitBodyRead(result, token); }
  public static void exitBodyRead(int result, Object token, byte[] buffer, int offset) { if (inactive()) return; RequestHooks.exitBodyRead(result, token, buffer, offset); }
  public static void exitBodyRead(int result, Object token, ByteBuffer buffer) { if (inactive()) return; RequestHooks.exitBodyRead(result, token, buffer); }
  public static void exitBodyRead(byte[] result, Object token, boolean toEnd) { if (inactive()) return; RequestHooks.exitBodyRead(result, token, toEnd); }
  public static void exitBodyChars(int result, Object token) { if (inactive()) return; RequestHooks.exitBodyChars(result, token); }
  public static void exitBodyChars(int result, Object token, char[] buffer, int offset) { if (inactive()) return; RequestHooks.exitBodyChars(result, token, buffer, offset); }
  public static void exitBodyChars(int result, Object token, CharBuffer buffer) { if (inactive()) return; RequestHooks.exitBodyChars(result, token, buffer); }
  public static void exitBodyLine(String result, Object token) { if (inactive()) return; RequestHooks.exitBodyLine(result, token); }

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

  public static void beforeDataEaseFilterContinuation(String x, Object r) {
    if (inactive()) return;
    RequestHooks.beforeDataEaseFilterContinuation(x, r);
  }

  public static void observeResponseBytes(byte[] bytes, int off, int len) {
    if (inactive() || respOff()) return;
    RequestHooks.observeResponseBytes(bytes, off, len);
  }

  public static void observeResponseChars(char[] chars, int off, int len) {
    if (inactive() || respOff()) return;
    RequestHooks.observeResponseChars(chars, off, len);
  }

  public static void observeResponseString(String text, int off, int len) {
    if (inactive() || respOff()) return;
    RequestHooks.observeResponseString(text, off, len);
  }

  public static void observeResponseByteBuffer(ByteBuffer buffer) {
    if (inactive() || respOff()) return;
    RequestHooks.observeResponseByteBuffer(buffer);
  }

  public static void beforeResponseFlush() {
    if (inactive() || respOff()) return;
    RequestHooks.beforeResponseFlush();
  }

  public static void beforeResponseDataLeak(String contentType, String content) {
    if (inactive()) return;
    RequestHooks.beforeResponseDataLeak(contentType, content);
  }

  public static void beforeXssEcho(String content) {
    if (inactive()) return;
    RequestHooks.beforeXssEcho(content);
  }

  // ---- Process launch and OS command execution ----

  public static void beforeSpringProcessStart(ProcessBuilder builder) { if (inactive()) return; ProcessHooks.beforeSpringProcessStart(builder); }
  public static void beforeProcessLaunch(String[] argv) { if (inactive()) return; Operations.start(argv); }
  public static void beforeProcessEnv(Map<?, ?> environment) { if (inactive()) return; Operations.environment(environment); }

  public static void beforeProcessBuilderStart(ProcessBuilder processBuilder) {
    if (inactive()) return;
    ProcessHooks.beforeProcessBuilderStart(processBuilder);
  }

  public static void beforeProcessBuilderStart(ProcessBuilder processBuilder, List<String> stackClassNames) {
    if (inactive()) return;
    ProcessHooks.beforeProcessBuilderStart(processBuilder, stackClassNames);
  }

  public static void beforeRuntimeExecString(String command) { if (inactive()) return; ProcessHooks.beforeRuntimeExecString(command); }
  public static void beforeRuntimeExecArray(String[] c) { if (inactive()) return; ProcessHooks.beforeRuntimeExecArray(c); }
  public static void beforeWebshellCommand(String command) { if (inactive()) return; ProcessHooks.beforeWebshellCommand(command); }
  public static void beforeWebshellLdPreload(String name, String value) { if (inactive()) return; ProcessHooks.beforeWebshellLdPreload(name, value); }

  // ---- SQL, JDBC, MyBatis, and Base64 ----

  public static void observeMyBatisSubstitution(StringBuilder builder, String value, Object handler, String expression) {
    if (inactive()) return;
    SqlHooks.observeMyBatisSubstitution(builder, value, handler, expression);
  }

  public static void beforeSql(String query) { if (inactive()) return; SqlHooks.beforeSql(null, query); }
  public static void beforeSql(Object jdbcReceiver, String query) { if (inactive()) return; SqlHooks.beforeSql(jdbcReceiver, query); }

  public static void beforeBase64Decode(byte[] src, int sp, int sl, boolean isURL, boolean isMIME) {
    if (inactive()) return;
    SqlHooks.beforeBase64Decode(src, sp, sl, isURL, isMIME);
  }

  public static void beforeJdbcConnect(String url) { if (inactive()) return; Operations.database(url); }

  public static void beforeSyntheticJdbcConnect(
      String method, String uri, String query, Map<String, List<String>> parameters,
      Map<String, String> headers, String body, String url) {
    if (inactive()) return;
    SqlHooks.beforeSyntheticJdbcConnect(method, uri, query, parameters, headers, body, url);
  }

  public static void afterSqlException(Object exception) {
    if (inactive()) return;
    SqlHooks.afterSqlException(exception);
  }

  public static void beforeSqlException(
      String server, String errorCode, String errorState, String errorMessage, String query) {
    if (inactive()) return;
    SqlHooks.beforeSqlException(server, errorCode, errorState, errorMessage, query);
  }

  public static void beforeSqlRegex(String query, String regex) { if (inactive()) return; SqlHooks.beforeSqlRegex(query, regex); }

  // ---- Outbound HTTP/URL/DNS, JNDI, classloader, Spring config, and JMX invoke ----

  public static void captureHttpSubmission(Object exchange, URI uri) { if (inactive()) return; NetworkHooks.captureHttpSubmission(exchange, uri); }
  public static void finishHttpSubmission(CompletableFuture<?> future, Object exchange) { if (inactive()) return; NetworkHooks.finishHttpSubmission(future, exchange); }
  public static void beforeHttpExchange(Object exchange, Object requestObject, URI uri) { if (inactive()) return; NetworkHooks.beforeHttpExchange(exchange, requestObject, uri); }

  public static void beforeResolvedHttpExchange(
      Object requestObject, URI uri, InetSocketAddress address, InetSocketAddress proxy) {
    if (inactive()) return;
    NetworkHooks.beforeResolvedHttpExchange(requestObject, uri, address, proxy);
  }

  public static void beforeUrlConnectionFactory(URL url) { if (inactive()) return; Operations.connect(url); }
  public static void captureHttpRedirect(Object connection, URL to, URL from) { if (inactive()) return; NetworkHooks.captureHttpRedirect(connection, to, from); }
  public static void beginHttpRoute(Object client, URL url, Proxy proxy) { if (inactive()) return; NetworkHooks.beginHttpRoute(client, url, proxy); }
  public static void afterHttpAnswer(Object stream, Object connection) { if (inactive()) return; Operations.answered((URLConnection) connection, stream); }
  public static void afterAnswerRead(int count, Object stream, byte[] buffer, int from) { if (inactive()) return; Operations.answerRead(stream, buffer, from, count); }
  public static void beforeHttpDial(Object client, SocketAddress destination) { if (inactive()) return; NetworkHooks.beforeHttpDial(client, destination); }
  public static void beforeHttpWrite(Object client, Object connection, URL url) { if (inactive()) return; NetworkHooks.beforeHttpWrite(client, connection, url); }
  public static void beforeHttpTransport(Object connection, URL url, boolean write) { if (inactive()) return; NetworkHooks.beforeHttpTransport(connection, url, write); }
  public static void beforeUrlOpen(Object url) { if (inactive()) return; Operations.connect(url); }
  public static void beforeDnsLookup(String host) { if (inactive()) return; NetworkHooks.beforeDnsLookup(host); }
  public static void afterDnsLookup(InetAddress[] found, String host) { if (inactive()) return; Lookups.found(host, found); }
  public static void beforeConnect(Object socket, SocketAddress target) { if (inactive()) return; Operations.open(socket, target); }
  public static void afterAccept(Object connection) { if (inactive()) return; Operations.accepted(connection); }
  public static void afterStreamOpen(Object stream, Object socket) { if (inactive()) return; Operations.openedStream(stream, socket); }
  public static void afterReceive(int count, Object from, byte[] buffer, int offset) { if (inactive()) return; Operations.received(from, buffer, offset, count); }
  public static void afterReceive(int count, Object from, ByteBuffer buffer) { if (inactive()) return; Operations.received(from, buffer, count); }
  public static void afterNativeReceive(int count, Object channel, ByteBuffer buffer) { if (inactive()) return; Operations.receivedByNetty(channel, buffer, count); }
  public static Object beforeReceive(Object from, ByteBuffer[] buffers, int offset, int length) { if (inactive()) return null; return Operations.receiving(from, buffers, offset, length); }
  public static void afterReceive(Object from, ByteBuffer[] buffers, int offset, Object token) { if (token == null || inactive()) return; Operations.received(from, buffers, offset, token); }
  public static void beforeJndiLookup(Object name) { if (inactive()) return; Operations.load(name); }
  public static void beforeJndiProviderLookup(String url, Object provider, String op) { if (inactive()) return; Operations.load(url); }
  public static void onJndiRoute(String url, String op) { if (inactive()) return; NetworkHooks.onJndiRoute(url, op); }
  public static void beforeJaasConfig(Object config) {}
  public static void beforeJaasConfigEntry(Object loginModuleName, Object options) {}
  public static void beforeClassLoaderUrl(Object url) {}
  public static void beforeClassLoaderUrls(Object urls) {}
  public static void onClassResourceRead(URLConnection connection, Object resource) { if (inactive()) return; NetworkHooks.onClassResourceRead(connection, resource); }
  public static void beforeClassDefinition(URL origin, Object handler, Object resource) { if (inactive()) return; NetworkHooks.beforeClassDefinition(origin, handler, resource); }
  public static void onClassDefinitionSource(String source) { if (inactive()) return; Operations.load(source); }
  public static void beforeRmiClassLoaderCodebase(String codebase) { if (inactive()) return; }
  public static void beforeRmiCodebaseLoader(URL[] urls) { if (inactive()) return; Operations.load(urls == null || urls.length == 0 ? null : urls[0]); }
  public static void beforeSpringConfigLocation(Object location) { if (inactive()) return; Operations.configuration(location); }
  public static void beforeSpringConfigLocations(Object locations) { if (inactive()) return; Operations.configuration(locations); }
  public static void beforeJmxMBeanInvoke(Object mbeanName, String operationName, Object args2) { if (inactive()) return; Operations.manage(JmxDispatch.strings(args2)); }
  public static void beforeResolvedJmxInvoke(Object mbeanName, String operationName, Object args2) { if (inactive()) return; Operations.manage(JmxDispatch.strings(args2)); }

  // ---- File access, mutation, upload, directory listing, archive, and XML/XXE ----

  public static void beforeJmxStreamWrite(String path, int write) { if (inactive()) return; Operations.write(write == 0 ? null : path); }
  public static void beforeUnixChannelWrite(Path path, int dfd, boolean write) { if (inactive()) return; Operations.write(write ? path : null); }
  public static void beforeJmxChannelWrite(Path path, int dfd, boolean write) { if (inactive()) return; Operations.write(write ? path : null); }
  public static void beforeArgumentFileExpansion(Object args2) { if (inactive()) return; FileHooks.beforeArgumentFileExpansion(args2); }
  public static void beforeStreamFileRead(String path, String hook) { if (inactive()) return; Operations.read(path); }
  public static void beforeFileRead(String path) { if (inactive()) return; Operations.read(path); }
  public static void beforeFileReadObject(Object file) { if (inactive()) return; Operations.read(file); }
  public static void beforeFileWrite(String path) { if (inactive()) return; Operations.write(path); }
  public static void beforeFileWrite(String path, List<String> stackClassNames) { if (inactive()) return; FileHooks.beforeFileWrite(path, stackClassNames); }
  public static void inspectPlotWrite(PlotWrite attempt) { if (inactive()) return; FileHooks.inspectPlotWrite(attempt); }
  public static void beforeWindowsStreamWrite(String path, int writeAccess) { if (inactive()) return; FileHooks.beforeWindowsStreamWrite(path, writeAccess); }
  public static void beforeFileWriteObject(Object file) { if (inactive()) return; Operations.write(file); }
  public static void beforeFileDelete(Object file) { if (inactive()) return; Operations.delete(file); }
  public static void beforeFileDeletePath(String value, String op) { if (inactive()) return; Operations.delete(value); }
  public static void captureDirectoryWalk(Object walker, Path path) { if (inactive()) return; FileHooks.captureDirectoryWalk(walker, path); }
  public static Object beginDirectoryVisit(Object walker, Path path) { if (inactive()) return null; return FileHooks.beginDirectoryVisit(walker, path); }
  public static void beforeDirectoryList(Object file) { if (inactive()) return; Operations.list(file); }
  public static void beforeDirectoryList(Object file, List<String> stackClassNames) { if (inactive()) return; FileHooks.beforeDirectoryList(file, stackClassNames); }
  public static void afterFileList(String[] entries, String path) { if (inactive()) return; Operations.list(entries == null ? null : path); }
  public static void afterDirectoryOpen(DirectoryStream<?> opened, Path path, boolean relativeApi) { if (inactive()) return; Operations.list(opened == null ? null : path); }
  public static void beforeForward(String page) { if (inactive()) return; Operations.forward(page); }
  public static void beforeInclude(String url, String realPath, String fnc) { if (inactive()) return; Operations.read(realPath == null || realPath.isEmpty() ? url : realPath); }
  public static void afterMultipartAccess(Object source, Object result, boolean iterator) { if (inactive()) return; FileHooks.afterMultipartAccess(source, result, iterator); }
  public static void afterMultipartLookup(Object result, Object request, int kind, boolean bulk) { if (inactive()) return; FileHooks.afterMultipartLookup(result, request, kind, bulk); }
  public static void inspectMultipartFilename(String filename, boolean archiveOnly) { if (inactive()) return; FileHooks.inspectMultipartFilename(filename, archiveOnly); }
  public static void beforeFileUpload(String filename) { if (inactive()) return; FileHooks.beforeFileUpload(filename); }
  public static void beforeWebdavUpload(String source, String dest, String method) { if (inactive()) return; Operations.write(dest); }
  public static void beforeRenameObject(Object source, Object dest) { if (inactive()) return; Operations.write(dest); }
  public static void beforeRename(String source, String dest) { if (inactive()) return; Operations.write(dest); }
  public static void beforeLinkObject(Object source, Object dest, String type) { if (inactive()) return; Operations.write(dest); }
  public static void beforeLink(String source, String dest, String type) { if (inactive()) return; FileHooks.beforeLink(source, dest, type); }
  public static void beforeUnixFileOpen(Path path, boolean read, int dfd) { if (inactive()) return; FileHooks.beforeUnixFileOpen(path, read, dfd, false, false); }

  public static void beforeUnixFileOpen(
      Path path, boolean read, int directoryFd, boolean noFollowFinal, boolean creatingNew) {
    if (inactive()) return;
    FileHooks.beforeUnixFileOpen(path, read, directoryFd, noFollowFinal, creatingNew);
  }

  public static Object beginNioRead(Object path) { if (inactive()) return null; return FileHooks.beginNioRead(path); }
  public static void beforePathRead(Object path) { if (inactive()) return; Operations.read(path); }
  public static void beforePathWrite(Object path) { if (inactive()) return; Operations.write(path); }
  public static void beforePathCopy(Object from, Object to) { if (inactive()) return; Operations.write(to); }
  public static void beforePathWrite(Object path, List<String> stackClassNames) { if (inactive()) return; FileHooks.beforePathWrite(path, stackClassNames); }
  public static GeneratedLineWrite beginGeneratedLines(Object target) { if (inactive()) return null; return FileHooks.beginGeneratedLines(target); }
  public static void beforeGeneratedLine(String line, GeneratedLineWrite output) { if (inactive()) return; FileHooks.beforeGeneratedLine(line, output); }

  public static void beforeEncodedScriptWrite(byte[] bytes, Object target, String text, Charset charset) {
    if (inactive()) return;
    FileHooks.beforeEncodedScriptWrite(bytes, target, text, charset);
  }

  public static void beforeGeneratedScriptFileWrite(Object path, Object content) { if (inactive()) return; FileHooks.beforeGeneratedScriptFileWrite(path, content); }
  public static void beforePortablePathDelete(Object value) { if (inactive()) return; Operations.delete(value); }
  public static void beforeHostDelete(Path path) { if (inactive()) return; Operations.delete(path); }

  public static void beforeSecureDelete(
      int directoryFd, SecureDirectoryStream<Path> directory, Path path, int flags) {
    if (inactive()) return;
    FileHooks.beforeSecureDelete(directoryFd, directory, path, flags);
  }

  public static void beforePathDelete(Object path) { if (inactive()) return; Operations.delete(path); }
  public static void afterArchiveEntry(Object entry) { if (inactive()) return; FileHooks.afterArchiveEntry(entry); }
  public static void afterZipEntryRead(Object entry, Object reader) { if (inactive()) return; FileHooks.afterZipEntryRead(entry, reader); }
  public static void afterZipLookup(Object stream, String selectedName, Object reader) { if (inactive()) return; FileHooks.afterZipLookup(stream, selectedName, reader); }
  public static void closeArchiveReader(Object reader) { if (inactive()) return; FileHooks.closeArchiveReader(reader); }
  public static void clearArchiveEntry() { if (inactive()) return; FileHooks.clearArchiveEntry(); }

  public static void beforeXmlEntityOpen(
      URL target, String name, Object parserInput, Object document, String literal) {
    if (inactive()) return;
    Operations.entity(target, name, parserInput);
  }

  public static void beforeXmlEntity(String name, Object source) { if (inactive()) return; FileHooks.beforeXmlEntity(name, source); }
  public static Object beginAttachmentReference(String id) { if (inactive()) return null; return FileHooks.beginAttachmentReference(id); }
  public static void beforeUrlDataSource(Object url) { if (inactive()) return; Operations.attachment(url); }
  public static void beforeXmlAttachmentReference(String mech2, String href) { if (inactive()) return; Operations.attachment(href); }
  public static void beforeXxeFileRead(String path) { if (inactive()) return; FileHooks.beforeXxeFileRead(path); }
  public static void beforeWebshellFileWrite(String path, String content) { if (inactive()) return; FileHooks.beforeWebshellFileWrite(path, content); }

  // ---- Deserialization, XMLDecoder, RMI bind, and runtime repairs ----

  public static void beforeRmiRegistryBind(String op, String bn, Object remote) { if (inactive()) return; DeserializationHooks.beforeRmiRegistryBind(op, bn, remote); }

  public static void beforeRmiRegistryBind(
      String operation, String bindingName, Object remote, List<String> stackClassNames) {
    if (inactive()) return;
    DeserializationHooks.beforeRmiRegistryBind(operation, bindingName, remote, stackClassNames);
  }

  public static void beforeSyntheticRmiRegistryBind(
      String operation, String bindingName, String remoteClassName, List<String> stackClassNames) {
    if (inactive()) return;
    DeserializationHooks.beforeSyntheticRmiRegistryBind(operation, bindingName, remoteClassName, stackClassNames);
  }

  public static void beforeJwtVerificationFailure(String mech2, Object failure) {}
  public static void beforeDeserializationClass(String className) { if (inactive()) return; Operations.create(className); }
  static void beforeSerialFilterClass(String className, ObjectInputStream stream) { Operations.create(className); }
  public static boolean isDangerousDeserialization(String className) { return DeserializationHooks.isDangerousDeserialization(className); }
  public static Object jmxAttributeDisplayReceiver(Object value) { if (inactive()) return value; return DeserializationHooks.jmxAttributeDisplayReceiver(value); }
  public static boolean enforceElasticLz4Bounds() { if (inactive()) return false; return DeserializationHooks.enforceElasticLz4Bounds(); }
  public static boolean blockingEnabled() { return HookEmission.blockingEnabled(); }
  public static void beforeSyntheticDeserializationClass(String className, List<String> stackClassNames) { if (inactive()) return; DeserializationHooks.beforeSyntheticDeserializationClass(className, stackClassNames); }
  public static void beforeObjectInputStream(Object inputStream) {}
  public static void afterObjectInputStreamConstruction(ObjectInputStream stream, Object input) { if (inactive()) return; DeserializationHooks.afterObjectInputStreamConstruction(stream, input); }
  public static void beforeServletObjectRead(ObjectInputStream stream) { if (inactive()) return; DeserializationHooks.beforeServletObjectRead(stream); }
  public static void beforeSessionDeserialization(String sessionId, String mech2) { if (inactive()) return; DeserializationHooks.beforeSessionDeserialization(sessionId, mech2); }
  public static void beforePolymorphicType(String parser, String className) { if (inactive()) return; Operations.create(className); }
  public static void beforeFastjsonClassResource(String resource) { if (inactive()) return; DeserializationHooks.beforeFastjsonClassResource(resource); }
  public static void beforeProtocolClassInstantiation(String protocol, String className, Object args2) { if (inactive()) return; }
  public static void beforeOpenWireThrowable(Class<?> selected) { if (inactive()) return; Operations.createInsteadOf(Throwable.class, selected); }
  public static void beforeHttpInvokerDeserialization(String mech2) {}
  public static void beforeHttpInvokerRead(Object exporter) { if (inactive()) return; DeserializationHooks.beforeHttpInvokerRead(exporter); }
  public static void beforeHessianType(String type) {}
  public static void beforeHessianAllocation(Class<?> selected, String basis) { if (inactive()) return; Operations.create(selected == null ? null : selected.getName()); }
  public static void beforeXmlRpcSerializableValue(String mech2) {}
  public static void beforeXmlRpcObjectRead(ObjectInputStream stream) { if (inactive()) return; DeserializationHooks.beforeXmlRpcObjectRead(stream); }
  public static void beforeJavaBeansStatement(Object statement) { if (inactive()) return; DeserializationHooks.beforeJavaBeansStatement(statement); }
  public static Object[] beforeXmlDecoderInvoke(Object[] arguments, Method method, Object target) { if (inactive()) return arguments; return DeserializationHooks.beforeXmlDecoderInvoke(arguments, method, target); }
  public static void beforeXmlDecoderNew(Class<?> type, Object[] arguments) { if (inactive()) return; DeserializationHooks.beforeXmlDecoderNew(type, arguments); }
  public static void rethrowIfOhMyRaspBlock(Object throwable) { if (inactive()) return; DeserializationHooks.rethrowIfOhMyRaspBlock(throwable); }

  // ---- Expression evaluation, Java compilation, script eval, and native libraries ----

  public static void beforeOgnl(String expression) { if (inactive()) return; Operations.evaluate("ognl", expression); }
  public static void beforeVariableLookup(String name) { if (inactive()) return; Operations.substitute(name); }
  public static void beforeExpressionEvaluation(String engine, Object expression) { if (inactive()) return; Operations.evaluate(engine, "freemarker".equals(engine) ? expression : HookSupport.expressionText(expression)); }
  public static void beforeJavaCompilationSource(String compiler, Object source) { if (inactive()) return; Operations.compile(source); }
  public static void beforeJavaCompilationUnits(Object units) { if (inactive()) return; Operations.compileAll(units); }
  public static void beforeJavaCompilationUnits(String compiler, Object units) { if (inactive()) return; Operations.compileAll(units); }
  public static void beforeEval(String fnc, String code) { if (inactive()) return; Operations.evaluate(fnc, code); }
  public static void beforeRuntimeLoad(String path) { if (inactive()) return; Operations.library(path); }
  public static void beforeLoadLibrary(String fnc, String path, boolean windows) { if (inactive()) return; Operations.library(path); }
  public static void beforeWebshellEval(String fnc, String code) { if (inactive()) return; ExpressionHooks.beforeWebshellEval(fnc, code); }
  public static void beforeWebshellCallable(String fnc) { if (inactive()) return; ExpressionHooks.beforeWebshellCallable(fnc); }

  // ---- Package-private helpers kept on OhMyRaspHooks for tests and Warmup ----

  static Detection publicView(Detection event) { return HookEmission.publicView(event); }
  static Detection withoutEvidence(Detection event) { return HookEmission.withoutEvidence(event); }
  static boolean blockScope(Detection finding, boolean outsideRequestBlocks) { return HookEmission.blockScope(finding, outsideRequestBlocks); }
  static void quiet(String hook, Throwable throwable) { HookEmission.quiet(hook, throwable); }
}
