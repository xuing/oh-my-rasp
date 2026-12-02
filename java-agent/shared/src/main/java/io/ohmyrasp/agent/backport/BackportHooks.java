package io.ohmyrasp.agent.backport;

import static io.ohmyrasp.agent.hook.HookActivation.inactive;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.general.PlotWrite;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import java.lang.reflect.Method;
import java.net.URL;
import java.util.List;
import java.util.regex.Pattern;
import static io.ohmyrasp.agent.backport.BackportEventWriter.repairEnabled;

/**
 * Public entry facade of the backport lines (agents/java8, agents/java11 and agents/java17). Each line's
 * {@code Java<N>RaspHooks} delegates to the methods of the same name here; family decisions live in same-package
 * package-private helpers ({@link BackportEventWriter}, {@link BackportRequestHooks},
 * {@link BackportRequestClassifier}, {@link BackportSqlHooks}, {@link BackportFileHooks},
 * {@link BackportProcessNetworkHooks}, {@link BackportDeserExpressionHooks}).
 */
public final class BackportHooks {
  static final Pattern REMOTE_JNDI_LOOKUP =
      Pattern.compile(
          "(?is)^(?:(ldap|ldaps|rmi|iiop|iiopname|corbaname|corbaloc|dns|nis)://[^\\s\\u0000]{1,2048}"
              + "|(dns|iiopname):[^/\\s\\u0000][^\\s\\u0000]{0,2047})");

  // When this thread last logged a finding (System.nanoTime), in slot 0: outside a request a repeat is
  // suppressed only within REPEAT_WINDOW_NANOS of it. One array per thread, so the hot path allocates nothing.
  static final ThreadLocal<long[]> LAST_LOGGED_AT =
      new ThreadLocal<long[]>() {
        @Override
        protected long[] initialValue() {
          return new long[1];
        }
      };

  private BackportHooks() {}

  public static void beforeHttpRequest(Object request) {
    if (inactive()) return;
    BackportRequestHooks.beforeHttpRequest(request);
  }

  public static void beforeContainerRequest(Object request) {
    if (inactive()) return;
    BackportRequestHooks.beforeContainerRequest(request);
  }

  public static Object enterBodyRead(Object source) {
    if (inactive()) return null;
    return BackportRequestHooks.enterBodyRead(source);
  }

  public static Object enterBodyRead(Object source, java.nio.Buffer buffer) {
    if (inactive()) return null;
    return BackportRequestHooks.enterBodyRead(source, buffer);
  }

  public static void abortBodyRead() {
    if (inactive()) return;
    BackportRequestHooks.abortBodyRead();
  }

  public static void exitBodyRead(int result, Object token) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyRead(result, token);
  }

  public static void exitBodyRead(int result, Object token, byte[] buffer, int offset) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyRead(result, token, buffer, offset);
  }

  public static void exitBodyRead(int result, Object token, java.nio.ByteBuffer buffer) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyRead(result, token, buffer);
  }

  public static void exitBodyRead(byte[] result, Object token, boolean toEnd) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyRead(result, token, toEnd);
  }

  public static void exitBodyChars(int result, Object token) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyChars(result, token);
  }

  public static void exitBodyChars(int result, Object token, char[] buffer, int offset) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyChars(result, token, buffer, offset);
  }

  public static void exitBodyChars(int result, Object token, java.nio.CharBuffer buffer) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyChars(result, token, buffer);
  }

  public static void exitBodyLine(String result, Object token) {
    if (inactive()) return;
    BackportRequestHooks.exitBodyLine(result, token);
  }

  public static void afterHttpRequest() {
    if (inactive()) return;
    BackportRequestHooks.afterHttpRequest();
  }

  public static void afterMultipartAccess(Object source, Object result, boolean iterator) {
    if (inactive()) return;
    BackportFileHooks.afterMultipartAccess(source, result, iterator);
  }

  public static void afterMultipartLookup(Object result, Object request, int kind, boolean bulk) {
    if (inactive()) return;
    BackportFileHooks.afterMultipartLookup(result, request, kind, bulk);
  }

  public static void inspectMultipartFilename(String filename, boolean archiveOnly) {
    if (inactive()) return;
    BackportFileHooks.inspectMultipartFilename(filename, archiveOnly);
  }

  public static void beforeFileUpload(String filename) {
    if (inactive()) return;
    BackportFileHooks.beforeFileUpload(filename);
  }

  /** Previously transformed handlers supplied only descriptor text. */
  public static void beforeSparkRestSubmit(String descriptor) {}

  public static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> requestApi) {
    if (inactive()) return;
    BackportRequestHooks.beforeSparkSubmitDispatch(creation, request, requestApi);
  }

  /** Earlier instrumentation supplied the command descriptor before admission checks. */
  public static void beforeYarnApplicationSubmit(Object submission) {}

  public static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> requestApi) {
    if (inactive()) return;
    BackportRequestHooks.afterYarnSubmitPrepared(prepared, request, requestApi);
  }

  public static void beforeSpringProcessStart(ProcessBuilder builder) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeSpringProcessStart(builder);
  }

  public static void beforeProcessLaunch(String[] argv) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeProcessLaunch(argv);
  }

  public static void beforeProcessEnv(java.util.Map<?, ?> environment) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeProcessEnv(environment);
  }

  public static void beforeProcessBuilderStart(ProcessBuilder processBuilder) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeProcessBuilderStart(processBuilder);
  }

  public static void beforeRuntimeExecString(String command) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeRuntimeExecString(command);
  }

  public static void beforeRuntimeExecArray(String[] command) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeRuntimeExecArray(command);
  }

  public static void beforeJndiLookup(Object name) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeJndiLookup(name);
  }

  public static void beforeJndiProviderLookup(String url, Object provider, String operation) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeJndiProviderLookup(url, provider, operation);
  }

  public static void onJndiRoute(String url, String operation) {
    if (inactive()) return;
    BackportProcessNetworkHooks.onJndiRoute(url, operation);
  }

  /** Legacy entry hooks precede class resolution and have no selected type. */
  public static void beforeObjectStreamClassResolve(Object descriptor) {}

  public static void beforeObjectStreamProxyResolve(String[] interfaceNames) {}

  public static void beforeOpenWireThrowable(Class<?> selected) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeOpenWireThrowable(selected);
  }

  public static void afterObjectStreamClassResolve(Class<?> selected) {
    if (inactive()) return;
    BackportDeserExpressionHooks.afterObjectStreamClassResolve(selected);
  }

  public static void afterObjectStreamProxyResolve(Class<?> selected) {
    if (inactive()) return;
    BackportDeserExpressionHooks.afterObjectStreamProxyResolve(selected);
  }

  public static void afterObjectStreamObjectReplace(Object replacement) {
    if (inactive()) return;
    BackportDeserExpressionHooks.afterObjectStreamObjectReplace(replacement);
  }

  public static void beforeHessianType(String type) {}

  public static void beforeHessianAllocation(Class<?> selected, String basis) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeHessianAllocation(selected, basis);
  }

  public static void beforeFileRead(Object path) {
    if (inactive()) return;
    BackportFileHooks.beforeFileRead(path);
  }

  public static void captureDirectoryWalk(Object walker, java.nio.file.Path path) {
    if (inactive()) return;
    BackportFileHooks.captureDirectoryWalk(walker, path);
  }

  public static Object beginDirectoryVisit(Object walker, java.nio.file.Path path) {
    if (inactive()) return null;
    return BackportFileHooks.beginDirectoryVisit(walker, path);
  }

  public static void afterFileList(String[] entries, String path) {
    if (inactive()) return;
    BackportFileHooks.afterFileList(entries, path);
  }

  public static void afterDirectoryOpen(java.nio.file.DirectoryStream<?> opened, java.nio.file.Path path, boolean relativeApi) {
    if (inactive()) return;
    BackportFileHooks.afterDirectoryOpen(opened, path, relativeApi);
  }

  public static void beforeHostDelete(java.nio.file.Path path) {
    if (inactive()) return;
    BackportFileHooks.beforeHostDelete(path);
  }

  public static void beforeSecureDelete(int directoryFd, java.nio.file.SecureDirectoryStream<java.nio.file.Path> directory,
      java.nio.file.Path path, int flags) {
    if (inactive()) return;
    BackportFileHooks.beforeSecureDelete(directoryFd, directory, path, flags);
  }

  public static void beforeStreamFileRead(String path, String hook) {
    if (inactive()) return;
    BackportFileHooks.beforeStreamFileRead(path, hook);
  }

  public static void beforeRandomFileWrite(String path, int writable) {
    if (inactive()) return;
    BackportFileHooks.beforeRandomFileWrite(path, writable);
  }

  public static void beforeFileWrite(Object path) {
    if (inactive()) return;
    BackportFileHooks.beforeFileWrite(path);
  }

  /** Previously transformed callers have no receiver identity for this callback. */
  @Deprecated public static void beforeFileContentWrite(byte[] bytes, int offset, int length) {}

  public static void inspectPlotWrite(PlotWrite attempt) {
    if (inactive()) return;
    BackportFileHooks.inspectPlotWrite(attempt);
  }

  public static void beforeRandomAccessFileOpen(Object path, String mode) {
    if (inactive()) return;
    BackportFileHooks.beforeRandomAccessFileOpen(path, mode);
  }

  public static void beforeUnixFileOpen(java.nio.file.Path path, boolean read, int directoryFd) {
    if (inactive()) return;
    BackportFileHooks.beforeUnixFileOpen(path, read, directoryFd);
  }

  public static void beforeUnixFileOpen(java.nio.file.Path path, boolean read, int directoryFd,
      boolean noFollowFinal, boolean creatingNew) {
    if (inactive()) return;
    BackportFileHooks.beforeUnixFileOpen(path, read, directoryFd, noFollowFinal, creatingNew);
  }

  public static Object beginNioRead(Object path) {
    if (inactive()) return null;
    return BackportFileHooks.beginNioRead(path);
  }

  public static Object beginNioChannel(Object path, Object options) {
    if (inactive()) return null;
    return BackportFileHooks.beginNioChannel(path, options);
  }

  public static void beforeNioFileRead(Object path) {
    if (inactive()) return;
    BackportFileHooks.beforeNioFileRead(path);
  }

  public static void beforeNioFileWrite(Object path) {
    if (inactive()) return;
    BackportFileHooks.beforeNioFileWrite(path);
  }

  public static void beforeNioByteChannelOpen(Object path, Object options) {
    if (inactive()) return;
    BackportFileHooks.beforeNioByteChannelOpen(path, options);
  }

  public static void captureHttpSubmission(Object exchange, java.net.URI uri) {
    if (inactive()) return;
    BackportProcessNetworkHooks.captureHttpSubmission(exchange, uri);
  }

  public static void finishHttpSubmission(java.util.concurrent.CompletableFuture<?> future, Object exchange) {
    if (inactive()) return;
    BackportProcessNetworkHooks.finishHttpSubmission(future, exchange);
  }

  public static void beforeHttpExchange(Object exchange, Object requestObject, java.net.URI uri) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeHttpExchange(exchange, requestObject, uri);
  }

  public static void beforeResolvedHttpExchange(Object requestObject, java.net.URI uri, java.net.InetSocketAddress address,
      java.net.InetSocketAddress proxy) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeResolvedHttpExchange(requestObject, uri, address, proxy);
  }

  public static void beforeUrlConnectionFactory(URL url) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeUrlConnectionFactory(url);
  }

  public static void captureHttpRedirect(Object connection, URL to, URL from) {
    if (inactive()) return;
    BackportProcessNetworkHooks.captureHttpRedirect(connection, to, from);
  }

  public static void beginHttpRoute(Object client, URL url, java.net.Proxy proxy) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beginHttpRoute(client, url, proxy);
  }

  public static void beforeHttpDial(Object client, java.net.SocketAddress destination) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeHttpDial(client, destination);
  }

  public static void beforeHttpWrite(Object client, Object connection, URL url) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeHttpWrite(client, connection, url);
  }

  public static void beforeHttpTransport(Object connection, URL url, boolean write) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeHttpTransport(connection, url, write);
  }

  public static void beforeUrlOpen(Object url) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeUrlOpen(url);
  }

  public static void beforeFastjsonClassResource(String resource) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeFastjsonClassResource(resource);
  }

  public static void afterArchiveEntryName(String name) {
    if (inactive()) return;
    BackportFileHooks.afterArchiveEntryName(name);
  }

  public static void beforeJdbcConnection(String url) {
    if (inactive()) return;
    BackportSqlHooks.beforeJdbcConnection(url);
  }

  public static void beforeH2JdbcConnection(String url) {
    if (inactive()) return;
    BackportSqlHooks.beforeH2JdbcConnection(url);
  }

  public static void beforeSqlIdentifier(String value) {
    if (inactive()) return;
    BackportSqlHooks.beforeSqlIdentifier(value);
  }

  public static void beforeSqlIdentifier(String value, String source, String parameter) {
    if (inactive()) return;
    BackportSqlHooks.beforeSqlIdentifier(value, source, parameter);
  }

  public static void beforeMyBatisBoundSql(String sql, Object ignored) {
    if (inactive()) return;
    BackportSqlHooks.beforeMyBatisBoundSql(sql, ignored);
  }

  public static void observeMyBatisSubstitution(StringBuilder builder, String value, Object handler, String expression) {
    if (inactive()) return;
    BackportSqlHooks.observeMyBatisSubstitution(builder, value, handler, expression);
  }

  public static void beforeSqlStatement(String sql) {
    if (inactive()) return;
    BackportSqlHooks.beforeSqlStatement(sql);
  }

  public static void beforeSqlStatement(Object receiver, String sql, String hook) {
    if (inactive()) return;
    BackportSqlHooks.beforeSqlStatement(receiver, sql, hook);
  }

  public static void beforeBase64Decode(
      byte[] src, int sp, int sl, boolean isURL, boolean isMIME) {
    if (inactive()) return;
    BackportProcessNetworkHooks.beforeBase64Decode(src, sp, sl, isURL, isMIME);
  }

  /** Retained for older instrumentation. A configured classpath can serve ordinary resources. */
  public static void beforeClassLoaderUrl(Object url) {}

  public static void beforeClassLoaderUrls(Object urls) {}

  public static void onClassResourceRead(java.net.URLConnection connection, Object resource) {
    if (inactive()) return;
    BackportDeserExpressionHooks.onClassResourceRead(connection, resource);
  }

  public static void beforeClassDefinition(java.net.URL origin, Object handler, Object resource) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeClassDefinition(origin, handler, resource);
  }

  public static void onClassDefinitionSource(String source) {
    if (inactive()) return;
    BackportDeserExpressionHooks.onClassDefinitionSource(source);
  }

  public static void beforeRmiClassLoaderCodebase(String codebase) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeRmiClassLoaderCodebase(codebase);
  }

  public static void beforeRmiCodebaseLoader(URL[] urls) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeRmiCodebaseLoader(urls);
  }

  public static void beforeScriptEval(String script) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeScriptEval(script);
  }

  public static void beforeJexlExpression(Object expression) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJexlExpression(expression);
  }

  public static void beforeElExpression(Object expression) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeElExpression(expression);
  }

  public static void beforeJavaCompilationSource(String compiler, Object source) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJavaCompilationSource(compiler, source);
  }

  public static void beforeJavaCompilationUnits(String compiler, Object units) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJavaCompilationUnits(compiler, units);
  }

  /** Retained for older instrumentation. Creating a configuration entry does not open a directory. */
  public static void beforeJaasConfigEntry(Object loginModuleName, Object options) {}

  public static void beforeJmxStreamWrite(String path, int write) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJmxStreamWrite(path, write);
  }

  public static void beforeUnixChannelWrite(java.nio.file.Path path, int directoryFd, boolean write) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeUnixChannelWrite(path, directoryFd, write);
  }

  public static void beforeJmxChannelWrite(java.nio.file.Path path, int directoryFd, boolean write) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJmxChannelWrite(path, directoryFd, write);
  }

  public static void beforeResolvedJmxInvoke(Object bean, String operation, Object arguments) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeResolvedJmxInvoke(bean, operation, arguments);
  }

  public static void beforeJmxMBeanInvoke(Object bean, String operation, Object arguments) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJmxMBeanInvoke(bean, operation, arguments);
  }

  /** Previously transformed verifier frames have no downstream dispatch evidence. */
  public static void beforeJwtVerificationFailure(Object token, Throwable failure) {}

  public static void beforeDataEaseFilterContinuation(String rejection, Object request) {
    if (inactive()) return;
    BackportRequestHooks.beforeDataEaseFilterContinuation(rejection, request);
  }

  public static void beforeJavaBeansStatement(Object statement) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJavaBeansStatement(statement);
  }

  public static void beforeJavaBeansStatement(Object statement, List<String> stackClassNames) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeJavaBeansStatement(statement, stackClassNames);
  }

  public static Object[] beforeXmlDecoderInvoke(Object[] arguments, Method method, Object target) {
    if (inactive()) return arguments;
    return BackportDeserExpressionHooks.beforeXmlDecoderInvoke(arguments, method, target);
  }

  public static void beforeXmlDecoderNew(Class<?> type, Object[] arguments) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeXmlDecoderNew(type, arguments);
  }

  public static void rethrowIfBlock(Object throwable) {
    if (inactive()) return;
    BackportDeserExpressionHooks.rethrowIfBlock(throwable);
  }

  public static Object beginAttachmentReference(String id) {
    if (inactive()) return null;
    return BackportDeserExpressionHooks.beginAttachmentReference(id);
  }

  public static void beforeXmlEntity(String name, Object source) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeXmlEntity(name, source);
  }

  public static void beforeXmlEntityOpen(URL target, String name, Object parserInput, Object document, String literal) {
    if (inactive()) return;
    BackportDeserExpressionHooks.beforeXmlEntityOpen(target, name, parserInput, document, literal);
  }

  public static Object jmxAttributeDisplayReceiver(Object value) {
    if (inactive()) return value;
    return io.ohmyrasp.agent.jmx.JmxAttributeDisplay.receiver(value, repairEnabled());
  }

  public static boolean enforceElasticLz4Bounds() {
    if (inactive()) return false;
    return repairEnabled();
  }

  /**
   * Initialises this class and its same-package family helpers before any hook runs: the hooks run inside JDK
   * classes, where loading a class can re-enter them. The line's start calls it.
   */
  public static void initialise() {
    BackportLine.initialise(
        RuleIds.class,
        RuleTimer.class,
        Finding.class,
        BackportEventWriter.class,
        BackportRequestHooks.class,
        BackportRequestHooks.RequestSnapshot.class,
        BackportRequestHooks.BodyState.class,
        BackportRequestClassifier.class,
        BackportRequestClassifier.IncludeAttributes.class,
        BackportRequestClassifier.TypedPayloadMatch.class,
        BackportSqlHooks.class,
        BackportFileHooks.class,
        BackportProcessNetworkHooks.class,
        BackportProcessNetworkHooks.UrlParts.class,
        BackportProcessNetworkHooks.BodyOrigin.class,
        BackportDeserExpressionHooks.class,
        BackportRequestBody.class);
  }

  static final class Finding {
    final String algorithm;
    final int confidence;
    final String message;
    final String detailKey;
    final String detailValue;
    final String decisionBasis;
    final String policyDigest;
    final String[] extra;

    Finding(String algorithm, int confidence, String message, String detailKey, String detailValue) {
      this(algorithm, confidence, message, detailKey, detailValue, null);
    }

    Finding(String algorithm, int confidence, String message, String detailKey, String detailValue,
        String decisionBasis) {
      this(algorithm, confidence, message, detailKey, detailValue, decisionBasis, null);
    }

    Finding(String algorithm, int confidence, String message, String detailKey, String detailValue,
        String decisionBasis, String policyDigest) {
      this(algorithm, confidence, message, detailKey, detailValue, decisionBasis, policyDigest, null);
    }

    /** {@code extra}: more detail pairs, name then value, set only on a public finding (see publicFinding). */
    Finding(String algorithm, int confidence, String message, String detailKey, String detailValue,
        String decisionBasis, String policyDigest, String[] extra) {
      this.extra = extra;
      this.policyDigest = policyDigest;
      this.decisionBasis = decisionBasis;
      this.algorithm = algorithm;
      this.confidence = confidence;
      this.message = message;
      this.detailKey = detailKey;
      this.detailValue = detailValue;
    }
  }
}
