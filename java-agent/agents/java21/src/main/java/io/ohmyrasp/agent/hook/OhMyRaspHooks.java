package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.http.RequestBodyCapture;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Login;
import io.ohmyrasp.agent.observe.Lookups;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.observe.ReactorWork;
import io.ohmyrasp.agent.observe.Signatures;
import io.ohmyrasp.agent.observe.Unpacking;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.nio.CharBuffer;
import java.security.Key;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Future;
import java.util.function.UnaryOperator;
import static io.ohmyrasp.agent.hook.HookActivation.inactive;

/**
 * What the code that we add to other classes calls. The tables in the package {@code asm} name these methods, in the same
 * order and by the same groups. Each only asks whether the agent is on and passes on what it got. A method that begins with
 * {@code after} is called with the result, and one that ends something gets what began it.
 */
public final class OhMyRaspHooks {
  /** Replaces what {@link HookEmission} takes out of events in a test; null otherwise. */
  static volatile UnaryOperator<Detection> scrubberForTesting;

  private OhMyRaspHooks() {}

  // ---- A request comes in, is read and is answered ----

  public static Object enterRequest(Object request, Object response) { return inactive() ? null : RequestHooks.enter(request, response); }
  public static boolean isRefused(Object entered) { return entered == RequestHooks.REFUSED; }
  public static void beforeServlet() { if (!inactive()) RequestHooks.reachesServlet(); }
  public static void exitRequest(Object entered) { if (entered != null) RequestHooks.exit(entered); }
  public static void beforeForward(String page) { if (!inactive()) RequestHooks.forwarded(page); }
  public static void afterParameterAccess(Object result, Object request, String name) { if (!inactive()) RequestHooks.parametersRead(result, request, name); }
  public static void afterUploadName(String name) { if (!inactive()) RequestHooks.uploadNamed(name); }
  public static void afterCipher(byte[] after, byte[] before) { if (!inactive()) Operations.turned(before, 0, before == null ? 0 : before.length, after); }
  public static void afterCipher(byte[] after, byte[] before, int from, int count) { if (!inactive()) Operations.turned(before, from, count, after); }

  public static Object[] enterBodyRead(Object source) { return inactive() ? null : RequestBodyCapture.enter(source); }
  public static Object[] enterBodyRead(Object source, Buffer buffer) { return inactive() ? null : RequestBodyCapture.enter(source, buffer); }
  public static void exitBodyRead(int result, Object[] token) { if (!inactive() && RequestBodyCapture.exitByte(result, token)) RequestHooks.bodyRead(); }
  public static void exitBodyRead(int result, Object[] token, byte[] buffer, int offset) { if (!inactive() && RequestBodyCapture.exitBytes(result, token, buffer, offset)) RequestHooks.bodyRead(); }
  public static void exitBodyRead(int result, Object[] token, ByteBuffer buffer) { if (!inactive() && RequestBodyCapture.exitBuffer(result, token, buffer)) RequestHooks.bodyRead(); }
  public static void exitBodyRead(byte[] result, Object[] token, boolean toEnd) { if (!inactive() && RequestBodyCapture.exitAll(result, token, toEnd)) RequestHooks.bodyRead(); }
  public static void exitBodyChars(int result, Object[] token) { if (!inactive() && RequestBodyCapture.exitChar(result, token)) RequestHooks.bodyRead(); }
  public static void exitBodyChars(int result, Object[] token, char[] buffer, int offset) { if (!inactive() && RequestBodyCapture.exitChars(result, token, buffer, offset)) RequestHooks.bodyRead(); }
  public static void exitBodyChars(int result, Object[] token, CharBuffer buffer) { if (!inactive() && RequestBodyCapture.exitCharBuffer(result, token, buffer)) RequestHooks.bodyRead(); }
  public static void exitBodyLine(String result, Object[] token) { if (!inactive() && RequestBodyCapture.exitLine(result, token)) RequestHooks.bodyRead(); }

  public static void observeResponseBytes(byte[] bytes, int from, int count) { if (!inactive()) ResponseHooks.bytes(bytes, from, count); }
  public static void observeResponseByte(int value) { if (!inactive()) ResponseHooks.letter((char) (value & 0xFF)); }
  public static void observeResponseChars(char[] chars, int from, int count) { if (!inactive()) ResponseHooks.chars(chars, from, count); }
  public static void observeResponseChar(int value) { if (!inactive()) ResponseHooks.letter((char) value); }
  public static void observeResponseString(String text, int from, int count) { if (!inactive()) ResponseHooks.text(text, from, count); }
  public static void observeResponseByteBuffer(ByteBuffer buffer) { if (!inactive()) ResponseHooks.buffer(buffer); }
  public static void afterResponseReset() { if (!inactive()) ResponseHooks.startAgain(); }
  public static void beforeResponseFlush() { if (!inactive()) ResponseHooks.inspect(); }

  // ---- What comes in on connections that others opened ----

  public static void afterAccept(Object connection) { if (!inactive()) Operations.accepted(connection); }
  public static void afterStreamOpen(Object stream, Object socket) { if (!inactive()) Operations.openedStream(stream, socket); }
  public static void afterReceive(int count, Object from, byte[] buffer, int offset) { if (!inactive()) Operations.received(from, buffer, offset, count); }
  public static void afterReceive(int count, Object from, ByteBuffer buffer) { if (!inactive()) Operations.received(from, buffer, count); }
  public static void beforeNettyRead(Object pipeline, Object message) { if (!inactive()) Operations.receivedByNetty(pipeline, message); }
  public static Object beforeReceive(Object from, ByteBuffer[] buffers, int offset, int length) { return inactive() ? null : Operations.receiving(from, buffers, offset, length); }
  public static CompletionHandler<?, ?> beforeReceive(Object from, ByteBuffer one, ByteBuffer[] several, CompletionHandler<?, ?> own) { return inactive() ? own : Operations.receiving(from, one, several, own); }
  public static Future<?> afterReceive(Future<?> own, Object from, ByteBuffer buffer) { return inactive() ? own : Operations.receiving(from, buffer, own); }
  public static void afterReceive(Object from, Object token) { if (token != null && !inactive()) Operations.received(from, token); }

  // ---- Programs, and code from elsewhere ----

  public static void beforeStart(String[] command) { if (!inactive()) Operations.start(command); }
  public static void beforeStart(Map<?, ?> environment) { if (!inactive()) Operations.environment(environment); }
  public static void beforeStart(List<?> command, String[] environment) { if (!inactive()) Operations.start("", command, environment); }
  public static void beforeStart(String program, CharSequence[] command, CharSequence[] environment) { if (!inactive()) Operations.start(program, command == null ? null : Arrays.asList(command), environment); }
  public static void beforeLookup(Object name) { if (!inactive()) Operations.lookup(name); }
  public static void beforeLookup(Object context, Object name) { if (!inactive()) Operations.lookup(context, name); }
  public static void beforeDirectory(Map<?, ?> environment) { if (!inactive()) Operations.directory(environment); }
  public static void beforeClassLoader(Object places) { if (!inactive()) Operations.loader(places); }
  public static void beforeLibrary(String path) { if (!inactive()) Operations.library(path); }
  public static void beforeConfiguration(Object resource) { if (!inactive()) Operations.configuration(resource); }
  public static void afterSettings(Object environment) { if (!inactive()) Operations.settings(environment); }

  // ---- Files and archives ----

  public static void beforeRead(Object path) { if (!inactive()) Operations.read(path); }
  public static void beforeWrite(Object path) { if (!inactive()) Operations.write(path); }
  public static void beforeDelete(Object path) { if (!inactive()) Operations.delete(path); }
  public static void beforeMove(Object from, Object to) { if (!inactive()) Operations.move(from, to); }
  public static void beforeDump(String path) { if (!inactive()) Operations.dump(path); }
  public static void afterList(Object names, Object directory) { if (!inactive()) Operations.list(names, directory); }
  public static void beforeRandomAccess(String path, int mode) { if (!inactive()) Operations.openRandomly(path, mode); }
  public static void beforeChannel(int directory, Object path, boolean read, boolean write) { if (!inactive()) Operations.openChannel(directory, path, read, write); }
  public static void beforeWindowsChannel(String path, int access) { if (!inactive()) Operations.openOnWindows(path, access); }
  public static void beforeContent(String path, byte[] bytes) { if (!inactive()) Operations.fill(path, bytes, 0, bytes == null ? 0 : bytes.length); }
  public static void beforeContent(String path, byte[] bytes, int from, int count) { if (!inactive()) Operations.fill(path, bytes, from, count); }
  public static void beforeContent(String path, ByteBuffer buffer) { if (!inactive()) Operations.fill(path, buffer); }
  public static void beforeContent(String path, ByteBuffer[] buffers, int from, int count) { if (!inactive()) Operations.fill(path, buffers, from, count); }
  public static void beforeContent(String path, String text) { if (!inactive()) Operations.fill(path, text); }

  public static void afterZipEntryRead(Object entry, Object archive) { if (!inactive()) Unpacking.entry(entry, archive); }
  public static void afterZipLookup(Object stream, String name, Object archive) { if (!inactive()) Unpacking.found(stream, name, archive); }
  public static void beforeMember(Object member, Object archive) { if (!inactive()) Unpacking.member(member, archive); }
  public static void closeArchiveReader(Object archive) { if (!inactive()) Unpacking.closed(archive); }

  // ---- Connections to others ----

  public static void beforeConnect(Object socket, SocketAddress target) { if (!inactive()) Operations.open(socket, target); }
  public static void beforeDnsLookup(String host) { if (!inactive()) Operations.resolve(host); }
  public static void afterDnsLookup(InetAddress[] found, String host) { if (!inactive()) Lookups.found(host, found); }
  public static void beforeUrlOpen(URL url) { if (!inactive()) Operations.connect(url); }
  public static void beforeRedirect(Object connection, URL to, URL from) { if (!inactive()) Operations.movedOn(connection, to, from); }
  public static void afterAnswer(Object stream, URLConnection connection) { if (!inactive()) Operations.answered(connection, stream); }
  public static void afterAnswerRead(int count, Object stream, byte[] buffer, int from) { if (!inactive()) Operations.answerRead(stream, buffer, from, count); }
  public static void beforeExchange(Object message, URI uri) { if (!inactive()) Operations.send(message, uri); }
  public static void afterRedirect(Object next, Object previous, URI from, URI to) { if (!inactive()) Operations.sendOn(next, previous, from, to); }
  public static void afterRetry(Object next, Object previous) { if (!inactive()) Operations.sendAgain(next, previous); }
  public static void beforeExchangeConnect(Object message, URI uri, InetSocketAddress address) { if (!inactive()) Operations.sendTo(message, uri, address); }

  // ---- Texts that are run, objects that are made from data, queries and documents ----

  public static void beforeEvaluate(String engine, Object source) { if (!inactive()) Operations.evaluate(engine, source); }
  public static void afterReadingText(Object made, Object text) { if (!inactive()) Operations.read(made, text); }
  public static void afterReading(Object made) { if (!inactive()) Operations.readAs(made); }
  public static void beforeWorkingOn(Object made) { if (!inactive()) Operations.workOn(made, false); }
  public static void beforeWorkingOnPart(Object made) { if (!inactive()) Operations.workOn(made, true); }
  public static void beforeSubstitute(String name) { if (!inactive()) Operations.substitute(name); }
  public static void beforeCompile(CharSequence source) { if (!inactive()) Operations.compile(source); }

  public static void beforeCreate(String type) { if (!inactive()) Operations.create(type); }
  public static void beforeClassFile(String resource) { if (!inactive()) Operations.find(resource); }
  public static void beforeOpenWireThrowable(Class<?> type) { if (!inactive()) Operations.createInsteadOf(Throwable.class, type); }

  public static void rethrowIfOhMyRaspBlock(Object thrown) { if (!inactive()) HookEmission.rethrowIfBlocked((Throwable) thrown); }

  public static void beforeQuery(String language, Object text) { if (!inactive()) Operations.query(language, text); }
  public static void beforeSql(Object receiver, String query) { if (!inactive()) Operations.sql(receiver, query); }
  public static void beforeDatabase(String url, Properties properties) { if (!inactive()) Operations.database(url, properties); }
  public static void beforeEntity(URL target, String name, String base) { if (!inactive()) Operations.entity(target, name, base); }
  public static void beforeReference(Object target, Object document) { if (!inactive()) Operations.reference(target, document); }
  public static void beforeAttachment(Object url) { if (!inactive()) Operations.attachment(url); }
  public static void beforeManage(Object[] arguments) { if (!inactive()) Operations.manage(arguments); }

  // ---- Single bugs and single products ----

  public static void beforeBase64Decode(byte[] source, int from, int to, boolean isUrl, boolean isMime) { if (!inactive()) KnownBugs.beforeBase64Decode(source, from, to, isUrl, isMime); }
  public static Object jmxAttributeDisplayReceiver(Object value) { return inactive() ? value : KnownBugs.displayed(value); }
  public static boolean enforceElasticLz4Bounds() { return !inactive() && HookEmission.runtimeRepairEnabled(); }
  /** @return what the method returns instead of {@code work} */
  public static Object afterHandle(Object work) { return inactive() ? work : ReactorWork.withMessage(work); }
  /** @return what the method returns instead of {@code login} */
  public static Object afterLoginLoad(Object login, Object exchange) { return inactive() ? login : Login.awaited(login, exchange); }
  public static void beforeLoginSave(Object exchange, Object login) { if (!inactive()) Login.checked(exchange, login); }
  public static void afterUndertowLogin(Object exchange, Object account) { if (!inactive()) Login.inUndertow(exchange, account); }
  public static void beforeRemotingMessage(Object channel) { if (!inactive()) Login.inRemoting(channel); }
  public static void beforeNeo4jMessage(Object connection) { if (!inactive()) Login.inNeo4j(connection); }
  public static void afterGlassFishLogin(Object subject, Object request) { if (!inactive()) Login.inGlassFish(subject, request); }
  public static void afterKestraLogin(boolean isRight, Object request) { if (!inactive()) Login.inKestra(isRight, request); }
  public static void afterElasticsearchLogin(Object authentication, Object context) { if (!inactive()) Login.inElasticsearch(authentication, context); }
  public static void afterCamundaLogin(Object result) { if (!inactive()) Login.inCamunda(result); }
  public static void afterMirthLogin() { if (!inactive()) Login.inMirth(); }
  public static void afterCloudBeaverLogin(Object session) { if (!inactive()) Login.inCloudBeaver(session); }
  public static void beforeSecurityContext(Object request, Object context) { if (!inactive()) Login.inContext(request, context); }
  public static void afterDependencyTrackLogin(Object request) { if (!inactive()) Login.inDependencyTrack(request); }
  public static void afterSaTokenLogin(Object user, Object logic) { if (!inactive()) Login.inSaToken(user, logic); }
  public static void afterPac4jLogin(Object profiles) { if (!inactive()) Login.inPac4j(profiles); }
  public static void beforeVertxUser(Object context, Object user) { if (!inactive()) Login.inVertx(context, user); }
  public static void beforeMicronautRules(Object request, Object user) { if (!inactive()) Login.inMicronaut(request, user); }
  public static void beforeSign(Object signer, Key key) { if (!inactive()) Signatures.begin(signer, key); }
  public static void afterSign(byte[] signature, Object signer) { if (!inactive()) NamedRules.signed(signer, signature); }
  public static void beforeDataEaseFilterContinuation(String rejection, Object request) { if (!inactive()) NamedRules.beforeDataEaseFilterContinuation(rejection); }
  public static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> api) { if (!inactive()) NamedRules.beforeSparkSubmitDispatch(creation, request, api); }
  public static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> api) { if (!inactive()) NamedRules.afterYarnSubmitPrepared(prepared, request, api); }

  // ---- For the rest of the agent and its tests ----

  public static RequestContext currentRequest() { return RequestHooks.current(); }
  public static boolean blockingEnabled() { return HookEmission.blockingEnabled(); }
  /** Installs a policy without a control file. */
  public static void installPolicy(AgentPolicy policy, String key) { AgentRuntime.get().installPolicy(policy, key); }
  static void reportTo(JsonEventLogger logger) { HookEmission.reportTo(logger); }
  static JsonEventLogger reportingTo() { return HookEmission.reportingTo(); }
  static JsonEventLogger events() { return HookEmission.events(); }
  static Detection publicView(Detection event) { return HookEmission.publicView(event); }
  static Detection withoutEvidence(Detection event) { return HookEmission.withoutEvidence(event); }
  static boolean blockScope(Detection finding, boolean outsideRequestBlocks) { return HookEmission.blockScope(finding, outsideRequestBlocks); }
  static void quiet(String hook, Throwable failure) { HookEmission.quiet(hook, failure); }
}
