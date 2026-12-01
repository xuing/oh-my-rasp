package io.ohmyrasp.agent.semantic;

import io.ohmyrasp.agent.util.TrustedControlFiles;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProtocolFamily;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Local-only non-blocking HTTP/1.1 client for the daemon's evaluate-only semantic decision broker.
 *
 * <p>Security and latency guarantees:
 *
 * <ul>
 *   <li>Uses non-blocking {@link SocketChannel} + {@link Selector} for BOTH JDK 16+ {@code AF_UNIX}
 *       Unix Domain Sockets and direct loopback TCP, completely bypassing JVM HTTP/SOCKS proxies
 *       and synchronous DNS lookups on loopback literals.
 *   <li>Enforces a single monotonic {@link System#nanoTime()} deadline across connect, write, and
 *       read on every chunk.
 *   <li>Performs an authenticated two-step mutual handshake on ONE connection before transmitting
 *       any request context ({@code POST /api/decision/challenge} with client hello MAC and strict
 *       zero-byte {@code Content-Length: 0} response; verifies signed server proof &amp;
 *       capabilities BEFORE encrypting or sending context).
 *   <li>Protects BOTH request context and broker response in transit against local forwarding
 *       intermediaries via per-exchange {@code hmac-ctr-v2} Encrypt-then-MAC (derived from shared
 *       secret + fresh client/server nonces).
 *   <li>Guards against hook recursion via thread-local {@link #IN_EVAL} + caller {@link OwnIoGuard}
 *       and sheds load via an epoch-safe single-probe half-open circuit breaker.
 * </ul>
 *
 * <p>Plain Java 8 with zero {@code invokedynamic} and preload-safe {@code <clinit>}.
 */
public final class SemanticBrokerClient {
  public static final String PROTOCOL_ENC_V2 = "hmac-ctr-v2";
  /** Hard local admission cap for non-blocking {@code POST /api/decision/observe} calls. */
  public static final int OBSERVE_ADMISSION_MAX_MS = 150;
  public static final int OBSERVE_ACCEPTED = 1;
  public static final int OBSERVE_SKIPPED = 2;
  public static final int OBSERVE_DROPPED = 3;
  public static final int OBSERVE_UNSUPPORTED = 4;
  private static final int MAX_RESPONSE_BYTES = 32 * 1024;
  private static final int MAX_HEADER_BYTES = 8 * 1024;
  private static final int CIRCUIT_BREAKER_THRESHOLD = 5;
  private static final long CIRCUIT_BREAKER_COOLDOWN_NANOS = 30_000_000_000L;
  private static final char[] HEX = "0123456789abcdef".toCharArray();

  private static final ThreadLocal<Boolean> IN_EVAL = new ThreadLocal<Boolean>();
  private static volatile SecureRandom nonceRng;
  private static volatile UdsReflection udsReflection;

  /** Hook-recursion guard supplied by primary ({@code AgentOwnIo}) or backport ({@code RaspRuntime}). */
  public interface OwnIoGuard {
    boolean enter();

    void exit(boolean entered);
  }

  /** Parsed outcome from {@code POST /api/decision/evaluate}. */
  public static final class BrokerResponse {
    public final boolean ok;
    public final double probability;
    public final String decision;
    public final String provider;
    public final String model;
    public final boolean cached;
    public final boolean degraded;
    public final String reason;

    public BrokerResponse(
        boolean ok,
        double probability,
        String decision,
        String provider,
        String model,
        boolean cached,
        boolean degraded,
        String reason) {
      this.ok = ok;
      this.probability = probability;
      this.decision = decision == null ? "" : decision;
      this.provider = provider == null ? "" : provider;
      this.model = model == null ? "" : model;
      this.cached = cached;
      this.degraded = degraded;
      this.reason = reason == null ? "" : reason;
    }

    public static BrokerResponse transportError(String reason) {
      return new BrokerResponse(false, 0.0d, "", "", "", false, true, reason);
    }
  }

  /** Derived per-exchange 256-bit keys (request stream, response stream, MAC). */
  public static final class ExchangeKeys {
    public final byte[] encReqKey;
    public final byte[] encResKey;
    public final byte[] macKey;

    public ExchangeKeys(byte[] encReqKey, byte[] encResKey, byte[] macKey) {
      this.encReqKey = encReqKey;
      this.encResKey = encResKey;
      this.macKey = macKey;
    }
  }

  private static final class CircuitTicket {
    final long epoch;
    final long probeToken;

    CircuitTicket(long epoch, long probeToken) {
      this.epoch = epoch;
      this.probeToken = probeToken;
    }
  }

  private static final class HttpHead {
    final int status;
    final Map<String, String> headers;

    HttpHead(int status, Map<String, String> headers) {
      this.status = status;
      this.headers = headers;
    }
  }

  /** Reflective handles for JDK 16+ {@code AF_UNIX} sockets without breaking JDK 8 compilation. */
  private static final class UdsReflection {
    static final UdsReflection UNSUPPORTED = new UdsReflection(null, null, null);
    final ProtocolFamily unixFamily;
    final Method ofPathMethod;
    final Method openChannelMethod;

    UdsReflection(ProtocolFamily unixFamily, Method ofPathMethod, Method openChannelMethod) {
      this.unixFamily = unixFamily;
      this.ofPathMethod = ofPathMethod;
      this.openChannelMethod = openChannelMethod;
    }

    boolean supported() {
      return unixFamily != null && ofPathMethod != null && openChannelMethod != null;
    }
  }

  /** Single non-blocking {@link SocketChannel} transport for both UDS and loopback TCP. */
  private static final class ChannelBrokerConnection implements Closeable {
    private final SocketChannel channel;
    private final Selector selector;
    private final byte[] buf = new byte[4096];
    private int pos;
    private int limit;

    ChannelBrokerConnection(SocketChannel ch, SocketAddress addr, long deadlineNanos)
        throws IOException {
      Selector sel = null;
      try {
        ch.configureBlocking(false);
        sel = Selector.open();
        if (!ch.connect(addr)) {
          SelectionKey key = ch.register(sel, SelectionKey.OP_CONNECT);
          while (!ch.finishConnect()) {
            int rem = remainingMillis(deadlineNanos);
            sel.select(rem);
            sel.selectedKeys().clear();
            if (!ch.finishConnect()) {
              remainingMillis(deadlineNanos);
            }
          }
          key.cancel();
          sel.selectNow();
        }
        this.channel = ch;
        this.selector = sel;
      } catch (IOException err) {
        closeQuietly(sel);
        closeQuietly(ch);
        throw err;
      } catch (Throwable err) {
        closeQuietly(sel);
        closeQuietly(ch);
        throw new IOException("channel_connect_failed", err);
      }
    }

    void writeAll(byte[] data, long deadlineNanos) throws IOException {
      ByteBuffer bb = ByteBuffer.wrap(data);
      while (bb.hasRemaining()) {
        int written = channel.write(bb);
        if (written > 0) {
          continue;
        }
        int rem = remainingMillis(deadlineNanos);
        SelectionKey key = channel.register(selector, SelectionKey.OP_WRITE);
        try {
          selector.select(rem);
          selector.selectedKeys().clear();
        } finally {
          key.cancel();
          selector.selectNow();
        }
        remainingMillis(deadlineNanos);
      }
    }

    int readByte(long deadlineNanos) throws IOException {
      if (pos >= limit) {
        if (!fill(deadlineNanos)) {
          return -1;
        }
      }
      return buf[pos++] & 0xFF;
    }

    int readSome(byte[] dst, int off, int len, long deadlineNanos) throws IOException {
      if (len <= 0) {
        return 0;
      }
      if (pos < limit) {
        int take = Math.min(len, limit - pos);
        System.arraycopy(buf, pos, dst, off, take);
        pos += take;
        return take;
      }
      ByteBuffer bb = ByteBuffer.wrap(dst, off, len);
      while (true) {
        int n = channel.read(bb);
        if (n > 0) {
          return n;
        }
        if (n < 0) {
          return -1;
        }
        int rem = remainingMillis(deadlineNanos);
        SelectionKey key = channel.register(selector, SelectionKey.OP_READ);
        try {
          selector.select(rem);
          selector.selectedKeys().clear();
        } finally {
          key.cancel();
          selector.selectNow();
        }
        remainingMillis(deadlineNanos);
      }
    }

    private boolean fill(long deadlineNanos) throws IOException {
      pos = 0;
      limit = 0;
      int n = readSome(buf, 0, buf.length, deadlineNanos);
      if (n < 0) {
        return false;
      }
      limit = n;
      return true;
    }

    @Override
    public void close() throws IOException {
      closeQuietly(selector);
      channel.close();
    }
  }

  private final Object circuitLock = new Object();
  private long circuitEpoch = 1L;
  private int consecutiveFailures;
  private long circuitOpenUntilNanos;
  private long activeProbeToken;
  private long nextProbeToken = 1L;

  public static boolean inEvaluation() {
    return Boolean.TRUE.equals(IN_EVAL.get());
  }

  public static boolean enterEvaluation() {
    if (Boolean.TRUE.equals(IN_EVAL.get())) {
      return false;
    }
    IN_EVAL.set(Boolean.TRUE);
    return true;
  }

  public static void exitEvaluation(boolean entered) {
    if (entered) {
      IN_EVAL.remove();
    }
  }

  public void resetCircuitBreaker() {
    synchronized (circuitLock) {
      circuitEpoch++;
      consecutiveFailures = 0;
      circuitOpenUntilNanos = 0L;
      activeProbeToken = 0L;
    }
  }

  /** Result of one mutually authenticated {@code hmac-ctr-v2} broker exchange. */
  private static final class ExchangeResult {
    final int status;
    final String body;
    final String error;
    final boolean missingCapability;

    ExchangeResult(int status, String body, String error, boolean missingCapability) {
      this.status = status;
      this.body = body;
      this.error = error;
      this.missingCapability = missingCapability;
    }
  }

  /**
   * Shared authenticated challenge + {@code hmac-ctr-v2} Encrypt-then-MAC exchange over a single
   * non-blocking {@link ChannelBrokerConnection}. Caller must already hold {@code IN_EVAL} and
   * {@code ownIoGuard}.
   */
  private ExchangeResult authenticatedExchange(
      SemanticConfig config,
      String routePath,
      String requiredCapability,
      String payloadJson,
      int acceptedStatus1,
      int acceptedStatus2,
      long deadlineNanos)
      throws IOException {
    remainingMillis(deadlineNanos);
    byte[] plainBody = payloadJson.getBytes(StandardCharsets.UTF_8);
    ChannelBrokerConnection conn = null;
    try {
      conn = openConnection(config, deadlineNanos);

      // Step 1: Authenticated client hello -> daemon challenge (0 bytes of context sent!).
      String clientNonce = nextNonceHex();
      long tsSecs = System.currentTimeMillis() / 1000L;
      String helloProof = computeHelloProof(config.token, clientNonce, tsSecs);
      String challengeReq =
          "POST /api/decision/challenge HTTP/1.1\r\n"
              + "Host: localhost\r\n"
              + "Connection: keep-alive\r\n"
              + "Content-Length: 0\r\n"
              + "X-OhMyRasp-Client-Nonce: "
              + clientNonce
              + "\r\n"
              + "X-OhMyRasp-Timestamp: "
              + tsSecs
              + "\r\n"
              + "X-OhMyRasp-Client-Proof: "
              + helloProof
              + "\r\n\r\n";
      conn.writeAll(challengeReq.getBytes(StandardCharsets.US_ASCII), deadlineNanos);

      HttpHead challengeHead = readHttpHead(conn, deadlineNanos);
      if (challengeHead.status != 200) {
        return new ExchangeResult(
            challengeHead.status, null, "challenge_http_" + challengeHead.status, false);
      }
      if (!isZeroBodyChallengeHead(challengeHead.headers)) {
        return new ExchangeResult(
            challengeHead.status, null, "invalid_challenge_framing", false);
      }
      String serverNonce = challengeHead.headers.get("x-ohmyrasp-server-nonce");
      String serverProof = challengeHead.headers.get("x-ohmyrasp-server-proof");
      String capabilities = challengeHead.headers.get("x-ohmyrasp-capabilities");
      if (serverNonce == null
          || serverNonce.length() < 16
          || serverProof == null
          || capabilities == null
          || !hasCapability(capabilities, "enc-v2")) {
        return new ExchangeResult(challengeHead.status, null, "invalid_server_proof", false);
      }
      String expectedChallengeProof =
          computeChallengeProof(config.token, clientNonce, serverNonce, capabilities);
      if (!constantTimeEqualsAscii(serverProof, expectedChallengeProof)) {
        return new ExchangeResult(challengeHead.status, null, "invalid_server_proof", false);
      }
      if (requiredCapability != null && !hasCapability(capabilities, requiredCapability)) {
        return new ExchangeResult(200, null, "missing_capability", true);
      }

      // Step 2: Encrypt payload with per-exchange hmac-ctr-v2 keys (Encrypt-then-MAC).
      ExchangeKeys keys = deriveExchangeKeys(config.token, clientNonce, serverNonce);
      byte[] cipherReq = hmacCtrXor(keys.encReqKey, plainBody);
      String reqProof =
          computeRequestProof(keys.macKey, routePath, clientNonce, serverNonce, cipherReq);
      String reqHeaders =
          "POST "
              + routePath
              + " HTTP/1.1\r\n"
              + "Host: localhost\r\n"
              + "Connection: close\r\n"
              + "Content-Type: application/octet-stream\r\n"
              + "Accept: application/octet-stream\r\n"
              + "Content-Length: "
              + cipherReq.length
              + "\r\n"
              + "X-OhMyRasp-Enc: "
              + PROTOCOL_ENC_V2
              + "\r\n"
              + "X-OhMyRasp-Client-Nonce: "
              + clientNonce
              + "\r\n"
              + "X-OhMyRasp-Server-Nonce: "
              + serverNonce
              + "\r\n"
              + "X-OhMyRasp-Request-Proof: "
              + reqProof
              + "\r\n\r\n";
      conn.writeAll(reqHeaders.getBytes(StandardCharsets.US_ASCII), deadlineNanos);
      conn.writeAll(cipherReq, deadlineNanos);

      // Step 3: Verify status, encryption header, and response MAC BEFORE decrypting.
      HttpHead respHead = readHttpHead(conn, deadlineNanos);
      if (respHead.status != acceptedStatus1 && respHead.status != acceptedStatus2) {
        return new ExchangeResult(respHead.status, null, "http_" + respHead.status, false);
      }
      if (!PROTOCOL_ENC_V2.equals(respHead.headers.get("x-ohmyrasp-enc"))) {
        return new ExchangeResult(respHead.status, null, "invalid_server_proof", false);
      }
      byte[] respCipher =
          readHttpBody(conn, respHead.headers, MAX_RESPONSE_BYTES, deadlineNanos);
      String respProof = respHead.headers.get("x-ohmyrasp-response-proof");
      String expectedRespProof =
          computeResponseProof(
              keys.macKey, respHead.status, routePath, clientNonce, serverNonce, respCipher);
      if (respProof == null || !constantTimeEqualsAscii(respProof, expectedRespProof)) {
        return new ExchangeResult(respHead.status, null, "invalid_server_proof", false);
      }
      byte[] respPlain = hmacCtrXor(keys.encResKey, respCipher);
      return new ExchangeResult(
          respHead.status, new String(respPlain, StandardCharsets.UTF_8), null, false);
    } finally {
      closeQuietly(conn);
    }
  }

  /**
   * Submits a non-blocking observation to {@code POST /api/decision/observe} under a short bounded
   * local admission deadline ({@code min(timeoutMs, 150ms)}) after checking signed {@code
   * observe-v1} capability negotiation on the challenge response.
   */
  public int observe(
      SemanticConfig config, String payloadJson, OwnIoGuard ownIoGuard, long callerDeadlineNanos) {
    return observe(
        config, payloadJson, extractString(payloadJson, "observation_id"), ownIoGuard, callerDeadlineNanos);
  }

  /** Overload explicitly binding the expected {@code observation_id} in the authenticated ack. */
  public int observe(
      SemanticConfig config,
      String payloadJson,
      String expectedObservationId,
      OwnIoGuard ownIoGuard,
      long callerDeadlineNanos) {
    if (config == null
        || !config.enabled
        || config.token == null
        || (config.endpoint == null && config.unixSocket == null)) {
      return OBSERVE_SKIPPED;
    }
    if (inEvaluation()) {
      return OBSERVE_DROPPED;
    }
    IN_EVAL.set(Boolean.TRUE);
    boolean enteredOwnIo = ownIoGuard != null && ownIoGuard.enter();
    try {
      return observeGuarded(config, payloadJson, expectedObservationId, callerDeadlineNanos);
    } finally {
      if (ownIoGuard != null) {
        ownIoGuard.exit(enteredOwnIo);
      }
      IN_EVAL.remove();
    }
  }

  /**
   * Internal observe path invoked when the caller already holds {@code IN_EVAL} and {@code
   * ownIoGuard} across preparation + network I/O under one shared deadline.
   */
  int observeGuarded(
      SemanticConfig config,
      String payloadJson,
      String expectedObservationId,
      long callerDeadlineNanos) {
    if (config == null
        || !config.enabled
        || config.token == null
        || (config.endpoint == null && config.unixSocket == null)) {
      return OBSERVE_SKIPPED;
    }
    long capMs = Math.min((long) config.timeoutMs, (long) OBSERVE_ADMISSION_MAX_MS);
    long localCap = System.nanoTime() + capMs * 1_000_000L;
    long deadlineNanos =
        (callerDeadlineNanos - localCap) < 0L ? callerDeadlineNanos : localCap;
    try {
      ExchangeResult res =
          authenticatedExchange(
              config, "/api/decision/observe", "observe-v1", payloadJson, 202, 200, deadlineNanos);
      if (res.missingCapability) {
        return OBSERVE_UNSUPPORTED;
      }
      if (res.error != null || res.body == null) {
        return OBSERVE_DROPPED;
      }
      double schema = extractDouble(res.body, "schema_version");
      if (schema != 1.0d) {
        return OBSERVE_DROPPED;
      }
      if (res.status == 202 && extractBoolean(res.body, "accepted")) {
        String echoedId = extractString(res.body, "observation_id");
        if (expectedObservationId != null
            && !expectedObservationId.isEmpty()
            && !expectedObservationId.equals(echoedId)) {
          return OBSERVE_DROPPED;
        }
        return OBSERVE_ACCEPTED;
      }
      return OBSERVE_SKIPPED;
    } catch (Throwable ignored) {
      return OBSERVE_DROPPED;
    }
  }

  /** Generates a 12-byte random observation ID hex string for daemon correlation & WAL idempotency. */
  public static String nextObservationId() {
    SecureRandom rng = nonceRng;
    if (rng == null) {
      rng = new SecureRandom();
      nonceRng = rng;
    }
    byte[] raw = new byte[12];
    rng.nextBytes(raw);
    return "obs_" + toHex(raw);
  }

  /** Convenience overload starting the deadline from {@link System#nanoTime()}. */
  public BrokerResponse evaluate(SemanticConfig config, String payloadJson, OwnIoGuard ownIoGuard) {
    long timeoutMs = config == null ? SemanticConfig.DEFAULT_TIMEOUT_MS : config.timeoutMs;
    long deadlineNanos = System.nanoTime() + timeoutMs * 1_000_000L;
    return evaluate(config, payloadJson, ownIoGuard, deadlineNanos);
  }

  /**
   * Executes an encrypted, mutually authenticated synchronous {@code POST /api/decision/evaluate}
   * call bounded end-to-end by {@code deadlineNanos}.
   */
  public BrokerResponse evaluate(
      SemanticConfig config, String payloadJson, OwnIoGuard ownIoGuard, long deadlineNanos) {
    if (config == null
        || !config.enabled
        || config.token == null
        || (config.endpoint == null && config.unixSocket == null)) {
      return BrokerResponse.transportError("disabled");
    }
    if (inEvaluation()) {
      return BrokerResponse.transportError("reentrant");
    }
    IN_EVAL.set(Boolean.TRUE);
    boolean enteredOwnIo = ownIoGuard != null && ownIoGuard.enter();
    try {
      return evaluateGuarded(config, payloadJson, deadlineNanos);
    } finally {
      if (ownIoGuard != null) {
        ownIoGuard.exit(enteredOwnIo);
      }
      IN_EVAL.remove();
    }
  }

  /**
   * Internal synchronous evaluate path invoked when the caller already holds {@code IN_EVAL} and
   * {@code ownIoGuard} across preparation + network I/O.
   */
  BrokerResponse evaluateGuarded(
      SemanticConfig config, String payloadJson, long deadlineNanos) {
    if (config == null
        || !config.enabled
        || config.token == null
        || (config.endpoint == null && config.unixSocket == null)) {
      return BrokerResponse.transportError("disabled");
    }
    CircuitTicket ticket = tryAcquireCircuit();
    if (ticket == null) {
      return BrokerResponse.transportError("circuit_open");
    }
    boolean settled = false;
    try {
      String evaluatePath = resolveEvaluatePath(config.endpoint);
      ExchangeResult res =
          authenticatedExchange(config, evaluatePath, null, payloadJson, 200, 200, deadlineNanos);
      if (res.error != null || res.body == null) {
        recordFailure(ticket);
        settled = true;
        return BrokerResponse.transportError(res.error == null ? "invalid_response" : res.error);
      }
      BrokerResponse parsed = parseResponseJson(res.body);
      if (!parsed.ok) {
        recordFailure(ticket);
        settled = true;
        return parsed;
      }
      recordSuccess(ticket);
      settled = true;
      return parsed;
    } catch (Throwable err) {
      recordFailure(ticket);
      settled = true;
      return BrokerResponse.transportError(err.getClass().getSimpleName());
    } finally {
      if (!settled && ticket.probeToken != 0L) {
        releaseProbe(ticket.epoch, ticket.probeToken);
      }
    }
  }

  private static boolean isZeroBodyChallengeHead(Map<String, String> headers) {
    if (headers.containsKey("transfer-encoding")) {
      return false;
    }
    String cl = headers.get("content-length");
    return cl != null && "0".equals(cl.trim());
  }

  static boolean hasCapability(String capabilitiesHeader, String wanted) {
    if (capabilitiesHeader == null || wanted == null || wanted.isEmpty()) {
      return false;
    }
    int start = 0;
    int len = capabilitiesHeader.length();
    while (start <= len) {
      int comma = capabilitiesHeader.indexOf(',', start);
      int end = comma < 0 ? len : comma;
      String token = capabilitiesHeader.substring(start, end).trim();
      if (wanted.equals(token)) {
        return true;
      }
      if (comma < 0) {
        break;
      }
      start = comma + 1;
    }
    return false;
  }

  private static ChannelBrokerConnection openConnection(SemanticConfig config, long deadlineNanos)
      throws IOException {
    if (config.unixSocket != null) {
      UdsReflection uds = resolveUdsReflection();
      if (uds.supported()) {
        Path sockPath = Paths.get(config.unixSocket);
        if (!TrustedControlFiles.isTrustedUnixSocket(sockPath, config.expectedDaemonUid)) {
          throw new IOException("untrusted_unix_socket");
        }
        try {
          SocketAddress addr = (SocketAddress) uds.ofPathMethod.invoke(null, sockPath);
          SocketChannel ch = (SocketChannel) uds.openChannelMethod.invoke(null, uds.unixFamily);
          return new ChannelBrokerConnection(ch, addr, deadlineNanos);
        } catch (IOException err) {
          throw err;
        } catch (Throwable err) {
          throw new IOException("unix_socket_connect_failed", err);
        }
      }
      if (config.endpoint == null) {
        throw new IOException("unix_socket_unsupported_on_jdk");
      }
    }
    if (config.endpoint == null) {
      throw new IOException("no_broker_endpoint");
    }
    URL url = new URL(config.endpoint);
    if (!"http".equalsIgnoreCase(url.getProtocol())) {
      throw new IOException("unsupported_broker_scheme");
    }
    String host = url.getHost();
    if (host != null && host.startsWith("[") && host.endsWith("]")) {
      host = host.substring(1, host.length() - 1);
    }
    int port = url.getPort() > 0 ? url.getPort() : 80;
    InetAddress addr = resolveLoopbackWithoutDns(host);
    SocketChannel ch = SocketChannel.open();
    try {
      ch.setOption(StandardSocketOptions.TCP_NODELAY, Boolean.TRUE);
    } catch (Throwable ignored) {
      // Optional tuning.
    }
    return new ChannelBrokerConnection(ch, new InetSocketAddress(addr, port), deadlineNanos);
  }

  /**
   * Resolves validated loopback host strings ({@code localhost}, {@code ::1}, {@code 127.a.b.c})
   * directly from literal bytes without invoking synchronous OS DNS resolution on the hook thread.
   */
  static InetAddress resolveLoopbackWithoutDns(String host) throws IOException {
    if (host == null || host.isEmpty()) {
      throw new IOException("empty_loopback_host");
    }
    if ("localhost".equalsIgnoreCase(host)) {
      return InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
    }
    if ("::1".equals(host)) {
      return InetAddress.getByAddress(
          "::1", new byte[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    }
    byte[] ipv4 = parseLoopbackIpv4Bytes(host);
    if (ipv4 != null) {
      return InetAddress.getByAddress(host, ipv4);
    }
    throw new IOException("non_loopback_host");
  }

  private static byte[] parseLoopbackIpv4Bytes(String host) {
    int[] octets = new int[4];
    int part = 0;
    int val = 0;
    int digits = 0;
    for (int i = 0; i < host.length(); i++) {
      char c = host.charAt(i);
      if (c == '.') {
        if (digits == 0 || part >= 3 || val > 255) {
          return null;
        }
        octets[part++] = val;
        val = 0;
        digits = 0;
      } else if (c >= '0' && c <= '9') {
        val = val * 10 + (c - '0');
        digits++;
        if (digits > 3 || val > 255) {
          return null;
        }
      } else {
        return null;
      }
    }
    if (part != 3 || digits == 0 || val > 255 || octets[0] != 127) {
      return null;
    }
    octets[3] = val;
    return new byte[] {
      (byte) octets[0], (byte) octets[1], (byte) octets[2], (byte) octets[3]
    };
  }

  private static String resolveEvaluatePath(String endpoint) {
    if (endpoint == null || endpoint.isEmpty()) {
      return "/api/decision/evaluate";
    }
    try {
      String path = new URL(endpoint).getPath();
      if (path != null && path.startsWith("/") && path.indexOf('\r') < 0 && path.indexOf('\n') < 0) {
        return path;
      }
    } catch (Throwable ignored) {
      // Fallback to canonical path.
    }
    return "/api/decision/evaluate";
  }

  private static HttpHead readHttpHead(ChannelBrokerConnection conn, long deadlineNanos)
      throws IOException {
    ByteArrayOutputStream lineBuf = new ByteArrayOutputStream(256);
    int totalBytes = 0;
    String statusLine = null;
    Map<String, String> headers = new HashMap<String, String>();
    while (true) {
      lineBuf.reset();
      while (true) {
        int b = conn.readByte(deadlineNanos);
        if (b < 0) {
          throw new EOFException("unexpected_eof_in_headers");
        }
        totalBytes++;
        if (totalBytes > MAX_HEADER_BYTES) {
          throw new IOException("response_headers_too_large");
        }
        if (b == '\n') {
          break;
        }
        if (b != '\r') {
          lineBuf.write(b);
        }
      }
      String line = new String(lineBuf.toByteArray(), StandardCharsets.ISO_8859_1);
      if (statusLine == null) {
        statusLine = line;
        continue;
      }
      if (line.isEmpty()) {
        break;
      }
      int colon = line.indexOf(':');
      if (colon > 0) {
        String key = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
        String val = line.substring(colon + 1).trim();
        headers.put(key, val);
      }
    }
    int status = parseHttpStatus(statusLine);
    return new HttpHead(status, headers);
  }

  private static int parseHttpStatus(String statusLine) throws IOException {
    if (statusLine == null || !statusLine.startsWith("HTTP/")) {
      throw new IOException("malformed_http_status");
    }
    int sp1 = statusLine.indexOf(' ');
    if (sp1 < 0 || sp1 + 4 > statusLine.length()) {
      throw new IOException("malformed_http_status");
    }
    try {
      return Integer.parseInt(statusLine.substring(sp1 + 1, sp1 + 4));
    } catch (NumberFormatException err) {
      throw new IOException("malformed_http_status", err);
    }
  }

  private static byte[] readHttpBody(
      ChannelBrokerConnection conn, Map<String, String> headers, int maxBytes, long deadlineNanos)
      throws IOException {
    String te = headers.get("transfer-encoding");
    if (te != null && te.toLowerCase(Locale.ROOT).contains("chunked")) {
      return readChunkedBody(conn, maxBytes, deadlineNanos);
    }
    String cl = headers.get("content-length");
    if (cl != null) {
      int len;
      try {
        len = Integer.parseInt(cl.trim());
      } catch (NumberFormatException err) {
        throw new IOException("invalid_content_length", err);
      }
      if (len < 0 || len > maxBytes) {
        throw new IOException("response_body_too_large");
      }
      byte[] out = new byte[len];
      int off = 0;
      while (off < len) {
        int n = conn.readSome(out, off, len - off, deadlineNanos);
        if (n < 0) {
          throw new EOFException("truncated_response_body");
        }
        off += n;
      }
      return out;
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream(256);
    byte[] buf = new byte[1024];
    int total = 0;
    while (true) {
      int n = conn.readSome(buf, 0, Math.min(buf.length, maxBytes - total + 1), deadlineNanos);
      if (n < 0) {
        break;
      }
      if (n > maxBytes - total) {
        throw new IOException("response_body_too_large");
      }
      out.write(buf, 0, n);
      total += n;
    }
    return out.toByteArray();
  }

  private static byte[] readChunkedBody(
      ChannelBrokerConnection conn, int maxBytes, long deadlineNanos) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream(256);
    byte[] buf = new byte[1024];
    while (true) {
      String sizeLine = readLineAscii(conn, 64, deadlineNanos);
      int semi = sizeLine.indexOf(';');
      String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
      int chunkLen;
      try {
        chunkLen = Integer.parseInt(hex, 16);
      } catch (NumberFormatException err) {
        throw new IOException("invalid_chunk_size", err);
      }
      if (chunkLen < 0) {
        throw new IOException("invalid_chunk_size");
      }
      if (chunkLen == 0) {
        while (!readLineAscii(conn, MAX_HEADER_BYTES, deadlineNanos).isEmpty()) {
          // drain trailer
        }
        break;
      }
      // Overflow-safe cap check: never add signed ints before comparing against maxBytes.
      if (chunkLen > maxBytes - out.size()) {
        throw new IOException("response_body_too_large");
      }
      int remaining = chunkLen;
      while (remaining > 0) {
        int n = conn.readSome(buf, 0, Math.min(buf.length, remaining), deadlineNanos);
        if (n < 0) {
          throw new EOFException("truncated_chunk");
        }
        out.write(buf, 0, n);
        remaining -= n;
      }
      readLineAscii(conn, 4, deadlineNanos);
    }
    return out.toByteArray();
  }

  private static String readLineAscii(
      ChannelBrokerConnection conn, int maxLen, long deadlineNanos) throws IOException {
    ByteArrayOutputStream sb = new ByteArrayOutputStream(32);
    int count = 0;
    while (true) {
      int b = conn.readByte(deadlineNanos);
      if (b < 0) {
        throw new EOFException("unexpected_eof");
      }
      if (b == '\n') {
        break;
      }
      if (b != '\r') {
        count++;
        if (count > maxLen) {
          throw new IOException("line_too_long");
        }
        sb.write(b);
      }
    }
    return new String(sb.toByteArray(), StandardCharsets.ISO_8859_1);
  }

  private static int remainingMillis(long deadlineNanos) throws SocketTimeoutException {
    long remNanos = deadlineNanos - System.nanoTime();
    if (remNanos <= 0L) {
      throw new SocketTimeoutException("deadline_exceeded");
    }
    long remMs = (remNanos + 999_999L) / 1_000_000L;
    return remMs > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) remMs;
  }

  private static UdsReflection resolveUdsReflection() {
    UdsReflection cached = udsReflection;
    if (cached != null) {
      return cached;
    }
    UdsReflection resolved = UdsReflection.UNSUPPORTED;
    try {
      ProtocolFamily unix = StandardProtocolFamily.valueOf("UNIX");
      Class<?> udsAddrClass = Class.forName("java.net.UnixDomainSocketAddress");
      Method ofPath = udsAddrClass.getMethod("of", Path.class);
      Method open = SocketChannel.class.getMethod("open", ProtocolFamily.class);
      resolved = new UdsReflection(unix, ofPath, open);
    } catch (Throwable ignored) {
      resolved = UdsReflection.UNSUPPORTED;
    }
    udsReflection = resolved;
    return resolved;
  }

  private static void closeQuietly(Closeable c) {
    if (c != null) {
      try {
        c.close();
      } catch (Throwable ignored) {
        // Best-effort cleanup.
      }
    }
  }

  private CircuitTicket tryAcquireCircuit() {
    synchronized (circuitLock) {
      if (circuitOpenUntilNanos != 0L) {
        if (System.nanoTime() - circuitOpenUntilNanos < 0L) {
          return null;
        }
        if (activeProbeToken != 0L) {
          return null;
        }
        nextProbeToken++;
        if (nextProbeToken == 0L) {
          nextProbeToken = 1L;
        }
        activeProbeToken = nextProbeToken;
        return new CircuitTicket(circuitEpoch, activeProbeToken);
      }
      return new CircuitTicket(circuitEpoch, 0L);
    }
  }

  private void releaseProbe(long epoch, long probeToken) {
    synchronized (circuitLock) {
      if (epoch == circuitEpoch && activeProbeToken == probeToken) {
        activeProbeToken = 0L;
      }
    }
  }

  private void recordSuccess(CircuitTicket ticket) {
    synchronized (circuitLock) {
      if (ticket.epoch != circuitEpoch) {
        return;
      }
      if ((activeProbeToken != 0L || circuitOpenUntilNanos != 0L)
          && (ticket.probeToken == 0L || activeProbeToken != ticket.probeToken)) {
        return;
      }
      consecutiveFailures = 0;
      circuitOpenUntilNanos = 0L;
      activeProbeToken = 0L;
    }
  }

  private void recordFailure(CircuitTicket ticket) {
    synchronized (circuitLock) {
      if (ticket.epoch != circuitEpoch) {
        return;
      }
      if (ticket.probeToken != 0L) {
        if (activeProbeToken != ticket.probeToken) {
          return;
        }
        activeProbeToken = 0L;
        consecutiveFailures++;
        circuitOpenUntilNanos = System.nanoTime() + CIRCUIT_BREAKER_COOLDOWN_NANOS;
        return;
      }
      if (circuitOpenUntilNanos != 0L || activeProbeToken != 0L) {
        return;
      }
      consecutiveFailures++;
      if (consecutiveFailures >= CIRCUIT_BREAKER_THRESHOLD) {
        circuitOpenUntilNanos = System.nanoTime() + CIRCUIT_BREAKER_COOLDOWN_NANOS;
      }
    }
  }

  /** Derives fresh per-exchange request/response encryption and MAC keys. */
  public static ExchangeKeys deriveExchangeKeys(
      String token, String clientNonce, String serverNonce) {
    byte[] keyBytes = token.getBytes(StandardCharsets.UTF_8);
    byte[] encReq =
        hmacSha256Raw(
            keyBytes,
            ("ohmyrasp-enc-req-v2\n" + clientNonce + "\n" + serverNonce)
                .getBytes(StandardCharsets.UTF_8));
    byte[] encRes =
        hmacSha256Raw(
            keyBytes,
            ("ohmyrasp-enc-res-v2\n" + clientNonce + "\n" + serverNonce)
                .getBytes(StandardCharsets.UTF_8));
    byte[] macKey =
        hmacSha256Raw(
            keyBytes,
            ("ohmyrasp-mac-v2\n" + clientNonce + "\n" + serverNonce)
                .getBytes(StandardCharsets.UTF_8));
    return new ExchangeKeys(encReq, encRes, macKey);
  }

  /** PRF-CTR XOR stream transform matching Rust {@code util::hmac_ctr_xor} bit-for-bit. */
  public static byte[] hmacCtrXor(byte[] key32, byte[] data) {
    if (data == null || data.length == 0) {
      return new byte[0];
    }
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(key32, "HmacSHA256"));
      byte[] out = new byte[data.length];
      byte[] counterBytes = new byte[4];
      int counter = 0;
      int off = 0;
      while (off < data.length) {
        counterBytes[0] = (byte) (counter >>> 24);
        counterBytes[1] = (byte) (counter >>> 16);
        counterBytes[2] = (byte) (counter >>> 8);
        counterBytes[3] = (byte) counter;
        byte[] ks = mac.doFinal(counterBytes);
        int take = Math.min(32, data.length - off);
        for (int i = 0; i < take; i++) {
          out[off + i] = (byte) (data[off + i] ^ ks[i]);
        }
        off += take;
        counter++;
      }
      return out;
    } catch (Exception e) {
      throw new IllegalStateException("HmacSHA256 unavailable", e);
    }
  }

  public static String computeHelloProof(String token, String clientNonce, long timestampSecs) {
    return hmacSha256Hex(
        token.getBytes(StandardCharsets.UTF_8),
        "ohmyrasp-hello-v2\n" + clientNonce + "\n" + timestampSecs);
  }

  public static String computeChallengeProof(
      String token, String clientNonce, String serverNonce, String capabilities) {
    return hmacSha256Hex(
        token.getBytes(StandardCharsets.UTF_8),
        "ohmyrasp-challenge-v2\n" + clientNonce + "\n" + serverNonce + "\n" + capabilities);
  }

  public static String computeRequestProof(
      byte[] macKey, String path, String clientNonce, String serverNonce, byte[] ciphertext) {
    String bodyHash = sha256Hex(ciphertext);
    return hmacSha256Hex(
        macKey, "req\n" + path + "\n" + clientNonce + "\n" + serverNonce + "\n" + bodyHash);
  }

  public static String computeResponseProof(
      byte[] macKey,
      int statusCode,
      String path,
      String clientNonce,
      String serverNonce,
      byte[] ciphertext) {
    String bodyHash = sha256Hex(ciphertext);
    return hmacSha256Hex(
        macKey,
        "res\n" + statusCode + "\n" + path + "\n" + clientNonce + "\n" + serverNonce + "\n" + bodyHash);
  }

  private static boolean constantTimeEqualsAscii(String a, String b) {
    if (a == null || b == null) {
      return false;
    }
    return MessageDigest.isEqual(
        a.trim().getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  private static String nextNonceHex() {
    SecureRandom rng = nonceRng;
    if (rng == null) {
      rng = new SecureRandom();
      nonceRng = rng;
    }
    byte[] raw = new byte[16];
    rng.nextBytes(raw);
    return toHex(raw);
  }

  private static String sha256Hex(byte[] body) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      if (body != null && body.length > 0) {
        md.update(body);
      }
      return toHex(md.digest());
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  private static byte[] hmacSha256Raw(byte[] keyBytes, byte[] messageBytes) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(keyBytes, "HmacSHA256"));
      return mac.doFinal(messageBytes);
    } catch (Exception e) {
      throw new IllegalStateException("HmacSHA256 unavailable", e);
    }
  }

  private static String hmacSha256Hex(byte[] keyBytes, String message) {
    return toHex(hmacSha256Raw(keyBytes, message.getBytes(StandardCharsets.UTF_8)));
  }

  private static String toHex(byte[] bytes) {
    char[] out = new char[bytes.length * 2];
    for (int i = 0; i < bytes.length; i++) {
      int b = bytes[i] & 0xFF;
      out[i * 2] = HEX[b >>> 4];
      out[i * 2 + 1] = HEX[b & 0x0F];
    }
    return new String(out);
  }

  /** Parses the flat JSON response from {@code POST /api/decision/evaluate}. */
  static BrokerResponse parseResponseJson(String json) {
    if (json == null || json.isEmpty()) {
      return BrokerResponse.transportError("empty_response");
    }
    double prob = extractDouble(json, "probability");
    if (Double.isNaN(prob) || Double.isInfinite(prob) || prob < 0.0d || prob > 1.0d) {
      return BrokerResponse.transportError("invalid_probability");
    }
    String decision = extractString(json, "decision");
    String provider = extractString(json, "provider");
    String model = extractString(json, "model");
    String reason = extractString(json, "reason");
    boolean cached = extractBoolean(json, "cached");
    boolean degraded = extractBoolean(json, "degraded");
    return new BrokerResponse(
        true, prob, decision, provider, model, cached, degraded, reason);
  }

  private static int findFieldValueStart(String json, String field) {
    String needle = "\"" + field + "\"";
    int idx = json.indexOf(needle);
    while (idx >= 0) {
      int colon = idx + needle.length();
      while (colon < json.length() && isWs(json.charAt(colon))) {
        colon++;
      }
      if (colon < json.length() && json.charAt(colon) == ':') {
        int val = colon + 1;
        while (val < json.length() && isWs(json.charAt(val))) {
          val++;
        }
        return val < json.length() ? val : -1;
      }
      idx = json.indexOf(needle, idx + needle.length());
    }
    return -1;
  }

  private static String extractString(String json, String field) {
    int start = findFieldValueStart(json, field);
    if (start < 0 || json.charAt(start) != '"') {
      return "";
    }
    StringBuilder out = new StringBuilder(32);
    for (int i = start + 1; i < json.length(); i++) {
      char c = json.charAt(i);
      if (c == '\\' && i + 1 < json.length()) {
        char next = json.charAt(++i);
        if (next == '"' || next == '\\' || next == '/') {
          out.append(next);
        } else if (next == 'n') {
          out.append('\n');
        } else if (next == 't') {
          out.append('\t');
        } else if (next == 'r') {
          out.append('\r');
        } else {
          out.append(next);
        }
      } else if (c == '"') {
        return out.toString();
      } else {
        out.append(c);
      }
    }
    return out.toString();
  }

  private static double extractDouble(String json, String field) {
    int start = findFieldValueStart(json, field);
    if (start < 0) {
      return Double.NaN;
    }
    int end = start;
    while (end < json.length()) {
      char c = json.charAt(end);
      if ((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E') {
        end++;
      } else {
        break;
      }
    }
    if (end == start) {
      return Double.NaN;
    }
    try {
      return Double.parseDouble(json.substring(start, end));
    } catch (NumberFormatException ignored) {
      return Double.NaN;
    }
  }

  private static boolean extractBoolean(String json, String field) {
    int start = findFieldValueStart(json, field);
    return start >= 0 && json.regionMatches(start, "true", 0, 4);
  }

  private static boolean isWs(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
  }
}
