package io.ohmyrasp.agent.java8;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import io.ohmyrasp.agent.backport.ControlAccess;
import io.ohmyrasp.agent.semantic.SemanticBrokerClient;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** What a backport tells the daemon about a request, for the decision model and for the event the daemon writes. */
final class Java8DecisionModelTest {
  private static final String TOKEN = "decision-token";
  private static final String NONCE = "server-nonce-0123456789";
  private static final String EVALUATE = "/api/decision/evaluate";
  private static final String OBSERVE = "/api/decision/observe";
  /** No rule decides on it; the comment makes the agent ask the model. */
  private static final String SQL = "SELECT * FROM accounts WHERE status = 'pending' /* probe */";

  @TempDir Path dir;
  /** The last body the daemon read on each path. */
  private final Map<String, String> sent = new ConcurrentHashMap<String, String>();
  private HttpServer daemon;

  @BeforeEach
  void startDaemon() throws Exception {
    System.setProperty("ohmyrasp.java8.log", dir.resolve("events.jsonl").toString());
    for (int i = 0; i < 1024; i++) Java8RaspHooks.afterHttpRequest();
    daemon = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    daemon.createContext("/api/decision/challenge", new HttpHandler() {
      @Override public void handle(HttpExchange exchange) throws IOException {
        String capabilities = "enc-v2,observe-v1";
        exchange.getResponseHeaders().set("X-OhMyRasp-Server-Nonce", NONCE);
        exchange.getResponseHeaders().set("X-OhMyRasp-Capabilities", capabilities);
        exchange.getResponseHeaders().set("X-OhMyRasp-Server-Proof", SemanticBrokerClient.computeChallengeProof(
            TOKEN, exchange.getRequestHeaders().getFirst("X-OhMyRasp-Client-Nonce"), NONCE, capabilities));
        exchange.getResponseHeaders().set("Content-Length", "0");
        exchange.sendResponseHeaders(200, -1);
        exchange.close();
      }
    });
    answer(EVALUATE, 200, "{\"schema_version\":1,\"probability\":0.1,\"decision\":\"allow\",\"provider\":\"jev\","
        + "\"model\":\"m\",\"cached\":false,\"degraded\":false}");
    answer(OBSERVE, 202, "{\"schema_version\":1,\"accepted\":true,\"observation_id\":\"$ID\",\"reason\":\"queued\"}");
    daemon.start();
    Path broker = Files.createFile(dir.resolve("decision-broker.json"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    write(broker, "{\"endpoint\":\"http://127.0.0.1:" + daemon.getAddress().getPort() + EVALUATE + "\",\"token\":\""
        + TOKEN + "\"}");
  }

  @AfterEach
  void stopDaemon() {
    Java8RaspHooks.afterHttpRequest();
    ControlAccess.poll(dir.resolve("no-control-file.json"));
    System.clearProperty("ohmyrasp.java8.log");
    daemon.stop(0);
  }

  @Test
  void anObservationNamesThePeerForItsEventAndTheModelIsNotTold() throws Exception {
    // This one first: it makes the client ready, and an observation has 150 ms.
    String evaluated = sentFor("block", EVALUATE);
    assertTrue(evaluated.contains("\"uri\":\"/api/workflow\""), evaluated);
    assertFalse(evaluated.contains("203.0.113.7"), evaluated);

    String observed = sentFor("monitor", OBSERVE);
    assertTrue(observed.contains("\"remote_addr\":\"203.0.113.7\",\"hook\":\"sql\""), observed);
  }

  /** The first twelve in the request's order, credentials redacted: SemanticHooksIntegrationTest has the same. */
  @Test
  void theModelIsToldTheHeadersThePrimaryTells() throws Exception {
    String evaluated = sentFor("block", EVALUATE);
    assertTrue(evaluated.contains("\"headers\":{\"x-api-version\":\"2026-12\","
        + "\"authorization\":\"Bearer [redacted]\",\"cookie\":\"[redacted]\",\"x-3\":\"3\",\"x-4\":\"4\",\"x-5\":\"5\","
        + "\"x-6\":\"6\",\"x-7\":\"7\",\"x-8\":\"8\",\"x-9\":\"9\",\"x-10\":\"10\",\"x-11\":\"11\"}"), evaluated);
  }

  /** A servlet request that names its peer and has fourteen headers. */
  public static final class PeerRequest {
    private final Map<String, String> headers = new LinkedHashMap<String, String>();

    PeerRequest() {
      headers.put("X-Api-Version", "2026-12");
      headers.put("Authorization", "Bearer hunter2-Secret");
      headers.put("Cookie", "JSESSIONID=0123456789ABCDEF");
      for (int i = 3; i < 14; i++) headers.put("X-" + i, String.valueOf(i));
    }

    public String getMethod() { return "POST"; }
    public String getRequestURI() { return "/api/workflow"; }
    public String getRemoteAddr() { return "203.0.113.7"; }
    public Enumeration<String> getHeaderNames() { return Collections.enumeration(headers.keySet()); }
    public String getHeader(String name) { return headers.get(name); }
  }

  /** What the daemon reads on {@code path} when a request reaches a statement the model is asked about. */
  private String sentFor(String mode, String path) throws Exception {
    Path control = dir.resolve("control.json");
    write(control, "{\"mode\":\"" + mode + "\",\"decision_model\":{\"enabled\":true,\"timeout_ms\":1500}}");
    ControlAccess.poll(control);
    Java8RaspHooks.beforeHttpRequest(new PeerRequest());
    try {
      Java8RaspHooks.beforeSqlStatement(SQL);
    } finally {
      Java8RaspHooks.afterHttpRequest();
    }
    String body = sent.get(path);
    assertTrue(body != null, "nothing was sent to " + path + ": " + sent);
    return body;
  }

  private static void write(Path file, String text) throws IOException {
    Files.write(file, text.getBytes(StandardCharsets.UTF_8));
  }

  private void answer(final String path, final int status, final String template) {
    daemon.createContext(path, new HttpHandler() {
      @Override public void handle(HttpExchange exchange) throws IOException {
        String client = exchange.getRequestHeaders().getFirst("X-OhMyRasp-Client-Nonce");
        String server = exchange.getRequestHeaders().getFirst("X-OhMyRasp-Server-Nonce");
        SemanticBrokerClient.ExchangeKeys keys = SemanticBrokerClient.deriveExchangeKeys(TOKEN, client, server);
        String body = new String(SemanticBrokerClient.hmacCtrXor(keys.encReqKey, read(exchange.getRequestBody())),
            StandardCharsets.UTF_8);
        sent.put(path, body);
        String id = body.replaceFirst("(?s).*?\"observation_id\":\"([^\"]*)\".*", "$1");
        byte[] reply = SemanticBrokerClient.hmacCtrXor(keys.encResKey,
            template.replace("$ID", id).getBytes(StandardCharsets.UTF_8));
        exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
        exchange.getResponseHeaders().set("X-OhMyRasp-Enc", SemanticBrokerClient.PROTOCOL_ENC_V2);
        exchange.getResponseHeaders().set("X-OhMyRasp-Response-Proof",
            SemanticBrokerClient.computeResponseProof(keys.macKey, status, path, client, server, reply));
        exchange.sendResponseHeaders(status, reply.length);
        exchange.getResponseBody().write(reply);
        exchange.close();
      }
    });
  }

  private static byte[] read(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buffer = new byte[4096];
    for (int n; (n = in.read(buffer)) >= 0; ) out.write(buffer, 0, n);
    return out.toByteArray();
  }
}
