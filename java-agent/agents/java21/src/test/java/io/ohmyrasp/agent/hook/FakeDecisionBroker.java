package io.ohmyrasp.agent.hook;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.ohmyrasp.agent.semantic.SemanticBrokerClient;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

/** The daemon's decision broker as the agent sees it: it decrypts what it is asked and answers a set probability. */
public final class FakeDecisionBroker implements AutoCloseable {
  public static final String TOKEN = "eval_token_xyz";
  private static final String EVALUATE = "/api/decision/evaluate";
  private static final String OBSERVE = "/api/decision/observe";

  public final AtomicReference<Double> probability = new AtomicReference<>(0.92d);
  /** The last request to evaluate, decrypted. */
  public final AtomicReference<String> evaluated = new AtomicReference<>("");
  /** The last request to observe, decrypted. */
  public final AtomicReference<String> observed = new AtomicReference<>("");
  private final HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

  public FakeDecisionBroker() throws IOException {
    server.createContext("/api/decision/challenge", exchange -> {
      String nonce = "srv_nonce_" + System.nanoTime();
      String capabilities = "enc-v2,observe-v1";
      exchange.getResponseHeaders().set("X-OhMyRasp-Server-Nonce", nonce);
      exchange.getResponseHeaders().set("X-OhMyRasp-Capabilities", capabilities);
      exchange.getResponseHeaders().set("X-OhMyRasp-Server-Proof", SemanticBrokerClient.computeChallengeProof(
          TOKEN, exchange.getRequestHeaders().getFirst("X-OhMyRasp-Client-Nonce"), nonce, capabilities));
      exchange.getResponseHeaders().set("Content-Length", "0");
      exchange.sendResponseHeaders(200, -1);
      exchange.close();
    });
    server.createContext(OBSERVE, exchange -> answer(exchange, OBSERVE, 202, observed));
    server.createContext(EVALUATE, exchange -> answer(exchange, EVALUATE, 200, evaluated));
    server.start();
  }

  public String endpoint() {
    return "http://127.0.0.1:" + server.getAddress().getPort() + EVALUATE;
  }

  @Override
  public void close() {
    server.stop(0);
  }

  private void answer(HttpExchange exchange, String path, int status, AtomicReference<String> asked)
      throws IOException {
    String client = exchange.getRequestHeaders().getFirst("X-OhMyRasp-Client-Nonce");
    String nonce = exchange.getRequestHeaders().getFirst("X-OhMyRasp-Server-Nonce");
    SemanticBrokerClient.ExchangeKeys keys = SemanticBrokerClient.deriveExchangeKeys(TOKEN, client, nonce);
    String request = new String(
        SemanticBrokerClient.hmacCtrXor(keys.encReqKey, exchange.getRequestBody().readAllBytes()),
        StandardCharsets.UTF_8);
    asked.set(request);
    byte[] reply = SemanticBrokerClient.hmacCtrXor(keys.encResKey,
        (status == 202 ? accepted(request) : verdict()).getBytes(StandardCharsets.UTF_8));
    exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
    exchange.getResponseHeaders().set("X-OhMyRasp-Enc", SemanticBrokerClient.PROTOCOL_ENC_V2);
    exchange.getResponseHeaders().set("X-OhMyRasp-Response-Proof",
        SemanticBrokerClient.computeResponseProof(keys.macKey, status, path, client, nonce, reply));
    exchange.sendResponseHeaders(status, reply.length);
    exchange.getResponseBody().write(reply);
    exchange.close();
  }

  private static String accepted(String request) {
    String id = request.replaceFirst("(?s).*?\"observation_id\":\"([^\"]*)\".*", "$1");
    return "{\"schema_version\":1,\"accepted\":true,\"observation_id\":\"" + id + "\",\"reason\":\"queued\"}";
  }

  private String verdict() {
    double p = probability.get();
    return "{\"schema_version\":1,\"probability\":" + p + ",\"decision\":\""
        + (p >= 0.85d ? "block" : p >= 0.50d ? "log" : "allow")
        + "\",\"provider\":\"jev\",\"model\":\"jev-latest\",\"cached\":false,\"degraded\":false}";
  }
}
