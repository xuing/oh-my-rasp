package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.semantic.SemanticBrokerClient;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import io.ohmyrasp.agent.semantic.SemanticDecisionEngine;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class SemanticHooksIntegrationTest {

  @AfterEach
  void cleanup() {
    AgentRuntime.get().installDecisionModel(SemanticConfig.DISABLED);
    SemanticDecisionEngine.sharedClient().resetCircuitBreaker();
    OhMyRaspHooks.reportTo(null);
    OhMyRaspHooks.exitHttpRequest();
    System.clearProperty("ohmyrasp.block");
  }

  @Test
  void primarySqlHookBlocksAboveBlockThresholdLogsInMiddleBandAndAllowsBelowLogThreshold(
      @TempDir Path dir) throws Exception {
    AtomicReference<Double> probability = new AtomicReference<>(0.92d);
    final String token = "eval_token_xyz";
    final AtomicReference<String> lastDecryptedRequest = new AtomicReference<>("");
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/decision/challenge",
        exchange -> {
          String cn = exchange.getRequestHeaders().getFirst("X-OhMyRasp-Client-Nonce");
          String sn = "srv_nonce_" + System.nanoTime();
          String caps = "enc-v2";
          exchange.getResponseHeaders().set("X-OhMyRasp-Server-Nonce", sn);
          exchange.getResponseHeaders().set("X-OhMyRasp-Capabilities", caps);
          exchange
              .getResponseHeaders()
              .set(
                  "X-OhMyRasp-Server-Proof",
                  SemanticBrokerClient.computeChallengeProof(token, cn, sn, caps));
          exchange.getResponseHeaders().set("Content-Length", "0");
          exchange.sendResponseHeaders(200, -1);
          exchange.close();
        });
    server.createContext(
        "/api/decision/evaluate",
        exchange -> {
          String cn = exchange.getRequestHeaders().getFirst("X-OhMyRasp-Client-Nonce");
          String sn = exchange.getRequestHeaders().getFirst("X-OhMyRasp-Server-Nonce");
          byte[] cipherIn = exchange.getRequestBody().readAllBytes();
          SemanticBrokerClient.ExchangeKeys keys =
              SemanticBrokerClient.deriveExchangeKeys(token, cn, sn);
          byte[] plainIn = SemanticBrokerClient.hmacCtrXor(keys.encReqKey, cipherIn);
          lastDecryptedRequest.set(new String(plainIn, StandardCharsets.UTF_8));
          double p = probability.get();
          String decision = p >= 0.85d ? "block" : (p >= 0.50d ? "log" : "allow");
          String body =
              "{\"schema_version\":1,\"probability\":"
                  + p
                  + ",\"decision\":\""
                  + decision
                  + "\",\"provider\":\"jev\",\"model\":\"jev-latest\",\"cached\":false,\"degraded\":false}";
          byte[] plainOut = body.getBytes(StandardCharsets.UTF_8);
          byte[] cipherOut = SemanticBrokerClient.hmacCtrXor(keys.encResKey, plainOut);
          exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
          exchange.getResponseHeaders().set("X-OhMyRasp-Enc", SemanticBrokerClient.PROTOCOL_ENC_V2);
          exchange
              .getResponseHeaders()
              .set(
                  "X-OhMyRasp-Response-Proof",
                  SemanticBrokerClient.computeResponseProof(
                      keys.macKey, 200, "/api/decision/evaluate", cn, sn, cipherOut));
          exchange.sendResponseHeaders(200, cipherOut.length);
          try (OutputStream os = exchange.getResponseBody()) {
            os.write(cipherOut);
          }
        });
    server.start();
    try {
      Path log = dir.resolve("events.jsonl");
      PrintStream sink = new PrintStream(new ByteArrayOutputStream());
      OhMyRaspHooks.reportTo(
          JsonEventLogger.newForTesting(null, log.toString(), 0, true, sink, sink));
      System.setProperty("ohmyrasp.block", "true");

      String endpoint =
          "http://127.0.0.1:" + server.getAddress().getPort() + "/api/decision/evaluate";
      AgentRuntime.get()
          .installDecisionModel(
              new SemanticConfig(
                  true,
                  endpoint,
                  "eval_token_xyz",
                  0.85d,
                  0.50d,
                  1500,
                  false,
                  SemanticConfig.TRIGGER_SUSPICIOUS_MISS,
                  true,
                  SemanticConfig.ALL_HOOKS_MASK,
                  null,
                  null));

      // Static SQL detector misses on a query containing only an obfuscated SQL comment;
      // suspicious pre-filter catches sql_comment and asks the semantic broker.
      String suspiciousSql = "SELECT * FROM accounts WHERE status = 'pending' /* semantic-probe */";

      // 1. p = 0.92 -> BLOCK
      probability.set(0.92d);
      assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeSql(suspiciousSql));

      // 2. p = 0.65 -> Advisory LOG only (must NOT throw even when ohmyrasp.block=true!)
      probability.set(0.65d);
      assertDoesNotThrow(() -> OhMyRaspHooks.beforeSql(suspiciousSql));

      // 3. p = 0.12 -> ALLOW silently
      probability.set(0.12d);
      assertDoesNotThrow(() -> OhMyRaspHooks.beforeSql(suspiciousSql));

      List<String> lines = Files.readAllLines(log, StandardCharsets.UTF_8);
      assertTrue(
          lines.stream().anyMatch(l -> l.contains("sql_semantic_decision") && l.contains("\"action\":\"block\"") && l.contains("0.920")),
          "expected block event with 0.920 probability, got: " + lines);
      assertTrue(
          lines.stream().anyMatch(l -> l.contains("sql_semantic_decision") && l.contains("\"action\":\"log\"") && l.contains("0.650")),
          "expected advisory log event with 0.650 probability, got: " + lines);
      assertTrue(
          lines.stream().noneMatch(l -> l.contains("0.120")),
          "expected allow verdict below log_threshold to emit no event, got: " + lines);

      // 4. trigger_mode = adjudicate_findings with p = 0.05 downgrades deterministic block to advisory log.
      AgentRuntime.get()
          .installDecisionModel(
              new SemanticConfig(
                  true,
                  endpoint,
                  "eval_token_xyz",
                  0.85d,
                  0.50d,
                  1500,
                  false,
                  SemanticConfig.TRIGGER_ADJUDICATE_FINDINGS,
                  true,
                  SemanticConfig.ALL_HOOKS_MASK,
                  null,
                  null));
      probability.set(0.05d);
      assertDoesNotThrow(
          () -> OhMyRaspHooks.beforeSql("SELECT * FROM accounts WHERE id = 1 OR 1=1 --"));
      List<String> adjudicatedLines = Files.readAllLines(log, StandardCharsets.UTF_8);
      assertTrue(
          adjudicatedLines.stream()
              .anyMatch(
                  l ->
                      l.contains("sql_policy")
                          && l.contains("\"action\":\"log\"")
                          && l.contains("0.050")
                          && l.contains("\"semantic_adjudication\":\"allow\"")),
          "expected adjudicated downgrade log with 0.050 probability, got: " + adjudicatedLines);

      // 5. Form-body-derived parameters MUST NEVER leave the JVM to the semantic scorer (High #4).
      Object formServletRequest =
          new Object() {
            @SuppressWarnings("unused")
            public String getMethod() {
              return "POST";
            }

            @SuppressWarnings("unused")
            public String getRequestURI() {
              return "/api/profile";
            }

            @SuppressWarnings("unused")
            public String getQueryString() {
              return "";
            }

            @SuppressWarnings("unused")
            public Map<String, String[]> getParameterMap() {
              return Map.of("private_ssn", new String[] {"SSN-CANARY-8821"});
            }

            @SuppressWarnings("unused")
            public java.util.Enumeration<String> getHeaderNames() {
              return java.util.Collections.enumeration(List.of("Content-Type"));
            }

            @SuppressWarnings("unused")
            public String getHeader(String name) {
              return "Content-Type".equalsIgnoreCase(name)
                  ? "application/x-www-form-urlencoded"
                  : null;
            }
          };
      OhMyRaspHooks.enterHttpRequest(formServletRequest, null);
      lastDecryptedRequest.set("");
      probability.set(0.10d);
      assertDoesNotThrow(
          () -> OhMyRaspHooks.beforeSql("SELECT * FROM accounts WHERE id = 1 OR 1=1 --"));
      String sentOnAdjudicate = lastDecryptedRequest.get();
      assertFalse(sentOnAdjudicate.isEmpty(), "expected adjudication request to be sent");
      assertFalse(
          sentOnAdjudicate.contains("SSN-CANARY-8821"),
          "form-body-derived parameter MUST NOT leave JVM on adjudication: " + sentOnAdjudicate);
    } finally {
      server.stop(0);
    }
  }
}
