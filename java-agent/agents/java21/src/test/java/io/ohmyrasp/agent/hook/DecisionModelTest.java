package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.Installation;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import io.ohmyrasp.agent.semantic.SemanticDecisionEngine;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** A model that a customer has asked for a second opinion, over a broker that answers with a probability of our choice. */
class DecisionModelTest extends ProgramTest {
  /** The rules let it pass, and there is something in it that makes one look twice. */
  private static final String QUERY = "SELECT * FROM accounts WHERE status = 'pending' /* a note */";

  private FakeDecisionBroker broker;

  @BeforeEach
  void connect() throws Exception {
    broker = new FakeDecisionBroker();
    asks(SemanticConfig.TRIGGER_SUSPICIOUS_MISS);
  }

  @AfterEach
  void disconnect() {
    AgentRuntime.get().installDecisionModel(SemanticConfig.DISABLED);
    SemanticDecisionEngine.sharedClient().resetCircuitBreaker();
    broker.close();
  }

  private void asks(int when) {
    AgentRuntime.get().installDecisionModel(new SemanticConfig(true, broker.endpoint(), FakeDecisionBroker.TOKEN, 0.85d, 0.50d, 1500, false,
        when, true, SemanticConfig.ALL_HOOKS_MASK, null, null));
  }

  private void answers(double probability) {
    broker.probability.set(probability);
    broker.evaluated.set("");
    broker.observed.set("");
  }

  private static void queries() {
    OhMyRaspHooks.beforeSql(null, QUERY);
  }

  private static void asksForFile() {
    OhMyRaspHooks.beforeRead("/etc/passwd");
  }

  @Test
  void whatTheModelIsSureOfIsStopped() {
    answers(0.92);
    refused(DecisionModelTest::queries);
    answers(0.65);
    allowed(DecisionModelTest::queries);
    answers(0.12);
    allowed(DecisionModelTest::queries);
    assertEquals(List.of("sql_semantic_decision block", "sql_semantic_decision log"), events());
    assertTrue(log().contains("\"decision_probability\":\"0.920\""), log());
  }

  @Test
  void theModelMayTalkTheAgentOutOfAFinding() {
    asks(SemanticConfig.TRIGGER_ADJUDICATE_FINDINGS);
    var request = FakeRequest.get("/show?file=/etc/passwd");
    answers(0.05);
    serve(request, () -> allowed(DecisionModelTest::asksForFile));
    assertEquals(List.of("read_private log"), events());
    assertTrue(log().contains("\"semantic_adjudication\":\"allow\""), log());
    answers(0.92);
    serve(request, () -> refused(DecisionModelTest::asksForFile));
    // Nobody answers. The agent keeps to what it found.
    broker.close();
    serve(request, () -> refused(DecisionModelTest::asksForFile));
  }

  @Test
  void theModelIsNotToldWhatStandsInABodyOrWhoSentIt() {
    asks(SemanticConfig.TRIGGER_ADJUDICATE_FINDINGS);
    answers(0.92);
    var request = FakeRequest.form("/show").with("card", "canary-17").with("file", "/etc/passwd").header("Authorization", "Bearer canary-18");
    serve(request, () -> {
      request.getParameterMap();
      refused(DecisionModelTest::asksForFile);
    });
    String told = broker.evaluated.get();
    assertTrue(told.contains("read_private") && told.contains("/show"), told);
    assertFalse(told.contains("canary-") || told.contains("192.0.2.1"), told);
  }

  @Test
  void theModelHearsWhatTheSameRequestDidBefore() {
    var request = FakeRequest.get("/workflow");
    for (int round = 0; round < 2; round++) {
      serve(request, () -> {
        answers(0.60);
        allowed(DecisionModelTest::queries);
        assertFalse(broker.evaluated.get().contains("\"request_chain\""), broker.evaluated.get());
        answers(0.93);
        refused(() -> start("/usr/bin/printf", "report $(uname)"));
        String told = broker.evaluated.get();
        assertTrue(told.contains("\"request_chain\":[") && told.contains("\"hook\":\"sql\""), told);
      });
    }
  }

  @Test
  void nobodyWaitsForTheModelWhereNothingCanBeStopped() {
    Installation.is("{\"mode\":\"monitor\"}");
    asks(SemanticConfig.TRIGGER_SUSPICIOUS_MISS);
    answers(0.92);
    serve(FakeRequest.get("/workflow"), () -> allowed(DecisionModelTest::queries));
    onlyObserved();

    Installation.is("{\"mode\":\"block\"}");
    asks(SemanticConfig.TRIGGER_SUSPICIOUS_MISS);
    OhMyRaspHooks.installPolicy(policy("log"), "");
    answers(0.92);
    serve(FakeRequest.get("/workflow"), () -> allowed(DecisionModelTest::queries));
    onlyObserved();

    OhMyRaspHooks.installPolicy(policy("ignore"), "");
    answers(0.92);
    serve(FakeRequest.get("/workflow"), () -> allowed(DecisionModelTest::queries));
    assertEquals("", broker.observed.get() + broker.evaluated.get());
    // The daemon writes down what it is told there.
    assertEquals(List.of(), events());
  }

  private void onlyObserved() {
    assertEquals("", broker.evaluated.get());
    assertTrue(broker.observed.get().contains("\"hook\":\"sql\"") && broker.observed.get().contains("\"remote_addr\":\"192.0.2.1\""), broker.observed.get());
  }

  private static AgentPolicy policy(String action) {
    return AgentPolicy.parse("{\"rules\":[{\"algorithm\":\"sql_semantic_decision\",\"action\":\"" + action + "\"}]}");
  }
}
