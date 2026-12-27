package io.ohmyrasp.agent.runtime;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import java.nio.file.Path;

/** The settings of the agent in this JVM, as the control file of an installation gives them. */
public final class Installation {
  private Installation() {}

  /** @param control what the control file says from now on */
  public static void is(String control) {
    assertTrue(AgentRuntime.get().apply(control), control);
  }

  /** @param rules the rules of the policy that the control file brings, as JSON */
  public static void hasPolicy(String mode, String rules) {
    String policy = "{\"version\":7,\"status\":\"active\",\"rules\":[" + rules + "]}";
    is("{\"mode\":\"" + mode + "\",\"policy\":\"" + policy.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ") + "\"}");
  }

  /** @param policy what holds from now on without a control file */
  public static void has(AgentPolicy policy) {
    AgentRuntime.get().installPolicy(policy, "");
  }

  public static void asks(SemanticConfig model) {
    AgentRuntime.get().installDecisionModel(model);
  }

  /** As it was when the tests began. */
  public static void isNew() {
    AgentRuntime.get().reloadIfChanged(Path.of("/nonexistent/control.json"));
    AgentRuntime.get().installPolicy(AgentPolicy.absent(), "");
  }
}
