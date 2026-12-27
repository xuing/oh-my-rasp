package io.ohmyrasp.agent;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.lang.reflect.Method;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Once the hooks are on, nothing in a start's commit may throw out of the start: the launcher would report a failure. */
final class BootstrapAgentCommitTest {
  @Test
  void commitActivatesHooksWithoutThrowingEvenWhenHookMissesWereNotStarted() {
    BootstrapAgent.Started started = new BootstrapAgent.Started();
    started.hookMisses = true;
    started.logger = JsonEventLogger.discarding();
    assertDoesNotThrow(started::commit);
    assertTrue(HookActivation.active(), "the commit did not turn the hooks on");
  }

  /** Whoever gets a program to call one of our methods, as an expression can, does not turn the agent off with it. */
  @Test
  void nothingTurnsTheAgentOffOnceItRuns() {
    AgentRuntime runtime = AgentRuntime.get();
    AgentRuntime.resetAfterUndo(runtime);
    assertSame(runtime, AgentRuntime.get());
    for (Class<?> ours : List.of(HookActivation.class, OhMyRaspHooks.class, AgentRuntime.class)) {
      for (Method method : ours.getMethods()) assertFalse(method.getName().matches("deactivate|install.*"), method.toString());
    }
  }
}
