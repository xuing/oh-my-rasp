package io.ohmyrasp.agent;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Who can turn the hooks on and off. Once they are on, nothing in a start's commit may throw out of the start: the launcher would report a failure. */
final class BootstrapAgentCommitTest {
  @Test
  void theCommitDoesNotThrowEvenWhenHookMissesWereNotStarted() {
    BootstrapAgent.Started started = new BootstrapAgent.Started();
    started.hookMisses = true;
    started.logger = JsonEventLogger.discarding();
    assertDoesNotThrow(started::commit);
  }

  /** The hooks are on in this JVM, and what they were turned on with belongs to another. */
  @Test
  void aStartDoesNotTakeOverHooksThatSomebodyElseTurnedOn() {
    assertThrows(IllegalStateException.class, () -> new BootstrapAgent.Started().activate());
    assertTrue(HookActivation.active());
  }

  /** Whoever gets a program to call one of our methods, as an expression can, does not turn the agent off with it. */
  @Test
  void nothingTurnsTheAgentOffOnceItRuns() {
    AgentRuntime runtime = AgentRuntime.get();
    AgentRuntime.resetAfterUndo(runtime);
    assertSame(runtime, AgentRuntime.get());
    for (Class<?> ours : List.of(OhMyRaspHooks.class, AgentRuntime.class)) {
      for (Method method : ours.getMethods()) assertFalse(method.getName().matches("deactivate|install.*"), method.toString());
    }
    for (Object key : Arrays.asList(null, new Object(), HookActivation.class, "")) {
      assertFalse(HookActivation.activate(key));
      HookActivation.deactivate(key);
      assertTrue(HookActivation.active(), "turned off with " + key);
    }
    JsonEventLogger logger = JsonEventLogger.get();
    assertSame(runtime, AgentRuntime.forStart());
    assertSame(logger, JsonEventLogger.forStart());
  }
}
