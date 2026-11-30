package io.ohmyrasp.agent;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.log.JsonEventLogger;
import org.junit.jupiter.api.Test;

/** Once the hooks are on, nothing in a start's commit may throw out of the start: the launcher would report a failure. */
final class BootstrapAgentCommitTest {
  @Test
  void commitActivatesHooksWithoutThrowingEvenWhenHookMissesWereNotStarted() {
    boolean wasActive = HookActivation.active();
    BootstrapAgent.Started started = new BootstrapAgent.Started();
    started.hookMisses = true;
    started.logger = JsonEventLogger.discarding();
    try {
      assertDoesNotThrow(started::commit);
      assertTrue(HookActivation.active(), "the commit did not turn the hooks on");
    } finally {
      if (!wasActive) {
        HookActivation.deactivate();
      }
    }
  }
}
