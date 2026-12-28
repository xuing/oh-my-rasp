package io.ohmyrasp.agent.runtime;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.util.ThreadMark;
import org.junit.jupiter.api.Test;

/** The agent looks away from what a marked thread does. */
class AgentOwnIoTest {
  @Test
  void aClassOfOursMarksItsThread() {
    ThreadMark entered = AgentOwnIo.enter();
    assertTrue(AgentOwnIo.active());
    assertNull(AgentOwnIo.enter(), "only the outermost caller may take it back");
    AgentOwnIo.exit(entered);
    assertFalse(AgentOwnIo.active());
  }

  /** An expression of a client that gets this far would have the rest of its work, and all that comes after it on this thread, unseen. */
  @Test
  void nobodyElseMarksOne() throws ReflectiveOperationException {
    assertNull(AgentOwnIo.class.getMethod("enter").invoke(null));
    assertFalse(AgentOwnIo.active());
  }
}
