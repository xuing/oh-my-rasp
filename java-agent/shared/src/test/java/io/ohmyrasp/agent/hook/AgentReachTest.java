package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class AgentReachTest {
  @Test
  void visibilityProbeNeverUsesApplicationLoaderEquality() {
    ClassLoader loader = new ClassLoader(AgentReach.class.getClassLoader()) {
      @Override public int hashCode() { throw new AssertionError("loader used as a hash key"); }
      @Override public boolean equals(Object other) { throw new AssertionError("loader equality invoked"); }
    };
    assertTrue(AgentReach.reaches(loader, AgentReach.class.getName()));
    assertTrue(AgentReach.reaches(loader, AgentReach.class.getName()));
  }
}
