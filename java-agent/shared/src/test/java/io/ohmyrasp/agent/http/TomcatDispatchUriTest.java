package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.*;
import io.ohmyrasp.agent.hook.HookActivation;
import org.junit.jupiter.api.Test;

class TomcatDispatchUriTest {
  public static final class ApplicationWrapper {
    public Object getRequest() { throw new AssertionError("called an application override"); }
    public String getRequestURI() { throw new AssertionError("called an application override"); }
  }

  @Test
  void unavailableContainerStateNeverReadsAnApplicationOverride() {
    boolean active = HookActivation.active();
    HookActivation.activate();
    try {
      Object wrapper = new ApplicationWrapper();
      Object outer = TomcatDispatchUri.enterValve(wrapper);
      try {
        Object inner = TomcatDispatchUri.enterDispatcher(new Object(), wrapper);
        try {
          assertNull(TomcatDispatchUri.forRequest(wrapper));
          assertNull(TomcatDispatchUri.forRequest(new ApplicationWrapper()));
        } finally {
          TomcatDispatchUri.leave(inner);
        }
        assertNull(TomcatDispatchUri.forRequest(wrapper));
      } finally {
        TomcatDispatchUri.leave(outer);
      }
      assertNull(TomcatDispatchUri.forRequest(wrapper));
    } finally {
      if (!active) HookActivation.deactivate();
    }
  }

  @Test
  void eventPathRetainsOnlyBoundedPublicPathData() {
    assertEquals("/reports", TomcatDispatchUri.eventPath("/reports#view?token=secret"));
    assertEquals("/reports", TomcatDispatchUri.eventPath("/reports?token=secret"));
    assertFalse(TomcatDispatchUri.eventPath("https://user:secret@example.invalid/report").contains("secret"));
  }
}
