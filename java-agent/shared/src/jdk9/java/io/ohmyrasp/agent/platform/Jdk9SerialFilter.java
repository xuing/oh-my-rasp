package io.ohmyrasp.agent.platform;

import io.ohmyrasp.agent.hook.HookActivation;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

/**
 * Called by the code {@link Jdk9Platform} weaves into {@code ObjectInputStream.filterCheck}: the agent decides at
 * the JDK's own class check, after the application factory has selected a filter and before that filter is asked.
 */
public final class Jdk9SerialFilter {
  /** Stands in for a missing filter so the JDK runs its check on unfiltered streams too. Decides nothing itself. */
  private static final ObjectInputFilter GUARD = new ObjectInputFilter() {
    @Override public Status checkInput(FilterInfo info) {
      return Status.UNDECIDED;
    }
  };

  private Jdk9SerialFilter() {}

  /** Asked once at the beginning of each check. */
  public static boolean watches() {
    return !HookActivation.inactive();
  }

  /** The stream field stays unchanged. Supply a filter for the duration of the JDK check even on unfiltered streams. */
  public static ObjectInputFilter filterOrGuard(ObjectInputFilter selected, boolean watching) {
    return watching && selected == null ? GUARD : selected;
  }

  /** Invoked inside the JDK's rejection and exception handling with the stream being checked. */
  public static ObjectInputFilter.Status checkInput(ObjectInputFilter selected, ObjectInputFilter.FilterInfo info,
      ObjectInputStream stream) {
    if (HookActivation.inactive()) {
      // What the JDK's own check does without the agent: the selected filter decides; the guard alone decides nothing.
      return selected == GUARD ? ObjectInputFilter.Status.UNDECIDED : selected.checkInput(info);
    }
    Class<?> serialClass = info == null ? null : info.serialClass();
    // An array descriptor or allocation does not establish the presence of any component instance. Leave array
    // policy (including length limits) to the application filter; ordinary object elements have their own checks.
    if (serialClass != null && !serialClass.isArray() && SerialClassChecks.rejects(serialClass, stream)) {
      return ObjectInputFilter.Status.REJECTED;
    }
    return selected == GUARD ? ObjectInputFilter.Status.UNDECIDED : selected.checkInput(info);
  }
}
