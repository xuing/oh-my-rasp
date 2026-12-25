package io.ohmyrasp.agent.platform;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.NotOurs;
import java.io.ObjectInputStream;

/** The installed class check, asked by the code either platform weaves into {@code ObjectInputStream}. */
final class SerialClassChecks {
  static volatile Platform.SerialClassCheck check;

  private SerialClassChecks() {}

  /** False while the hooks are off, without a check installed, and for what the check does not decide. */
  static boolean rejects(Class<?> serialClass, ObjectInputStream stream) {
    if (HookActivation.inactive()) return false;
    Platform.SerialClassCheck installed = check;
    if (installed == null || serialClass == null) return false;
    try {
      return installed.rejects(serialClass, stream);
    } catch (Throwable unexpected) {
      NotOurs.passOn(unexpected);
      // A failing check must not override the application's own filters.
      return false;
    }
  }
}
