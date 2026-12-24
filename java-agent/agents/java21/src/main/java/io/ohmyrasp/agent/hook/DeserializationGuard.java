package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.rules.product.beanshell.BeanShellTypes;
import io.ohmyrasp.agent.rules.product.c3p0.C3p0StreamTypes;
import java.io.ObjectInputStream;

/**
 * The agent's decision at the class check of {@code java.io.ObjectInputStream}. Where the stream asks, and in what
 * JDK types, differs between JDKs and belongs to {@link Platform#serialClassCheck}; a rejection reaches the
 * application as the JDK's own {@code InvalidClassException} on every one of them.
 */
public final class DeserializationGuard implements Platform.SerialClassCheck {
  static final DeserializationGuard INSTANCE = new DeserializationGuard();

  private DeserializationGuard() {}

  /** Installs the decision. Called once while the agent starts, before a transformer is registered. */
  public static void install() {
    Platform.serialClassCheck(INSTANCE);
  }

  /** Whether the agent rejects {@code serialClass}, about to be read from {@code stream} (null when not known). */
  @Override public boolean rejects(Class<?> serialClass, ObjectInputStream stream) {
    if (HookActivation.inactive()) return false;
    // An array descriptor or allocation does not establish the presence of any
    // component instance. Leave array policy (including length limits) to the
    // application filter; ordinary object elements have their own class checks.
    try {
      if (serialClass == null || serialClass.isArray() || !BeanShellTypes.permitsTypeCheck(serialClass)
          || !C3p0StreamTypes.permitsTypeCheck(serialClass)) return false;
      return rejects(serialClass.getName(), stream);
    } catch (LinkageError | SecurityException unavailable) {
      return false;
    }
  }

  static boolean rejects(String className) {
    return rejects(className, null);
  }

  private static boolean rejects(String className, ObjectInputStream stream) {
    if (className == null || className.isBlank()) {
      return false;
    }
    try {
      OhMyRaspHooks.beforeSerialFilterClass(className, stream);
    } catch (OhMyRaspBlockException blocked) {
      return true;
    } catch (Throwable unexpected) {
      // A detector error must not override the application's own filters.
    }
    return false;
  }
}
