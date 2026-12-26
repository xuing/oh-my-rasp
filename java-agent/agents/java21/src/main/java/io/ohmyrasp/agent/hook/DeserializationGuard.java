package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.observe.Gadgets;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.platform.Platform;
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
    // A stream may name an array type without any object of it, and every object in an array is checked for itself.
    if (serialClass == null || serialClass.isArray()) return false;
    try {
      if (Gadgets.contain(serialClass)) Operations.create(serialClass.getName());
      return false;
    } catch (OhMyRaspBlockException refused) {
      return true;
    } catch (Throwable failure) {
      // A mistake of ours must not override the filters of the program.
      HookEmission.quiet("serialClass", failure);
      return false;
    }
  }
}
