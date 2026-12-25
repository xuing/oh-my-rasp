package io.ohmyrasp.agent.asm;

import java.util.Set;
import org.objectweb.asm.MethodVisitor;

/**
 * The methods that have to tell the agent about one kind of operation, and the calls that make them do it. Most modules
 * are a list of methods ({@link HookTable}). The others choose methods by what they look like, or add more than one call.
 */
interface HookModule {
  /** The classes that the module knows by their whole names, with slashes. */
  default Set<String> types() {
    return Set.of();
  }

  /** Whether the module knows the class by its name. A class of the platform is changed only then. */
  default boolean names(String className) {
    return false;
  }

  /** Whether some method of this class may have something to tell. */
  default boolean concerns(ClassShape type) {
    return names(type.name());
  }

  /** @return the method with the calls of this module in it, or {@code visitor} itself when it adds none */
  MethodVisitor add(Target method, MethodVisitor visitor);
}
