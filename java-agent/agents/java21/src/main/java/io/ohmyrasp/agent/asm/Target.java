package io.ohmyrasp.agent.asm;

import org.objectweb.asm.Opcodes;

/** A method that a module may add something to. */
record Target(ClassShape type, int access, String name, String descriptor) {
  boolean hasCode() {
    return (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) == 0;
  }

  boolean isStatic() {
    return (access & Opcodes.ACC_STATIC) != 0;
  }

  /** Whether the compiler added it for callers that know another result type. */
  boolean isBridge() {
    return (access & Opcodes.ACC_BRIDGE) != 0;
  }

  /** The name with the types, such as {@code close()V}. */
  String signature() {
    return name + descriptor;
  }

  /** The class and the method, as the lines of a {@link HookTable} write them. */
  @Override
  public String toString() {
    return type.name() + '.' + name + descriptor;
  }
}
