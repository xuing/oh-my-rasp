package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.AdviceAdapter;
import org.objectweb.asm.commons.Method;

/** Code added at the beginning or at the end of a method, which calls the hooks. */
abstract class EntryAdvice extends AdviceAdapter {
  static final String HOOKS = "io/ohmyrasp/agent/hook/OhMyRaspHooks";
  private static final Type HOOKS_TYPE = Type.getObjectType(HOOKS);

  protected EntryAdvice(Target method, MethodVisitor visitor) {
    super(OhMyRaspTransformer.api(), visitor, method.access(), method.name(), method.descriptor());
  }

  /** @param hook the name of the hook with its types, such as {@code beforeRead(Ljava/lang/Object;)V} */
  final void invokeHook(String hook) {
    int types = hook.indexOf('(');
    invokeStatic(HOOKS_TYPE, new Method(hook.substring(0, types), hook.substring(types)));
  }
}
