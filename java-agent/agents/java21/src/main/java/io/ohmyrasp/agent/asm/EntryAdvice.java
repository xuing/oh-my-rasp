package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.AdviceAdapter;
import org.objectweb.asm.commons.Method;

/**
 * Code added at the beginning or at the end of a method, which calls the hooks. What a hook at the end is told of the
 * arguments has to be kept when the method begins, because the method may use their variables for something else.
 */
abstract class EntryAdvice extends AdviceAdapter {
  static final String HOOKS = "io/ohmyrasp/agent/hook/OhMyRaspHooks";
  private static final Type HOOKS_TYPE = Type.getObjectType(HOOKS);

  private boolean isAtEnd;

  protected EntryAdvice(Target method, MethodVisitor visitor) {
    super(OhMyRaspTransformer.api(), visitor, method.access(), method.name(), method.descriptor());
  }

  /** The method returns, and does not throw. What it returns is on top of the stack. */
  protected void onReturn() {}

  @Override
  protected final void onMethodExit(int opcode) {
    if (opcode == ATHROW) return;
    isAtEnd = true;
    onReturn();
    isAtEnd = false;
  }

  @Override
  public void loadArg(int argument) {
    if (isAtEnd) throw new IllegalStateException("argument " + argument + " of " + getName() + " may be something else by now, keep it when the method begins");
    super.loadArg(argument);
  }

  /** Takes a value from the stack until the end of the method. @return the variable that holds it */
  final int keep(Type type) {
    int variable = newLocal(type);
    storeLocal(variable);
    return variable;
  }

  /** @param hook the name of the hook with its types, such as {@code beforeRead(Ljava/lang/Object;)V} */
  final void invokeHook(String hook) {
    int types = hook.indexOf('(');
    invokeStatic(HOOKS_TYPE, new Method(hook.substring(0, types), hook.substring(types)));
  }
}
