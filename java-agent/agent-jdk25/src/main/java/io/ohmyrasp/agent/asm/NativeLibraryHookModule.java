package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;

/** Instruments {@link Runtime#load0(Class, String)}, the single handoff reached by both System.load and Runtime.load. */
final class NativeLibraryHookModule implements HookModule {
  @Override
  public boolean matchesClass(String className) {
    return "java/lang/Runtime".equals(className);
  }

  @Override
  public MethodVisitor visitMethod(
      String className,
      MethodVisitor methodVisitor,
      int access,
      String methodName,
      String descriptor) {
    if ("java/lang/Runtime".equals(className)
        && "load0".equals(methodName)
        && "(Ljava/lang/Class;Ljava/lang/String;)V".equals(descriptor)) {
      return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override
        protected void onMethodEnter() {
          loadArg(1);
          invokeHook("beforeRuntimeLoad", "(Ljava/lang/String;)V");
        }
      };
    }
    return methodVisitor;
  }
}
