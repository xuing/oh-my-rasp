package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Instruments concrete servlet response buffers (Tomcat {@code OutputBuffer}, Jetty
 * {@code HttpOutput}, Undertow {@code ServletOutputStreamImpl}) for opt-in
 * {@code response_dataLeak} and {@code xss_echo} inspection.
 *
 * <p>Every hook entry checks a single volatile boolean ({@code isResponseInspectionEnabled()})
 * before touching thread-locals or allocating, keeping hot-path overhead near zero when neither
 * rule is selected by policy.
 */
final class ResponseHookModule implements HookModule {
  @Override
  public boolean matchesClass(String className) {
    return "org/apache/catalina/connector/OutputBuffer".equals(className)
        || "org/eclipse/jetty/server/HttpOutput".equals(className)
        || "io/undertow/servlet/spec/ServletOutputStreamImpl".equals(className);
  }

  @Override
  public MethodVisitor visitMethod(
      String className,
      MethodVisitor methodVisitor,
      int access,
      String methodName,
      String descriptor) {
    if ((access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_STATIC)) != 0) {
      return methodVisitor;
    }
    if ("org/apache/catalina/connector/OutputBuffer".equals(className)
        && "doFlush".equals(methodName)
        && "(Z)V".equals(descriptor)) {
      return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override
        protected void onMethodEnter() {
          invokeHook("beforeResponseFlush", "()V");
        }
      };
    }
    if ("write".equals(methodName)) {
      if ("([BII)V".equals(descriptor)) {
        return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
          @Override
          protected void onMethodEnter() {
            loadArg(0);
            loadArg(1);
            loadArg(2);
            invokeHook("observeResponseBytes", "([BII)V");
          }
        };
      }
      if ("([CII)V".equals(descriptor)) {
        return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
          @Override
          protected void onMethodEnter() {
            loadArg(0);
            loadArg(1);
            loadArg(2);
            invokeHook("observeResponseChars", "([CII)V");
          }
        };
      }
      if ("(Ljava/lang/String;II)V".equals(descriptor)) {
        return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
          @Override
          protected void onMethodEnter() {
            loadArg(0);
            loadArg(1);
            loadArg(2);
            invokeHook("observeResponseString", "(Ljava/lang/String;II)V");
          }
        };
      }
      if ("(Ljava/nio/ByteBuffer;)V".equals(descriptor)) {
        return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
          @Override
          protected void onMethodEnter() {
            loadArg(0);
            invokeHook("observeResponseByteBuffer", "(Ljava/nio/ByteBuffer;)V");
          }
        };
      }
    }
    return methodVisitor;
  }
}
