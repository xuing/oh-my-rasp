package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Instruments servlet container {@code RequestDispatcher.include/forward} implementations (Tomcat,
 * Jetty, Undertow) and JSTL {@code ImportSupport} for {@code include_userinput} and
 * {@code include_protocol}.
 */
final class IncludeHookModule implements HookModule {
  @Override
  public boolean matchesClass(String className) {
    return isServletDispatcher(className)
        || "org/apache/taglibs/standard/tag/common/core/ImportSupport".equals(className);
  }

  private static boolean isServletDispatcher(String className) {
    return "org/apache/catalina/core/ApplicationDispatcher".equals(className)
        || "org/eclipse/jetty/server/Dispatcher".equals(className)
        || "org/eclipse/jetty/ee8/nested/Dispatcher".equals(className)
        || "org/eclipse/jetty/ee9/nested/Dispatcher".equals(className)
        || "org/eclipse/jetty/ee10/servlet/Dispatcher".equals(className)
        || "org/eclipse/jetty/ee11/servlet/Dispatcher".equals(className)
        || "io/undertow/servlet/spec/RequestDispatcherImpl".equals(className);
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
    if (isServletDispatcher(className)
        && ("include".equals(methodName) || "forward".equals(methodName))
        && isServletDispatchDescriptor(descriptor)) {
      return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override
        protected void onMethodEnter() {
          loadThis();
          push(methodName);
          invokeHook("beforeDispatcherInclude", "(Ljava/lang/Object;Ljava/lang/String;)V");
        }
      };
    }
    if ("org/apache/taglibs/standard/tag/common/core/ImportSupport".equals(className)
        && "setUrl".equals(methodName)
        && "(Ljava/lang/String;)V".equals(descriptor)) {
      return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override
        protected void onMethodEnter() {
          loadArg(0);
          push("");
          push("jstl.import");
          invokeHook("beforeInclude", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
        }
      };
    }
    return methodVisitor;
  }

  private static boolean isServletDispatchDescriptor(String descriptor) {
    return "(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;)V".equals(descriptor)
        || "(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;)V".equals(descriptor);
  }
}
