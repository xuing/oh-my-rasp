package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.net.HttpTransportVisitor;
import java.util.Map;
import org.objectweb.asm.MethodVisitor;

final class NetworkHookModule implements HookModule {
  private static final String ADDRESSES = "java/net/InetAddress";

  /** Where a connection begins, whichever library asked for it and whatever protocol it is going to speak. */
  private static final Map<String, String> CONNECTS = Map.of(
      "java/net/Socket", "connect(Ljava/net/SocketAddress;I)V",
      "sun/nio/ch/SocketChannelImpl", "connect(Ljava/net/SocketAddress;)Z",
      "sun/nio/ch/UnixAsynchronousSocketChannelImpl",
      "implConnect(Ljava/net/SocketAddress;Ljava/lang/Object;Ljava/nio/channels/CompletionHandler;)Ljava/util/concurrent/Future;",
      "sun/nio/ch/WindowsAsynchronousSocketChannelImpl",
      "implConnect(Ljava/net/SocketAddress;Ljava/lang/Object;Ljava/nio/channels/CompletionHandler;)Ljava/util/concurrent/Future;");

  @Override
  public boolean matchesClass(String className) {
    return HttpTransportVisitor.matches(className) || className.equals(ADDRESSES) || CONNECTS.containsKey(className)
        || ArrivalHookModule.isNative(className);
  }

  @Override
  public MethodVisitor visitMethod(
      String className,
      MethodVisitor methodVisitor,
      int access,
      String methodName,
      String descriptor) {
    if (HttpTransportVisitor.matches(className)) {
      return HttpTransportVisitor.wrap(className, methodVisitor, access, methodName, descriptor,
          "io/ohmyrasp/agent/hook/OhMyRaspHooks");
    }
    if ((methodName + descriptor).equals(CONNECTS.get(className))
        || ArrivalHookModule.isNative(className) && (methodName + descriptor).equals("doConnect(Ljava/net/SocketAddress;Ljava/net/SocketAddress;)Z")) {
      return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override
        protected void onMethodEnter() {
          loadThis();
          loadArg(0);
          invokeHook("beforeConnect", "(Ljava/lang/Object;Ljava/net/SocketAddress;)V");
        }
      };
    }
    if (className.equals(ADDRESSES)
        && methodName.equals("getAllByName")
        && descriptor.equals("(Ljava/lang/String;)[Ljava/net/InetAddress;")) {
      return new EntryAdvice(methodVisitor, access, methodName, descriptor) {
        @Override
        protected void onMethodEnter() {
          loadArg(0);
          invokeHook("beforeDnsLookup", "(Ljava/lang/String;)V");
        }

        @Override
        protected void onMethodExit(int opcode) {
          if (opcode != ARETURN) return;
          dup();
          loadArg(0);
          invokeHook("afterDnsLookup", "([Ljava/net/InetAddress;Ljava/lang/String;)V");
        }
      };
    }
    return methodVisitor;
  }
}
