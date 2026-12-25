package io.ohmyrasp.agent.asm;

import java.util.Set;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Where bytes come in from others. Every server reads from one of these, whichever protocol it speaks. */
final class ArrivalHookModule implements HookModule {
  private static final String LISTENING_SOCKET = "java/net/ServerSocket";
  private static final String LISTENING_CHANNEL = "sun/nio/ch/ServerSocketChannelImpl";
  private static final String CHANNEL = "sun/nio/ch/SocketChannelImpl";
  private static final String DECRYPTION = "sun/security/ssl/SSLEngineImpl";
  private static final Set<String> SOCKETS = Set.of("java/net/Socket", "sun/security/ssl/SSLSocketImpl");
  /** The streams that they hand out, as Java 8 and as later versions name them. */
  private static final Set<String> STREAMS = Set.of("java/net/SocketInputStream", "java/net/Socket$SocketInputStream",
      "sun/security/ssl/AppInputStream", "sun/security/ssl/SSLSocketImpl$AppInputStream");
  private static final String BUFFERS = "[Ljava/nio/ByteBuffer;II";

  /** Whether Netty goes past the platform to the operating system here. Others carry copies of Netty under names of their own. */
  static boolean isNative(String name) {
    return name.endsWith("io/netty/channel/epoll/AbstractEpollChannel") || name.endsWith("io/netty/channel/kqueue/AbstractKQueueChannel");
  }

  @Override
  public boolean matchesClass(String name) {
    return isNative(name) || LISTENING_SOCKET.equals(name) || LISTENING_CHANNEL.equals(name) || CHANNEL.equals(name) || DECRYPTION.equals(name)
        || SOCKETS.contains(name) || STREAMS.contains(name);
  }

  @Override
  public MethodVisitor visitMethod(String owner, MethodVisitor visitor, int access, String name, String descriptor) {
    String method = name + descriptor;
    if (LISTENING_SOCKET.equals(owner) && method.equals("implAccept(Ljava/net/Socket;)V")) return accepts(visitor, access, name, descriptor, true);
    if (LISTENING_CHANNEL.equals(owner) && (name.equals("accept") || name.equals("blockingAccept"))
        && descriptor.endsWith(")Ljava/nio/channels/SocketChannel;")) return accepts(visitor, access, name, descriptor, false);
    if (SOCKETS.contains(owner) && method.equals("getInputStream()Ljava/io/InputStream;")) return opensStream(visitor, access, name, descriptor);
    if (CHANNEL.equals(owner) && method.equals("read(Ljava/nio/ByteBuffer;)I")) return readsBuffer(visitor, access, name, descriptor);
    if (CHANNEL.equals(owner) && method.equals("blockingRead([BIIJ)I") || STREAMS.contains(owner) && method.equals("read([BII)I")) {
      return readsBytes(visitor, access, name, descriptor);
    }
    if (isNative(owner) && name.equals("doReadBytes") && descriptor.endsWith(")I")) return readsNative(visitor, access, name, descriptor);
    if (CHANNEL.equals(owner) && method.equals("read(" + BUFFERS + ")J")) return readsBuffers(visitor, access, name, descriptor, 0);
    if (DECRYPTION.equals(owner) && method.startsWith("unwrap(Ljava/nio/ByteBuffer;" + BUFFERS + ")")) return readsBuffers(visitor, access, name, descriptor, 1);
    return visitor;
  }

  /** @param given whether the connection is the argument, and not the result */
  private static MethodVisitor accepts(MethodVisitor visitor, int access, String name, String descriptor, boolean given) {
    return new EntryAdvice(visitor, access, name, descriptor) {
      @Override
      protected void onMethodExit(int opcode) {
        if (opcode != (given ? RETURN : ARETURN)) return;
        if (given) loadArg(0);
        else dup();
        invokeHook("afterAccept", "(Ljava/lang/Object;)V");
      }
    };
  }

  private static MethodVisitor opensStream(MethodVisitor visitor, int access, String name, String descriptor) {
    return new EntryAdvice(visitor, access, name, descriptor) {
      @Override
      protected void onMethodExit(int opcode) {
        if (opcode != ARETURN) return;
        dup();
        loadThis();
        invokeHook("afterStreamOpen", "(Ljava/lang/Object;Ljava/lang/Object;)V");
      }
    };
  }

  private static MethodVisitor readsBuffer(MethodVisitor visitor, int access, String name, String descriptor) {
    return new EntryAdvice(visitor, access, name, descriptor) {
      @Override
      protected void onMethodExit(int opcode) {
        if (opcode != IRETURN) return;
        dup();
        loadThis();
        loadArg(0);
        invokeHook("afterReceive", "(ILjava/lang/Object;Ljava/nio/ByteBuffer;)V");
      }
    };
  }

  private static MethodVisitor readsBytes(MethodVisitor visitor, int access, String name, String descriptor) {
    return new EntryAdvice(visitor, access, name, descriptor) {
      @Override
      protected void onMethodExit(int opcode) {
        if (opcode != IRETURN) return;
        dup();
        loadThis();
        loadArg(0);
        loadArg(1);
        invokeHook("afterReceive", "(ILjava/lang/Object;[BI)V");
      }
    };
  }

  /** The argument is a buffer of Netty, with what was read at the end of it. */
  private static MethodVisitor readsNative(MethodVisitor visitor, int access, String name, String descriptor) {
    return new EntryAdvice(visitor, access, name, descriptor) {
      private final Type buffer = Type.getArgumentTypes(descriptor)[0];

      @Override
      protected void onMethodExit(int opcode) {
        if (opcode != IRETURN) return;
        dup();
        loadThis();
        loadArg(0);
        push(0);
        loadArg(0);
        invokeVirtual(buffer, new Method("writerIndex", "()I"));
        invokeVirtual(buffer, new Method("nioBuffer", "(II)Ljava/nio/ByteBuffer;"));
        invokeHook("afterNativeReceive", "(ILjava/lang/Object;Ljava/nio/ByteBuffer;)V");
      }
    };
  }

  /** @param first which argument is the array of buffers; the next two say which of them are used */
  private static MethodVisitor readsBuffers(MethodVisitor visitor, int access, String name, String descriptor, int first) {
    return new EntryAdvice(visitor, access, name, descriptor) {
      private int positions;

      @Override
      protected void onMethodEnter() {
        loadThis();
        loadArg(first);
        loadArg(first + 1);
        loadArg(first + 2);
        invokeHook("beforeReceive", "(Ljava/lang/Object;" + BUFFERS + ")Ljava/lang/Object;");
        positions = newLocal(OBJECT);
        storeLocal(positions);
      }

      @Override
      protected void onMethodExit(int opcode) {
        if (opcode == ATHROW) return;
        loadThis();
        loadArg(first);
        loadArg(first + 1);
        loadLocal(positions);
        invokeHook("afterReceive", "(Ljava/lang/Object;[Ljava/nio/ByteBuffer;ILjava/lang/Object;)V");
      }
    };
  }
}
