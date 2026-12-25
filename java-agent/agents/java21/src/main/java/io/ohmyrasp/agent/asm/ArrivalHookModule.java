package io.ohmyrasp.agent.asm;

import java.util.List;
import java.util.Map;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Where bytes come in from others. Every server reads from one of these, whichever protocol it speaks. */
final class ArrivalHookModule extends HookTable {
  /** Where Netty goes past the platform to the operating system. Others carry copies of it under names of their own. */
  static final List<String> NATIVE_CHANNELS = List.of("*io/netty/channel/epoll/AbstractEpollChannel", "*io/netty/channel/kqueue/AbstractKQueueChannel");

  private static final String BUFFERS = "[Ljava/nio/ByteBuffer;II";
  private static final String UNWRAP = "unwrap(Ljava/nio/ByteBuffer;" + BUFFERS + ")Ljavax/net/ssl/SSLEngineResult;";
  private static final String UNWRAP_SEVERAL = "unwrap(" + BUFFERS + BUFFERS + ")Ljavax/net/ssl/SSLEngineResult;";

  /**
   * Methods that fill several buffers. Those are the last arguments, with the number of the first one and how many there are.
   * What is encrypted can be read only behind one of the engines for TLS. An engine has more methods like the one named
   * here, but they all lead to it.
   */
  private static final Map<String, String> FILL_BUFFERS = Map.of(
      "sun/nio/ch/SocketChannelImpl", "read(" + BUFFERS + ")J",
      "sun/security/ssl/SSLEngineImpl", UNWRAP,
      "*org/apache/tomcat/util/net/openssl/OpenSSLEngine", UNWRAP,
      "*org/apache/tomcat/util/net/openssl/panama/OpenSSLEngine", UNWRAP,
      "*org/wildfly/openssl/OpenSSLEngine", UNWRAP,
      "*org/bouncycastle/jsse/provider/ProvSSLEngine", UNWRAP,
      "*io/netty/handler/ssl/ReferenceCountedOpenSslEngine", UNWRAP_SEVERAL,
      "*org/conscrypt/ConscryptEngine", UNWRAP_SEVERAL);

  ArrivalHookModule() {
    String accept = "afterAccept(Ljava/lang/Object;)V";
    after("java/net/ServerSocket.implAccept(Ljava/net/Socket;)V", accept, 0);
    after("sun/nio/ch/ServerSocketChannelImpl.accept()Ljava/nio/channels/SocketChannel;", accept, RESULT);
    after("sun/nio/ch/ServerSocketChannelImpl.blockingAccept(J)Ljava/nio/channels/SocketChannel;", accept, RESULT);

    String bytes = "afterReceive(ILjava/lang/Object;[BI)V";
    after("sun/nio/ch/SocketChannelImpl.read(Ljava/nio/ByteBuffer;)I", "afterReceive(ILjava/lang/Object;Ljava/nio/ByteBuffer;)V", RESULT, THIS, 0);
    after("sun/nio/ch/SocketChannelImpl.blockingRead([BIIJ)I", bytes, RESULT, THIS, 0, 1);
    // The sockets that decrypt by themselves hand out another stream than the one from which they read.
    for (String socket : List.of("java/net/Socket", "sun/security/ssl/SSLSocketImpl", "*org/bouncycastle/jsse/provider/ProvSSLSocketDirect",
        "*org/conscrypt/ConscryptFileDescriptorSocket")) {
      after(socket + ".getInputStream()Ljava/io/InputStream;", "afterStreamOpen(Ljava/lang/Object;Ljava/lang/Object;)V", RESULT, THIS);
    }
    // The streams that they hand out, as Java 8 and as later versions name them.
    for (String stream : List.of("java/net/SocketInputStream", "java/net/Socket$SocketInputStream", "sun/security/ssl/AppInputStream", "sun/security/ssl/SSLSocketImpl$AppInputStream",
        "*org/bouncycastle/jsse/provider/ProvSSLSocketDirect$AppDataInput", "*org/conscrypt/ConscryptFileDescriptorSocket$SSLInputStream")) {
      after(stream + ".read([BII)I", bytes, RESULT, THIS, 0, 1);
    }
    for (String channel : NATIVE_CHANNELS) {
      after(channel + ".doReadBytes", "afterNativeReceive(ILjava/lang/Object;Ljava/nio/ByteBuffer;)V", RESULT, THIS, new Written());
    }
  }

  /** A buffer of Netty, with what was just read at the end of it. */
  private record Written() implements Operand {
    @Override
    public boolean isIn(Target method) {
      return method.descriptor().endsWith("/ByteBuf;)I");
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      Type buffer = Type.getArgumentTypes(method.descriptor())[0];
      code.loadArg(0);
      code.push(0);
      code.loadArg(0);
      code.invokeVirtual(buffer, new Method("writerIndex", "()I"));
      code.invokeVirtual(buffer, new Method("nioBuffer", "(II)Ljava/nio/ByteBuffer;"));
    }
  }

  /** How the method is written that fills several buffers of this class, or null. */
  private static String filling(String className) {
    for (Map.Entry<String, String> each : FILL_BUFFERS.entrySet()) if (matches(each.getKey(), className)) return each.getValue();
    return null;
  }

  @Override
  public boolean names(String className) {
    return super.names(className) || filling(className) != null;
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.signature().equals(filling(method.type().name()))) return super.add(method, visitor);
    int first = Type.getArgumentTypes(method.descriptor()).length - 3;
    return new EntryAdvice(method, visitor) {
      private int positions;

      @Override
      protected void onMethodEnter() {
        loadThis();
        loadArg(first);
        loadArg(first + 1);
        loadArg(first + 2);
        invokeHook("beforeReceive(Ljava/lang/Object;" + BUFFERS + ")Ljava/lang/Object;");
        positions = newLocal(Type.getType(Object.class));
        storeLocal(positions);
      }

      @Override
      protected void onMethodExit(int opcode) {
        if (opcode == ATHROW) return;
        loadThis();
        loadArg(first);
        loadArg(first + 1);
        loadLocal(positions);
        invokeHook("afterReceive(Ljava/lang/Object;[Ljava/nio/ByteBuffer;ILjava/lang/Object;)V");
      }
    };
  }
}
