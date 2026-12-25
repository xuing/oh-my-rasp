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

  /** Methods that fill several buffers, with the place of the buffers among the arguments. The next two say which are used. */
  private static final Map<String, Integer> FILL_BUFFERS = Map.of(
      "sun/nio/ch/SocketChannelImpl.read(" + BUFFERS + ")J", 0,
      "sun/security/ssl/SSLEngineImpl.unwrap(Ljava/nio/ByteBuffer;" + BUFFERS + ")Ljavax/net/ssl/SSLEngineResult;", 1);

  ArrivalHookModule() {
    String accept = "afterAccept(Ljava/lang/Object;)V";
    after("java/net/ServerSocket.implAccept(Ljava/net/Socket;)V", accept, 0);
    after("sun/nio/ch/ServerSocketChannelImpl.accept()Ljava/nio/channels/SocketChannel;", accept, RESULT);
    after("sun/nio/ch/ServerSocketChannelImpl.blockingAccept(J)Ljava/nio/channels/SocketChannel;", accept, RESULT);

    String bytes = "afterReceive(ILjava/lang/Object;[BI)V";
    after("sun/nio/ch/SocketChannelImpl.read(Ljava/nio/ByteBuffer;)I", "afterReceive(ILjava/lang/Object;Ljava/nio/ByteBuffer;)V", RESULT, THIS, 0);
    after("sun/nio/ch/SocketChannelImpl.blockingRead([BIIJ)I", bytes, RESULT, THIS, 0, 1);
    for (String socket : List.of("java/net/Socket", "sun/security/ssl/SSLSocketImpl")) {
      after(socket + ".getInputStream()Ljava/io/InputStream;", "afterStreamOpen(Ljava/lang/Object;Ljava/lang/Object;)V", RESULT, THIS);
    }
    // The streams that they hand out, as Java 8 and as later versions name them.
    for (String stream : List.of("java/net/SocketInputStream", "java/net/Socket$SocketInputStream", "sun/security/ssl/AppInputStream", "sun/security/ssl/SSLSocketImpl$AppInputStream")) {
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

  @Override
  public boolean names(String className) {
    return super.names(className) || className.equals("sun/security/ssl/SSLEngineImpl");
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    Integer first = FILL_BUFFERS.get(method.toString());
    if (first == null) return super.add(method, visitor);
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
