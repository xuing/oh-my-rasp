package io.ohmyrasp.agent.asm;

import java.util.List;
import java.util.Map;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Where the program connects to others, which address it was given, and what they answer. */
final class ConnectHookModule extends HookTable {
  private static final String HTTP = "sun/net/www/protocol/http/HttpURLConnection";
  private static final String HTTP_CLIENT = "jdk/internal/net/http/";
  /**
   * Where Netty goes past the platform to the operating system. Others carry copies of it under names of their own. What
   * connects a channel for io_uring is an object of its own.
   */
  private static final Map<String, String> NATIVE_CHANNELS = Map.of(
      "*io/netty/channel/epoll/AbstractEpollChannel", "doConnect",
      "*io/netty/channel/kqueue/AbstractKQueueChannel", "doConnect",
      "*/channel/uring/AbstractIoUringChannel$AbstractUringUnsafe", "connect",
      "*/channel/uring/AbstractIOUringChannel$AbstractUringUnsafe", "connect");
  private static final Type HTTP_REQUEST = Type.getObjectType(HTTP_CLIENT + "HttpRequestImpl");

  ConnectHookModule() {
    // Where a connection begins, whichever library asked for it and whatever protocol it is going to speak.
    String connect = "beforeConnect(Ljava/lang/Object;Ljava/net/SocketAddress;)V";
    String future = "(Ljava/net/SocketAddress;Ljava/lang/Object;Ljava/nio/channels/CompletionHandler;)Ljava/util/concurrent/Future;";
    before("java/net/Socket.connect(Ljava/net/SocketAddress;I)V", connect, THIS, 0);
    before("sun/nio/ch/SocketChannelImpl.connect(Ljava/net/SocketAddress;)Z", connect, THIS, 0);
    // The socket that a channel hands out connects like this since Java 13.
    before("sun/nio/ch/SocketChannelImpl.blockingConnect(Ljava/net/SocketAddress;J)V", connect, THIS, 0);
    before("sun/nio/ch/UnixAsynchronousSocketChannelImpl.implConnect" + future, connect, THIS, 0);
    before("sun/nio/ch/WindowsAsynchronousSocketChannelImpl.implConnect" + future, connect, THIS, 0);
    NATIVE_CHANNELS.forEach((channel, method) -> before(channel + '.' + method, connect, THIS, new Argument("SocketAddress", false)));
    String lookup = "java/net/InetAddress.getAllByName(Ljava/lang/String;)[Ljava/net/InetAddress;";
    before(lookup, "beforeDnsLookup(Ljava/lang/String;)V", 0);
    after(lookup, "afterDnsLookup([Ljava/net/InetAddress;Ljava/lang/String;)V", RESULT, 0);

    before("java/net/URL.openConnection()Ljava/net/URLConnection;", "beforeUrlOpen(Ljava/net/URL;)V", THIS);
    before("java/net/URL.openConnection(Ljava/net/Proxy;)Ljava/net/URLConnection;", "beforeUrlOpen(Ljava/net/URL;)V", THIS);
    after(HTTP + ".getInputStream()Ljava/io/InputStream;", "afterAnswer(Ljava/lang/Object;Ljava/net/URLConnection;)V", RESULT, THIS);
    after(HTTP + "$HttpInputStream.read([BII)I", "afterAnswerRead(ILjava/lang/Object;[BI)V", RESULT, THIS, 0, 1);

    // The client of later versions works on threads of its own. The one that asks for an answer is still the program's.
    var asked = new Field("request", HTTP_REQUEST.getDescriptor());
    var given = new Argument("HttpRequestImpl", false);
    before(HTTP_CLIENT + "MultiExchange.responseAsync(Ljava/util/concurrent/Executor;)Ljava/util/concurrent/CompletableFuture;",
        "beforeExchange(Ljava/lang/Object;Ljava/net/URI;)V", asked, new Address(asked));
    after(HTTP_CLIENT + "HttpRequestImpl.newInstanceForRedirection", "afterRedirect(Ljava/lang/Object;Ljava/lang/Object;Ljava/net/URI;Ljava/net/URI;)V",
        RESULT, given, new Address(given), 0);
    after(HTTP_CLIENT + "HttpRequestImpl.newInstanceForAuthentication", "afterRetry(Ljava/lang/Object;Ljava/lang/Object;)V", RESULT, given);
    before(HTTP_CLIENT + "HttpConnection.getConnection", "beforeExchangeConnect(Ljava/lang/Object;Ljava/net/URI;Ljava/net/InetSocketAddress;)V",
        given, new Address(given), new Argument("InetSocketAddress", false));
  }

  /** Where a request of the client goes to. */
  private record Address(Operand request) implements Operand {
    @Override
    public boolean isIn(Target method) {
      return request.isIn(method);
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      request.push(method, code);
      code.invokeVirtual(HTTP_REQUEST, new Method("uri", "()Ljava/net/URI;"));
    }
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.type().name().equals(HTTP) || !method.hasCode() || !List.of("followRedirect", "followRedirect0").contains(method.name())) return super.add(method, visitor);
    return new EntryAdvice(method, visitor) {
      /** The connection takes the address that the server sent it to. */
      @Override
      public void visitFieldInsn(int opcode, String owner, String field, String descriptor) {
        if (opcode == PUTFIELD && field.equals("url") && descriptor.equals("Ljava/net/URL;")) {
          dup2();
          loadThis();
          super.visitFieldInsn(GETFIELD, "java/net/URLConnection", "url", "Ljava/net/URL;");
          invokeHook("beforeRedirect(Ljava/lang/Object;Ljava/net/URL;Ljava/net/URL;)V");
        }
        super.visitFieldInsn(opcode, owner, field, descriptor);
      }
    };
  }
}
