import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufInputStream;
import io.netty.buffer.ByteBufOutputStream;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.ServerChannel;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.epoll.EpollEventLoopGroup;
import io.netty.channel.epoll.EpollServerSocketChannel;
import io.netty.channel.epoll.EpollSocketChannel;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.QueryStringDecoder;
import io.netty.handler.codec.http.websocketx.TextWebSocketFrame;
import io.netty.handler.codec.http.websocketx.WebSocketFrameAggregator;
import io.netty.handler.codec.http.websocketx.WebSocketServerProtocolHandler;
import io.netty.handler.codec.http.websocketx.extensions.compression.WebSocketServerCompressionHandler;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2StreamFrameToHttpObjectCodec;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.SslProvider;
import java.io.EOFException;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;

/**
 * Netty, with a door for each way in: through the platform or past it with Netty's own native code, and with each engine
 * for TLS. Behind every door it speaks HTTP, HTTP/2 and WebSocket, and the protocol of {@link OwnServers}.
 */
public final class NettyServer {
    /** Gives the channels of one transport their work. */
    private static final class Transport {
        final EventLoopGroup group;
        final Class<? extends ServerChannel> server;
        final Class<? extends Channel> client;

        Transport(EventLoopGroup group, Class<? extends ServerChannel> server, Class<? extends Channel> client) {
            this.group = group;
            this.server = server;
            this.client = client;
        }

        void connect(String host, int port) throws Exception {
            new Bootstrap().group(group).channel(client).handler(new ChannelInboundHandlerAdapter()).connect(host, port).sync().channel().close().sync();
        }
    }

    interface Lock {
        /** What decrypts, or null when nothing does. */
        ChannelHandler of(Channel client) throws Exception;
    }

    private static final ExecutorService WAITING = Executors.newCachedThreadPool();

    /** Arguments: the keys, and the names of the doors. */
    public static void main(String[] args) throws Exception {
        for (int i = 1; i < args.length; i++) {
            Transport transport = transport(args[i]);
            if (transport == null) continue;
            Lock lock = lock(args[i], args[0]);
            Channel door = new ServerBootstrap().group(transport.group).channel(transport.server).childHandler(new ChannelInitializer<Channel>() {
                @Override
                protected void initChannel(Channel client) throws Exception {
                    ChannelHandler tls = lock.of(client);
                    if (tls != null) client.pipeline().addLast(tls);
                    client.pipeline().addLast(new Guess(transport));
                }
            }).bind("127.0.0.1", 0).sync().channel();
            OwnServers.DOORS.put(args[i], ((java.net.InetSocketAddress) door.localAddress()).getPort());
        }
        OwnServers.run(OwnServers.DOORS.get(args[1]));
    }

    /** Null when this machine does not let a program use it. */
    private static Transport transport(String door) throws Exception {
        if (door.equals("epoll")) return new Transport(new EpollEventLoopGroup(2), EpollServerSocketChannel.class, EpollSocketChannel.class);
        if (door.equals("io_uring")) {
            // Only Netty 4.2 has it.
            String uring = "io.netty.channel.uring.IoUring";
            if (!(Boolean) Class.forName(uring).getMethod("isAvailable").invoke(null)) return null;
            Object factory = Class.forName(uring + "IoHandler").getMethod("newFactory").invoke(null);
            Class<?> type = Class.forName("io.netty.channel.IoHandlerFactory");
            EventLoopGroup group = (EventLoopGroup) Class.forName("io.netty.channel.MultiThreadIoEventLoopGroup").getConstructor(int.class, type).newInstance(2, factory);
            return new Transport(group, Class.forName(uring + "ServerSocketChannel").asSubclass(ServerChannel.class), Class.forName(uring + "SocketChannel").asSubclass(Channel.class));
        }
        return new Transport(new NioEventLoopGroup(2), NioServerSocketChannel.class, NioSocketChannel.class);
    }

    private static Lock lock(String door, String keys) throws Exception {
        switch (door) {
            case "jdk":
                return netty(SslProvider.JDK, keys);
            case "openssl":
                return netty(SslProvider.OPENSSL, keys);
            case "conscrypt":
                return engine("org.conscrypt.OpenSSLProvider", "TLS", keys);
            case "bouncycastle":
                Security.addProvider((Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").getConstructor().newInstance());
                return engine("org.bouncycastle.jsse.provider.BouncyCastleJsseProvider", "TLS", keys);
            case "wildfly":
                return engine("org.wildfly.openssl.OpenSSLProvider", "openssl.TLS", keys);
            default:
                return client -> null;
        }
    }

    private static Lock netty(SslProvider provider, String keys) throws Exception {
        SslContext context = SslContextBuilder.forServer(OwnServers.keys(keys)).sslProvider(provider)
            .applicationProtocolConfig(new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE, ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, "h2", "http/1.1")).build();
        return client -> context.newHandler(client.alloc());
    }

    private static Lock engine(String provider, String name, String keys) throws Exception {
        SSLContext context = SSLContext.getInstance(name, (Provider) Class.forName(provider).getConstructor().newInstance());
        context.init(OwnServers.keys(keys).getKeyManagers(), null, null);
        return client -> {
            SSLEngine engine = context.createSSLEngine();
            engine.setUseClientMode(false);
            return new SslHandler(engine);
        };
    }

    /** Looks at the first bytes to see what the client speaks. */
    private static final class Guess extends ByteToMessageDecoder {
        private final Transport transport;

        Guess(Transport transport) {
            this.transport = transport;
        }

        @Override
        protected void decode(ChannelHandlerContext context, ByteBuf said, List<Object> out) {
            if (said.readableBytes() < 3) return;
            // The other protocol begins with the length of a short word.
            if (said.getByte(said.readerIndex()) == 0) {
                context.pipeline().addLast(new Conversation(transport));
            } else if (said.toString(said.readerIndex(), 3, StandardCharsets.US_ASCII).equals("PRI")) {
                context.pipeline().addLast(Http2FrameCodecBuilder.forServer().build(), new Http2MultiplexHandler(new ChannelInitializer<Channel>() {
                    @Override
                    protected void initChannel(Channel stream) {
                        stream.pipeline().addLast(new Http2StreamFrameToHttpObjectCodec(true), new HttpObjectAggregator(1 << 20), new Pages(transport));
                    }
                }));
            } else {
                context.pipeline().addLast(new HttpServerCodec(), new HttpObjectAggregator(1 << 20), new Pages(transport));
            }
            context.pipeline().remove(this);
        }
    }

    /** Answers in a thread of its own, because the one that reads has to go on. */
    private static void answer(Transport transport, String what, String value, java.util.function.Consumer<String> answer) {
        WAITING.execute(() -> answer.accept(OwnServers.answer(what, value, transport::connect)));
    }

    private static final class Pages extends SimpleChannelInboundHandler<FullHttpRequest> {
        private final Transport transport;

        Pages(Transport transport) {
            this.transport = transport;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext context, FullHttpRequest request) {
            if (request.headers().contains("upgrade")) {
                context.pipeline().addLast(new WebSocketServerCompressionHandler(1 << 20), new WebSocketServerProtocolHandler("/", null, true, 1 << 20, false, true),
                    new WebSocketFrameAggregator(1 << 20), new Messages(transport, new QueryStringDecoder(request.uri()).path().substring(1)));
                context.fireChannelRead(request.retain());
                return;
            }
            QueryStringDecoder address = new QueryStringDecoder(request.uri());
            List<String> values = address.parameters().getOrDefault("value", new ArrayList<>());
            String value = values.isEmpty() ? OwnServers.unquoted(request.content().toString(StandardCharsets.UTF_8)) : values.get(0);
            answer(transport, address.path().substring(1), value, said -> {
                FullHttpResponse answer = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, Unpooled.copiedBuffer(said, StandardCharsets.UTF_8));
                answer.headers().set("content-length", answer.content().readableBytes());
                context.writeAndFlush(answer).addListener(ChannelFutureListener.CLOSE);
            });
        }
    }

    private static final class Messages extends SimpleChannelInboundHandler<TextWebSocketFrame> {
        private final Transport transport;
        private final String what;

        Messages(Transport transport, String what) {
            this.transport = transport;
            this.what = what;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext context, TextWebSocketFrame message) {
            answer(transport, what, OwnServers.unquoted(message.text()), said -> context.writeAndFlush(new TextWebSocketFrame(said)));
        }
    }

    private static final class Conversation extends ChannelInboundHandlerAdapter {
        private final Transport transport;
        private ByteBuf said;

        Conversation(Transport transport) {
            this.transport = transport;
        }

        @Override
        public void channelRead(ChannelHandlerContext context, Object message) throws Exception {
            said = said == null ? (ByteBuf) message : said.writeBytes((ByteBuf) message);
            String what;
            String value;
            said.markReaderIndex();
            try {
                ByteBufInputStream in = new ByteBufInputStream(said);
                what = in.readUTF();
                value = in.readUTF();
            } catch (EOFException more) {
                said.resetReaderIndex();
                return;
            }
            ByteBufOutputStream out = new ByteBufOutputStream(context.alloc().buffer());
            out.writeUTF(OwnServers.answer(what, value, transport::connect));
            context.writeAndFlush(out.buffer()).addListener(ChannelFutureListener.CLOSE);
        }
    }
}
