import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufInputStream;
import io.netty.buffer.ByteBufOutputStream;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.epoll.EpollEventLoopGroup;
import io.netty.channel.epoll.EpollServerSocketChannel;
import io.netty.channel.epoll.EpollSocketChannel;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import java.io.EOFException;
import java.net.InetSocketAddress;

/** The protocol of {@link OwnServers} on Netty, through the platform or past it with Netty's own native code. */
public final class NettyServer {
    public static void main(String[] args) throws Exception {
        boolean past = args[0].endsWith("epoll");
        EventLoopGroup group = past ? new EpollEventLoopGroup(2) : new NioEventLoopGroup(2);
        Channel server = new ServerBootstrap().group(group).channel(past ? EpollServerSocketChannel.class : NioServerSocketChannel.class)
            .childHandler(new ChannelInitializer<Channel>() {
                @Override
                protected void initChannel(Channel client) {
                    client.pipeline().addLast(new Conversation());
                }
            }).bind("127.0.0.1", 0).sync().channel();
        OwnServers.connecting((host, port) -> {
            EventLoopGroup own = past ? new EpollEventLoopGroup(1) : new NioEventLoopGroup(1);
            try {
                new Bootstrap().group(own).channel(past ? EpollSocketChannel.class : NioSocketChannel.class).handler(new ChannelInboundHandlerAdapter())
                    .connect(host, port).sync().channel().close().sync();
            } finally {
                own.shutdownGracefully();
            }
        });
        OwnServers.run(((InetSocketAddress) server.localAddress()).getPort());
    }

    private static final class Conversation extends ChannelInboundHandlerAdapter {
        private ByteBuf said;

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
            out.writeUTF(OwnServers.answer(what, value));
            context.writeAndFlush(out.buffer()).addListener(ChannelFutureListener.CLOSE);
        }
    }
}
