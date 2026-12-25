import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.epoll.EpollEventLoopGroup;
import io.netty.channel.epoll.EpollSocketChannel;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/**
 * The clients that applications fetch a page with. Each fetch has a new one, because a client opens no connection when it
 * still has one to the same place.
 *
 * <p>The agent takes the strings in the classes on the call stack for the program's own words. A class here that held an
 * address would make the agent let that address through, so all of them are in check.py.
 */
final class Clients {
    interface Client {
        String fetch(String url) throws Exception;
    }

    static final Map<String, Client> ALL = new HashMap<>();

    static {
        ALL.put("HttpURLConnection", url -> text(new URL(url).openStream()));
        ALL.put("Apache-3", url -> {
            org.apache.commons.httpclient.methods.GetMethod get = new org.apache.commons.httpclient.methods.GetMethod(url);
            new org.apache.commons.httpclient.HttpClient().executeMethod(get);
            return text(get.getResponseBodyAsStream());
        });
        ALL.put("Apache-4", url -> {
            try (org.apache.http.impl.client.CloseableHttpClient client = org.apache.http.impl.client.HttpClients.createDefault()) {
                return text(client.execute(new org.apache.http.client.methods.HttpGet(url)).getEntity().getContent());
            }
        });
        ALL.put("Apache-5", url -> {
            try (org.apache.hc.client5.http.impl.classic.CloseableHttpClient client =
                    org.apache.hc.client5.http.impl.classic.HttpClients.createDefault()) {
                return client.execute(new org.apache.hc.client5.http.classic.methods.HttpGet(url), answer -> text(answer.getEntity().getContent()));
            }
        });
        ALL.put("OkHttp", url -> {
            try (Response answer = new OkHttpClient().newCall(new Request.Builder().url(url).build()).execute()) {
                return answer.body().string();
            }
        });
        ALL.put("Socket", url -> {
            URL target = new URL(url);
            try (Socket socket = new Socket(target.getHost(), target.getPort())) {
                return talk(socket.getInputStream(), socket.getOutputStream(), target);
            }
        });
        ALL.put("SocketChannel", url -> {
            URL target = new URL(url);
            try (SocketChannel channel = SocketChannel.open(new InetSocketAddress(target.getHost(), target.getPort()))) {
                return talk(Channels.newInputStream(channel), Channels.newOutputStream(channel), target);
            }
        });
        // Jetty's client connects like this for Solr.
        ALL.put("Socket of a SocketChannel", url -> {
            URL target = new URL(url);
            try (SocketChannel channel = SocketChannel.open()) {
                channel.socket().connect(new InetSocketAddress(target.getHost(), target.getPort()), 10_000);
                return talk(Channels.newInputStream(channel), Channels.newOutputStream(channel), target);
            }
        });
        ALL.put("AsynchronousSocketChannel", url -> {
            URL target = new URL(url);
            try (AsynchronousSocketChannel channel = AsynchronousSocketChannel.open()) {
                channel.connect(new InetSocketAddress(target.getHost(), target.getPort())).get();
                return talk(Channels.newInputStream(channel), Channels.newOutputStream(channel), target);
            }
        });
        ALL.put("Netty with epoll", Clients::pastThePlatform);
    }

    private Clients() {}

    private static String pastThePlatform(String url) throws Exception {
        URL target = new URL(url);
        EpollEventLoopGroup group = new EpollEventLoopGroup(1);
        CompletableFuture<String> said = new CompletableFuture<>();
        try {
            Channel channel = new Bootstrap().group(group).channel(EpollSocketChannel.class).handler(new ChannelInboundHandlerAdapter() {
                private final StringBuilder answer = new StringBuilder();

                @Override
                public void channelRead(ChannelHandlerContext context, Object message) {
                    answer.append(((ByteBuf) message).toString(StandardCharsets.UTF_8));
                    ((ByteBuf) message).release();
                }

                @Override
                public void channelInactive(ChannelHandlerContext context) {
                    said.complete(answer.substring(answer.indexOf("\r\n\r\n") + 4));
                }
            }).connect(target.getHost(), target.getPort()).sync().channel();
            channel.writeAndFlush(Unpooled.copiedBuffer("GET " + target.getPath() + " HTTP/1.0\r\n\r\n", StandardCharsets.US_ASCII));
            return said.get(20, TimeUnit.SECONDS);
        } finally {
            group.shutdownGracefully();
        }
    }

    private static String talk(InputStream in, OutputStream out, URL target) throws IOException {
        out.write(("GET " + target.getPath() + " HTTP/1.0\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        String answer = text(in);
        return answer.substring(answer.indexOf("\r\n\r\n") + 4);
    }

    private static String text(InputStream in) throws IOException {
        ByteArrayOutputStream text = new ByteArrayOutputStream();
        byte[] buffer = new byte[1024];
        for (int size; (size = in.read(buffer)) > 0; ) text.write(buffer, 0, size);
        return text.toString("UTF-8");
    }
}
