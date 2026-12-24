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
        ALL.put("AsynchronousSocketChannel", url -> {
            URL target = new URL(url);
            try (AsynchronousSocketChannel channel = AsynchronousSocketChannel.open()) {
                channel.connect(new InetSocketAddress(target.getHost(), target.getPort())).get();
                return talk(Channels.newInputStream(channel), Channels.newOutputStream(channel), target);
            }
        });
    }

    private Clients() {}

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
