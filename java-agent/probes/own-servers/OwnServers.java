import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * Servers without servlets: those of the platform, and one that speaks a protocol of its own. A message says what to do
 * and with which value. The work is done in another thread, which gets it through a queue.
 */
public final class OwnServers {
    private static final BlockingQueue<FutureTask<String>> QUEUE = new LinkedBlockingQueue<>();

    /** How this server connects to another one. */
    interface Connecting {
        void connect(String host, int port) throws Exception;
    }

    /** The ports of a server that has more than one, by the kind of connection that they are for. */
    static final Map<String, Integer> DOORS = new HashMap<>();

    public static void main(String[] args) throws Exception {
        run(args[0].equals("own protocol") ? listen() : serve(args[0].equals("https") ? secure(args[1]) : HttpServer.create()));
    }

    /** Does the work of the server at {@code port} until nobody needs it any more. */
    static void run(int port) throws IOException {
        Thread worker = new Thread(() -> {
            try {
                while (true) QUEUE.take().run();
            } catch (InterruptedException end) {
                // The program ends.
            }
        });
        worker.setDaemon(true);
        worker.start();
        System.out.println("port " + port);
        while (System.in.read() >= 0) {}
        System.exit(0);
    }

    private static int serve(HttpServer server) throws IOException {
        server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.createContext("/", exchange -> {
            String query = exchange.getRequestURI().getQuery();
            String value = query != null ? query.substring(query.indexOf('=') + 1) : unquoted(text(exchange.getRequestBody()));
            byte[] answer = answer(exchange.getRequestURI().getPath().substring(1), value).getBytes("UTF-8");
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        return server.getAddress().getPort();
    }

    static KeyManagerFactory keys(String file) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Paths.get(file))) {
            store.load(in, "changeit".toCharArray());
        }
        KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(store, "changeit".toCharArray());
        return factory;
    }

    private static HttpServer secure(String keys) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys(keys).getKeyManagers(), null, null);
        HttpsServer server = HttpsServer.create();
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        return server;
    }

    private static int listen() throws IOException {
        ServerSocket listening = new ServerSocket(0, 0, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            while (true) {
                try (Socket client = listening.accept()) {
                    DataInputStream in = new DataInputStream(client.getInputStream());
                    new DataOutputStream(client.getOutputStream()).writeUTF(answer(in.readUTF(), in.readUTF()));
                } catch (IOException gone) {
                    // The next client may do better.
                }
            }
        });
        thread.setDaemon(true);
        thread.start();
        return listening.getLocalPort();
    }

    static String answer(String what, String value) {
        return answer(what, value, (host, port) -> new Socket(host, port).close());
    }

    static String answer(String what, String value, Connecting connecting) {
        if (what.equals("where is")) return "done " + DOORS.get(value);
        Callable<String> work = () -> work(what, value, connecting);
        FutureTask<String> task = new FutureTask<>(work);
        QUEUE.add(task);
        try {
            return "done " + task.get();
        } catch (ExecutionException failure) {
            return "failed " + failure.getCause();
        } catch (InterruptedException end) {
            return "failed";
        }
    }

    private static String work(String what, String value, Connecting connecting) throws Exception {
        switch (what) {
            case "read":
                return "read " + (Files.readAllBytes(Paths.get("files/" + value)).length > 0);
            case "run":
                return said("sh", "-c", "echo " + value);
            case "write a report":
                return script("echo report for " + value);
            case "run a job":
                return script(value);
            case "connect":
                connecting.connect(value.substring(0, value.indexOf(':')), Integer.parseInt(value.substring(value.indexOf(':') + 1)));
                return "connected";
            case "fetch":
                try (InputStream page = new URL(value).openStream()) {
                    return "fetched " + page.read();
                } catch (IOException nothing) {
                    return "nothing there";
                }
            case "look up":
                try {
                    return "found " + new InitialContext().lookup(value);
                } catch (NamingException nothing) {
                    return "nothing there";
                }
            default:
                throw new IllegalArgumentException(what);
        }
    }

    private static String script(String text) throws Exception {
        String file = "files/job-" + System.nanoTime() + ".sh";
        Files.write(Paths.get(file), text.getBytes("UTF-8"));
        return said("sh", file);
    }

    private static String said(String... command) throws Exception {
        Process process = new ProcessBuilder(command).start();
        String said = text(process.getInputStream());
        process.waitFor();
        return said.trim();
    }

    static String text(InputStream in) throws IOException {
        ByteArrayOutputStream text = new ByteArrayOutputStream();
        for (int next; (next = in.read()) >= 0; ) text.write(next);
        return text.toString("UTF-8");
    }

    /** The value in {@code {"value": "..."}}. */
    static String unquoted(String document) {
        return document.substring(document.indexOf(':') + 1, document.lastIndexOf('}')).trim().replaceAll("^\"|\"$", "").replace("\\/", "/").replace("\\\"", "\"");
    }
}
