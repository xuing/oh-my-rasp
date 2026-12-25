import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * Fetches a page from a server that sends the client on to another one. Neither the program nor its settings name the second one.
 */
abstract class Fetching extends Use {
  private static final byte[] PAGE = "tea".getBytes(StandardCharsets.UTF_8);
  private final CountDownLatch visited = new CountDownLatch(1);

  @Override
  protected final void run() throws Exception {
    // The agent looks at connections only in a program that serves others. check.py comes and asks for a page.
    System.out.println("visit " + serve(false, null));
    if (!visited.await(20, TimeUnit.SECONDS)) throw new IllegalStateException("nobody came");
    follow(false);
    // What is encrypted comes in another way, and it differs between clients.
    follow(true);
  }

  private void follow(boolean encrypted) throws Exception {
    String scheme = encrypted ? "https" : "http";
    // Nobody stops the servers, because the recording has the same operation only once and another one could get the port.
    int there = serve(encrypted, null);
    int here = serve(encrypted, scheme + "://localhost:" + there + "/page");
    String url = scheme + "://127.0.0.1:" + here + "/start";
    same("tea", fetch(url));
    seen("Connect", null, "tcp://127.0.0.1:" + here, null, null);
    redirected(url, "tcp://127.0.0.1:" + here);
    seen("Connect", null, "tcp://" + second() + ':' + there, null, null);
  }

  /** @param next where the server sends its clients, or null for one that has the page
   * @return its port */
  int serve(boolean encrypted, String next) throws Exception {
    InetSocketAddress place = new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0);
    HttpServer server = encrypted ? HttpsServer.create(place, 0) : HttpServer.create(place, 0);
    if (encrypted) ((HttpsServer) server).setHttpsConfigurator(new HttpsConfigurator(withOwnKey()));
    server.createContext("/", exchange -> {
      if (exchange.getRequestURI().getPath().equals("/visit")) visited.countDown();
      exchange.getResponseHeaders().add("Content-Type", "text/plain");
      if (next != null) exchange.getResponseHeaders().add("Location", next);
      exchange.sendResponseHeaders(next == null ? 200 : 302, next == null ? PAGE.length : -1);
      if (next == null) exchange.getResponseBody().write(PAGE);
      exchange.close();
    });
    server.start();
    return server.getAddress().getPort();
  }

  /** The key that check.py made for this machine. Every client trusts it, because Java does. */
  static SSLContext withOwnKey() throws Exception {
    char[] password = System.getProperty("javax.net.ssl.trustStorePassword").toCharArray();
    KeyStore keys = KeyStore.getInstance("PKCS12");
    try (InputStream in = Files.newInputStream(Paths.get(System.getProperty("javax.net.ssl.trustStore")))) {
      keys.load(in, password);
    }
    KeyManagerFactory own = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    own.init(keys, password);
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(own.getKeyManagers(), null, null);
    return context;
  }

  abstract String fetch(String url) throws Exception;

  /** How the client names the second server when it connects. */
  String second() {
    return "localhost";
  }

  /** What should be seen when the server at {@code address} answered with a redirect. */
  void redirected(String url, String address) {
    seen("Connect", "REDIRECTED 127.0.0.1", address, null, null);
  }

  static String text(InputStream in) throws IOException {
    ByteArrayOutputStream text = new ByteArrayOutputStream();
    byte[] buffer = new byte[1024];
    for (int size; (size = in.read(buffer)) > 0; ) text.write(buffer, 0, size);
    in.close();
    return text.toString("UTF-8");
  }
}
