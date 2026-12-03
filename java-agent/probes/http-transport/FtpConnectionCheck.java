import java.io.IOException;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;

/** Checks whether constructing, configuring or connecting an FTP URL actually reaches a listener. */
public class FtpConnectionCheck {
  public static void main(String[] args) throws Exception {
    boolean block = "block".equals(args[1]);
    // Startup constructs handlers to inspect capabilities and never connects them.
    new URL("ftp://startup.invalid/catalog.csv").openConnection().getUseCaches();
    if ("1.8".equals(System.getProperty("java.specification.version"))) {
      // Tomcat's JDK 8 cache configuration constructs a nested FTP connection for this archive URL.
      URLConnection jar = new URL("jar:file://weekly.invalid/catalog.jar!/").openConnection();
      jar.setDefaultUseCaches(jar.getDefaultUseCaches());
    }
    try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
         HttpTransportCheck.Scope scope = new HttpTransportCheck.Scope(args[0], "weekly")) {
      String base = "ftp://127.0.0.1:" + server.getLocalPort();
      URL resource = new URL(base + "/catalog.csv");
      resource.openConnection().setUseCaches(false);
      URLConnection connection = resource.openConnection(Proxy.NO_PROXY);
      connection.setReadTimeout(400);
      connection.setConnectTimeout(1500);
      try {
        connection.connect();
        throw new AssertionError("listener did not send an FTP greeting");
      } catch (Exception e) {
        if (HttpTransportCheck.blocked(e) != block || (!block && !(e instanceof IOException))) throw e;
      }
      server.setSoTimeout(400);
      try (Socket accepted = server.accept()) {
        if (block) throw new AssertionError("blocked FTP connection reached the listener");
      } catch (SocketTimeoutException expected) {
        if (!block) throw expected;
      }

      // A user-supplied handler may perform its work directly inside the factory.
      final boolean[] invoked = {false};
      URL custom = new URL(null, base + "/handler.csv", new URLStreamHandler() {
        protected URLConnection openConnection(URL url) {
          invoked[0] = true;
          return new URLConnection(url) { public void connect() {} };
        }
      });
      try {
        custom.openConnection();
      } catch (Exception e) {
        if (!block || !HttpTransportCheck.blocked(e)) throw e;
      }
      if (invoked[0] == block) throw new AssertionError("unexpected custom FTP handler invocation");
    }
  }
}
