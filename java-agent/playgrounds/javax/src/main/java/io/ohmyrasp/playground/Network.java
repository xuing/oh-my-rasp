package io.ohmyrasp.playground;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;
import java.util.Hashtable;
import javax.naming.InitialContext;
import javax.naming.NamingException;

/** Other machines that a request names. */
final class Network {
  private Network() {}

  /** Fetches a page, or one of this server when the request names none. */
  static String fetch(String url, int port) throws IOException {
    URLConnection connection = new URL(url.isEmpty() ? "http://localhost:" + port + "/rasp/health" : url).openConnection();
    connection.setConnectTimeout(2000);
    connection.setReadTimeout(2000);
    try (InputStream page = connection.getInputStream()) {
      return Text.of(page);
    } catch (IOException missing) {
      return "asked, and got " + missing;
    }
  }

  static String lookup(String name) {
    Hashtable<String, String> settings = new Hashtable<>();
    settings.put("com.sun.jndi.ldap.connect.timeout", "2000");
    try {
      return "found a " + new InitialContext(settings).lookup(name).getClass().getSimpleName();
    } catch (NamingException missing) {
      return "asked, and got " + missing;
    }
  }
}
