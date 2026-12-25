/** Clients that fetch a page, for versions of a library that are written for Java 17. */
final class FetchesSince17 {
  private FetchesSince17() {}

  static final class Jetty extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      org.eclipse.jetty.client.HttpClient client = new org.eclipse.jetty.client.HttpClient();
      client.start();
      try {
        return client.GET(url).getContentAsString();
      } finally {
        client.stop();
      }
    }
  }
}
