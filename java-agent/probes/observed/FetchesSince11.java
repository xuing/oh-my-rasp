import java.util.concurrent.TimeUnit;

/** Clients that fetch a page, for versions of a library that are written for Java 11. */
final class FetchesSince11 {
  private FetchesSince11() {}

  static final class Vertx extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      io.vertx.core.Vertx vertx = io.vertx.core.Vertx.vertx();
      io.vertx.core.http.HttpClient client = vertx.createHttpClient();
      try {
        return client.request(new io.vertx.core.http.RequestOptions().setAbsoluteURI(url).setFollowRedirects(true))
            .compose(request -> request.send()).compose(answer -> answer.body())
            .toCompletionStage().toCompletableFuture().get(20, TimeUnit.SECONDS).toString();
      } finally {
        // A client that nobody holds is closed.
        client.close();
        vertx.close();
      }
    }
  }

  /** Stands on the client of Java 11, which has a hook of its own. */
  static final class Unirest4 extends Fetching {
    @Override
    void redirected(String url, String address) {
      seen("Connect", "REDIRECTED localhost", url, null, null);
    }

    @Override
    String fetch(String url) {
      return kong.unirest.core.Unirest.get(url).asString().getBody();
    }
  }
}
