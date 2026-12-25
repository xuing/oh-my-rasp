import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Clients that fetch a page. The first server sends them on to a second one, and only the client knows that. */
final class Fetches {
  private Fetches() {}

  abstract static class Fetching extends Use {
    private static final byte[] PAGE = "tea".getBytes(StandardCharsets.UTF_8);
    private final CountDownLatch visited = new CountDownLatch(1);

    @Override
    protected final void run() throws Exception {
      HttpServer second = serve(null);
      int there = second.getAddress().getPort();
      HttpServer first = serve("http://localhost:" + there + "/page");
      int here = first.getAddress().getPort();
      try {
        // The agent looks at connections only in a program that serves others, and check.py comes and asks for a page.
        System.out.println("visit " + there);
        if (!visited.await(20, TimeUnit.SECONDS)) throw new IllegalStateException("nobody came");
        String url = "http://127.0.0.1:" + here + "/start";
        same("tea", fetch(url));
        seen("Connect", null, "tcp://127.0.0.1:" + here, null, null);
        seen("Connect", "REDIRECTED localhost", from(url), null, null);
        seen("Connect", null, "tcp://localhost:" + there, null, null);
      } finally {
        first.stop(0);
        second.stop(0);
      }
    }

    private HttpServer serve(String next) throws IOException {
      HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
      server.createContext("/", exchange -> {
        if (exchange.getRequestURI().getPath().equals("/visit")) visited.countDown();
        if (next != null) exchange.getResponseHeaders().add("Location", next);
        exchange.sendResponseHeaders(next == null ? 200 : 302, next == null ? PAGE.length : -1);
        if (next == null) exchange.getResponseBody().write(PAGE);
        exchange.close();
      });
      server.start();
      return server;
    }

    abstract String fetch(String url) throws Exception;

    /** How the client names the page that it came from. */
    String from(String url) {
      return url;
    }

    static String text(InputStream in) throws IOException {
      ByteArrayOutputStream text = new ByteArrayOutputStream();
      byte[] buffer = new byte[1024];
      for (int size; (size = in.read(buffer)) > 0; ) text.write(buffer, 0, size);
      in.close();
      return text.toString("UTF-8");
    }
  }

  static final class OfTheJdk extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      return text(new URL(url).openStream());
    }
  }

  // ---- Apache ----

  static final class Apache3 extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      org.apache.commons.httpclient.methods.GetMethod get = new org.apache.commons.httpclient.methods.GetMethod(url);
      new org.apache.commons.httpclient.HttpClient().executeMethod(get);
      return text(get.getResponseBodyAsStream());
    }
  }

  static final class Apache4 extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      try (org.apache.http.impl.client.CloseableHttpClient client = org.apache.http.impl.client.HttpClients.createDefault()) {
        return text(client.execute(new org.apache.http.client.methods.HttpGet(url)).getEntity().getContent());
      }
    }
  }

  @SuppressWarnings("deprecation")
  static final class Apache4First extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      return text(new org.apache.http.impl.client.DefaultHttpClient().execute(new org.apache.http.client.methods.HttpGet(url)).getEntity().getContent());
    }
  }

  static final class Apache4Async extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      try (org.apache.http.impl.nio.client.CloseableHttpAsyncClient client = org.apache.http.impl.nio.client.HttpAsyncClients.createDefault()) {
        client.start();
        return text(client.execute(new org.apache.http.client.methods.HttpGet(url), null).get(20, TimeUnit.SECONDS).getEntity().getContent());
      }
    }
  }

  static final class Apache5 extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      try (org.apache.hc.client5.http.impl.classic.CloseableHttpClient client = org.apache.hc.client5.http.impl.classic.HttpClients.createDefault()) {
        return client.execute(new org.apache.hc.client5.http.classic.methods.HttpGet(url), answer -> text(answer.getEntity().getContent()));
      }
    }
  }

  static final class Apache5Async extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      try (org.apache.hc.client5.http.impl.async.CloseableHttpAsyncClient client = org.apache.hc.client5.http.impl.async.HttpAsyncClients.createDefault()) {
        client.start();
        return client.execute(org.apache.hc.client5.http.async.methods.SimpleRequestBuilder.get(url).build(), null).get(20, TimeUnit.SECONDS).getBodyText();
      }
    }
  }

  // ---- OkHttp ----

  static final class OkHttp2 extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      return new com.squareup.okhttp.OkHttpClient().newCall(new com.squareup.okhttp.Request.Builder().url(url).build()).execute().body().string();
    }
  }

  static final class OkHttp extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      return new okhttp3.OkHttpClient().newCall(new okhttp3.Request.Builder().url(url).build()).execute().body().string();
    }
  }

  // ---- Clients that do not wait ----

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

  static final class ReactorNetty extends Fetching {
    @Override
    String fetch(String url) {
      return reactor.netty.http.client.HttpClient.create().followRedirect(true).get().uri(url).responseContent().aggregate().asString().block();
    }
  }

  static final class AsyncHttpClient extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      try (org.asynchttpclient.AsyncHttpClient client = new org.asynchttpclient.DefaultAsyncHttpClient()) {
        return client.prepareGet(url).setFollowRedirect(true).execute().get(20, TimeUnit.SECONDS).getResponseBody();
      }
    }
  }

  static final class AsyncHttpClientOfNing extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      com.ning.http.client.AsyncHttpClient client = new com.ning.http.client.AsyncHttpClient();
      return client.prepareGet(url).setFollowRedirects(true).execute().get(20, TimeUnit.SECONDS).getResponseBody();
    }
  }

  static final class Vertx extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      return io.vertx.core.Vertx.vertx().createHttpClient()
          .request(new io.vertx.core.http.RequestOptions().setAbsoluteURI(url).setFollowRedirects(true))
          .compose(request -> request.send()).compose(answer -> answer.body())
          .toCompletionStage().toCompletableFuture().get(20, TimeUnit.SECONDS).toString();
    }
  }

  static final class VertxWeb extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      CompletableFuture<String> page = new CompletableFuture<>();
      io.vertx.ext.web.client.WebClient.create(io.vertx.core.Vertx.vertx()).getAbs(url).send(answer -> page.complete(answer.result().bodyAsString()));
      return page.get(20, TimeUnit.SECONDS);
    }
  }

  // ---- Clients that stand on others ----

  /** Jersey and RESTEasy have the same interface. */
  static final class JaxRs extends Fetching {
    @Override
    String fetch(String url) {
      return javax.ws.rs.client.ClientBuilder.newClient().target(url).request().get(String.class);
    }
  }

  static final class Google extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      return new com.google.api.client.http.javanet.NetHttpTransport().createRequestFactory()
          .buildGetRequest(new com.google.api.client.http.GenericUrl(url)).execute().parseAsString();
    }
  }

  static final class UnirestOfMashape extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      return com.mashape.unirest.http.Unirest.get(url).asString().getBody();
    }
  }

  static final class Unirest3 extends Fetching {
    @Override
    String fetch(String url) {
      return kong.unirest.Unirest.get(url).asString().getBody();
    }
  }

  static final class Unirest4 extends Fetching {
    @Override
    String fetch(String url) {
      return kong.unirest.core.Unirest.get(url).asString().getBody();
    }
  }

  static final class Hutool extends Fetching {
    @Override
    String fetch(String url) {
      return cn.hutool.http.HttpRequest.get(url).setFollowRedirects(true).execute().body();
    }
  }

  static final class Forest extends Fetching {
    @Override
    String fetch(String url) {
      return com.dtflys.forest.Forest.get(url).executeAsString();
    }
  }
}
