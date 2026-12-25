import java.net.InetAddress;
import java.net.URL;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Clients that fetch a page. The first server sends them on to a second one. */
final class Fetches {
  private Fetches() {}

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
  static class Apache4First extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      org.apache.http.client.HttpClient client = new org.apache.http.impl.client.DefaultHttpClient();
      return text(client.execute(new org.apache.http.client.methods.HttpGet(url)).getEntity().getContent());
    }
  }

  /** It looks up the name by itself and connects to the address. */
  static final class Apache40 extends Apache4First {
    @Override
    String second() {
      return "127.0.0.1";
    }
  }

  static class Apache4Async extends Fetching {
    org.apache.http.impl.nio.client.CloseableHttpAsyncClient client() throws Exception {
      return org.apache.http.impl.nio.client.HttpAsyncClients.createDefault();
    }

    @Override
    String fetch(String url) throws Exception {
      try (org.apache.http.impl.nio.client.CloseableHttpAsyncClient client = client()) {
        client.start();
        return text(client.execute(new org.apache.http.client.methods.HttpGet(url), null).get(20, TimeUnit.SECONDS).getEntity().getContent());
      }
    }
  }

  /** It is older than TLS 1.3, and on a busy machine about one fetch in a hundred never ends with that, with the agent or without it. */
  static final class Apache40Async extends Apache4Async {
    @Override
    org.apache.http.impl.nio.client.CloseableHttpAsyncClient client() throws Exception {
      return org.apache.http.impl.nio.client.HttpAsyncClients.custom()
          .setSSLStrategy(new org.apache.http.nio.conn.ssl.SSLIOSessionStrategy(javax.net.ssl.SSLContext.getDefault(), new String[] {"TLSv1.2"}, null,
              org.apache.http.nio.conn.ssl.SSLIOSessionStrategy.BROWSER_COMPATIBLE_HOSTNAME_VERIFIER)).build();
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

  /** The same with servers that speak HTTP/2 where the client can. */
  private static int serveHttp2(String next) throws Exception {
    okhttp3.mockwebserver.MockWebServer server = new okhttp3.mockwebserver.MockWebServer();
    server.useHttps(Fetching.withOwnKey().getSocketFactory(), false);
    okhttp3.mockwebserver.MockResponse answer = new okhttp3.mockwebserver.MockResponse();
    server.enqueue(next == null ? answer.setBody("tea") : answer.setResponseCode(302).setHeader("Location", next));
    server.start(InetAddress.getByName("127.0.0.1"), 0);
    return server.getPort();
  }

  static final class OkHttpOverHttp2 extends Fetching {
    @Override
    int serve(boolean encrypted, String next) throws Exception {
      return encrypted ? serveHttp2(next) : super.serve(false, next);
    }

    @Override
    String fetch(String url) throws Exception {
      okhttp3.Response answer = new okhttp3.OkHttpClient().newCall(new okhttp3.Request.Builder().url(url).build()).execute();
      same(url.startsWith("https") ? "h2" : "http/1.1", answer.protocol().toString());
      return answer.body().string();
    }
  }

  static final class Apache5OverHttp2 extends Fetching {
    @Override
    int serve(boolean encrypted, String next) throws Exception {
      return encrypted ? serveHttp2(next) : super.serve(false, next);
    }

    @Override
    String fetch(String url) throws Exception {
      try (org.apache.hc.client5.http.impl.async.CloseableHttpAsyncClient client = org.apache.hc.client5.http.impl.async.HttpAsyncClients.createDefault()) {
        client.start();
        org.apache.hc.client5.http.async.methods.SimpleHttpResponse answer = client.execute(
            org.apache.hc.client5.http.async.methods.SimpleRequestBuilder.get(url).build(), null).get(20, TimeUnit.SECONDS);
        same(url.startsWith("https") ? "HTTP/2.0" : "HTTP/1.1", answer.getVersion().toString());
        return answer.getBodyText();
      }
    }
  }

  // ---- Clients that do not wait ----

  static final class Jetty extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      org.eclipse.jetty.client.HttpClient client = new org.eclipse.jetty.client.HttpClient(new org.eclipse.jetty.util.ssl.SslContextFactory.Client());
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

  static final class VertxWeb extends Fetching {
    @Override
    String fetch(String url) throws Exception {
      CompletableFuture<String> page = new CompletableFuture<>();
      io.vertx.ext.web.client.WebClient.create(io.vertx.core.Vertx.vertx()).getAbs(url).send(answer -> page.complete(answer.result().bodyAsString()));
      return page.get(20, TimeUnit.SECONDS);
    }
  }

  // ---- Clients that stand on others ----

  static final class Jersey extends Fetching {
    @Override
    String fetch(String url) {
      return javax.ws.rs.client.ClientBuilder.newClient().target(url).request().get(String.class);
    }
  }

  static final class RestEasy extends Fetching {
    @Override
    String fetch(String url) {
      return new org.jboss.resteasy.client.jaxrs.ResteasyClientBuilder().setFollowRedirects(true).build().target(url).request().get(String.class);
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

  static final class Hutool extends Fetching {
    @Override
    String fetch(String url) {
      return cn.hutool.http.HttpRequest.get(url).setMaxRedirectCount(2).execute().body();
    }
  }

  static final class Forest extends Fetching {
    @Override
    String fetch(String url) {
      return com.dtflys.forest.Forest.get(url).autoRedirects(true).executeAsString();
    }
  }
}
