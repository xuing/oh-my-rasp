import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Several hundred people who look at the pages of a shop, and the server that the shop asks what is on stock.
 *
 * <p>{@code Clients.java ADDRESS SECONDS} prints how many pages they got. {@code Clients.java stock} is the server.
 */
public final class Clients {
  private static final int BROWSERS = 32;
  private static final int PEOPLE = 500;

  public static void main(String[] arguments) throws Exception {
    if (arguments[0].equals("stock")) stock();
    else System.out.println(browse(arguments[0], Integer.parseInt(arguments[1])));
  }

  private static void stock() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress(9000), 1024);
    server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
    server.createContext("/", exchange -> {
      byte[] answer = "12 on stock".getBytes();
      exchange.sendResponseHeaders(200, answer.length);
      exchange.getResponseBody().write(answer);
      exchange.close();
    });
    server.start();
  }

  private static long browse(String address, int seconds) {
    var client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    var pages = new AtomicLong();
    long end = System.nanoTime() + Duration.ofSeconds(seconds).toNanos();
    try (var browsers = Executors.newVirtualThreadPerTaskExecutor()) {
      for (int i = 0; i < BROWSERS; i++) {
        var random = new Random(i);
        browsers.submit(() -> {
          while (System.nanoTime() < end) pages.addAndGet(visit(client, address, random, end));
          return null;
        });
      }
    }
    return pages.get();
  }

  /** One of them goes from page to page. The browser and the session stay the same, and each page names the one before. */
  private static int visit(HttpClient client, String address, Random random, long end) throws Exception {
    int who = random.nextInt(PEOPLE);
    String cookies = "session=" + UUID.nameUUIDFromBytes(new byte[] {(byte) who, (byte) (who >> 8)}) + "; cart=" + Long.toHexString(who * 0x9E3779B97F4A7C15L);
    String before = "https://shop.example.org/shop/list";
    int pages = 0;
    for (; pages < 50 && System.nanoTime() < end; pages++) {
      int goods = random.nextInt(100_000);
      String page = "/shop/goods/" + goods + "?page=" + goods % 40 + "&sort=price&q=" + word(random) + "+" + word(random);
      var request = HttpRequest.newBuilder(URI.create(address + page)).timeout(Duration.ofMinutes(1)).header("Referer", before).header("Cookie", cookies)
          .header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + (100 + who % 44) + ".0.0.0 Safari/537.36")
          .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8").header("Accept-Language", "en-US,en;q=0.9").build();
      int status = client.send(request, BodyHandlers.ofByteArray()).statusCode();
      if (status != 200) throw new IllegalStateException(page + " answered " + status);
      before = "https://shop.example.org" + page;
    }
    return pages;
  }

  private static String word(Random random) {
    return random.ints(4 + random.nextInt(8), 'a', 'z' + 1).collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
  }
}
