import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Several hundred people who look at the pages of a shop, and the server that the shop asks what is on stock.
 *
 * <p>{@code Clients.java ADDRESS SECONDS} prints how many pages they got, and with {@code orders} behind it how many orders they
 * sent. {@code Clients.java stock} is the server.
 */
public final class Clients {
  private static final int BROWSERS = 32;
  private static final int PEOPLE = 500;

  public static void main(String[] arguments) throws Exception {
    if (arguments[0].equals("stock")) stock();
    else System.out.println(browse(arguments[0], Integer.parseInt(arguments[1]), arguments.length > 2));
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

  private static long browse(String address, int seconds, boolean isBuying) throws Exception {
    var client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    var pages = new AtomicLong();
    long end = System.nanoTime() + Duration.ofSeconds(seconds).toNanos();
    var browsing = new ArrayList<Future<?>>();
    try (var browsers = Executors.newVirtualThreadPerTaskExecutor()) {
      for (int i = 0; i < BROWSERS; i++) {
        var random = new Random(i);
        browsing.add(browsers.submit(() -> {
          while (System.nanoTime() < end) pages.addAndGet(visit(client, address, random, end, isBuying));
          return null;
        }));
      }
    }
    // Whoever got no page says why. Without that a server that answers nobody looks like one that is slow.
    for (Future<?> browser : browsing) browser.get();
    return pages.get();
  }

  /** One of them goes from page to page. The browser and the session stay the same, and each page names the one before. */
  private static int visit(HttpClient client, String address, Random random, long end, boolean isBuying) throws Exception {
    int who = random.nextInt(PEOPLE);
    String cookies = "session=" + UUID.nameUUIDFromBytes(new byte[] {(byte) who, (byte) (who >> 8)}) + "; cart=" + Long.toHexString(who * 0x9E3779B97F4A7C15L);
    String before = "https://shop.example.org/shop/list";
    int pages = 0;
    for (; pages < 50 && System.nanoTime() < end; pages++) {
      int goods = random.nextInt(100_000);
      String page = isBuying ? "/shop/orders/" + goods : "/shop/goods/" + goods + "?page=" + goods % 40 + "&sort=price&q=" + word(random) + "+" + word(random);
      var request = HttpRequest.newBuilder(URI.create(address + page)).timeout(Duration.ofMinutes(1)).header("Referer", before).header("Cookie", cookies)
          .header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + (100 + who % 44) + ".0.0.0 Safari/537.36")
          .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8").header("Accept-Language", "en-US,en;q=0.9");
      if (isBuying) request.header("Content-Type", "application/json").POST(BodyPublishers.ofString(order(random)));
      int status = client.send(request.build(), BodyHandlers.ofByteArray()).statusCode();
      if (status != 200) throw new IllegalStateException(page + " answered " + status);
      before = "https://shop.example.org" + page;
    }
    return pages;
  }

  /** What people write into the fields of an order, with the signs that also stand in statements, paths and scripts. Every other one writes in Chinese or Japanese. */
  private static String order(Random random) {
    String wish = random.nextBoolean() ? "It's a gift for " + word(random) + "; please don't write the price on it, and call " : "这是送给朋友的礼物，请不要写价格。「贈り物」です、よろしくお願いします。電話は";
    var items = new StringBuilder();
    for (int i = 0; i < 5; i++) {
      items.append(i == 0 ? "" : ",").append("{\"id\":").append(random.nextInt(100_000)).append(",\"name\":\"").append(word(random)).append(" & ").append(word(random))
          .append(" (large)\",\"price\":").append(random.nextInt(9000) / 100.0).append(",\"picture\":\"/img/goods/").append(word(random)).append(".jpg\"}");
    }
    return "{\"customer\":\"" + word(random) + " O'" + word(random) + "\",\"mail\":\"" + word(random) + "@example.org\",\"address\":{\"street\":\"" + random.nextInt(300) + " " + word(random)
        + " St. (rear)\",\"city\":\"" + word(random) + "\",\"zip\":\"" + random.nextInt(100_000) + "\"},\"items\":[" + items + "],\"note\":\"" + wish + "+81 761 51 " + random.nextInt(10_000) + " or see https://example.org/wish?list=" + random.nextInt(1000)
        + "&from=" + word(random) + " when the size = " + random.nextInt(50) + " is gone :)\",\"time\":\"2026-12-27T08:15:30Z\",\"back\":\"/shop/list?page=" + random.nextInt(40) + "\"}";
  }

  private static String word(Random random) {
    return random.ints(4 + random.nextInt(8), 'a', 'z' + 1).collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
  }
}
