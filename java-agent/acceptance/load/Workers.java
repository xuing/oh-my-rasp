import com.sun.net.httpserver.HttpServer;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * A shop without servlets. Whoever reads a request leaves the work to another thread, as servers do that answer when everything is
 * there, so nothing but the texts tells whose work it is. The values are written into the statement, and every page asks the other
 * server for an address of its own and leaves a file behind.
 */
public final class Workers {
  private static final int THREADS = 64;

  public static void main(String[] arguments) throws Exception {
    BlockingQueue<Connection> free = new LinkedBlockingQueue<>();
    for (int i = 0; i < THREADS; i++) free.add(DriverManager.getConnection("jdbc:h2:mem:shop;DB_CLOSE_DELAY=-1", "sa", ""));
    try (var statement = free.peek().createStatement()) {
      statement.execute("create table goods (id int primary key, name varchar, price int)");
      for (int i = 0; i < 1000; i++) statement.execute("insert into goods values (" + i + ", 'goods " + i + "', " + 3 * i + ")");
    }
    Path orders = Files.createTempDirectory("orders");
    var workers = Executors.newFixedThreadPool(THREADS);
    var server = HttpServer.create(new InetSocketAddress(8080), 1024);
    server.setExecutor(Executors.newFixedThreadPool(THREADS));
    server.createContext("/", exchange -> {
      String page = exchange.getRequestURI().getPath();
      byte[] answer;
      int status = 200;
      try {
        answer = workers.submit(() -> show(page.substring(page.lastIndexOf('/') + 1), free, orders)).get().getBytes(StandardCharsets.UTF_8);
      } catch (Exception broken) {
        broken.printStackTrace();
        status = 500;
        answer = "broken".getBytes(StandardCharsets.UTF_8);
      }
      exchange.sendResponseHeaders(status, answer.length);
      exchange.getResponseBody().write(answer);
      exchange.close();
    });
    server.start();
  }

  private static String show(String last, BlockingQueue<Connection> free, Path orders) throws Exception {
    int id = last.isEmpty() ? 0 : Integer.parseInt(last);
    String name = "";
    Connection database = free.take();
    try (var statement = database.createStatement(); ResultSet goods = statement.executeQuery("select name, price from goods where id = " + id % 1000 + " order by price")) {
      while (goods.next()) name = goods.getString(1);
    } finally {
      free.add(database);
    }
    Files.writeString(orders.resolve("order-" + id % 5000 + ".json"), "{\"id\":" + id + "}");
    try (InputStream stock = URI.create(System.getenv("STOCK") + "/api/v1/goods/" + id + "/stock?shop=17").toURL().openStream()) {
      return name + ", " + new String(stock.readAllBytes(), StandardCharsets.UTF_8);
    }
  }
}
