package fake.sun.net.www.http;

/** Stands for what opens the connection when a program asks the platform for a page. */
public final class HttpClient {
  private HttpClient() {}

  public static void opens(Runnable connection) {
    connection.run();
  }
}
