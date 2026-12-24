import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/** The client that the JDK has since Java 11. */
public final class HttpClient implements Clients.Client {
    @Override public String fetch(String url) throws Exception {
        return java.net.http.HttpClient.newHttpClient()
                .send(HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.ofString()).body();
    }
}
