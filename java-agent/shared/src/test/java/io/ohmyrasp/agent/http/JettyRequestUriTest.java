package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.HttpServletResponse;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.junit.jupiter.api.Test;

class JettyRequestUriTest {
  @Test
  void bindsOnlyTheCurrentInitialRequestWithoutInvokingApplicationAccessors() throws Exception {
    Server server = new Server(new InetSocketAddress("127.0.0.1", 0));
    ServletContextHandler context = new ServletContextHandler();
    context.setContextPath("/ctx");
    AtomicReference<HttpServletRequest> retained = new AtomicReference<>();
    AtomicReference<String> initial = new AtomicReference<>();
    AtomicReference<String> opaque = new AtomicReference<>("not visited");
    AtomicReference<String> forwarded = new AtomicReference<>("not visited");
    AtomicReference<String> resumed = new AtomicReference<>();
    context.addServlet(new ServletHolder(new HttpServlet() {
      @Override protected void doGet(HttpServletRequest request, HttpServletResponse response)
          throws IOException, ServletException {
        HttpServletRequestWrapper wrapper = new HttpServletRequestWrapper(request) {
          @Override public String getRequestURI() { throw new AssertionError("read application URI"); }
        };
        retained.set(wrapper);
        initial.set(JettyRequestUri.forInitialRequest(new HttpServletRequestWrapper(wrapper) {}));
        opaque.set(JettyRequestUri.forInitialRequest(new HttpServletRequestWrapper(request) {
          @Override public ServletRequest getRequest() { throw new AssertionError("read application delegate"); }
        }));
        request.getRequestDispatcher("/inside").include(request, response);
        resumed.set(JettyRequestUri.forInitialRequest(wrapper));
        request.getRequestDispatcher("/inside").forward(request, response);
      }
    }), "/entry/*");
    AtomicReference<String> included = new AtomicReference<>("not visited");
    context.addServlet(new ServletHolder(new HttpServlet() {
      @Override protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (request.getDispatcherType() == javax.servlet.DispatcherType.INCLUDE) {
          included.set(JettyRequestUri.forInitialRequest(request));
        } else {
          forwarded.set(JettyRequestUri.forInitialRequest(request));
        }
        response.getWriter().write("ok");
      }
    }), "/inside");
    server.setHandler(context);
    try {
      server.start();
      int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
      assertEquals(200, response(port, "/ctx/entry/a%20b?q=1"));
      assertEquals("/ctx/entry/a%20b", initial.get());
      assertNull(opaque.get());
      assertNull(included.get());
      assertNull(forwarded.get());
      assertEquals(initial.get(), resumed.get());
      assertNotNull(retained.get());
      assertNull(JettyRequestUri.forInitialRequest(retained.get()));
    } finally {
      server.stop();
      server.destroy();
    }
  }

  @Test
  void anotherActiveConnectionCannotSupplyThisRequestsRoute() throws Exception {
    Server server = new Server(new InetSocketAddress("127.0.0.1", 0));
    ServletContextHandler context = new ServletContextHandler();
    context.setContextPath("/");
    AtomicReference<HttpServletRequest> first = new AtomicReference<>();
    AtomicReference<String> wrong = new AtomicReference<>("not visited");
    AtomicReference<String> current = new AtomicReference<>();
    CountDownLatch ready = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    context.addServlet(new ServletHolder(new HttpServlet() {
      @Override protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if ("/first".equals(request.getPathInfo())) {
          first.set(request);
          ready.countDown();
          try {
            if (!release.await(8, TimeUnit.SECONDS)) throw new IOException("second request did not finish");
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
          }
        } else {
          current.set(JettyRequestUri.forInitialRequest(request));
          wrong.set(JettyRequestUri.forInitialRequest(first.get()));
        }
        response.getWriter().write("ok");
      }
    }), "/route/*");
    server.setHandler(context);
    ExecutorService client = Executors.newSingleThreadExecutor();
    try {
      server.start();
      int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
      Future<Integer> pending = client.submit(() -> response(port, "/route/first"));
      assertTrue(ready.await(8, TimeUnit.SECONDS));
      assertEquals(200, response(port, "/route/second"));
      release.countDown();
      assertEquals(200, pending.get(8, TimeUnit.SECONDS).intValue());
      assertEquals("/route/second", current.get());
      assertNull(wrong.get());
    } finally {
      release.countDown();
      client.shutdownNow();
      server.stop();
      server.destroy();
    }
  }

  private static int response(int port, String path) throws IOException {
    HttpURLConnection conn = (HttpURLConnection) new URL("http", "127.0.0.1", port, path).openConnection();
    try {
      conn.setConnectTimeout(8000);
      conn.setReadTimeout(8000);
      return conn.getResponseCode();
    } finally {
      conn.disconnect();
    }
  }
}
