package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.*;

import io.undertow.Undertow;
import io.undertow.servlet.Servlets;
import io.undertow.servlet.api.DeploymentManager;
import io.undertow.servlet.util.ImmediateInstanceFactory;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class UndertowRequestUriTest {
  @Test void onlyTheCurrentInitialRequestSuppliesAPath() throws Exception {
    AtomicInteger reads = new AtomicInteger();
    AtomicReference<HttpServletRequest> first = new AtomicReference<>();
    AtomicReference<String> initial = new AtomicReference<>();
    AtomicReference<String> restored = new AtomicReference<>();
    AtomicReference<String> included = new AtomicReference<>("not called");
    AtomicReference<String> forwarded = new AtomicReference<>("not called");
    AtomicReference<String> async = new AtomicReference<>("not called");
    AtomicReference<String> detached = new AtomicReference<>("not called");
    AtomicReference<String> stale = new AtomicReference<>("not called");
    AtomicReference<String> opaque = new AtomicReference<>("not called");
    HttpServlet entry = new HttpServlet() {
      @Override protected void doGet(HttpServletRequest request, HttpServletResponse response)
          throws IOException, ServletException {
        if (first.get() != null) {
          stale.set(InitialServletUri.forRequest(first.get()));
          request.startAsync().dispatch("/inside");
          return;
        }
        HttpServletRequest wrapper = new HttpServletRequestWrapper(request) {
          @Override public String getRequestURI() { reads.incrementAndGet(); return "/application"; }
        };
        first.set(wrapper);
        initial.set(InitialServletUri.forRequest(new HttpServletRequestWrapper(wrapper)));
        opaque.set(InitialServletUri.forRequest(new HttpServletRequestWrapper(wrapper) {
          @Override public ServletRequest getRequest() { throw new AssertionError("application delegate invoked"); }
        }));
        FutureTask<String> task = new FutureTask<>(() -> InitialServletUri.forRequest(wrapper));
        new Thread(task).start();
        try {
          detached.set(task.get(3, java.util.concurrent.TimeUnit.SECONDS));
        } catch (Exception failure) {
          throw new ServletException(failure);
        }
        request.getRequestDispatcher("/inside").include(request, response);
        restored.set(InitialServletUri.forRequest(wrapper));
        request.getRequestDispatcher("/inside").forward(request, response);
      }
    };
    HttpServlet target = new HttpServlet() {
      @Override protected void doGet(HttpServletRequest request, HttpServletResponse response) {
        switch (request.getDispatcherType()) {
          case INCLUDE: included.set(InitialServletUri.forRequest(request)); break;
          case FORWARD: forwarded.set(InitialServletUri.forRequest(request)); break;
          case ASYNC: async.set(InitialServletUri.forRequest(request)); break;
          default: throw new AssertionError("unexpected dispatch");
        }
      }
    };
    DeploymentManager deployment = Servlets.newContainer().addDeployment(Servlets.deployment()
        .setClassLoader(getClass().getClassLoader()).setContextPath("/").setDeploymentName("paths.war")
        .addServlet(Servlets.servlet("entry", HttpServlet.class, new ImmediateInstanceFactory<>(entry))
            .setAsyncSupported(true).addMapping("/entry/*"))
        .addServlet(Servlets.servlet("target", HttpServlet.class, new ImmediateInstanceFactory<>(target))
            .setAsyncSupported(true).addMapping("/inside")));
    deployment.deploy();
    Undertow server = Undertow.builder().setIoThreads(1).setWorkerThreads(2)
        .addHttpListener(0, "127.0.0.1").setHandler(deployment.start()).build();
    try {
      server.start();
      int port = ((InetSocketAddress) server.getListenerInfo().get(0).getAddress()).getPort();
      get(port, "/entry/a%20b?q=1");
      get(port, "/entry/next");
      assertEquals("/entry/a%20b", initial.get());
      assertEquals(initial.get(), restored.get());
      assertNotNull(first.get());
      assertNull(InitialServletUri.forRequest(first.get()));
      assertNull(stale.get());
      assertNull(opaque.get());
      assertNull(detached.get());
      assertNull(included.get());
      assertNull(forwarded.get());
      assertNull(async.get());
      assertEquals(0, reads.get());
    } finally {
      server.stop();
      deployment.stop();
      deployment.undeploy();
    }
  }

  private static void get(int port, String path) throws IOException {
    HttpURLConnection connection = (HttpURLConnection) new URL("http://127.0.0.1:" + port + path).openConnection();
    try {
      connection.setConnectTimeout(3000);
      connection.setReadTimeout(6000);
      assertEquals(200, connection.getResponseCode());
    } finally {
      connection.disconnect();
    }
  }
}
