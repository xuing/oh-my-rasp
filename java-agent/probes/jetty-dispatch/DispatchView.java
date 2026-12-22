import com.sun.tools.attach.VirtualMachine;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.ee10.servlet.ErrorPageErrorHandler;
import org.eclipse.jetty.ee10.servlet.FilterHolder;
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;

public final class DispatchView {
    private static final AtomicInteger reads = new AtomicInteger(), handled = new AtomicInteger();
    private static volatile HttpServletRequest outer;
    private static volatile boolean active, sawErrorDispatch;
    private static volatile HttpServletRequest held;
    private static final CountDownLatch firstEntered = new CountDownLatch(1), secondDone = new CountDownLatch(1);

    private static String route(HttpServletRequest request) {
        try {
            return (String) Class.forName("io.ohmyrasp.agent.http.JettyRequestUri", false, null)
                    .getMethod("forInitialRequest", Object.class).invoke(null, request);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static void expect(boolean ok) {
        if (!ok) throw new AssertionError("unexpected Jetty dispatch or response");
    }

    private static final class CountReads implements Filter {
        @Override public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            chain.doFilter(new HttpServletRequestWrapper((HttpServletRequest) request) {
                @Override public String getRequestURI() {
                    reads.incrementAndGet();
                    return "/reports/approval";
                }
            }, response);
        }
    }

    private static final class Reports extends HttpServlet {
        @Override protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
            handled.incrementAndGet();
            String path = request.getPathInfo();
            if (request.getDispatcherType() != DispatcherType.REQUEST) {
                if (active) expect(route(request) == null && route(outer) == null);
                if (request.getDispatcherType() == DispatcherType.ERROR) sawErrorDispatch = true;
            } else if ("/fail".equals(path)) {
                outer = request;
                response.sendError(409);
                return;
            } else if ("/first".equals(path)) {
                held = request;
                firstEntered.countDown();
                try {
                    expect(secondDone.await(8, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new ServletException(e);
                }
            } else if ("/second".equals(path)) {
                if (active) expect("/ctx/business/second".equals(route(request)) && route(held) == null);
                secondDone.countDown();
            } else if ("/outer".equals(path)) {
                outer = request;
                if (active) expect("/ctx/business/outer".equals(route(request)));
                request.getRequestDispatcher("/business/included").include(request, response);
                try {
                    request.getRequestDispatcher("/raise").include(request, response);
                    throw new AssertionError("expected servlet exception");
                } catch (ServletException expected) {
                    if (active) expect("/ctx/business/outer".equals(route(request)));
                }
                request.getRequestDispatcher("/business/forwarded").forward(request, response);
                return;
            } else if ("/async".equals(path)) {
                outer = request;
                AsyncContext async = request.startAsync();
                async.start(() -> {
                    if (active) expect(route(outer) == null);
                    async.dispatch("/business/resumed");
                });
                return;
            } else if (active) {
                expect("/ctx/business/report".equals(route(request)));
            }
            response.getWriter().write("report");
        }
    }

    private static int get(int port, String path, boolean needBody) throws IOException {
        HttpURLConnection http = (HttpURLConnection) new URL("http", "127.0.0.1", port, "/ctx/business/" + path).openConnection();
        try {
            http.setInstanceFollowRedirects(false);
            http.setConnectTimeout(5000);
            http.setReadTimeout(8000);
            int status = http.getResponseCode();
            if (needBody && status != 200) {
                InputStream error = http.getErrorStream();
                try (InputStream in = error) {
                    throw new IOException("unexpected " + status + " on " + path + ": "
                            + (in == null ? "" : new String(in.readAllBytes(), StandardCharsets.UTF_8)));
                }
            }
            if (needBody) {
                try (InputStream in = http.getInputStream()) {
                    expect("report".equals(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
                }
            }
            return status;
        } finally {
            http.disconnect();
        }
    }

    public static void main(String[] args) throws Exception {
        boolean attach = "attach".equals(args[0]);
        active = !attach && !"baseline".equals(args[0]);
        Server server = new Server(new InetSocketAddress("127.0.0.1", 0));
        ServletContextHandler context = new ServletContextHandler();
        context.setContextPath("/ctx");
        FilterHolder filter = new FilterHolder(new CountReads());
        filter.setAsyncSupported(true);
        context.addFilter(filter, "/business/*", EnumSet.of(DispatcherType.REQUEST));
        ServletHolder holder = new ServletHolder(new Reports());
        holder.setAsyncSupported(true);
        context.addServlet(holder, "/business/*");
        context.addServlet(new ServletHolder(new HttpServlet() {
            @Override protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException {
                if (active) expect(route(request) == null && route(outer) == null);
                throw new ServletException("intentional child exit");
            }
        }), "/raise");
        ErrorPageErrorHandler errors = new ErrorPageErrorHandler();
        errors.addErrorPage(409, "/business/error-target");
        context.setErrorHandler(errors);
        server.setHandler(context);
        try {
            server.start();
            int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
            if (attach) {
                expect(get(port, "report?warm=true", true) == 200 && reads.get() == 0);
                VirtualMachine vm = VirtualMachine.attach(Long.toString(ProcessHandle.current().pid()));
                try {
                    vm.loadAgent(args[1]);
                } finally {
                    vm.detach();
                }
                handled.set(0);
                active = true;
            }
            if ("wrapper".equals(args[0])) {
                int status = get(port, "report", false);
                expect((status == 302 || status == 500) && handled.get() == 0 && reads.get() == 1);
            } else {
                expect(get(port, "report?range=weekly", true) == 200 && handled.get() == 1 && reads.get() == 0);
                expect(get(port, "outer", true) == 200);
                expect(get(port, "async", true) == 200);
                expect(get(port, "fail", false) == 409 && sawErrorDispatch);
                ExecutorService client = Executors.newSingleThreadExecutor();
                try {
                    Future<Integer> first = client.submit(() -> get(port, "first", true));
                    expect(firstEntered.await(8, TimeUnit.SECONDS));
                    expect(get(port, "second", true) == 200);
                    expect(first.get(8, TimeUnit.SECONDS) == 200);
                } finally {
                    secondDone.countDown();
                    client.shutdownNow();
                }
                expect(!active || route(outer) == null);
            }
        } finally {
            server.stop();
            server.destroy();
        }
    }
}
