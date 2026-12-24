import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.Servlet;
import javax.servlet.ServletConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/** One small web application for every server. Each of its entrances reads the file that the request names. */
public final class App {
    private App() {}

    /** Shows how the server decoded the request's name, and whether the file could be read. */
    private static void answer(ServletRequest request, ServletResponse response) throws IOException {
        StringBuilder line = new StringBuilder();
        String name = request.getParameter("name");
        if (name != null) for (char c : name.toCharArray()) line.append(Integer.toHexString(c)).append(' ');
        line.append(Files.readAllBytes(Paths.get(request.getParameter("f"))).length > 0 ? "read" : "empty");
        response.getWriter().print(line);
    }

    /** Says how to decode the parameters, which has no effect once anybody has read one. Then answers itself or passes the request on. */
    public static final class Gate implements Filter {
        @Override public void init(FilterConfig config) {}
        @Override public void destroy() {}
        @Override public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            request.setCharacterEncoding("GBK");
            if (((HttpServletRequest) request).getRequestURI().startsWith("/filter")) answer(request, response);
            else chain.doFilter(request, response);
        }
    }

    public static final class Page extends HttpServlet {
        @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
            answer(request, response);
        }
    }

    /** A servlet need not be an HttpServlet. */
    public static final class Raw implements Servlet {
        @Override public void init(ServletConfig config) {}
        @Override public void destroy() {}
        @Override public ServletConfig getServletConfig() { return null; }
        @Override public String getServletInfo() { return ""; }
        @Override public void service(ServletRequest request, ServletResponse response) throws IOException {
            answer(request, response);
        }
    }

    public static final class Forward extends HttpServlet {
        @Override protected void service(HttpServletRequest request, HttpServletResponse response)
                throws IOException, ServletException {
            request.getRequestDispatcher(request.getParameter("to")).forward(request, response);
        }
    }

    /** Tells the probe where the server listens, and ends when the probe does. */
    static void serve(int port) throws IOException {
        System.out.println("port " + port);
        while (System.in.read() >= 0) {}
        System.exit(0);
    }
}
