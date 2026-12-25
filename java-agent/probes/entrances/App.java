import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import javax.servlet.AsyncContext;
import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.MultipartConfigElement;
import javax.servlet.Servlet;
import javax.servlet.ServletConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.Part;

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

    private static String all(Reader body) throws IOException {
        StringBuilder text = new StringBuilder();
        for (int c; (c = body.read()) >= 0; ) text.append((char) c);
        return text.toString();
    }

    /** A request of somebody whom the login of this application let in. */
    private static final class LetIn extends HttpServletRequestWrapper {
        LetIn(ServletRequest request) { super((HttpServletRequest) request); }
        @Override public java.security.Principal getUserPrincipal() { return () -> "admin"; }
    }

    /** Says how to decode the parameters, which has no effect once anybody has read one. Then answers itself or passes the request on. */
    public static final class Gate implements Filter {
        @Override public void init(FilterConfig config) {}
        @Override public void destroy() {}
        @Override public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            request.setCharacterEncoding("GBK");
            if (((HttpServletRequest) request).getRequestURI().startsWith("/filter")) answer(request, response);
            else chain.doFilter(request.getParameter("user") == null ? request : new LetIn(request), response);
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

    /** Keeps the name of a file, and reads the file when somebody else asks for something. Settings work like that. */
    public static final class Settings extends HttpServlet {
        private volatile String file;
        @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
            String named = request.getParameter("keep");
            if (named != null) file = named;
            else response.getWriter().print(Files.readAllBytes(Paths.get(file)).length > 0 ? "read" : "empty");
        }
    }

    /** Takes the name of the file out of a document that is the body of the request. */
    public static final class Document extends HttpServlet {
        @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
            String text = request.getRequestURI().endsWith("/reader")
                ? all(request.getReader()) : all(new InputStreamReader(request.getInputStream(), "UTF-8"));
            String file = text.substring(text.indexOf(":") + 1).replaceAll("[\"{} ]", "");
            response.getWriter().print(Files.readAllBytes(Paths.get(file)).length > 0 ? "read" : "empty");
        }
    }

    /** Keeps an uploaded file under the name that it came with. */
    public static final class Upload extends HttpServlet {
        @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
            Part part = request.getPart("upload");
            Path directory = Files.createDirectories(Paths.get("uploads"));
            Files.copy(part.getInputStream(), directory.resolve(part.getSubmittedFileName()), StandardCopyOption.REPLACE_EXISTING);
            response.getWriter().print(request.getParameter("title") + " read");
        }
    }

    /** Answers from another thread, after the servlet has returned. */
    public static final class Later extends HttpServlet {
        @Override protected void service(HttpServletRequest request, HttpServletResponse response) {
            AsyncContext later = request.startAsync();
            later.start(() -> {
                try {
                    answer(later.getRequest(), later.getResponse());
                } catch (Exception failure) {
                    response.setStatus(500);
                } finally {
                    later.complete();
                }
            });
        }
    }

    /** Shows what no answer should show. */
    public static final class Card extends HttpServlet {
        @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
            response.setContentType("application/json");
            String text = "{\"card\": \"" + request.getParameter("id") + "\"} read";
            if (request.getParameter("bytes") == null) response.getWriter().print(text);
            else response.getOutputStream().write(text.getBytes("UTF-8"));
        }
    }

    static MultipartConfigElement uploads() {
        return new MultipartConfigElement(System.getProperty("java.io.tmpdir"));
    }

    /** Tells the probe where the server listens, and ends when the probe does. */
    static void serve(int port) throws IOException {
        System.out.println("port " + port);
        while (System.in.read() >= 0) {}
        System.exit(0);
    }
}
