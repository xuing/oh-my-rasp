import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Collections;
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

    /** Shows what somebody looked for as he wrote it. Programs write pages in all these ways. */
    public static final class Show extends HttpServlet {
        private static final String PAGE = "<html><body><script>var page = 'show';</script>\n<h1>\u641c\u7d22</h1><#list [1, 2] as i><a onclick=\"go(${i})\">${i}</a></#list>"
            + "<p>Nothing found for ${q}</p></body></html> read";

        @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
            response.setContentType("text/html;charset=UTF-8");
            String q = request.getParameter("q");
            String page = PAGE.replaceAll("<#.*#list>", "").replace("${q}", q);
            switch (request.getPathInfo()) {
                case "/bytes":
                    response.getOutputStream().write(page.getBytes("UTF-8"));
                    break;
                case "/letters":
                    for (char c : page.toCharArray()) response.getWriter().write(c);
                    break;
                case "/single-bytes":
                    for (byte b : page.getBytes("UTF-8")) response.getOutputStream().write(b);
                    break;
                case "/template":
                    try {
                        new Template("show", PAGE, new Configuration(Configuration.VERSION_2_3_33)).process(Collections.singletonMap("q", q), response.getWriter());
                    } catch (TemplateException broken) {
                        throw new ServletException(broken);
                    }
                    break;
                case "/half":
                    fill(response.getWriter());
                    response.getWriter().print(page);
                    break;
                case "/caught":
                    fill(response.getWriter());
                    for (String half : page.split("(?<=</scr)")) {
                        try {
                            response.getWriter().print(half);
                        } catch (RuntimeException broken) {
                            response.getWriter().print("ipt> read");
                        }
                    }
                    break;
                default:
                    response.getWriter().print(page);
            }
        }

        /** So much does not fit into the buffer of a server. The beginning has left when the rest is written. */
        private static void fill(PrintWriter page) {
            for (int i = 0; i < 9999; i++) page.print("<p>a paragraph</p>\n");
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
