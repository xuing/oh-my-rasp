import java.io.File;
import java.io.IOException;
import java.util.Map;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

/**
 * A web application on Tomcat with one operation for each path, which works with what the request brings. The answer
 * says what came out of it, or what went wrong. Its pages are in the directory {@code app} below the current one.
 */
public final class OperationServer extends HttpServlet {
    public interface Operation {
        Object run(HttpServletRequest request) throws Throwable;
    }

    private final Map<String, Operation> operations;

    private OperationServer(Map<String, Operation> operations) {
        this.operations = operations;
    }

    @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String answer;
        try {
            answer = "done " + operations.get(request.getServletPath().substring(1)).run(request);
        } catch (Throwable failure) {
            StringBuilder reasons = new StringBuilder("failed");
            for (Throwable each = failure; each != null && reasons.length() < 2000; each = each.getCause()) reasons.append(' ').append(each).append(';');
            answer = reasons.toString();
        }
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().print(answer);
    }

    /** Says where it listens, and ends when the probe does. */
    static void serve(Map<String, Operation> operations) throws Exception {
        Tomcat server = new Tomcat();
        server.setBaseDir(new File("tomcat").getAbsolutePath());
        server.setPort(0);
        server.getConnector().setProperty("address", "127.0.0.1");
        File pages = new File("app").getAbsoluteFile();
        pages.mkdir();
        Context context = server.addContext("", pages.getPath());
        Tomcat.addServlet(context, "operations", new OperationServer(operations));
        context.addServletMappingDecoded("/", "operations");
        server.start();
        System.out.println("port " + server.getConnector().getLocalPort());
        while (System.in.read() >= 0) {}
        System.exit(0);
    }
}
