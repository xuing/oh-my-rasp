import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

/** A page that fetches another page, from where the request says or else from the configured address. */
public final class Fetch extends HttpServlet {
    private static String configured;

    @Override protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
        if (!request.getRemoteAddr().equals(request.getLocalAddr())) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "This page fetches everything, so only this machine may use it");
            return;
        }
        if (request.getRequestURI().equals("/inside")) {
            response.getWriter().print("only for this machine");
            return;
        }
        String url = request.getParameter("url");
        try {
            response.getWriter().print(Clients.ALL.get(request.getParameter("client")).fetch(url == null ? configured : url));
        } catch (Exception failure) {
            throw new ServletException(failure);
        }
    }

    /** @param args the host of the configured address, and the client that needs a later Java, if this one has it */
    public static void main(String[] args) throws Exception {
        if (args.length > 1) Clients.ALL.put(args[1], (Clients.Client) Class.forName(args[1]).getConstructor().newInstance());
        Tomcat server = new Tomcat();
        server.setBaseDir(System.getProperty("user.dir"));
        // It listens on every address: whoever connects to 0.0.0.0 may arrive at 127.0.0.1 or at ::1.
        server.setPort(0);
        Context context = server.addContext("", System.getProperty("user.dir"));
        Tomcat.addServlet(context, "fetch", new Fetch());
        context.addServletMappingDecoded("/", "fetch");
        server.start();
        int port = server.getConnector().getLocalPort();
        configured = "http://" + args[0] + ":" + port + "/inside";
        System.out.println("port " + port);
        while (System.in.read() >= 0) {}
        System.exit(0);
    }
}
