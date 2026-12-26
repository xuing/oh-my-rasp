import java.net.InetSocketAddress;
import java.util.EnumSet;
import javax.servlet.DispatcherType;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

/** The application on Jetty 9.4 to 11 and, with the servlet classes of its ee10 edition, on Jetty 12. */
public final class JettyServer {
    public static void main(String[] args) throws Exception {
        Server server = new Server(new InetSocketAddress("127.0.0.1", 0));
        ServletContextHandler context = new ServletContextHandler();
        context.setContextPath("/");
        FilterHolder gate = new FilterHolder(new App.Gate());
        gate.setAsyncSupported(true);
        context.addFilter(gate, "/*", EnumSet.of(DispatcherType.REQUEST));
        context.addServlet(new ServletHolder(new App.Page()), "/page/*");
        context.addServlet(new ServletHolder(new App.Page()), "/");
        context.addServlet(new ServletHolder(new App.Raw()), "/raw");
        context.addServlet(new ServletHolder(new App.Forward()), "/forward");
        context.addServlet(new ServletHolder(new App.Settings()), "/settings");
        context.addServlet(new ServletHolder(new App.Document()), "/document/*");
        ServletHolder upload = new ServletHolder(new App.Upload());
        upload.getRegistration().setMultipartConfig(App.uploads());
        context.addServlet(upload, "/upload");
        ServletHolder later = new ServletHolder(new App.Later());
        later.setAsyncSupported(true);
        context.addServlet(later, "/later");
        context.addServlet(new ServletHolder(new App.Card()), "/card");
        context.addServlet(new ServletHolder(new App.Show()), "/show/*");
        server.setHandler(context);
        server.start();
        App.serve(((ServerConnector) server.getConnectors()[0]).getLocalPort());
    }
}
