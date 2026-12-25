import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.jasper.servlet.JasperInitializer;
import org.apache.jasper.servlet.JspServlet;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;

/** The application on Tomcat 8.5, 9, 10.1 and 11. */
public final class TomcatServer {
    public static void main(String[] args) throws Exception {
        Tomcat server = new Tomcat();
        server.setBaseDir(System.getProperty("user.dir"));
        server.setPort(0);
        server.getConnector().setProperty("address", "127.0.0.1");
        server.getConnector().setUseBodyEncodingForURI(true);
        Context context = server.addContext("", System.getProperty("user.dir"));
        FilterDef filter = new FilterDef();
        filter.setFilterName("gate");
        filter.setAsyncSupported("true");
        filter.setFilter(new App.Gate());
        context.addFilterDef(filter);
        FilterMap everywhere = new FilterMap();
        everywhere.setFilterName("gate");
        everywhere.addURLPattern("/*");
        context.addFilterMap(everywhere);
        Tomcat.addServlet(context, "page", new App.Page());
        context.addServletMappingDecoded("/page/*", "page");
        context.addServletMappingDecoded("/", "page"); // no filter sees a path that no servlet serves
        Tomcat.addServlet(context, "raw", new App.Raw());
        context.addServletMappingDecoded("/raw", "raw");
        Tomcat.addServlet(context, "forward", new App.Forward());
        context.addServletMappingDecoded("/forward", "forward");
        Tomcat.addServlet(context, "settings", new App.Settings());
        context.addServletMappingDecoded("/settings", "settings");
        Tomcat.addServlet(context, "document", new App.Document());
        context.addServletMappingDecoded("/document/*", "document");
        Tomcat.addServlet(context, "upload", new App.Upload()).setMultipartConfigElement(App.uploads());
        context.addServletMappingDecoded("/upload", "upload");
        Tomcat.addServlet(context, "later", new App.Later()).setAsyncSupported(true);
        context.addServletMappingDecoded("/later", "later");
        Tomcat.addServlet(context, "card", new App.Card());
        context.addServletMappingDecoded("/card", "card");
        Tomcat.addServlet(context, "show", new App.Show());
        context.addServletMappingDecoded("/show/*", "show");
        Tomcat.addServlet(context, "jsp", new JspServlet());
        context.addServletMappingDecoded("*.jsp", "jsp");
        context.addServletContainerInitializer(new JasperInitializer(), null);
        server.start();
        App.serve(server.getConnector().getLocalPort());
    }
}
