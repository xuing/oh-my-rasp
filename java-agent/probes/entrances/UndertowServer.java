import io.undertow.Undertow;
import io.undertow.servlet.Servlets;
import io.undertow.servlet.api.DeploymentInfo;
import io.undertow.servlet.api.DeploymentManager;
import java.net.InetSocketAddress;
import javax.servlet.DispatcherType;

/** The application on Undertow 2.2 and 2.3. */
public final class UndertowServer {
    public static void main(String[] args) throws Exception {
        DeploymentInfo application = Servlets.deployment().setDeploymentName("app").setContextPath("/")
                .setClassLoader(UndertowServer.class.getClassLoader())
                .addFilter(Servlets.filter("gate", App.Gate.class))
                .addFilterUrlMapping("gate", "/*", DispatcherType.REQUEST)
                .addServlets(Servlets.servlet("page", App.Page.class).addMapping("/page/*").addMapping("/"),
                        Servlets.servlet("raw", App.Raw.class).addMapping("/raw"),
                        Servlets.servlet("forward", App.Forward.class).addMapping("/forward"),
                        Servlets.servlet("settings", App.Settings.class).addMapping("/settings"));
        DeploymentManager manager = Servlets.defaultContainer().addDeployment(application);
        manager.deploy();
        Undertow server = Undertow.builder().addHttpListener(0, "127.0.0.1").setHandler(manager.start()).build();
        server.start();
        App.serve(((InetSocketAddress) server.getListenerInfo().get(0).getAddress()).getPort());
    }
}
