import java.io.File;
import java.io.IOException;
import java.util.Collections;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.websocket.server.ServerContainer;
import javax.websocket.server.ServerEndpointConfig;
import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.coyote.http2.Http2Protocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.websocket.server.WsSci;

/** The same work behind Tomcat, which knows servlets and WebSocket. It has a door for each kind of connector. */
public final class TomcatServer {
    /** Arguments: the keys, and the names of the doors. */
    public static void main(String[] args) throws Exception {
        Tomcat tomcat = new Tomcat();
        tomcat.setBaseDir(new File("tomcat").getAbsolutePath());
        Connector[] doors = new Connector[args.length];
        for (int i = 1; i < args.length; i++) {
            doors[i] = door(args[i], args[0]);
            tomcat.getService().addConnector(doors[i]);
        }
        tomcat.setConnector(doors[1]);
        Context shop = tomcat.addContext("", null);
        Tomcat.addServlet(shop, "work", new Work());
        shop.addServletMappingDecoded("/", "work");
        shop.addServletContainerInitializer((classes, application) -> {
            new WsSci().onStartup(classes, application);
            try {
                ((ServerContainer) application.getAttribute(ServerContainer.class.getName())).addEndpoint(ServerEndpointConfig.Builder.create(Messages.class, "/{what}").build());
            } catch (javax.websocket.DeploymentException broken) {
                throw new javax.servlet.ServletException(broken);
            }
        }, Collections.emptySet());
        tomcat.start();
        for (int i = 1; i < args.length; i++) OwnServers.DOORS.put(args[i], doors[i].getLocalPort());
        OwnServers.run(doors[1].getLocalPort());
    }

    private static Connector door(String name, String keys) {
        Connector connector = new Connector("org.apache.coyote.http11.Http11Nio" + (name.startsWith("nio2") ? "2" : "") + "Protocol");
        connector.setPort(0);
        connector.setProperty("address", "127.0.0.1");
        connector.addUpgradeProtocol(new Http2Protocol());
        if (name.equals("nio") || name.equals("nio2")) return connector;
        connector.setScheme("https");
        connector.setSecure(true);
        connector.setProperty("SSLEnabled", "true");
        if (name.endsWith("ffm")) connector.setProperty("sslImplementationName", "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation");
        SSLHostConfig host = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(host, SSLHostConfigCertificate.Type.UNDEFINED);
        certificate.setCertificateKeystoreFile(keys);
        certificate.setCertificateKeystorePassword("changeit");
        host.addCertificate(certificate);
        connector.addSslHostConfig(host);
        return connector;
    }

    private static final class Work extends HttpServlet {
        @Override
        protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
            String value = request.getParameter("value");
            if (value == null) value = OwnServers.unquoted(OwnServers.text(request.getInputStream()));
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(OwnServers.answer(request.getServletPath().substring(1), value));
        }
    }

    public static final class Messages extends javax.websocket.Endpoint {
        @Override
        public void onOpen(javax.websocket.Session session, javax.websocket.EndpointConfig configuration) {
            String what = session.getPathParameters().get("what");
            session.addMessageHandler(String.class, message -> {
                try {
                    session.getBasicRemote().sendText(OwnServers.answer(what, OwnServers.unquoted(message)));
                } catch (IOException gone) {
                    // Nobody waits for the answer.
                }
            });
        }
    }
}
