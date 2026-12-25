import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.ServiceLoader;

/** Code from other places, databases that take options in their address, and mail. */
final class Rest {
  private Rest() {}

  // ---- Code from another server ----

  static final class Osgi extends FromAnotherServer {
    @Override
    protected void run() throws Exception {
      String place = serve(archive("tea.txt", "tea", "Bundle-ManifestVersion", "2", "Bundle-SymbolicName", "shop.tea", "Bundle-Version", "1.0.0")) + "tea.jar";
      Map<String, String> settings = new HashMap<>();
      settings.put("org.osgi.framework.storage", new File(here, "bundles").getPath());
      org.osgi.framework.launch.Framework framework = ServiceLoader.load(org.osgi.framework.launch.FrameworkFactory.class).iterator().next().newFramework(settings);
      framework.start();
      same("shop.tea", framework.getBundleContext().installBundle(place).getSymbolicName());
      framework.stop();
      framework.waitForStop(20_000);
      seen("Load", null, place, null, null);
      seen("Connect", null, place, null, null);
    }
  }

  static final class ScriptEngines extends FromAnotherServer {
    @Override
    protected void run() throws Exception {
      String place = serve(archive("META-INF/services/javax.script.ScriptEngineFactory", "# none")) + "engines.jar";
      new javax.script.ScriptEngineManager(new URLClassLoader(new URL[] {new URL(place)}));
      seen("Load", null, place, null, null);
      seen("Connect", null, place, null, null);
    }
  }

  // ---- Databases ----

  static final class H2 extends Use {
    @Override
    protected void run() throws Exception {
      File script = file("init.sql", "create table tea(name varchar(9)); insert into tea values('green');");
      Class.forName("org.h2.Driver");
      String address = "jdbc:h2:mem:driver;INIT=RUNSCRIPT FROM '" + script.getPath() + "'";
      try (Connection database = DriverManager.getConnection(address)) {
        same("green", firstOf(database, "select name from tea"));
      }
      seen("Database", null, address, null, null);
      seen("UseFile", "READ", script.getPath(), null, null);

      address = "jdbc:h2:mem:source;INIT=create table tea(name varchar(9))";
      org.h2.jdbcx.JdbcDataSource source = new org.h2.jdbcx.JdbcDataSource();
      source.setURL(address);
      try (Connection database = source.getConnection()) {
        same("0", firstOf(database, "select count(*) from tea"));
      }
      seen("Database", null, address, null, null);
    }
  }

  static final class Derby extends Use {
    @Override
    protected void run() throws Exception {
      System.setProperty("derby.stream.error.file", new File(here, "derby.log").getPath());
      Class.forName("org.apache.derby.jdbc.EmbeddedDriver");
      String address = "jdbc:derby:memory:driver;create=true";
      try (Connection database = DriverManager.getConnection(address)) {
        same("1", firstOf(database, "values 1"));
      }
      seen("Database", null, address, null, null);

      org.apache.derby.jdbc.EmbeddedDataSource source = new org.apache.derby.jdbc.EmbeddedDataSource();
      source.setDatabaseName("memory:source");
      source.setConnectionAttributes("create=true");
      try (Connection database = source.getConnection()) {
        same("1", firstOf(database, "values 1"));
      }
      seen("Database", null, "jdbc:derby:memory:source;create=true", null, null);

      // A statement that makes the database write a file.
      File report = new File(here, "report.txt");
      String export = "call syscs_util.syscs_export_query('values ''tea''', '" + report.getPath() + "', null, null, null)";
      try (Connection database = DriverManager.getConnection("jdbc:derby:memory:driver")) {
        database.prepareCall(export).execute();
      }
      same("\"tea\"", text(report).trim());
      seen("UseFile", "WRITE", report.getPath(), null, null);
    }
  }

  static String firstOf(Connection database, String query) throws Exception {
    try (ResultSet rows = database.createStatement().executeQuery(query)) {
      rows.next();
      return rows.getString(1);
    }
  }

  // ---- Mail ----

  abstract static class Sending extends Use {
    private final StringBuffer received = new StringBuffer();

    /** @return the port of a server that takes one mail */
    private int serve() throws IOException {
      ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
      new Thread(() -> {
        try (Socket client = server.accept(); BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8))) {
          answer(client, "220 shop");
          boolean isText = false;
          for (String line; (line = in.readLine()) != null; ) {
            if (isText) received.append(line).append('\n');
            if (isText && !line.equals(".")) continue;
            isText = line.equals("DATA");
            answer(client, isText ? "354 go on" : line.equals("QUIT") ? "221 bye" : "250 ok");
          }
        } catch (IOException gone) {
          gone.printStackTrace();
        }
      }).start();
      return server.getLocalPort();
    }

    private static void answer(Socket client, String line) throws IOException {
      client.getOutputStream().write((line + "\r\n").getBytes(StandardCharsets.UTF_8));
    }

    abstract void send(Properties settings, File attached) throws Exception;

    @Override
    protected final void run() throws Exception {
      File attached = file("tea.txt", "green");
      Properties settings = new Properties();
      settings.setProperty("mail.smtp.host", "127.0.0.1");
      settings.setProperty("mail.smtp.port", String.valueOf(serve()));
      send(settings, attached);
      same(true, received.indexOf("Subject: Your tea\n") >= 0);
      seen("UseFile", "READ", attached.getPath(), null, null);
      // What stands in the headers is no operation that the agent knows.
    }
  }

  static final class JavaMail extends Sending {
    @Override
    void send(Properties settings, File attached) throws Exception {
      javax.mail.internet.MimeMessage mail = new javax.mail.internet.MimeMessage(javax.mail.Session.getInstance(settings));
      mail.setFrom("shop@shop.example");
      mail.addRecipients(javax.mail.Message.RecipientType.TO, "anna@shop.example");
      mail.setSubject("Your tea");
      javax.mail.internet.MimeBodyPart part = new javax.mail.internet.MimeBodyPart();
      part.attachFile(attached);
      mail.setContent(new javax.mail.internet.MimeMultipart(part));
      javax.mail.Transport.send(mail);
    }
  }
}
