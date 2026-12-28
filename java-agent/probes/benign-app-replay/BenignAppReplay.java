import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import javax.servlet.ReadListener;
import javax.servlet.ServletException;
import javax.servlet.ServletInputStream;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

/**
 * Real-JVM benign business traffic replay harness exercising HTTP Servlet admission & body reads,
 * File I/O, Zip extraction, XML/XPath, outbound HTTP, ObjectInputStream, Base64 decoding, and
 * benign subprocess launches under a packaged agent in BLOCK mode.
 *
 * <p>Plain Java 8 syntax so the same source compiles and runs on JDK 8, 11, 17, 21, and 25.
 */
public final class BenignAppReplay {
  private static int operations = 0;
  private static int savedNotes = 0;
  private static boolean markerReached;
  private static int appErrors = 0;

  public static void main(String[] args) throws Exception {
    if (args.length != 0) installRule(args[1], args[2]);
    long started = System.nanoTime();
    Path workspace = Files.createTempDirectory("ohmyrasp-benign-replay-");
    HttpServer backend = startMockApiServer();
    try {
      String baseUrl = "http://127.0.0.1:" + backend.getAddress().getPort();
      HttpServlet servlet = new ReplayServlet(workspace, baseUrl);

      // 1. Benign servlet admission, short-parameter anti-collision, i18n routes, JSON/XML/form bodies (20 ops)
      runServletGet(servlet, "/api/orders", "id=10&or=asc&in=us&lang=en&sort=created_at",
          mapOf("id", "10", "or", "asc", "in", "us", "lang", "en", "sort", "created_at"),
          mapOf("User-Agent", "Mozilla/5.0", "Cookie", "JSESSIONID=9F8E7D6C5B4A.node1"));
      runServletGet(servlet, "/api/reports/%E6%9D%B1%E4%BA%AC", "format=csv&year=2026",
          mapOf("format", "csv", "year", "2026"), mapOf("Accept", "text/csv"));
      runServletGet(servlet, "/docs/web-inf-guide.html", "section=security",
          mapOf("section", "security"), mapOf("Accept", "text/html"));
      runServletGet(servlet, "/api/catalog/search", "q=The+Lord+of+the+Rings&page=2",
          mapOf("q", "The Lord of the Rings", "page", "2"), mapOf("Accept", "application/json"));
      runServletGet(servlet, "/api/users/42", "fields=id,name,email",
          mapOf("fields", "id,name,email"), mapOf("X-Request-Id", "req-42-ok"));
      runServletGet(servlet, "/static", "bundle=app.css&v=123",
          mapOf("bundle", "app.css", "v", "123"), mapOf("Accept", "text/css"));

      // Rich-text CMS posts mentioning SQL/shell/OGNL/JNDI documentation snippets
      runServletPost(servlet, "/api/cms/articles", "application/json",
          "{\"title\":\"SQL Tuning Guide\",\"body\":\"Use parameterized queries instead of SELECT * FROM users WHERE id = 1 OR 1=1\",\"tags\":[\"sql\",\"docs\"]}");
      runServletPost(servlet, "/api/cms/articles", "application/json",
          "{\"title\":\"Shell Best Practices\",\"body\":\"Example: printf '%s' weekly && echo done | wc -l\",\"author\":\"Ada Lovelace\"}");
      runServletPost(servlet, "/api/cms/articles", "application/json",
          "{\"title\":\"Template Reference\",\"body\":\"Use ${user.displayName} or #{order.total} in views\",\"category\":\"guides\"}");
      runServletPost(servlet, "/api/cms/articles", "application/json",
          "{\"title\":\"LDAP Config Note\",\"body\":\"Bind directory at java:comp/env/jdbc/AppDataSource\",\"env\":\"staging\"}");
      runServletPost(servlet, "/api/orders/patch", "application/json-patch+json",
          "[{\"op\":\"replace\",\"path\":\"/status\",\"value\":\"shipped\"},{\"op\":\"add\",\"path\":\"/tags/-\",\"value\":\"priority\"}]");
      runServletPost(servlet, "/api/orders/xml", "application/xml",
          "<order><id>10</id><customer>O&apos;Brien</customer><note>ships &amp; tracks</note></order>");
      runServletPost(servlet, "/api/forms/feedback", "application/x-www-form-urlencoded",
          "id=10&or=desc&comment=online+surveys+and+onboarding+tips&rating=5");
      runServletPost(servlet, "/api/jwt/inspect", "application/json",
          "{\"token\":\"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkYSJ9.sig\"}");
      runServletPost(servlet, "/api/notes/plain", "text/plain",
          "Weekly operations digest: cat /etc/hosts is only an example; DROP is a verb here.");
      runServletPost(servlet, "/api/reports/query", "application/json",
          "{\"table\":\"reports\",\"column\":\"Select title\",\"limit\":50,\"id\":\"10\"}");

      // 2. Real File I/O, Directory Listing, and Benign Plot File inside servlet requests (14 ops)
      runServletAction(servlet, "/api/internal/file-ops", "op=files&id=10", mapOf("op", "files", "id", "10"), "files");

      // 3. Real Safe Zip Archive Create & Extract inside servlet request (6 ops)
      runServletAction(servlet, "/api/internal/zip-ops", "op=zip&name=bundle.zip", mapOf("op", "zip", "name", "bundle.zip"), "zip");

      // 4. Real XML DOM Parsing & XPath Evaluation inside servlet request (8 ops)
      runServletAction(servlet, "/api/internal/xml-ops", "op=xml&id=10", mapOf("op", "xml", "id", "10"), "xml");

      // 5. Real Outbound HTTP REST Calls to local mock API inside servlet request (8 ops)
      runServletAction(servlet, "/api/internal/http-ops", "op=http&currency=EUR", mapOf("op", "http", "currency", "EUR"), "http");

      // 6. Real Benign ObjectInputStream Deserialization & Base64 Decoding inside servlet request (12 ops)
      runServletAction(servlet, "/api/internal/codec-ops", "op=codec&len=64", mapOf("op", "codec", "len", "64"), "codec");

      // 7. Real Benign Subprocess Launches inside servlet request (6 ops)
      runServletAction(servlet, "/api/internal/proc-ops", "op=proc&label=weekly", mapOf("op", "proc", "label", "weekly"), "proc");

      // A reader saves examples from a database tutorial. Only the application resource supplies SQL.
      for (String note : Arrays.asList("create table books (id int primary key, label varchar(120))",
          "insert into books (id, label) values (?, ?)")) {
        runServletAction(servlet, "/reports/notes", "id=10&q=" + URLEncoder.encode(note, "UTF-8"),
            mapOf("id", "10", "q", note), "jdbc");
      }
      runServletAction(servlet, "/reports/search", "id=10&or=asc", mapOf("id", "10", "or", "asc"), "jdbc");
      for (String name : Arrays.asList("invoice.pdf", "chart.png", "orders.csv")) {
        runServletPost(servlet, "/reports/upload", "multipart/form-data; boundary=ReportPart",
            "--ReportPart\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name
                + "\"\r\nContent-Type: application/octet-stream\r\n\r\nsample\r\n--ReportPart--\r\n");
      }
      if (args.length != 0) {
        HttpServletRequest req = mockRequest("GET", "/reports/replay-marker", "", mapOf(), mapOf(), "", "");
        try {
          servlet.service(req, mockResponse());
        } catch (RuntimeException e) {
          if (!e.getClass().getSimpleName().equals("OhMyRaspBlockException")) throw e;
        }
        if (markerReached != "log".equals(args[0])) throw new IllegalStateException("unexpected marker decision");
      }
    } finally {
      backend.stop(0);
      deleteRecursively(workspace.toFile());
    }

    long elapsedMs = Math.max(1L, (System.nanoTime() - started) / 1_000_000L);
    System.out.println(
        "BENIGN_REPLAY_SUMMARY {\"operations\":"
            + operations
            + ",\"app_errors\":"
            + appErrors
            + ",\"elapsed_ms\":"
            + elapsedMs
            + "}");
    if (appErrors != 0 || operations < 60 || savedNotes != 2) {
      System.exit(1);
    }
  }

  // Observe the real poller publishing the new engine before sending any business traffic.
  private static void installRule(String pending, String control) throws Exception {
    Files.move(java.nio.file.Paths.get(pending), java.nio.file.Paths.get(control),
        java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    Class<?> type = Class.forName("io.ohmyrasp.agent.runtime.AgentRuntime");
    Object runtime = type.getMethod("get").invoke(null);
    Method snapshot = type.getMethod("declarativeRules");
    long deadline = System.nanoTime() + 10000000000L;
    do {
      Object engine = snapshot.invoke(runtime);
      if (Boolean.TRUE.equals(engine.getClass().getMethod("isActive").invoke(engine))) return;
      Thread.sleep(30);
    } while (System.nanoTime() < deadline);
    throw new AssertionError("poller did not install the replay rule");
  }

  private static HttpServer startMockApiServer() throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/",
        new HttpHandler() {
          @Override
          public void handle(HttpExchange exchange) throws IOException {
            byte[] resp = "{\"status\":\"ok\",\"rate\":1.08,\"items\":[1,2,3]}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            OutputStream out = exchange.getResponseBody();
            try {
              out.write(resp);
            } finally {
              out.close();
            }
          }
        });
    server.start();
    return server;
  }

  private static void runServletGet(
      HttpServlet servlet, String uri, String query, Map<String, String> params, Map<String, String> headers) {
    invokeServlet(servlet, "GET", uri, query, params, headers, "", null);
  }

  private static void runServletPost(
      HttpServlet servlet, String uri, String contentType, String body) {
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("Content-Type", contentType);
    headers.put("User-Agent", "Mozilla/5.0");
    invokeServlet(servlet, "POST", uri, "", Collections.<String, String>emptyMap(), headers, body, null);
  }

  private static void runServletAction(
      HttpServlet servlet, String uri, String query, Map<String, String> params, String action) {
    invokeServlet(servlet, "GET", uri, query, params, mapOf("X-Replay-Action", action), "", action);
  }

  private static void invokeServlet(
      HttpServlet servlet,
      String method,
      String uri,
      String query,
      Map<String, String> params,
      Map<String, String> headers,
      String body,
      String action) {
    try {
      HttpServletRequest req = mockRequest(method, uri, query, params, headers, body, action);
      HttpServletResponse resp = mockResponse();
      servlet.service(req, resp);
      operations++;
    } catch (Throwable t) {
      appErrors++;
      System.err.println("APP_ERROR on " + method + " " + uri + ": " + t);
      t.printStackTrace(System.err);
    }
  }

  private static final class ReplayServlet extends HttpServlet {
    private final Path workspace;
    private final String baseUrl;

    ReplayServlet(Path workspace, String baseUrl) {
      this.workspace = workspace;
      this.baseUrl = baseUrl;
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
      handle(req, resp);
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
      handle(req, resp);
    }

    private void handle(HttpServletRequest req, HttpServletResponse resp) throws IOException {
      // Read body when POST so RequestBody hooks run on realistic JSON/XML/form payloads.
      if ("POST".equalsIgnoreCase(req.getMethod())) {
        BufferedReader reader = req.getReader();
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
          sb.append(line);
        }
        if (sb.length() == 0) {
          throw new IOException("empty POST body");
        }
      }
      if ("/reports/replay-marker".equals(req.getRequestURI())) markerReached = true;
      String action = req.getHeader("X-Replay-Action");
      if ("files".equals(action)) {
        runFileOps();
      } else if ("zip".equals(action)) {
        runZipOps();
      } else if ("xml".equals(action)) {
        runXmlAndXpathOps();
      } else if ("http".equals(action)) {
        runOutboundHttpOps();
      } else if ("codec".equals(action)) {
        runCodecAndDeserOps();
      } else if ("jdbc".equals(action)) {
        runJdbc(req.getParameter("id"), req.getParameter("q"));
      } else if ("proc".equals(action)) {
        runBenignProcessOps();
      }
      resp.setStatus(200);
      resp.getWriter().write("ok");
    }

    private void runJdbc(String id, String note) throws IOException {
      String label = note == null ? "Report" : note;
      try (BufferedReader sql = new BufferedReader(new InputStreamReader(
               BenignAppReplay.class.getResourceAsStream("/reports.sql"), StandardCharsets.UTF_8));
           java.sql.Connection db = java.sql.DriverManager.getConnection("jdbc:h2:mem:reports");
           java.sql.Statement schema = db.createStatement()) {
        schema.executeUpdate(sql.readLine());
        schema.executeUpdate("ALTER TABLE grid_orders ADD COLUMN amount INT DEFAULT 0");
        try (java.sql.PreparedStatement insert = db.prepareStatement(sql.readLine())) {
          insert.setInt(1, Integer.parseInt(id));
          insert.setString(2, label);
          if (insert.executeUpdate() != 1) throw new IOException("missing inserted order");
        }
        try (java.sql.ResultSet rows = schema.executeQuery("WITH report AS (SELECT id,label FROM grid_orders) "
            + "SELECT label,ROW_NUMBER() OVER (ORDER BY id) FROM report LIMIT 1024")) {
          if (!rows.next() || !label.equals(rows.getString(1)) || rows.getInt(2) != 1 || rows.next())
            throw new IOException("incorrect report rows");
        }
        if (note != null) savedNotes++;
        operations += 4;
      } catch (java.sql.SQLException error) {
        throw new IOException(error);
      }
    }

    private void runFileOps() throws IOException {
      Path reports = workspace.resolve("reports");
      Files.createDirectories(reports);
      String[] names = {"report-10.json", "summary.csv", "invoice.html", "notes.txt", "chart.plot", "cache.xml"};
      String[] contents = {
          "{\"order\":10,\"status\":\"paid\"}",
          "id,amount\n10,49.90\n",
          "<html><body><h1>Weekly Report</h1></body></html>",
          "Notes: benign documentation sample without execution primitives",
          "set title 'Monthly Revenue'\nset xlabel 'Month'\nplot 'sales.dat' with lines\n",
          "<cache><entry key=\"10\">ok</entry></cache>"
      };
      for (int i = 0; i < names.length; i++) {
        Path p = reports.resolve(names[i]);
        byte[] bytes = contents[i].getBytes(StandardCharsets.UTF_8);
        FileOutputStream fos = new FileOutputStream(p.toFile());
        try {
          fos.write(bytes);
        } finally {
          fos.close();
        }
        operations++;

        FileInputStream fis = new FileInputStream(p.toFile());
        try {
          byte[] buf = new byte[bytes.length];
          int read = fis.read(buf);
          if (read <= 0) {
            throw new IOException("empty read for " + names[i]);
          }
        } finally {
          fis.close();
        }
        operations++;
      }
      // NIO read/write + directory listing + benign delete inside workspace
      Path nioFile = reports.resolve("nio-export.txt");
      Files.write(nioFile, "exported=ok".getBytes(StandardCharsets.UTF_8));
      byte[] nioRead = Files.readAllBytes(nioFile);
      if (nioRead.length == 0) {
        throw new IOException("empty nio read");
      }
      String[] listed = reports.toFile().list();
      if (listed == null || listed.length < 6) {
        throw new IOException("unexpected listing count");
      }
      Files.delete(nioFile);
      operations += 2;
    }

    private void runZipOps() throws IOException {
      Path zipFile = workspace.resolve("bundle.zip");
      Path outDir = workspace.resolve("unzipped");
      Files.createDirectories(outDir);
      String[] entries = {"readme.txt", "data/orders.csv", "data/rates.json", "meta/info.txt", "docs/index.html"};
      ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(zipFile.toFile()));
      try {
        for (int i = 0; i < entries.length; i++) {
          zos.putNextEntry(new ZipEntry(entries[i]));
          zos.write(("content-" + i).getBytes(StandardCharsets.UTF_8));
          zos.closeEntry();
        }
      } finally {
        zos.close();
      }
      ZipInputStream zis = new ZipInputStream(new FileInputStream(zipFile.toFile()));
      try {
        ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
          Path target = outDir.resolve(entry.getName()).normalize();
          Files.createDirectories(target.getParent());
          FileOutputStream fos = new FileOutputStream(target.toFile());
          try {
            byte[] buf = new byte[256];
            int n;
            while ((n = zis.read(buf)) > 0) {
              fos.write(buf, 0, n);
            }
          } finally {
            fos.close();
          }
          operations++;
        }
      } finally {
        zis.close();
      }
    }

    private void runXmlAndXpathOps() throws IOException {
      String xml =
          "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
              + "<orders><note>Weekly dispatch &amp; summary</note>"
              + "<item id=\"10\"><name>Widget</name><price>25</price></item>"
              + "<item id=\"20\"><name>Gadget</name><price>40</price></item></orders>";
      try {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        Document doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        operations++;
        XPath xpath = XPathFactory.newInstance().newXPath();
        String[] exprs = {
            "count(/orders/item)",
            "/orders/item[@id='10']/name",
            "normalize-space(/orders/note)",
            "sum(/orders/item/price)",
            "/orders/item[price > 30]/name",
            "string(/orders/item[1]/@id)",
            "boolean(/orders/item)"
        };
        for (int i = 0; i < exprs.length; i++) {
          String res = xpath.evaluate(exprs[i], doc);
          if (res == null || res.isEmpty()) {
            throw new IOException("empty xpath result for " + exprs[i]);
          }
          operations++;
        }
      } catch (Exception e) {
        throw new IOException("xml/xpath failed", e);
      }
    }

    private void runOutboundHttpOps() throws IOException {
      String[] paths = {
          "/api/health",
          "/api/rates?currency=EUR",
          "/api/rates?currency=JPY",
          "/api/orders/10",
          "/api/orders/20",
          "/api/catalog?page=1&lang=en",
          "/api/metrics/summary",
          "/api/status"
      };
      for (int i = 0; i < paths.length; i++) {
        HttpURLConnection conn = (HttpURLConnection) new URL(baseUrl + paths[i]).openConnection();
        conn.setConnectTimeout(3000);
        conn.setReadTimeout(3000);
        int code = conn.getResponseCode();
        InputStream in = conn.getInputStream();
        try {
          byte[] buf = new byte[256];
          while (in.read(buf) > 0) {
            // drain
          }
        } finally {
          in.close();
          conn.disconnect();
        }
        if (code != 200) {
          throw new IOException("unexpected backend status " + code);
        }
        operations++;
      }
    }

    private void runCodecAndDeserOps() throws IOException {
      // Benign ObjectInputStream round-trips
      Object[] objs = {
          new ArrayList<String>(Arrays.asList("alpha", "beta", "gamma")),
          new LinkedHashMap<String, Integer>(Collections.singletonMap("orderId", Integer.valueOf(10))),
          "ordinary-serialized-string",
          new HashMap<String, String>(Collections.singletonMap("region", "ap-northeast-1"))
      };
      for (int i = 0; i < objs.length; i++) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(baos);
        oos.writeObject(objs[i]);
        oos.close();
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()));
        try {
          Object restored = ois.readObject();
          if (restored == null) {
            throw new IOException("null deserialized object");
          }
        } catch (ClassNotFoundException e) {
          throw new IOException(e);
        } finally {
          ois.close();
        }
        operations++;
      }

      // Benign Base64 decodes across standard, URL-safe, and MIME variants
      String[] samples = {
          "Hello, OhMyRASP benign replay!",
          "{\"sub\":\"1234567890\",\"name\":\"Ada Lovelace\",\"role\":\"viewer\"}",
          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "short"
      };
      for (int i = 0; i < samples.length; i++) {
        byte[] raw = samples[i].getBytes(StandardCharsets.UTF_8);
        String std = Base64.getEncoder().encodeToString(raw);
        String url = Base64.getUrlEncoder().encodeToString(raw);
        if (!Arrays.equals(raw, Base64.getDecoder().decode(std))) {
          throw new IOException("std base64 mismatch");
        }
        if (!Arrays.equals(raw, Base64.getUrlDecoder().decode(url))) {
          throw new IOException("url base64 mismatch");
        }
        operations += 2;
      }
    }

    private void runBenignProcessOps() throws IOException {
      String[][] cmds = {
          {"printf", "%s", "weekly"},
          {"true"},
          {"echo", "report-ok"},
          {"date", "+%Y"},
          {"basename", "/srv/app/reports/weekly.csv"},
          {"uname", "-s"}
      };
      for (int i = 0; i < cmds.length; i++) {
        Process p = new ProcessBuilder(cmds[i]).redirectErrorStream(true).start();
        InputStream in = p.getInputStream();
        try {
          byte[] buf = new byte[128];
          while (in.read(buf) > 0) {
            // drain
          }
          int rc = p.waitFor();
          if (rc != 0) {
            throw new IOException("command exited " + rc);
          }
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          throw new IOException(e);
        } finally {
          in.close();
        }
        operations++;
      }
    }
  }

  private static HttpServletRequest mockRequest(
      final String method,
      final String uri,
      final String query,
      final Map<String, String> params,
      final Map<String, String> headers,
      final String body,
      final String action) {
    final Map<String, String[]> paramMap = new LinkedHashMap<String, String[]>();
    for (Map.Entry<String, String> e : params.entrySet()) {
      paramMap.put(e.getKey(), new String[] {e.getValue()});
    }
    final Map<String, String> lowerHeaders = new LinkedHashMap<String, String>();
    for (Map.Entry<String, String> e : headers.entrySet()) {
      lowerHeaders.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
    }
    final byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
    return (HttpServletRequest)
        Proxy.newProxyInstance(
            HttpServletRequest.class.getClassLoader(),
            new Class<?>[] {HttpServletRequest.class},
            new InvocationHandler() {
              @Override
              public Object invoke(Object proxy, Method m, Object[] args) throws Throwable {
                String name = m.getName();
                if ("getMethod".equals(name)) return method;
                if ("getRequestURI".equals(name)) return uri;
                if ("getServletPath".equals(name)) return uri;
                if ("getContextPath".equals(name)) return "";
                if ("getQueryString".equals(name)) return query.isEmpty() ? null : query;
                if ("getParameterMap".equals(name)) return paramMap;
                if ("getParameter".equals(name) && args != null && args.length == 1) {
                  return params.get(String.valueOf(args[0]));
                }
                if ("getParameterNames".equals(name)) {
                  return Collections.enumeration(paramMap.keySet());
                }
                if ("getHeader".equals(name) && args != null && args.length == 1) {
                  return lowerHeaders.get(String.valueOf(args[0]).toLowerCase(Locale.ROOT));
                }
                if ("getHeaderNames".equals(name)) {
                  return Collections.enumeration(headers.keySet());
                }
                if ("getHeaders".equals(name) && args != null && args.length == 1) {
                  String v = lowerHeaders.get(String.valueOf(args[0]).toLowerCase(Locale.ROOT));
                  return v == null
                      ? Collections.enumeration(Collections.<String>emptyList())
                      : Collections.enumeration(Collections.singletonList(v));
                }
                if ("getContentType".equals(name)) return lowerHeaders.get("content-type");
                if ("getCharacterEncoding".equals(name)) return "UTF-8";
                if ("getRemoteAddr".equals(name)) return "127.0.0.1";
                if ("getCookies".equals(name)) {
                  String c = lowerHeaders.get("cookie");
                  if (c != null && c.startsWith("JSESSIONID=")) {
                    return new Cookie[] {new Cookie("JSESSIONID", c.substring("JSESSIONID=".length()))};
                  }
                  return null;
                }
                if ("getReader".equals(name)) {
                  return new BufferedReader(new StringReader(body));
                }
                if ("getInputStream".equals(name)) {
                  final ByteArrayInputStream bais = new ByteArrayInputStream(bodyBytes);
                  return new ServletInputStream() {
                    @Override
                    public boolean isFinished() {
                      return bais.available() == 0;
                    }

                    @Override
                    public boolean isReady() {
                      return true;
                    }

                    @Override
                    public void setReadListener(ReadListener readListener) {}

                    @Override
                    public int read() {
                      return bais.read();
                    }
                  };
                }
                if ("getProtocol".equals(name)) return "HTTP/1.1";
                if ("getScheme".equals(name)) return "http";
                if ("getServerName".equals(name)) return "localhost";
                if ("getServerPort".equals(name)) return Integer.valueOf(8080);
                if ("isSecure".equals(name)) return Boolean.FALSE;
                if ("getContentLength".equals(name)) return Integer.valueOf(bodyBytes.length);
                if ("getContentLengthLong".equals(name)) return Long.valueOf(bodyBytes.length);
                if ("toString".equals(name)) return "MockRequest[" + method + " " + uri + "]";
                Class<?> rt = m.getReturnType();
                if (rt == boolean.class) return Boolean.FALSE;
                if (rt == int.class) return Integer.valueOf(0);
                if (rt == long.class) return Long.valueOf(0L);
                return null;
              }
            });
  }

  private static HttpServletResponse mockResponse() {
    final StringWriter writer = new StringWriter();
    return (HttpServletResponse)
        Proxy.newProxyInstance(
            HttpServletResponse.class.getClassLoader(),
            new Class<?>[] {HttpServletResponse.class},
            new InvocationHandler() {
              @Override
              public Object invoke(Object proxy, Method m, Object[] args) {
                String name = m.getName();
                if ("getWriter".equals(name)) return new PrintWriter(writer);
                if ("isCommitted".equals(name)) return Boolean.FALSE;
                if ("getStatus".equals(name)) return Integer.valueOf(200);
                Class<?> rt = m.getReturnType();
                if (rt == boolean.class) return Boolean.FALSE;
                if (rt == int.class) return Integer.valueOf(0);
                return null;
              }
            });
  }

  private static Map<String, String> mapOf(String... kv) {
    Map<String, String> m = new LinkedHashMap<String, String>();
    for (int i = 0; i + 1 < kv.length; i += 2) {
      m.put(kv[i], kv[i + 1]);
    }
    return m;
  }

  private static void deleteRecursively(File file) {
    if (file == null || !file.exists()) return;
    if (file.isDirectory()) {
      File[] children = file.listFiles();
      if (children != null) {
        for (int i = 0; i < children.length; i++) {
          deleteRecursively(children[i]);
        }
      }
    }
    file.delete();
  }
}
