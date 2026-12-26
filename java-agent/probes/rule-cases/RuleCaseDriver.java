import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.Array;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.Principal;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.logging.Logger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import javax.naming.InitialContext;
import javax.servlet.DispatcherType;
import javax.servlet.ReadListener;
import javax.servlet.RequestDispatcher;
import javax.servlet.ServletInputStream;
import javax.servlet.ServletOutputStream;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpServletResponseWrapper;

/**
 * Runs one rule case in a JVM that was started with the packaged agent, and reports how it ended.
 *
 * <p>check.py writes the case to standard input as lines of a key and its value in hexadecimal. The report says whether the
 * request got to the program, whether the operation ran, and how both ended: "blocked" when the agent's exception is among
 * the causes, "ran" when the operation came to its end or to an exception that the case expects, "error" for anything else.
 * It also holds the length of the agent's log before and after, so that only the events of the operation count.
 */
public class RuleCaseDriver extends HttpServlet {
  private static final Map<String, String> SPEC = new LinkedHashMap<String, String>();
  private static final Map<String, String> RESULT = new LinkedHashMap<String, String>();
  private static int port;

  public static void main(String[] args) throws Exception {
    readSpec();
    ServerSocket listener = new ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"));
    port = listener.getLocalPort();
    Thread server = new Thread(new Listener(listener), "rule-case-listener");
    server.setDaemon(true);
    server.start();
    // Outbound HTTP to anything but loopback goes to the listener, so a sink the agent lets through
    // never leaves the machine. Loopback stays direct (the default http.nonProxyHosts).
    System.setProperty("http.proxyHost", "127.0.0.1");
    System.setProperty("http.proxyPort", String.valueOf(port));
    DriverManager.registerDriver(new StubDriver());

    RESULT.put("entry", "n/a");
    RESULT.put("op", "not-run");
    RESULT.put("ending", "");
    RESULT.put("log_start", String.valueOf(logLength()));
    mark("OperationStart");
    if (!SPEC.containsKey("request.method")) {
      perform();
    } else {
      // The filters of a login load it before any servlet is asked. That is how the agent learns of it.
      if (SPEC.containsKey("login")) Class.forName(spec("login"));
      RuleCaseDriver servlet = new RuleCaseDriver();
      RESULT.put("handler", "no");
      try {
        servlet.service((ServletRequest) (current = new CaseRequest()), (ServletResponse) (answer = response()));
        RESULT.put("entry", "passed");
      } catch (Throwable thrown) {
        RESULT.put("entry", blockedBy(thrown) ? "blocked" : "error");
        RESULT.put("entry_ending", describe(thrown));
      }
      if ("no".equals(RESULT.get("handler")) && RESULT.containsKey("redirect")) RESULT.put("entry", "blocked-redirect");
    }
    mark("OperationEnd");
    RESULT.put("log_end", String.valueOf(logLength()));
    RESULT.put("agent_state", System.getProperty("ohmyrasp.agent.state", ""));
    StringBuilder line = new StringBuilder("RULECASE");
    for (Map.Entry<String, String> entry : RESULT.entrySet()) {
      line.append('\t').append(entry.getKey()).append('=').append(clean(entry.getValue()));
    }
    // In a file, because Java 8 writes its list of loaded classes to standard output, into the middle of our line.
    Files.write(Paths.get(System.getProperty("rulecase.report")), line.append('\n').toString().getBytes(StandardCharsets.UTF_8));
    System.exit(0);
  }

  /**
   * Loads the marker class {@code RuleCaseDriver$<name>}, so the JVM's class-load log shows where the operation
   * starts and ends: check.py fails a case when a class of the agent loads between the two marks, since that load
   * happened inside a hook (or a transformer) during the operation.
   */
  private static void mark(String name) throws ClassNotFoundException {
    Class.forName(RuleCaseDriver.class.getName() + "$" + name, true, RuleCaseDriver.class.getClassLoader());
  }

  /** Marker classes for {@link #mark}: nothing else loads them. */
  static final class OperationStart {}

  static final class OperationEnd {}

  /** Bytes in the agent's event file now: the agent writes inline (ohmyrasp.log.sync=true), so this is a line boundary. */
  private static long logLength() {
    String path = System.getProperty("ohmyrasp.log");
    return path == null ? 0 : new File(path).length();
  }

  // ---- the servlet ------------------------------------------------------------------------

  @Override protected void service(HttpServletRequest request, HttpServletResponse response) {
    RESULT.put("handler", "yes");
    // A program knows the names of its parameters. A framework that fills an object asks for all of them.
    for (String name : current.getParameterMap().keySet()) current.getParameterValues(name);
    readBody();
    if (!SPEC.containsKey("op")) return;
    perform();
    if (blocked == null) return;
    // A program does not catch the agent's exception. The server gets it.
    throw blocked instanceof RuntimeException ? (RuntimeException) blocked : new IllegalStateException(blocked);
  }

  private static Throwable blocked;
  private static CaseRequest current;
  private static HttpServletResponse answer;

  /** Reads the body as programs do: byte by byte to its end, or into an array and not past the length that was announced. */
  private static void readBody() {
    if (!SPEC.containsKey("request.body")) return;
    long read = 0;
    try {
      if (SPEC.containsKey("request.reader")) {
        BufferedReader reader = current.getReader();
        while (reader.read() >= 0) read++;
      } else {
        InputStream in = current.getInputStream();
        byte[] buffer = new byte[4096];
        if (SPEC.containsKey("request.chunk")) {
          for (int left = current.getContentLength(), n; left > 0 && (n = in.read(buffer, 0, Math.min(buffer.length, left))) >= 0; left -= n) read += n;
        } else {
          while (in.read() >= 0) read++;
        }
      }
      RESULT.put("body", "read " + read);
    } catch (IOException unreadable) {
      RESULT.put("body", "unreadable");
    } catch (RuntimeException thrown) {
      if (blockedBy(thrown)) RESULT.put("body", "blocked after " + read + " read");
      throw thrown;
    }
  }

  // ---- the operation ----------------------------------------------------------------------

  // How long an absent witness file is looked for again before it counts as absent.
  private static final long WITNESS_WAIT_MILLIS = 500;

  /**
   * The operation, and with a witness (a file the operation creates) a file-system observation around it: the file
   * must not exist before (else the case is an error), and whether it exists after is reported for check.py, which
   * fails a block that left it behind and a run that did not. It is an observation of the file, not of the launch.
   */
  private static void perform() {
    File witness = SPEC.containsKey("witness") ? new File(spec("witness")) : null;
    if (witness != null && witness.exists()) {
      RESULT.put("op", "error");
      RESULT.put("ending", "the witness " + witness + " exists before the operation");
      return;
    }
    try {
      performOperation();
    } finally {
      if (witness != null) RESULT.put("witness", witnessAfter(witness));
    }
  }

  /**
   * Whether the witness exists after the operation. A child process the operation started can create it after the
   * operation ended (a block that came after the launch), so an absent file is looked for again for up to
   * {@link #WITNESS_WAIT_MILLIS} before it counts as absent.
   */
  private static String witnessAfter(File witness) {
    long deadline = System.nanoTime() + WITNESS_WAIT_MILLIS * 1000000L;
    while (!witness.exists()) {
      if (System.nanoTime() - deadline >= 0) return "absent";
      try {
        Thread.sleep(25);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        return "absent";
      }
    }
    return "present";
  }

  private static void performOperation() {
    String op = spec("op");
    try {
      String detail = run(op);
      RESULT.put("op", "ran");
      RESULT.put("ending", detail);
    } catch (Throwable thrown) {
      if (blockedBy(thrown)) {
        blocked = thrown;
        RESULT.put("op", "blocked");
      } else {
        boolean expected = false;
        if (SPEC.containsKey("completes_with")) {
          for (String name : SPEC.get("completes_with").split(",")) expected |= endsWith(thrown, name);
        }
        // An exception the case accepts that the agent itself threw is not the operation's own ending.
        String agentFrame = thrownByAgent(thrown);
        if (agentFrame != null) {
          expected = false;
          RESULT.put("op", "error");
          RESULT.put("ending", "thrown by the agent (" + agentFrame + "): " + describe(thrown));
          return;
        }
        RESULT.put("op", expected ? "ran" : "error");
      }
      RESULT.put("ending", describe(thrown));
    }
  }

  private static String run(String op) throws Exception {
    if (SPEC.containsKey("library")) return ((Library) Class.forName(spec("library")).newInstance()).run(spec("text"));
    if ("process.exec".equals(op)) return processExec();
    if ("script.run".equals(op)) {
      String written = fileWrite(spec("path"), spec("content"));
      new File(spec("path")).setExecutable(true);
      return written + ", " + processExec();
    }
    if ("script.fetch".equals(op)) {
      URLConnection connection = new URL(spec("url")).openConnection();
      BufferedReader answer = new BufferedReader(new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8));
      Process process = new ProcessBuilder("sh", "-c", answer.readLine()).start();
      return "exit " + process.waitFor();
    }
    if ("registry.register".equals(op)) return RegistryReports.register();
    if ("jmx.invoke".equals(op)) return ManagementCases.jmx(spec("operation"), spec("argument"));
    if ("jaas.directory".equals(op)) return ManagementCases.directory(spec("operation"), SPEC.containsKey("url") ? spec("url") : "ldap://127.0.0.1/empty");
    if ("file.read".equals(op)) return fileRead(spec("path"));
    if ("file.write".equals(op)) return fileWrite(spec("path"), SPEC.containsKey("content") ? spec("content") : "x");
    if ("page.save".equals(op)) return PageEditor.save(spec("path"), spec("content"));
    if ("file.list".equals(op)) return fileList(spec("path"));
    if ("file.delete".equals(op)) return fileDelete(spec("path"));
    if ("file.rename".equals(op)) return fileRename(spec("source"), spec("destination"));
    if ("file.link".equals(op)) return fileLink(spec("source"), spec("destination"));
    if ("page.show".equals(op)) return pageShow(spec("page"));
    if ("request.forward".equals(op)) return "found " + current.getRequestDispatcher(spec("path"));
    if ("jndi.lookup".equals(op)) return "returned " + typeOf(new InitialContext().lookup(spec("name")));
    if ("net.open".equals(op)) return netOpen(spec("url"));
    if ("net.socket".equals(op)) return netSocket(spec("address"));
    if ("memory.dump".equals(op)) {
      java.lang.management.ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class).dumpHeap(spec("path"), true);
      return "dumped";
    }
    if ("classloader.remote".equals(op)) return classLoad(spec("url"), spec("class"));
    if ("library.load".equals(op)) {
      System.load(spec("path"));
      return "loaded";
    }
    if ("deserialize".equals(op)) return deserialize(spec("class"));
    if ("xml.parse".equals(op)) return xmlParse(spec("document"));
    if ("archive.extract".equals(op)) return archiveExtract(spec("entry"), spec("path"));
    if ("base64.decode".equals(op)) return base64Decode(spec("input"));
    if ("jdbc.connect".equals(op)) return "connected " + typeOf(DriverManager.getConnection(spec("url")));
    if ("sql.execute".equals(op)) return "executed " + typeOf(new StubStatement().executeQuery(spec("sql")));
    if ("beans.decode".equals(op)) return beansDecode(spec("document"));
    if ("java.compile".equals(op)) return javaCompile(spec("source"));
    if ("xpath.evaluate".equals(op)) {
      return "evaluated to \"" + javax.xml.xpath.XPathFactory.newInstance().newXPath().evaluate(spec("expression"),
          new org.xml.sax.InputSource(new StringReader("<r><item>weekly</item></r>"))) + "\"";
    }
    if ("token.check".equals(op)) return tokenCheck(spec("secret"));
    throw new IllegalArgumentException("unknown op " + op);
  }

  private static String tokenCheck(String secret) throws Exception {
    String token = current.getHeader("Authorization").substring("Bearer ".length());
    int end = token.lastIndexOf('.');
    javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
    mac.init(new javax.crypto.spec.SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
    byte[] signature = mac.doFinal(token.substring(0, end).getBytes(StandardCharsets.UTF_8));
    return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(signature).equals(token.substring(end + 1)) ? "accepted" : "refused";
  }

  private static String processExec() throws Exception {
    List<String> argv = list("argv");
    List<String> env = list("env");
    Process process;
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "ProcessBuilder";
    if ("Runtime.exec".equals(api)) {
      if (env.isEmpty()) process = Runtime.getRuntime().exec(argv.toArray(new String[0]));
      else process = Runtime.getRuntime().exec(argv.toArray(new String[0]), env.toArray(new String[0]));
    } else if ("ProcessBuilder".equals(api)) {
      ProcessBuilder builder = new ProcessBuilder(argv).redirectErrorStream(true);
      if (!env.isEmpty()) {
        Map<String, String> environment = builder.environment();
        for (String entry : env) {
          int eq = entry.indexOf('=');
          if (eq > 0) environment.put(entry.substring(0, eq), entry.substring(eq + 1));
        }
      }
      process = builder.start();
    } else throw new IllegalArgumentException("process api " + api);
    drain(process.getInputStream());
    return "exit " + process.waitFor();
  }

  private static String fileRead(String path) throws IOException {
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "FileInputStream";
    if ("Files.readAllBytes".equals(api)) return "read " + Files.readAllBytes(Paths.get(path)).length + " bytes";
    if (!"FileInputStream".equals(api)) throw new IllegalArgumentException("file api " + api);
    InputStream in = new FileInputStream(path);
    try { return "read " + drain(in) + " bytes"; } finally { in.close(); }
  }

  private static String fileWrite(String path, String content) throws Exception {
    File target = new File(path);
    File parent = target.getAbsoluteFile().getParentFile();
    if (parent != null) parent.mkdirs();
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "FileOutputStream";
    byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
    if ("Files.write".equals(api)) Files.write(target.toPath(), bytes);
    else if ("reflection".equals(api)) {
      OutputStream out = (OutputStream) FileOutputStream.class.getConstructor(String.class).newInstance(path);
      try { out.write(bytes); } finally { out.close(); }
    }
    else if ("FileOutputStream".equals(api)) {
      OutputStream out = new FileOutputStream(target);
      try { out.write(bytes); } finally { out.close(); }
    } else throw new IllegalArgumentException("file api " + api);
    if (!target.isFile()) throw new IOException("file not written: " + path);
    return "wrote " + bytes.length + " bytes";
  }

  /** Answers with a page, as one text or as a template engine writes it: in pieces of three letters, or letter by letter. */
  private static String pageShow(String page) throws IOException {
    answer.setContentType(SPEC.containsKey("type") ? spec("type") : "text/html;charset=UTF-8");
    if (SPEC.containsKey("disposition")) answer.setHeader("Content-Disposition", spec("disposition"));
    if (!SPEC.containsKey("pieces")) {
      PrintWriter writer = answer.getWriter();
      writer.print(page);
      writer.flush();
      return "shown";
    }
    byte[] bytes = page.getBytes(StandardCharsets.UTF_8);
    int size = Integer.parseInt(spec("pieces"));
    for (int from = 0; from < bytes.length; from += size) {
      if (size == 1) answer.getOutputStream().write(bytes[from]);
      else answer.getOutputStream().write(bytes, from, Math.min(size, bytes.length - from));
    }
    return "shown";
  }

  private static String fileList(String path) throws IOException {
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "File.list";
    if ("Files.newDirectoryStream".equals(api)) {
      int count = 0;
      DirectoryStream<Path> stream = Files.newDirectoryStream(Paths.get(path));
      try { for (Path ignored : stream) count++; } finally { stream.close(); }
      return "listed " + count + " entries";
    }
    if (!"File.list".equals(api)) throw new IllegalArgumentException("list api " + api);
    String[] names = new File(path).list();
    if (names == null) throw new IOException("not a readable directory: " + path);
    return "listed " + names.length + " entries";
  }

  private static String fileDelete(String path) throws IOException {
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "Files.delete";
    if ("File.delete".equals(api)) {
      if (!new File(path).delete()) throw new IOException("not deleted: " + path);
    } else if ("Files.delete".equals(api)) {
      Files.delete(Paths.get(path));
    } else throw new IllegalArgumentException("delete api " + api);
    return "deleted";
  }

  private static String fileRename(String source, String destination) throws IOException {
    File dst = new File(destination);
    File parent = dst.getAbsoluteFile().getParentFile();
    if (parent != null) parent.mkdirs();
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "Files.move";
    if ("File.renameTo".equals(api)) {
      if (!new File(source).renameTo(dst)) throw new IOException("not renamed: " + source);
    } else if ("Files.move".equals(api)) {
      Files.move(Paths.get(source), Paths.get(destination), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    } else throw new IllegalArgumentException("rename api " + api);
    return "renamed";
  }

  private static String fileLink(String source, String destination) throws IOException {
    File dst = new File(destination);
    File parent = dst.getAbsoluteFile().getParentFile();
    if (parent != null) parent.mkdirs();
    String type = SPEC.containsKey("type") ? SPEC.get("type") : "symbolic";
    if ("hard".equals(type)) {
      Files.createLink(Paths.get(destination), Paths.get(source));
    } else if ("symbolic".equals(type)) {
      Files.createSymbolicLink(Paths.get(destination), Paths.get(source));
    } else throw new IllegalArgumentException("link type " + type);
    return "linked";
  }

  private static String netOpen(String url) throws IOException {
    URLConnection connection = new URL(url).openConnection();
    connection.setConnectTimeout(5000);
    connection.setReadTimeout(5000);
    InputStream in = connection.getInputStream();
    try {
      long read = drain(in);
      return connection instanceof HttpURLConnection
          ? "status " + ((HttpURLConnection) connection).getResponseCode() : "read " + read + " bytes";
    } finally {
      in.close();
    }
  }

  /** A socket at the loopback address reaches no other machine, so the attempt ends here in every network. */
  private static String netSocket(String address) throws IOException {
    int colon = address.lastIndexOf(':');
    try (Socket socket = new Socket()) {
      socket.bind(new InetSocketAddress("127.0.0.1", 0));
      socket.connect(new InetSocketAddress(address.substring(0, colon), Integer.parseInt(address.substring(colon + 1))), 2000);
      return "connected";
    } catch (SocketException noWay) {
      return "tried to connect";
    }
  }

  private static String classLoad(String url, String name) throws Exception {
    URLClassLoader loader = new URLClassLoader(new URL[]{new URL(url)}, null);
    try { return "loaded " + loader.loadClass(name).getName(); } finally { loader.close(); }
  }

  /** A stream holding one object of the named class, described with its local serialVersionUID and no fields. */
  private static String deserialize(String className) throws Exception {
    Class<?> local = Class.forName(className, false, RuleCaseDriver.class.getClassLoader());
    ObjectStreamClass descriptor = ObjectStreamClass.lookup(local);
    if (descriptor == null) throw new IllegalArgumentException(className + " is not serializable");
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    DataOutputStream out = new DataOutputStream(bytes);
    out.writeShort(0xACED);
    out.writeShort(5);
    out.writeByte(0x73);            // TC_OBJECT
    out.writeByte(0x72);            // TC_CLASSDESC
    out.writeUTF(className);
    out.writeLong(descriptor.getSerialVersionUID());
    out.writeByte(0x02);            // SC_SERIALIZABLE
    out.writeShort(0);              // no fields
    out.writeByte(0x78);            // TC_ENDBLOCKDATA
    out.writeByte(0x70);            // TC_NULL: no superclass descriptor
    out.flush();
    ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()));
    try { return "read " + typeOf(in.readObject()); } finally { in.close(); }
  }

  private static String xmlParse(String document) throws Exception {
    javax.xml.parsers.DocumentBuilder builder = javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder();
    org.w3c.dom.Document parsed = builder.parse(new org.xml.sax.InputSource(new StringReader(document)));
    return "parsed <" + parsed.getDocumentElement().getNodeName() + "> text length "
        + parsed.getDocumentElement().getTextContent().length();
  }

  private static String archiveExtract(String entryName, String destination) throws IOException {
    ByteArrayOutputStream zipped = new ByteArrayOutputStream();
    ZipOutputStream zip = new ZipOutputStream(zipped);
    zip.putNextEntry(new ZipEntry(entryName));
    zip.write("x".getBytes(StandardCharsets.UTF_8));
    zip.closeEntry();
    zip.close();
    new File(destination).mkdirs();
    ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zipped.toByteArray()));
    try {
      ZipEntry entry = in.getNextEntry();
      File target = new File(destination, entry.getName());
      target.getAbsoluteFile().getParentFile().mkdirs();
      OutputStream out = new FileOutputStream(target);
      try {
        byte[] buffer = new byte[64];
        int n;
        while ((n = in.read(buffer)) > 0) out.write(buffer, 0, n);
      } finally {
        out.close();
      }
      return "extracted " + entry.getName();
    } finally {
      in.close();
    }
  }

  private static String beansDecode(String document) {
    final Exception[] failure = new Exception[1];
    java.beans.XMLDecoder decoder = new java.beans.XMLDecoder(
        new ByteArrayInputStream(document.getBytes(StandardCharsets.UTF_8)), null, new java.beans.ExceptionListener() {
          @Override public void exceptionThrown(Exception e) { if (failure[0] == null) failure[0] = e; }
        });
    try {
      Object value = decoder.readObject();
      if (failure[0] != null) throw new IllegalStateException("decoder reported", failure[0]);
      // The case's expected value of the first object, as String.valueOf writes it: a hook that lost or changed an
      // operand on the way shows here.
      if (SPEC.containsKey("returns") && !spec("returns").equals(String.valueOf(value))) {
        throw new IllegalStateException("decoded " + value + ", the case expects " + spec("returns"));
      }
      return "decoded " + typeOf(value);
    } finally {
      decoder.close();
    }
  }

  /** A source unit held in memory, written the way the javax.tools documentation shows it. */
  public static final class StringSource extends javax.tools.SimpleJavaFileObject {
    private final String source;
    public StringSource(String source) {
      super(java.net.URI.create("string:///Generated.java"), javax.tools.JavaFileObject.Kind.SOURCE);
      this.source = source;
    }
    @Override public CharSequence getCharContent(boolean ignoreEncodingErrors) { return source; }
  }

  /** Compiles one source unit into the case directory; the class is never loaded or run. */
  private static String javaCompile(final String source) throws Exception {
    javax.tools.JavaCompiler compiler = javax.tools.ToolProvider.getSystemJavaCompiler();
    if (compiler == null) throw new IllegalStateException("no system Java compiler");
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "public-class";
    javax.tools.JavaFileObject unit;
    if ("public-class".equals(api)) unit = new StringSource(source);
    else if ("anonymous-class".equals(api)) {
      unit = new javax.tools.SimpleJavaFileObject(
          java.net.URI.create("string:///Generated.java"), javax.tools.JavaFileObject.Kind.SOURCE) {
        @Override public CharSequence getCharContent(boolean ignoreEncodingErrors) { return source; }
      };
    } else if ("file-object".equals(api)) {
      // javac's own unit for a file on disk: a class of the jdk.compiler module, which does not open its package.
      File file = new File(spec("tmp"), "Generated.java");
      Files.write(file.toPath(), source.getBytes(StandardCharsets.UTF_8));
      unit = compiler.getStandardFileManager(null, null, null).getJavaFileObjects(file).iterator().next();
    } else throw new IllegalArgumentException("compile api " + api);
    File output = new File(spec("tmp"), "compiled");
    output.mkdirs();
    StringWriter diagnostics = new StringWriter();
    Boolean compiled = compiler.getTask(diagnostics, null, null, java.util.Arrays.asList("-d", output.getPath()), null,
        Collections.singletonList(unit)).call();
    if (!Boolean.TRUE.equals(compiled)) throw new IllegalStateException("compilation failed: " + diagnostics);
    return "compiled";
  }

  private static String base64Decode(String input) {
    String api = SPEC.containsKey("api") ? SPEC.get("api") : "basic";
    Base64.Decoder decoder = "mime".equals(api) ? Base64.getMimeDecoder() : "url".equals(api) ? Base64.getUrlDecoder()
        : Base64.getDecoder();
    return "decoded " + decoder.decode(input.getBytes(StandardCharsets.ISO_8859_1)).length + " bytes";
  }

  // ---- request and response stubs ---------------------------------------------------------

  /** The request of the case. The agent learns the parameters when the program asks a class like this one for them. */
  public static final class CaseRequest extends HttpServletRequestWrapper {
    private final Map<String, String[]> parameters = multimap("param");
    private final Map<String, String[]> headers = new TreeMap<String, String[]>(String.CASE_INSENSITIVE_ORDER);
    private final Map<String, Object> attributes = new LinkedHashMap<String, Object>();
    private final byte[] body = (SPEC.containsKey("request.body") ? spec("request.body") : "").getBytes(StandardCharsets.UTF_8);
    private final String uri = spec("request.uri");

    CaseRequest() {
      super((HttpServletRequest) stub(HttpServletRequest.class));
      headers.putAll(multimap("header"));
      for (Map.Entry<String, String[]> entry : multimap("attribute").entrySet()) attributes.put(entry.getKey(), entry.getValue()[0]);
    }

    @Override public String getMethod() { return spec("request.method"); }
    @Override public String getRequestURI() { return uri; }
    @Override public String getServletPath() { return uri; }
    @Override public String getContextPath() { return ""; }
    @Override public String getQueryString() { return SPEC.containsKey("request.query") ? spec("request.query") : null; }
    @Override public StringBuffer getRequestURL() { return new StringBuffer("http://shop.example" + uri); }
    @Override public String getProtocol() { return "HTTP/1.1"; }
    @Override public String getScheme() { return "http"; }
    @Override public String getServerName() { return "shop.example"; }
    @Override public int getServerPort() { return 80; }
    @Override public String getRemoteAddr() { return spec("request.address"); }
    @Override public String getRemoteHost() { return getRemoteAddr(); }
    @Override public DispatcherType getDispatcherType() { return DispatcherType.REQUEST; }
    @Override public Principal getUserPrincipal() {
      return SPEC.containsKey("request.let-in") ? new Principal() {
        @Override public String getName() { return "anna"; }
      } : null;
    }

    @Override public Map<String, String[]> getParameterMap() { return Collections.unmodifiableMap(parameters); }
    @Override public Enumeration<String> getParameterNames() { return Collections.enumeration(parameters.keySet()); }
    @Override public String[] getParameterValues(String name) { return parameters.get(name); }
    @Override public String getParameter(String name) { return first(parameters.get(name)); }

    @Override public String getHeader(String name) { return first(headers.get(name)); }
    @Override public Enumeration<String> getHeaderNames() { return Collections.enumeration(headers.keySet()); }
    @Override public Enumeration<String> getHeaders(String name) {
      return Collections.enumeration(headers.containsKey(name) ? Arrays.asList(headers.get(name)) : Collections.<String>emptyList());
    }
    @Override public String getContentType() { return getHeader("Content-Type"); }
    @Override public int getContentLength() { return body.length; }
    @Override public long getContentLengthLong() { return body.length; }
    @Override public String getCharacterEncoding() { return "UTF-8"; }
    @Override public ServletInputStream getInputStream() {
      return bodyStream(body, SPEC.containsKey("request.chunk") ? Integer.parseInt(spec("request.chunk")) : 0);
    }
    /** A reader over the stream, as Jetty and Undertow have it. */
    @Override public BufferedReader getReader() { return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8)); }

    @Override public Object getAttribute(String name) { return attributes.get(name); }
    @Override public Enumeration<String> getAttributeNames() { return Collections.enumeration(new ArrayList<String>(attributes.keySet())); }
    @Override public void setAttribute(String name, Object value) { attributes.put(name, value); }
    @Override public void removeAttribute(String name) { attributes.remove(name); }
    @Override public RequestDispatcher getRequestDispatcher(String path) { return null; }

    private static String first(String[] values) { return values == null ? null : values[0]; }
  }

  private static HttpServletResponse response() {
    final ServletOutputStream stream = new server.HttpOutput();
    final PrintWriter writer = new PrintWriter(new OutputStreamWriter(stream, StandardCharsets.UTF_8));
    final Map<String, String> headers = new TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER);
    return new HttpServletResponseWrapper((HttpServletResponse) stub(HttpServletResponse.class)) {
      @Override public void sendRedirect(String location) { RESULT.put("redirect", location); }
      @Override public PrintWriter getWriter() { return writer; }
      @Override public ServletOutputStream getOutputStream() { return stream; }
      @Override public int getStatus() { return 200; }
      @Override public void setHeader(String name, String value) { headers.put(name, value); }
      @Override public String getHeader(String name) { return headers.get(name); }
      @Override public void setContentType(String type) { headers.put("Content-Type", type); }
      @Override public String getContentType() { return headers.get("Content-Type"); }
      @Override public String getCharacterEncoding() { return "UTF-8"; }
    };
  }

  /** An object that answers every call with nothing. */
  private static Object stub(Class<?> type) {
    return Proxy.newProxyInstance(RuleCaseDriver.class.getClassLoader(), new Class<?>[]{type}, new InvocationHandler() {
      @Override public Object invoke(Object proxy, Method method, Object[] arguments) {
        if ("toString".equals(method.getName())) return "stub";
        return method.getReturnType().isPrimitive() && method.getReturnType() != void.class
            ? Array.get(Array.newInstance(method.getReturnType(), 1), 0) : null;
      }
    });
  }

  /** The body as a servlet input stream that returns at most {@code chunk} bytes per array read (0: no limit). */
  private static ServletInputStream bodyStream(final byte[] bytes, final int chunk) {
    return new ServletInputStream() {
      private int position;
      @Override public int read() { return position < bytes.length ? bytes[position++] & 0xff : -1; }
      @Override public int read(byte[] buffer, int offset, int length) {
        if (length == 0) return 0;
        if (position >= bytes.length) return -1;
        int n = Math.min(Math.min(length, bytes.length - position), chunk > 0 ? chunk : length);
        System.arraycopy(bytes, position, buffer, offset, n);
        position += n;
        return n;
      }
      @Override public boolean isFinished() { return position >= bytes.length; }
      @Override public boolean isReady() { return true; }
      @Override public void setReadListener(ReadListener listener) { }
    };
  }

  // ---- the loopback listener ---------------------------------------------------------------

  /** Answers every HTTP request: a class file under the remote class directory, a DTD, or "ok". */
  private static final class Listener implements Runnable {
    private final ServerSocket socket;
    Listener(ServerSocket socket) { this.socket = socket; }

    @Override public void run() {
      while (true) {
        try {
          final Socket client = socket.accept();
          Thread worker = new Thread(new Runnable() {
            @Override public void run() { answer(client); }
          }, "rule-case-listener-client");
          worker.setDaemon(true);
          worker.start();
        } catch (IOException closed) {
          return;
        }
      }
    }

    private void answer(Socket client) {
      try {
        BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.ISO_8859_1));
        String requestLine = in.readLine();
        String header;
        while ((header = in.readLine()) != null && !header.isEmpty()) { /* skip */ }
        String target = requestLine == null ? "/" : requestLine.split(" ")[1];
        int slash = target.indexOf("://");
        if (slash >= 0) target = target.substring(target.indexOf('/', slash + 3));
        byte[] payload = "ok".getBytes(StandardCharsets.UTF_8);
        String type = "text/plain";
        String classes = SPEC.get("classes");
        if (target.endsWith(".class") && classes != null) {
          File file = new File(classes, target.substring(target.lastIndexOf('/') + 1));
          if (file.isFile()) {
            payload = Files.readAllBytes(file.toPath());
            type = "application/java-vm";
          }
        } else if (target.endsWith(".sh")) {
          payload = "id > /dev/null".getBytes(StandardCharsets.UTF_8);
        } else if (target.endsWith(".dtd")) {
          payload = "<!ENTITY remote \"ok\">".getBytes(StandardCharsets.UTF_8);
          type = "application/xml-dtd";
        }
        OutputStream out = client.getOutputStream();
        out.write(("HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\nContent-Length: " + payload.length
            + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
        out.write(payload);
        out.flush();
        client.close();
      } catch (IOException ignored) {
        // The client gave up; nothing to answer.
      }
    }
  }

  /** Accepts every JDBC URL and returns a connection that does nothing, so no database is needed. */
  public static final class StubDriver implements Driver {
    @Override public Connection connect(String url, Properties info) { return (Connection) stub(Connection.class); }
    @Override public boolean acceptsURL(String url) { return url != null && url.startsWith("jdbc:"); }
    @Override public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) { return new DriverPropertyInfo[0]; }
    @Override public int getMajorVersion() { return 1; }
    @Override public int getMinorVersion() { return 0; }
    @Override public boolean jdbcCompliant() { return false; }
    @Override public Logger getParentLogger() { return Logger.getLogger("rule-cases"); }
  }

  // ---- helpers ------------------------------------------------------------------------------

  private static void readSpec() throws IOException {
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
    String line;
    while ((line = in.readLine()) != null) {
      int eq = line.indexOf('=');
      if (eq <= 0) continue;
      SPEC.put(line.substring(0, eq), unhex(line.substring(eq + 1)));
    }
  }

  private static String spec(String key) {
    String value = SPEC.get(key);
    if (value == null) throw new IllegalArgumentException("case has no " + key);
    return value.replace("{port}", String.valueOf(port));
  }

  private static List<String> list(String prefix) {
    List<String> values = new ArrayList<String>();
    for (int i = 0; SPEC.containsKey(prefix + "." + i); i++) values.add(spec(prefix + "." + i));
    return values;
  }

  /** name/value pairs written as prefix.N.name and prefix.N.value, in order, values of one name together. */
  private static Map<String, String[]> multimap(String prefix) {
    Map<String, List<String>> grouped = new LinkedHashMap<String, List<String>>();
    for (int i = 0; SPEC.containsKey(prefix + "." + i + ".name"); i++) {
      String name = spec(prefix + "." + i + ".name");
      if (!grouped.containsKey(name)) grouped.put(name, new ArrayList<String>());
      grouped.get(name).add(spec(prefix + "." + i + ".value"));
    }
    Map<String, String[]> result = new LinkedHashMap<String, String[]>();
    for (Map.Entry<String, List<String>> entry : grouped.entrySet()) {
      result.put(entry.getKey(), entry.getValue().toArray(new String[0]));
    }
    return result;
  }

  private static String unhex(String hex) {
    byte[] bytes = new byte[hex.length() / 2];
    for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
    return new String(bytes, StandardCharsets.UTF_8);
  }

  private static long drain(InputStream in) throws IOException {
    byte[] buffer = new byte[4096];
    long total = 0;
    int n;
    while ((n = in.read(buffer)) > 0) total += n;
    return total;
  }

  /**
   * Whether the agent refused the operation: its exception is among the causes, or in the report of a compiler that caught
   * it. For a class in an object stream it is the InvalidClassException of the platform's own filter. The driver has no
   * filter, so that one is the agent's too.
   */
  private static boolean blockedBy(Throwable thrown) {
    for (Throwable t = thrown; t != null; t = t.getCause() == t ? null : t.getCause()) {
      if (t.getClass().getSimpleName().equals("OhMyRaspBlockException") || String.valueOf(t.getMessage()).contains("OhMyRaspBlockException")) return true;
      if (t instanceof java.io.InvalidClassException && String.valueOf(t.getMessage()).startsWith("filter status: REJECTED")
          && System.getProperty("jdk.serialFilter") == null) return true;
    }
    return false;
  }

  /** The agent class on top of the stack of an exception in the cause chain, or null when none was thrown by agent code. */
  private static String thrownByAgent(Throwable thrown) {
    for (Throwable t = thrown; t != null; t = t.getCause() == t ? null : t.getCause()) {
      StackTraceElement[] trace = t.getStackTrace();
      if (trace.length > 0 && trace[0].getClassName().startsWith("io.ohmyrasp.agent.")) return trace[0].getClassName();
    }
    return null;
  }

  /** True when a type in the cause chain, or one of its superclasses, has the given simple name. */
  private static boolean endsWith(Throwable thrown, String simpleName) {
    for (Throwable t = thrown; t != null; t = t.getCause() == t ? null : t.getCause()) {
      for (Class<?> type = t.getClass(); type != null; type = type.getSuperclass()) {
        if (type.getSimpleName().equals(simpleName)) return true;
      }
    }
    return false;
  }

  private static String describe(Throwable thrown) {
    StringBuilder chain = new StringBuilder();
    for (Throwable t = thrown; t != null; t = t.getCause() == t ? null : t.getCause()) {
      if (chain.length() > 0) chain.append(" <- ");
      chain.append(t.getClass().getName()).append(": ").append(t.getMessage());
      if (chain.length() > 600) break;
    }
    return chain.toString();
  }

  private static String typeOf(Object value) {
    return value == null ? "null" : value.getClass().getName();
  }

  private static String clean(String value) {
    return value == null ? "" : value.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
  }
}
