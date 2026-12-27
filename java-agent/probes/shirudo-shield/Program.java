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
import java.lang.ref.WeakReference;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import javax.naming.InitialContext;
import javax.net.ssl.SSLContext;

/** The protected program. It reads one command in each line, and writes one line as the answer. */
public final class Program {
  private static final byte[] TEXT = "an ordinary text of the program".getBytes(StandardCharsets.UTF_8);
  /** A shape of input that the decoder of some JDKs writes out of its bounds for. Only sent while somebody stops it. */
  private static final String UNDERFLOW = String.join("", Collections.nCopies(65, "A")) + "==";

  private static File directory;
  /** A file that no request may ask for. It is told, because the agent takes what stands in the code for the program's own wish. */
  private static volatile String outside;
  private static ServerSocket server;
  private static volatile boolean isBusy;
  private static final List<Thread> WORKERS = new ArrayList<>();
  private static final AtomicInteger STOPPED = new AtomicInteger();
  private static final AtomicInteger WENT_THROUGH = new AtomicInteger();
  private static final AtomicInteger WORKED = new AtomicInteger();
  private static final Map<String, String> BROKEN = new ConcurrentHashMap<>();
  private static final AtomicInteger TURNS = new AtomicInteger();
  private static final List<ClassLoader> LEFT = new ArrayList<>();
  private static final Map<String, Held> HELD = new ConcurrentHashMap<>();

  private Program() {}

  public static void main(String[] args) throws Exception {
    directory = new File(args[0]);
    server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    Thread echo = new Thread(Program::echo, "echo");
    echo.setDaemon(true);
    echo.start();
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
    System.out.println("ready");
    for (String line = in.readLine(); line != null; line = in.readLine()) {
      String[] words = line.split(" ", 2);
      String answer;
      try {
        answer = answer(words[0], words.length > 1 ? words[1] : null);
      } catch (Throwable failure) {
        answer = "failed: " + failure;
      }
      System.out.println(answer);
    }
  }

  private static String answer(String command, String value) throws Exception {
    switch (command) {
      case "outside": outside = value; return "ok";
      case "attack": return attack();
      case "decode": return outcome(() -> Base64.getDecoder().decode(UNDERFLOW));
      case "request": return new Servlet().answer(value);
      case "work": work(); return "ok";
      case "property": return System.getProperty(value);
      case "threads": return threads();
      case "tls": return SSLContext.getDefault().getProvider().getName();
      case "busy": return busy();
      case "lap": return lap();
      case "idle": return idle();
      case "hold": return hold(value);
      case "go": return HELD.remove(value).end();
      case "meddle": return meddle();
      case "unused": return unused();
      case "undeploy": return undeploy();
      default: return "no such command";
    }
  }

  private interface Attempt {
    void run() throws Exception;
  }

  /** Whether the agent stopped it. Without the agent it fails for another reason, or does what it says. */
  static String outcome(Attempt attempt) {
    try {
      attempt.run();
    } catch (Throwable thrown) {
      for (Throwable each = thrown; each != null; each = each.getCause()) {
        if (each.getClass().getSimpleName().equals("OhMyRaspBlockException")) return "stopped";
      }
      return thrown instanceof LinkageError || thrown instanceof RuntimeException ? "failed: " + thrown : "went through";
    }
    return "went through";
  }

  /** What no program does. Nobody listens at that port. */
  private static String attack() {
    return outcome(() -> new InitialContext().lookup("ldap://127.0.0.1:1/a1.dnslog.cn"));
  }

  /** What programs do all day: files, connections, objects, texts and classes. */
  private static void work() throws Exception {
    File file = File.createTempFile("work", ".txt", directory);
    try (FileOutputStream out = new FileOutputStream(file)) {
      out.write(TEXT);
    }
    check(Arrays.equals(TEXT, Files.readAllBytes(file.toPath())), "the file changed");
    try (InputStream in = new FileInputStream(file)) {
      check(in.read() == TEXT[0], "the file reads as something else");
    }
    Files.delete(file.toPath());
    byte[] decoded = Base64.getDecoder().decode(Base64.getEncoder().encodeToString(TEXT));
    check(Arrays.equals(TEXT, decoded), "the text decodes as something else");
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(new ArrayList<>(Arrays.asList("a", 1)));
    }
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      check(in.readObject().equals(Arrays.asList("a", 1)), "the object reads as something else");
    }
    try (Socket socket = new Socket(server.getInetAddress(), server.getLocalPort())) {
      socket.getOutputStream().write(TEXT);
      socket.shutdownOutput();
      check(Arrays.equals(TEXT, all(socket.getInputStream())), "the server answered something else");
    }
    check(new Servlet().answer("report.txt").equals("went through"), "an ordinary request was refused");
    // Not every time, because the JVM keeps such a class until it collects its garbage.
    if (TURNS.getAndIncrement() % 1000 != 0) return;
    URL here = Program.class.getProtectionDomain().getCodeSource().getLocation();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {here}, ClassLoader.getSystemClassLoader().getParent())) {
      Class<?> another = Class.forName("Program$Servlet", true, loader);
      check(another != Servlet.class, "the class is of another loader");
    }
  }

  private static void check(boolean holds, String otherwise) {
    if (!holds) throw new IllegalStateException(otherwise);
  }

  private static byte[] all(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] piece = new byte[256];
    for (int count = in.read(piece); count >= 0; count = in.read(piece)) out.write(piece, 0, count);
    return out.toByteArray();
  }

  private static void echo() {
    while (true) {
      try (Socket socket = server.accept()) {
        socket.getOutputStream().write(all(socket.getInputStream()));
      } catch (IOException next) {
        BROKEN.put("server", next.toString());
      }
    }
  }

  /** Threads that work and attack without a pause, while the agent comes and goes. */
  private static String busy() {
    isBusy = true;
    for (int i = 0; i < 4; i++) {
      Thread worker = new Thread(() -> {
        while (isBusy) {
          try {
            work();
            WORKED.incrementAndGet();
          } catch (Throwable failure) {
            BROKEN.put("work", String.valueOf(failure) + (failure.getStackTrace().length > 0 ? " at " + failure.getStackTrace()[0] : ""));
          }
          for (String outcome : new String[] {attack(), new Servlet().answer(outside)}) {
            if (outcome.equals("stopped")) STOPPED.incrementAndGet();
            else if (outcome.equals("went through")) WENT_THROUGH.incrementAndGet();
            else if (outcome.contains("failed")) BROKEN.put("attack", outcome);
          }
        }
      }, "worker-" + i);
      worker.start();
      WORKERS.add(worker);
    }
    return "ok";
  }

  /** What happened since somebody asked last. */
  private static String lap() {
    return "stopped=" + STOPPED.getAndSet(0) + " open=" + WENT_THROUGH.getAndSet(0) + " worked=" + WORKED.getAndSet(0) + " broken=" + BROKEN;
  }

  private static String idle() throws InterruptedException {
    isBusy = false;
    for (Thread worker : WORKERS) worker.join();
    WORKERS.clear();
    return lap();
  }

  private static String threads() {
    TreeSet<String> names = new TreeSet<>();
    for (Thread thread : Thread.getAllStackTraces().keySet()) if (thread.getName().startsWith("ohmyrasp")) names.add(thread.getName());
    return names.toString();
  }

  /** Code of the program calls what it finds of the agent, as an expression that a client sent could. */
  private static String meddle() throws Exception {
    // The refusal comes from the agent, and so its name says where the rest is.
    String ours = null;
    try {
      new InitialContext().lookup("ldap://127.0.0.1:1/a1.dnslog.cn");
    } catch (RuntimeException refused) {
      ours = refused.getClass().getName().replace("hook.OhMyRaspBlockException", "");
    }
    Class<?> activation = Class.forName(ours + "hook.HookActivation");
    for (Object key : new Object[] {null, "key", activation}) {
      activation.getMethod("deactivate", Object.class).invoke(null, key);
    }
    Class<?> launcher = Class.forName(ours + "launch.AgentLauncher");
    String started = "started";
    try {
      launcher.getMethod("startShield", java.lang.instrument.Instrumentation.class, File.class).invoke(null, null, null);
    } catch (java.lang.reflect.InvocationTargetException refused) {
      started = refused.getCause().getMessage().split("\\.")[0];
    }
    return started + ", then " + attack();
  }

  /** Loads classes and never uses them. Their loader is closed then, so nothing that they need can be found any more. */
  private static String unused() throws Exception {
    URL here = Program.class.getProtectionDomain().getCodeSource().getLocation();
    URLClassLoader loader = new URLClassLoader(new URL[] {here}, ClassLoader.getSystemClassLoader().getParent());
    loader.loadClass("Program$Servlet");
    loader.loadClass("com.sun.enterprise.admin.util.GenericAdminAuthenticator");
    LEFT.add(loader);
    loader.close();
    return "ok";
  }

  /** Lets go of the classes of {@link #unused}, as a server does with an application that it no longer runs. */
  private static String undeploy() throws InterruptedException {
    WeakReference<ClassLoader> last = new WeakReference<>(LEFT.remove(0));
    for (int i = 0; i < 50 && last.get() != null; i++) {
      System.gc();
      Thread.sleep(20);
    }
    return last.get() == null ? "gone" : "still there";
  }

  /** A request that stands still in the middle until somebody lets it go on. */
  private static String hold(String name) throws InterruptedException {
    Held held = new Held(name);
    HELD.put(name, held);
    held.start();
    held.isInside.await();
    return "ok";
  }

  private static final class Held extends Thread {
    final java.util.concurrent.CountDownLatch isInside = new java.util.concurrent.CountDownLatch(1);
    private final java.util.concurrent.CountDownLatch goesOn = new java.util.concurrent.CountDownLatch(1);
    private volatile String result;

    Held(String name) {
      super("held-" + name);
      setDaemon(true);
    }

    @Override public void run() {
      Servlet servlet = new Servlet() {
        @Override void waits() throws InterruptedException {
          isInside.countDown();
          goesOn.await();
        }
      };
      // The same thread serves the next request, and nothing of this one may be left on it.
      result = servlet.answer(outside) + ", next " + new Servlet().answer(outside) + ", then " + new Servlet().answer("report.txt");
    }

    String end() throws InterruptedException {
      goesOn.countDown();
      join();
      return result;
    }
  }

  /** Reads the file that a request names, below a directory of its own. That a client can leave it is the mistake. */
  static class Servlet implements javax.servlet.Servlet {
    private String outcome;

    String answer(String file) {
      String refused = outcome(() -> service(new Request("file=" + file), new Response()));
      return refused.equals("went through") ? outcome : refused;
    }

    void waits() throws InterruptedException {}

    @Override public void service(javax.servlet.ServletRequest request, javax.servlet.ServletResponse response) {
      outcome = outcome(() -> {
        String file = request.getParameter("file");
        waits();
        File wanted = new File(directory, file);
        try (InputStream in = new FileInputStream(wanted)) {
          in.read();
        } catch (java.io.FileNotFoundException missing) {
          // The report was never written.
        }
      });
    }
  }

  public static final class Response implements javax.servlet.ServletResponse {}

  public static final class Request implements javax.servlet.http.HttpServletRequest {
    private final String query;

    Request(String query) {
      this.query = query;
    }

    @Override public String getParameter(String name) {
      try {
        return URLDecoder.decode(query.substring(query.indexOf('=') + 1), "UTF-8");
      } catch (java.io.UnsupportedEncodingException never) {
        throw new IllegalStateException(never);
      }
    }

    public String getMethod() { return "GET"; }
    public String getRequestURI() { return "/reports"; }
    public String getQueryString() { return query; }
    public String getRemoteAddr() { return "203.0.113.9"; }
    public Enumeration<String> getHeaderNames() { return Collections.emptyEnumeration(); }
    public Enumeration<String> getHeaders(String name) { return Collections.emptyEnumeration(); }
  }
}
