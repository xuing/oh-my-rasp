import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Scanner;
import java.util.concurrent.CountDownLatch;

/**
 * An application for the launcher probe: {@code LauncherCheck request|plain [attach AGENT-JAR...]}. It always
 * prints that it ran. With "attach" it loads each AGENT-JAR into its own JVM (agentmain), all at once from
 * one thread each. "touch-hooks-then-attach" first calls the agent's hooks class through the system class
 * loader (the agent JAR must be on the class path), then attaches as "attach" does. It prints the published
 * ohmyrasp.agent.state property. Given "request", it then reads the file that its input names, inside a
 * request that names it too, and prints whether the agent refused.
 */
public class LauncherCheck {
  public static void main(String[] args) throws Exception {
    System.out.println("launcher-check: application ran");
    if (args.length > 1) {
      if (args[1].equals("touch-hooks-then-attach")) {
        // A hook of the system class loader's copy of the agent, before the agent starts: it does nothing, but
        // the agent's classes are now defined twice.
        Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks")
            .getMethod("beforeRead", Object.class).invoke(null, "report.txt");
      }
      attachAll(Arrays.copyOfRange(args, 2, args.length));
    }
    System.out.println("launcher-check: published state=" + System.getProperty("ohmyrasp.agent.state"));
    if (!args[0].equals("request")) {
      return;
    }
    String file = new Scanner(System.in).nextLine();
    boolean blocked = false;
    try (FakeRequest request = new FakeRequest(file)) {
      Files.readAllBytes(Paths.get(file));
    } catch (Exception e) {
      if (!FakeRequest.isRefusal(e)) {
        throw e;
      }
      blocked = true;
    }
    System.out.println("launcher-check: blocked=" + blocked);
  }

  /** Attaches every JAR from its own thread, released together, and waits for all of them. */
  private static void attachAll(final String[] agentJars) throws Exception {
    final CountDownLatch ready = new CountDownLatch(agentJars.length);
    final Exception[] failures = new Exception[agentJars.length];
    Thread[] threads = new Thread[agentJars.length];
    for (int i = 0; i < agentJars.length; i++) {
      final int index = i;
      threads[i] = new Thread(new Runnable() {
        @Override
        public void run() {
          try {
            ready.countDown();
            ready.await();
            attach(agentJars[index]);
          } catch (Exception e) {
            failures[index] = e;
          }
        }
      });
      threads[i].start();
    }
    for (int i = 0; i < threads.length; i++) {
      threads[i].join();
      if (failures[i] != null) {
        throw failures[i];
      }
    }
  }

  /** Self-attach through the attach API, by reflection so the fixture compiles on every JDK. */
  private static void attach(String agentJar) throws Exception {
    String name = ManagementFactory.getRuntimeMXBean().getName();
    Class<?> vmClass = Class.forName("com.sun.tools.attach.VirtualMachine");
    Object vm = vmClass.getMethod("attach", String.class).invoke(null, name.substring(0, name.indexOf('@')));
    try {
      Method load = vmClass.getMethod("loadAgent", String.class);
      load.invoke(vm, agentJar);
    } finally {
      vmClass.getMethod("detach").invoke(vm);
    }
    System.out.println("launcher-check: attached");
  }
}
