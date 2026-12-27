import java.io.PrintStream;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Set;

/**
 * A probe agent that starts the agent JAR on the class path through its entry class, with a standard error that throws
 * when the agent says that it has started. By then it has registered its transformer and rewritten the loaded classes.
 * The start must undo itself. It prints how many transformers were added and how many of them are still registered,
 * whether classes were rewritten and all of these got their own bytecode back, the agent threads left, and whether the
 * hooks are on.
 */
public class FlakyInstrumentationAgent {
  /** The program loads it at the last moment. The agent changes every class loader. */
  static class Late extends ClassLoader {
    @Override public Class<?> loadClass(String name) throws ClassNotFoundException {
      return super.loadClass(name);
    }
  }

  public static void premain(String agentArgs, final Instrumentation real) throws Exception {
    final int[] added = new int[1];
    final Set<Object> registered = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
    final Object[] transformer = new Object[1];
    final Set<String> restored = new HashSet<String>();
    System.setErr(new PrintStream(System.err, true) {
      @Override public void println(String line) {
        if (line.startsWith("[OHMYRASP] agent started")) {
          new Late();
          System.setErr(new PrintStream(out, true));
          throw new IllegalStateException("the probe stops the start after it rewrote classes");
        }
        super.println(line);
      }
    });
    Instrumentation flaky = (Instrumentation) Proxy.newProxyInstance(FlakyInstrumentationAgent.class.getClassLoader(),
        new Class<?>[] {Instrumentation.class}, new InvocationHandler() {
          public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            Object result;
            try {
              result = method.invoke(real, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
            if (name.equals("addTransformer")) {
              added[0]++;
              registered.add(transformer[0] = args[0]);
            } else if (name.equals("removeTransformer")) {
              registered.remove(args[0]);
            } else if (name.equals("retransformClasses") && registered.isEmpty()) {
              for (Class<?> each : (Class<?>[]) args[0]) restored.add(each.getName().replace('.', '/'));
            }
            return result;
          }
        });
    // The agent JAR is on the class path: its entry, like that of any -javaagent, comes from the system class loader.
    Class.forName("io.ohmyrasp.agent.launch.AgentEntry", true, ClassLoader.getSystemClassLoader())
        .getMethod("premain", String.class, Instrumentation.class).invoke(null, "", flaky);
    Object active = Class.forName("io.ohmyrasp.agent.hook.HookActivation", false, null).getMethod("active").invoke(null);
    Set<?> rewritten = (Set<?>) transformer[0].getClass().getMethod("rewritten").invoke(transformer[0]);
    System.out.println("flaky: transformers added=" + added[0] + " left=" + registered.size() + ", classes rewritten="
        + rewritten.contains(Late.class.getName().replace('.', '/')) + " restored=" + restored.containsAll(rewritten) + ", threads left=" + threadsLeft() + ", hooks active=" + active);
  }

  /** The agent threads still alive two seconds after the start failed: a stopped worker needs a moment to end. */
  private static int threadsLeft() throws InterruptedException {
    long deadline = System.nanoTime() + 2000000000L;
    while (true) {
      int left = 0;
      for (Thread thread : Thread.getAllStackTraces().keySet()) {
        if (thread.getName().startsWith("ohmyrasp-") && thread.isAlive()) {
          left++;
        }
      }
      if (left == 0 || System.nanoTime() > deadline) {
        return left;
      }
      Thread.sleep(20);
    }
  }
}
