import java.lang.instrument.Instrumentation;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

/**
 * A probe agent that starts the agent JAR on the class path through its entry class, with an Instrumentation that
 * works until the agent has registered its transformer and rewritten a loaded class, and then throws. The start
 * must undo itself. It prints how many transformers were added and how many of them are still registered, how many
 * classes were rewritten and how many of them were given back their own bytecode, the agent threads left, and
 * whether the hooks are on.
 */
public class FlakyInstrumentationAgent {
  public static void premain(String agentArgs, final Instrumentation real) throws Exception {
    final int[] added = new int[1];
    final Set<Object> registered = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
    final int[] rewritten = new int[1];
    final int[] restored = new int[1];
    Instrumentation flaky = (Instrumentation) Proxy.newProxyInstance(FlakyInstrumentationAgent.class.getClassLoader(),
        new Class<?>[] {Instrumentation.class}, new InvocationHandler() {
          public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            if (name.equals("isModifiableClass") && rewritten[0] == 1) {
              throw new IllegalStateException("the probe stops the start after one rewritten class");
            }
            Object result;
            try {
              result = method.invoke(real, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
            if (name.equals("addTransformer")) {
              added[0]++;
              registered.add(args[0]);
            } else if (name.equals("removeTransformer")) {
              registered.remove(args[0]);
            } else if (name.equals("retransformClasses")) {
              (registered.isEmpty() ? restored : rewritten)[0]++;
            }
            return result;
          }
        });
    // The agent JAR is on the class path: its entry, like that of any -javaagent, comes from the system class loader.
    Class.forName("io.ohmyrasp.agent.launch.AgentEntry", true, ClassLoader.getSystemClassLoader())
        .getMethod("premain", String.class, Instrumentation.class).invoke(null, "", flaky);
    Object active = Class.forName("io.ohmyrasp.agent.hook.HookActivation", false, null).getMethod("active").invoke(null);
    System.out.println("flaky: transformers added=" + added[0] + " left=" + registered.size() + ", classes rewritten="
        + rewritten[0] + " restored=" + restored[0] + ", threads left=" + threadsLeft() + ", hooks active=" + active);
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
