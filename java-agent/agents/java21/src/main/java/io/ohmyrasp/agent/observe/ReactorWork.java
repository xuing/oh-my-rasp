package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.hook.HookActivation;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

/**
 * Reactor does the work for one request in many threads. When a program wants it, Reactor takes values of the threads
 * along, which others name to a library that both know. The agent names the message that a thread is busy with.
 */
public final class ReactorWork {
  private static final Object KEY = new Object();

  /** The methods of the copy of the library that a class belongs to, or null when that takes nothing along. */
  private static final ClassValue<ReactorWork> LIBRARIES = new ClassValue<>() {
    @Override
    protected ReactorWork computeValue(Class<?> publisher) {
      try {
        return new ReactorWork(publisher.getClassLoader());
      } catch (ReflectiveOperationException | LinkageError | RuntimeException older) {
        return null;
      }
    }
  };

  private final Method isWanted;
  private final Method contextOf;
  private final Method contextWrite;

  private ReactorWork(ClassLoader loader) throws ReflectiveOperationException {
    isWanted = loader.loadClass("reactor.core.publisher.Hooks").getMethod("isAutomaticContextPropagationEnabled");
    contextOf = loader.loadClass("reactor.util.context.Context").getMethod("of", Object.class, Object.class);
    contextWrite = loader.loadClass("reactor.core.publisher.Mono").getMethod("contextWrite", loader.loadClass("reactor.util.context.ContextView"));
    Class<?> value = loader.loadClass("io.micrometer.context.ThreadLocalAccessor");
    Class<?> registry = loader.loadClass("io.micrometer.context.ContextRegistry");
    Object message = Proxy.newProxyInstance(value.getClassLoader(), new Class<?>[] {value}, new Message());
    registry.getMethod("registerThreadLocalAccessor", value).invoke(registry.getMethod("getInstance").invoke(null), message);
  }

  /** @return {@code work}, which the program does for the message that this thread has read, and which takes it along */
  public static Object withMessage(Object work) {
    Arrival message = Arrivals.here();
    ReactorWork library = message == null || work == null ? null : LIBRARIES.get(work.getClass());
    try {
      if (library == null || !Boolean.TRUE.equals(library.isWanted.invoke(null))) return work;
      return library.contextWrite.invoke(work, library.contextOf.invoke(null, KEY, message));
    } catch (ReflectiveOperationException | RuntimeException unusual) {
      return work;
    }
  }

  /** How the library asks for the message of a thread and gives it to another. */
  private static final class Message implements InvocationHandler {
    @Override
    public Object invoke(Object self, Method method, Object[] given) {
      switch (method.getName()) {
        case "key": return KEY;
        case "getValue": return HookActivation.inactive() ? null : Arrivals.here();
        case "setValue":
        case "restore":
        case "reset":
          Arrivals.goOn(given == null ? null : (Arrival) given[0]);
          return null;
        case "equals": return self == given[0];
        case "hashCode": return System.identityHashCode(self);
        default: return "the message that a thread is busy with, for OhMyRASP";
      }
    }
  }
}
