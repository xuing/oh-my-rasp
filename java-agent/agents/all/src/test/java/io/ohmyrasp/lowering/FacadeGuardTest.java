package io.ohmyrasp.lowering;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.Type;

/** A failure of the agent ends in the method that a hook called. What is meant to stop the program goes on. */
public class FacadeGuardTest {
  /** The changed class comes from another loader, so what it uses here has to be public. */
  public static final List<String> HEARD = new ArrayList<>();

  /** What stops the program. */
  public static final class Refused extends RuntimeException {
    private static final long serialVersionUID = 1;
  }

  /** Stands for the class that hears of failures. */
  public static final class Findings {
    public static void failed(String hook, Throwable failure) {
      if (failure instanceof Refused refused) throw refused;
      HEARD.add(hook + ' ' + failure.getClass().getSimpleName());
    }
  }

  /** Stands for the methods that hooks call. */
  public static final class Facade {
    public static void beforeRead(Object path) { if (path != null) HEARD.add(path.toString()); }
    public static void afterReceive(int count, long at, byte[] buffer, double share, float rest, Object[] more, boolean last) { buffer[count] = (byte) (at + share + rest); }
    public static void beforeStart(String program) {
      try {
        HEARD.add("starts " + Integer.parseInt(program));
      } catch (NumberFormatException itself) {
        HEARD.add("starts " + program);
      }
    }
    public static Object enterRequest(Object request) { return request.toString(); }
    public static void installPolicy(Object policy) { HEARD.add(policy.toString()); }
  }

  @BeforeEach
  void forget() {
    HEARD.clear();
  }

  private static Object call(String name, Object... arguments) throws Throwable {
    byte[] file;
    try (InputStream in = Facade.class.getResourceAsStream("/" + Type.getInternalName(Facade.class) + ".class")) {
      file = FacadeGuard.guard(in.readAllBytes(), Type.getInternalName(Findings.class));
    } catch (IOException unreadable) {
      throw new AssertionError(unreadable);
    }
    var loader = new ClassLoader(FacadeGuardTest.class.getClassLoader()) {
      Class<?> facade() {
        return defineClass(Facade.class.getName(), file, 0, file.length);
      }
    };
    for (Method each : loader.facade().getMethods()) {
      if (!each.getName().equals(name)) continue;
      try {
        return each.invoke(null, arguments);
      } catch (InvocationTargetException thrown) {
        throw thrown.getCause();
      }
    }
    throw new AssertionError(name);
  }

  /** An object of the program that fails when somebody asks it. */
  private static Object failing(Throwable failure) {
    return new Object() {
      @Override
      public String toString() {
        return FacadeGuardTest.<RuntimeException>thrown(failure);
      }
    };
  }

  @SuppressWarnings("unchecked")
  private static <T extends Throwable> String thrown(Throwable failure) throws T {
    throw (T) failure;
  }

  @Test
  void aFailureOfAnyKindEndsThere() throws Throwable {
    call("beforeRead", failing(new IllegalStateException()));
    call("beforeRead", failing(new NoClassDefFoundError()));
    call("beforeRead", failing(new IOException()));
    call("afterReceive", 9, 1L, new byte[1], 2.0, 3f, new Object[0], true);
    assertEquals(List.of("beforeRead IllegalStateException", "beforeRead NoClassDefFoundError", "beforeRead IOException",
        "afterReceive ArrayIndexOutOfBoundsException"), HEARD);
  }

  @Test
  void whatStopsTheProgramGoesOn() {
    assertThrows(Refused.class, () -> call("beforeRead", failing(new Refused())));
    assertEquals(List.of(), HEARD);
  }

  @Test
  void whatWorksDoesTheSameAsBefore() throws Throwable {
    call("beforeRead", "/srv/a");
    call("beforeRead", new Object[] {null});
    call("beforeStart", "ls");
    call("beforeStart", "7");
    byte[] buffer = new byte[1];
    call("afterReceive", 0, 1L, buffer, 2.0, 3f, null, false);
    assertEquals(List.of("/srv/a", "starts ls", "starts 7"), HEARD);
    assertEquals(6, buffer[0]);
  }

  /** These know themselves what to return, and the tests want to hear why a policy cannot be installed. */
  @Test
  void theOthersAreLeftAlone() {
    assertInstanceOf(NullPointerException.class, assertThrows(Throwable.class, () -> call("enterRequest", new Object[] {null})));
    assertInstanceOf(NullPointerException.class, assertThrows(Throwable.class, () -> call("installPolicy", new Object[] {null})));
  }
}
