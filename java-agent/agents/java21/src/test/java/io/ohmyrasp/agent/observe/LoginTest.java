package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import io.ohmyrasp.agent.core.Request.Caller;
import java.io.IOException;
import java.lang.reflect.Field;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.context.SecurityContextHolder;

/** The agent asks the program who is logged in while the program works. A server runs many programs. */
class LoginTest {
  private static final String HOLDER = SecurityContextHolder.class.getName();
  private final ClassLoader before = Thread.currentThread().getContextClassLoader();

  /** One application, with a login class of its own. */
  private static final class Application extends ClassLoader {
    private boolean isAsked;

    Application(ClassLoader parent) {
      super(parent);
    }

    Class<?> defines(String name) throws IOException {
      try (var file = SecurityContextHolder.class.getResourceAsStream('/' + name.replace('.', '/') + ".class")) {
        byte[] bytes = file.readAllBytes();
        Login.defined(this, name.replace('.', '/'));
        return defineClass(name, bytes, 0, bytes.length);
      }
    }

    /** @param isRight whether the password was */
    Application login(boolean isRight) throws ReflectiveOperationException, IOException {
      Class<?> holder = defines(HOLDER);
      defines(HOLDER + "$Context");
      Class<?> token = defines(HOLDER + "$UsernamePasswordAuthenticationToken");
      holder.getField("login").set(null, token.getConstructor(boolean.class).newInstance(isRight));
      return this;
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
      if (isAsked) fail("asked for " + name);
      return super.loadClass(name, resolve);
    }

    /** From now on it may not be asked for anything. */
    Application asIs() {
      isAsked = true;
      return this;
    }
  }

  @AfterEach
  void restore() {
    Thread.currentThread().setContextClassLoader(before);
  }

  private static Caller callerIn(ClassLoader program) {
    Thread.currentThread().setContextClassLoader(program);
    return Login.caller(null);
  }

  /** A loader takes locks and opens files to find a class. With those it comes back to us, or waits for somebody who does. */
  @Test
  void noLoaderHasToLookForALogin() {
    assertEquals(Caller.NOT_KNOWN, callerIn(new Application(null).asIs()));
  }

  /** Many programs have the library only for its passwords, and let people in by themselves. It says of everybody that it does not know him. */
  @Test
  void aLoginThatNeverLetAnybodyInKnowsNothingOfTheOthers() throws Exception {
    Field keepers = Login.class.getDeclaredField("KEEPERS");
    keepers.setAccessible(true);
    for (Object keeper : (List<?>) keepers.get(null)) {
      Field isUsed = keeper.getClass().getDeclaredField("isUsed");
      isUsed.setAccessible(true);
      isUsed.set(keeper, false);
    }
    Application guest = new Application(null).login(false);
    assertEquals(Caller.NOT_KNOWN, callerIn(guest));
    Application member = new Application(null).login(true);
    assertEquals(Caller.LET_IN, callerIn(member));
    assertEquals(Caller.STRANGER, callerIn(guest));
    // Where a thread belongs to no application, the login of any is asked.
    for (Application each : List.of(guest, member)) Class.forName(HOLDER, false, each).getField("login").set(null, null);
  }

  @Test
  void everyApplicationHasItsOwnLogin() throws Exception {
    Application one = new Application(null).login(true);
    Application other = new Application(null).login(false);
    assertEquals(Caller.LET_IN, callerIn(one));
    assertEquals(Caller.STRANGER, callerIn(other));
    assertEquals(Caller.LET_IN, callerIn(new Application(one).asIs()));
    // Its methods are known now, and nothing is looked for any more.
    assertEquals(Caller.STRANGER, callerIn(other.asIs()));
  }
}
