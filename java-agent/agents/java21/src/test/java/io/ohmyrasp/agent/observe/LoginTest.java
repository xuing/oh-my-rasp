package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import io.ohmyrasp.agent.core.Request.Caller;
import java.io.IOException;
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
    Forgotten.logins();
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
