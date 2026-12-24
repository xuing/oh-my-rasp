package io.ohmyrasp.agent.platform;

import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.lang.reflect.Proxy;

/**
 * Called by the code {@link Jdk8Platform} weaves into {@code ObjectInputStream}, with the class the stream has just
 * resolved. It asks about the same classes, in the same order, as the filter check of Java 9 and later: a class
 * descriptor's class, and for a proxy descriptor each interface and then the proxy class.
 */
public final class Jdk8SerialChecks {
  private Jdk8SerialChecks() {}

  public static void resolved(Class<?> serialClass, ObjectInputStream stream) throws InvalidClassException {
    if (serialClass == null || serialClass.isArray()) return;
    if (SerialClassChecks.rejects(serialClass, stream)) throw rejected();
  }

  public static void proxyResolved(Class<?> proxy, ObjectInputStream stream) throws InvalidClassException {
    if (proxy == null || !Proxy.isProxyClass(proxy)) return;
    Class<?>[] interfaces = proxy.getInterfaces();
    for (int i = 0; i < interfaces.length; i++) {
      if (SerialClassChecks.rejects(interfaces[i], stream)) throw rejected();
    }
    if (SerialClassChecks.rejects(proxy, stream)) throw rejected();
  }

  /** What the JDK's own filter check throws for a rejected class. */
  private static InvalidClassException rejected() {
    return new InvalidClassException("filter status: REJECTED");
  }
}
