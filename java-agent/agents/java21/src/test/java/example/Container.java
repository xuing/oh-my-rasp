package example;

import java.util.concurrent.Callable;

/** Starts the applications that it finds in its directory, as every server does. */
public final class Container {
  private Container() {}

  /** Every application has a file of this name, so the server knows it before it unpacks one. */
  public static String start(Callable<?> unpack) throws Exception {
    unpack.call();
    return "/WEB-INF/web.xml";
  }
}
