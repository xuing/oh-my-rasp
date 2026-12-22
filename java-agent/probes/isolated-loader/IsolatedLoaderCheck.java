import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/** Define the same instrumentable class in an isolating loader and in an ordinary delegating loader. */
public final class IsolatedLoaderCheck {
  public static void main(String[] args) throws Exception {
    if (!System.getProperty("ohmyrasp.agent.state", "").startsWith("installed:")) {
      throw new AssertionError("expected an installed agent");
    }
    byte[] bytes = Files.readAllBytes(Paths.get(args[0]));

    IsolatingLoader isolated = new IsolatingLoader();
    instantiate(isolated.define(bytes));
    instantiate(new DelegatingLoader().define(bytes));
    System.out.println("isolated-loader: both constructors ran");
  }

  private static void instantiate(Class<?> type) throws Exception {
    type.getConstructor(String.class).newInstance("/catalog/book");
  }

  private static class DelegatingLoader extends ClassLoader {
    DelegatingLoader() {
      super(IsolatedLoaderCheck.class.getClassLoader());
    }

    Class<?> define(byte[] bytes) {
      return defineClass("org.jaxen.BaseXPath", bytes, 0, bytes.length);
    }
  }

  private static final class IsolatingLoader extends ClassLoader {
    IsolatingLoader() {
      super(IsolatedLoaderCheck.class.getClassLoader());
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
      if (!name.startsWith("java.") && !name.startsWith("javax.")
          && !name.startsWith("jdk.") && !name.startsWith("sun.")) {
        throw new ClassNotFoundException(name);
      }
      return super.loadClass(name, resolve);
    }

    Class<?> define(byte[] bytes) {
      return defineClass("org.jaxen.BaseXPath", bytes, 0, bytes.length);
    }
  }
}
