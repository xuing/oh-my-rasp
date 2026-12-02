import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/** Only the legacy callback receives these URI strings. No file or network resource is opened. */
public final class FileCallbackCheck {
  public static void main(String[] args) throws Exception {
    Method read = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks").getMethod("beforeFileRead", String.class);
    for (String operand : new String[]{"https://report.invalid/weekly.txt", "file:///reports/weekly.txt"}) {
      read.invoke(null, operand);
      try (HttpTransportCheck.Scope ignored = new HttpTransportCheck.Scope("main", "other")) {
        read.invoke(null, operand);
      }
      try (HttpTransportCheck.Scope ignored = new HttpTransportCheck.Scope("main", operand)) {
        boolean blocked = false;
        try {
          read.invoke(null, operand);
        } catch (InvocationTargetException error) {
          if (!HttpTransportCheck.blocked(error)) throw error;
          blocked = true;
        }
        if (blocked != "block".equals(args[0])) throw new AssertionError(operand);
      }
    }
  }
}
