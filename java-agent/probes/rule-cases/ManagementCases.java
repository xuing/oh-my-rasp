import java.lang.management.ManagementFactory;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.*;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import javax.management.*;
import javax.naming.Context;
import javax.security.auth.Subject;
import javax.security.auth.callback.*;
import javax.security.auth.login.*;
import com.sun.security.auth.module.JndiLoginModule;

/** Isolated management operations. The MBean only opens its own staged file or returns a label. */
public final class ManagementCases {
  public interface ReportMBean {
    String setConfigSource(String label);
    void saveReport(String selected) throws Exception;
  }

  public static final class Report implements ReportMBean {
    private final Path path;
    Report(Path path) { this.path = path; }
    public String setConfigSource(String label) { return label; }
    public void saveReport(String selected) throws Exception {
      // Open for write, without truncating, writing contents, or trusting the management argument as a path.
      try (SeekableByteChannel channel = Files.newByteChannel(path, StandardOpenOption.WRITE)) {
        channel.size();
      }
    }
  }

  static String jmx(String operation, String argument) throws Exception {
    MBeanServer server = ManagementFactory.getPlatformMBeanServer();
    ObjectName name = new ObjectName("reports:type=Fixture");
    server.registerMBean(new Report(Paths.get("fixture.jsp").toAbsolutePath()), name);
    try {
      Object result = server.invoke(name, operation, new Object[]{argument}, new String[]{"java.lang.String"});
      return "returned " + result;
    } finally {
      server.unregisterMBean(name);
    }
  }

  static String directory(String operation) throws Exception {
    if ("local".equals(operation)) {
      String module = System.getProperty("os.name").startsWith("Windows") ? "NTLoginModule" : "UnixLoginModule";
      final AppConfigurationEntry local = new AppConfigurationEntry("com.sun.security.auth.module." + module,
          AppConfigurationEntry.LoginModuleControlFlag.REQUIRED, Collections.<String,Object>emptyMap());
      LoginContext login = new LoginContext("fixture", new Subject(), null, new Configuration() {
        public AppConfigurationEntry[] getAppConfigurationEntry(String name) { return new AppConfigurationEntry[]{local}; }
      });
      login.login();
      try {
        if (login.getSubject().getPrincipals().isEmpty()) throw new AssertionError("missing OS principal");
        return "local login";
      } finally {
        login.logout();
      }
    }
    Map<String, String> options = new HashMap<String, String>();
    options.put("user.provider.url", "ldap://127.0.0.1/empty");
    options.put("group.provider.url", "ldap://127.0.0.1/empty");
    AppConfigurationEntry entry = new AppConfigurationEntry(JndiLoginModule.class.getName(),
        AppConfigurationEntry.LoginModuleControlFlag.REQUIRED, options);
    if ("declare".equals(operation)) return entry.getLoginModuleName();
    if (!"login".equals(operation)) throw new IllegalArgumentException(operation);
    System.setProperty(Context.URL_PKG_PREFIXES, "fixture");
    System.setProperty(Context.INITIAL_CONTEXT_FACTORY, "fixture.ldap.ldapURLContextFactory");
    JndiLoginModule module = new JndiLoginModule();
    module.initialize(new Subject(), callbacks -> {
      for (Callback callback : callbacks) {
        if (callback instanceof NameCallback) ((NameCallback) callback).setName("report");
        if (callback instanceof PasswordCallback) ((PasswordCallback) callback).setPassword("fixture".toCharArray());
      }
    }, Collections.<String,Object>emptyMap(), entry.getOptions());
    return "login " + module.login();
  }
}
