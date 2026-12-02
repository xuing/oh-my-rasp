import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.rmi.Remote;
import java.rmi.RemoteException;
import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.RMIServerSocketFactory;
import java.rmi.server.UnicastRemoteObject;

/** A fixed, read-only report service. Both its socket and the registry's socket bind only to loopback. */
public final class RegistryReports {
  public interface Report extends Remote {
    String title() throws RemoteException;
    String schemaName(Class<?> schema) throws RemoteException;
  }

  private static final class Weekly implements Report {
    private volatile int schemaCalls;
    public String title() { return "weekly"; }
    public String schemaName(Class<?> schema) {
      schemaCalls++;
      return schema.getName();
    }
  }

  private static final class Loopback implements RMIServerSocketFactory {
    int port;

    public ServerSocket createServerSocket(int requested) throws IOException {
      ServerSocket listener = new ServerSocket(requested, 8, InetAddress.getByName("127.0.0.1"));
      port = listener.getLocalPort();
      return listener;
    }
  }

  public static void main(String[] args) throws Exception {
    if (args[0].startsWith("schema-")) {
      checkSchema("schema-deny".equals(args[0]));
    } else {
      System.out.println(run(true, "deny".equals(args[0])));
    }
  }

  // Only Class literals cross this read-only schema RPC. No instance of the represented class is constructed.
  private static void checkSchema(boolean expectDenial) throws Exception {
    System.setProperty("java.rmi.server.hostname", "127.0.0.1");
    Weekly report = new Weekly();
    Report stub = (Report) UnicastRemoteObject.exportObject(report, 0, null, new Loopback());
    try {
      if (!"java.lang.String".equals(stub.schemaName(String.class))) throw new AssertionError("normal schema");
      try {
        String name = stub.schemaName(ClassLoader.class);
        if (expectDenial || !ClassLoader.class.getName().equals(name)) throw new AssertionError(name);
      } catch (RemoteException | RuntimeException failure) {
        if (!expectDenial) throw failure;
      }
      if (report.schemaCalls != (expectDenial ? 1 : 2)) throw new AssertionError("unexpected receiver calls");
      if (!"weekly".equals(stub.title())) throw new AssertionError("receiver unavailable after schema request");
    } finally {
      UnicastRemoteObject.unexportObject(report, true);
    }
  }

  public static String lookup() throws Exception { return run(false, false); }
  public static String register() throws Exception { return run(true, false); }

  private static String run(boolean remoteRegistration, boolean expectDenial) throws Exception {
    System.setProperty("java.rmi.server.hostname", "127.0.0.1");
    Loopback listener = new Loopback();
    Registry local = LocateRegistry.createRegistry(0, null, listener);
    try {
      Weekly report = new Weekly();
      Report stub = (Report) UnicastRemoteObject.exportObject(report, 0, null, new Loopback());
      try {
        Registry client = LocateRegistry.getRegistry("127.0.0.1", listener.port);
        Registry destination = remoteRegistration ? client : local;
        for (String operation : new String[]{"bind", "rebind"}) {
          try {
            if ("bind".equals(operation)) destination.bind("report", stub);
            else destination.rebind("report", stub);
            if (expectDenial) throw new AssertionError(operation + " unexpectedly succeeded");
          } catch (SecurityException denied) {
            if (!expectDenial || local.list().length != 0) throw denied;
          }
        }
        if (expectDenial) return "denied";
        String title = ((Report) client.lookup("report")).title();
        if (!"weekly".equals(title)) throw new AssertionError(title);
        return title;
      } finally {
        UnicastRemoteObject.unexportObject(report, true);
      }
    } finally {
      UnicastRemoteObject.unexportObject(local, true);
    }
  }
}
