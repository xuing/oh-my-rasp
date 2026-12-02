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
  }

  private static final class Weekly implements Report {
    public String title() { return "weekly"; }
  }

  private static final class Loopback implements RMIServerSocketFactory {
    int port;

    public ServerSocket createServerSocket(int requested) throws IOException {
      ServerSocket listener = new ServerSocket(requested, 8, InetAddress.getByName("127.0.0.1"));
      port = listener.getLocalPort();
      return listener;
    }
  }

  public static String lookup() throws Exception {
    System.setProperty("java.rmi.server.hostname", "127.0.0.1");
    Loopback listener = new Loopback();
    Registry local = LocateRegistry.createRegistry(0, null, listener);
    try {
      Weekly report = new Weekly();
      Report stub = (Report) UnicastRemoteObject.exportObject(report, 0, null, new Loopback());
      try {
        local.bind("report", stub);
        Registry client = LocateRegistry.getRegistry("127.0.0.1", listener.port);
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
