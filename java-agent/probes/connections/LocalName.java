import java.net.InetAddress;
import java.net.UnknownHostException;
import sun.net.spi.nameservice.NameService;
import sun.net.spi.nameservice.NameServiceDescriptor;

/** Gives every host name the address of this machine, on Java 8. Later ones have jdk.net.hosts.file for that. */
public final class LocalName implements NameServiceDescriptor, NameService {
    @Override public String getType() { return "probe"; }
    @Override public String getProviderName() { return "name"; }
    @Override public NameService createNameService() { return this; }

    @Override public InetAddress[] lookupAllHostAddr(String host) throws UnknownHostException {
        if (!host.matches("[a-zA-Z0-9.-]+")) throw new UnknownHostException(host);
        return new InetAddress[] {InetAddress.getByAddress(host, new byte[] {127, 0, 0, 1})};
    }

    @Override public String getHostByAddr(byte[] address) throws UnknownHostException {
        throw new UnknownHostException();
    }
}
