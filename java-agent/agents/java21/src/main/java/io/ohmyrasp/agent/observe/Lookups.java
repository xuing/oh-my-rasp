package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import java.lang.ref.WeakReference;
import java.net.InetAddress;
import java.net.InetSocketAddress;

/**
 * The hosts that this thread looked up last for whoever it serves. An address does not show the name it was found by, and
 * somebody may have written the same address in another way, such as {@code 2130706433} for {@code 127.0.0.1}.
 */
public final class Lookups {
  private static final int KEPT = 8;
  private static final ThreadLocal<Lookups> LAST = new ThreadLocal<>();

  private final WeakReference<Sent> served;
  private final String[] hosts = new String[KEPT];
  private final InetAddress[][] addresses = new InetAddress[KEPT][];
  private int next;

  private Lookups(Sent served) {
    this.served = new WeakReference<>(served);
  }

  /** What this thread looked up for whom it serves now, or null when that was nothing. */
  private static Lookups own() {
    Lookups own = LAST.get();
    Sent served = own == null ? null : own.served.get();
    return served != null && served == Operations.sent() ? own : null;
  }

  public static void found(String host, InetAddress[] found) {
    if (host == null || found == null) return;
    Redirects.found(host, found);
    Sent served = Operations.sent();
    if (served == null) return;
    Lookups own = own();
    if (own == null) LAST.set(own = new Lookups(served));
    own.hosts[own.next] = host;
    own.addresses[own.next] = found;
    own.next = (own.next + 1) % KEPT;
  }

  /** The request is answered. */
  static void forget() {
    LAST.remove();
  }

  /** The host as somebody wrote it. */
  static String hostOf(InetSocketAddress target) {
    String host = target.getHostString();
    if (target.getAddress() == null || !host.equals(target.getAddress().getHostAddress())) return host;
    String found = own() instanceof Lookups own ? own.last(host, false) : null;
    return found == null ? host : found;
  }

  /** The name by which this thread found the machine with the address {@code number}, or null. */
  static String nameOf(String number) {
    return own() instanceof Lookups own ? own.last(number, true) : null;
  }

  /** @param isName whether another way to write the number is of no use */
  private String last(String number, boolean isName) {
    for (int back = 1; back <= KEPT; back++) {
      int at = (next - back + KEPT) % KEPT;
      if (hosts[at] == null) break;
      if (isName && Address.isNumeric(hosts[at])) continue;
      for (InetAddress address : addresses[at]) if (address.getHostAddress().equals(number)) return hosts[at];
    }
    return null;
  }
}
