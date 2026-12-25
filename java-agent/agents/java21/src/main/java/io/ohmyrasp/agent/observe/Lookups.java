package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;

/**
 * The hosts that this thread looked up last for the request it serves. An address does not show the name it was found by, and
 * somebody may have written the same address in another way, such as {@code 2130706433} for {@code 127.0.0.1}.
 */
public final class Lookups {
  private static final int KEPT = 8;
  private static final ThreadLocal<Lookups> LAST = new ThreadLocal<>();

  private final String[] hosts = new String[KEPT];
  private final InetAddress[][] addresses = new InetAddress[KEPT][];
  private int next;
  private SocketAddress judged;

  private Lookups() {}

  private static Lookups own() {
    Lookups own = LAST.get();
    if (own == null) LAST.set(own = new Lookups());
    return own;
  }

  public static void found(String host, InetAddress[] found) {
    if (host == null || found == null || !OhMyRaspHooks.currentRequest().active()) return;
    Lookups own = own();
    own.hosts[own.next] = host;
    own.addresses[own.next] = found;
    own.next = (own.next + 1) % KEPT;
  }

  /** The request is answered. */
  static void forget() {
    LAST.remove();
  }

  /** The host as somebody wrote it. */
  static String nameOf(InetSocketAddress target) {
    String host = target.getHostString();
    Lookups own = LAST.get();
    if (own == null || target.getAddress() == null || !host.equals(target.getAddress().getHostAddress())) return host;
    for (int back = 1; back <= KEPT; back++) {
      int at = (own.next - back + KEPT) % KEPT;
      if (own.hosts[at] == null) break;
      for (InetAddress address : own.addresses[at]) if (address.equals(target.getAddress())) return own.hosts[at];
    }
    return host;
  }

  /** The connection to {@code target} that this thread is about to open was judged with everything known about it. */
  public static void judged(SocketAddress target) {
    own().judged = target;
  }

  static boolean wasJudged(SocketAddress target) {
    Lookups own = LAST.get();
    if (own == null || own.judged != target) return false;
    own.judged = null;
    return true;
  }
}
