package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;

/** What a URL says about where it leads. */
public final class Address {
  /** Schemes that ask a server for a document, which is what a program that fetches a URL expects. */
  private static final List<String> EXPECTED = List.of("http", "https", "ws", "wss");

  private Address() {}

  /**
   * Whether {@code part} makes the program speak a protocol that does not ask a server for a document. It has to say with
   * whom, or about which file. The name of a protocol alone turns up in many texts.
   */
  static boolean choosesProtocol(String url, Part part) {
    int scheme = url.indexOf(':');
    if (scheme <= 1 || isOrdinary(url) || !part.covers(0, scheme + 1)) return false;
    return host(url).isEmpty() ? Places.choosesFile(url, part) : choosesHost(url, part);
  }

  /**
   * Where the connection goes: the address that the host resolved to, or the host itself while that is not known. A single
   * word stays a word, because only the network's own list of names knows it, so it says no more than which service is meant.
   */
  static String destination(String url, String resolved) {
    String host = host(url);
    return resolved != null && host.indexOf('.') > 0 ? resolved : host;
  }

  /** Whether the location is fetched the way documents are. */
  static boolean isOrdinary(String url) {
    int scheme = url.indexOf(':');
    return scheme > 0 && EXPECTED.contains(url.substring(0, scheme).toLowerCase(Locale.ROOT));
  }

  /** Whether the location is on another machine. */
  static boolean isRemote(String location) {
    String clean = location.startsWith("jar:") ? location.substring(4) : location;
    if (clean.startsWith("\\\\")) return true;
    int scheme = clean.indexOf("://");
    return scheme > 0 && !clean.regionMatches(true, 0, "file", 0, scheme) && !host(clean).isEmpty()
        || clean.regionMatches(true, 0, "file://", 0, 7) && !host(clean).isEmpty() && !host(clean).equals("localhost");
  }

  /**
   * Whether the part decides which machine a URL leads to: it writes all of the host. A word may be a host's name by chance,
   * and a request that says {@code localhost:3000} did not ask for {@code localhost:9200}.
   */
  static boolean choosesHost(String url, Part part) {
    String host = host(url);
    int from = hostStart(url);
    int to = from + host.length();
    if (host.isEmpty() || !part.covers(from, to) || part.isWordOf(url) && !isInside(host)) return false;
    if (part.known() == null) return true;
    int at = part.known().indexOf(url.substring(part.from(), part.to()));
    String port = at < 0 ? "" : port(part.known(), at + to - part.from());
    return port.isEmpty() || port.equals(port(url, to));
  }

  /** The port that follows a host which ends at {@code end}, or nothing. */
  private static String port(String text, int end) {
    if (end >= text.length() || text.charAt(end) != ':') return "";
    int to = end + 1;
    while (to < text.length() && Character.isDigit(text.charAt(to))) to++;
    return text.substring(end + 1, to);
  }

  static String host(String url) {
    int from = hostStart(url);
    if (from < url.length() && url.charAt(from) == '[') {
      int end = url.indexOf(']', from);
      return end < 0 ? url.substring(from) : url.substring(from, end + 1);
    }
    int to = from;
    while (to < url.length() && "/?#\\:".indexOf(url.charAt(to)) < 0) to++;
    return url.substring(from, to);
  }

  private static int hostStart(String url) {
    if (url.startsWith("\\\\")) return 2;
    int from = url.indexOf("://");
    if (from < 0) return url.length();
    from += 3;
    int end = from;
    int user = -1;
    while (end < url.length() && "/?#\\".indexOf(url.charAt(end)) < 0) {
      if (url.charAt(end) == '@') user = end;
      end++;
    }
    return user < 0 ? from : user + 1;
  }

  /** Whether the host is this machine, or an address that only this machine or its hoster answers. */
  public static boolean isInside(String host) {
    String name = host.toLowerCase(Locale.ROOT);
    if (name.startsWith("[")) name = name.substring(1, name.length() - (name.endsWith("]") ? 1 : 0));
    if (name.endsWith(".")) name = name.substring(0, name.length() - 1);
    if (name.equals("localhost") || name.endsWith(".localhost") || name.equals("metadata.google.internal")) return true;
    if (name.indexOf(':') >= 0) {
      if (name.equals("::1") || name.equals("::") || name.startsWith("fe80:") || name.startsWith("fd00:ec2:")) return true;
      int last = name.lastIndexOf(':');
      return name.startsWith("::") && isInside(name.substring(last + 1));
    }
    long number = number(name);
    if (number < 0) return false;
    int first = (int) (number >>> 24);
    return first == 0 || first == 127 || isHosters(name);
  }

  /** Whether the host is an address and not a name. */
  public static boolean isNumeric(String host) {
    return host.startsWith("[") || number(host) >= 0;
  }

  /** Whether hosters answer this address with what they keep for the machine. */
  static boolean isHosters(String host) {
    long number = number(host);
    return number >>> 16 == 0xA9FE || number == 0x646464C8L || host.equalsIgnoreCase("metadata.google.internal");
  }

  /** Whether the address belongs to a private network. */
  public static boolean isPrivate(String host) {
    String name = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    if (name.indexOf(':') >= 0) {
      int last = name.lastIndexOf(':');
      return name.regionMatches(true, 0, "fc", 0, 2) || name.regionMatches(true, 0, "fd", 0, 2)
          || name.startsWith("::") && isPrivate(name.substring(last + 1));
    }
    long number = number(name);
    return number >= 0 && (number >>> 24 == 10 || number >>> 20 == 0xAC1 || number >>> 16 == 0xC0A8 || number >>> 22 == 0x191);
  }

  /** An IPv4 address in any of the ways a resolver accepts, as a number, or -1. */
  private static long number(String host) {
    String[] fields = host.split("\\.", -1);
    if (fields.length > 4) return -1;
    long number = 0;
    for (int i = 0; i < fields.length; i++) {
      long field;
      try {
        String digits = fields[i];
        field = digits.startsWith("0x") ? Long.parseLong(digits.substring(2), 16)
            : digits.length() > 1 && digits.startsWith("0") ? Long.parseLong(digits, 8) : Long.parseLong(digits);
      } catch (NumberFormatException notANumber) {
        return -1;
      }
      int bits = i == fields.length - 1 ? 8 * (5 - fields.length) : 8;
      if (field < 0 || field >= 1L << bits) return -1;
      number = number << bits | field;
    }
    return number;
  }
}
