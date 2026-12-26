package io.ohmyrasp.agent.core;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** What a URL says about where it leads. */
public final class Address {
  /** Schemes that ask a server for a document, which is what a program that fetches a URL expects. */
  private static final List<String> EXPECTED = List.of("http", "https", "ws", "wss");
  /** Names for a connection. What the program says there is not decided by them, and every socket has the first one here. */
  private static final List<String> CONNECTIONS = List.of("tcp", "ssl");
  /** So much may stand between the beginning of a URL and its host. */
  private static final int FARTHEST = 1 << 8;

  private Address() {}

  /**
   * Whether {@code part} makes the program speak a protocol that does not ask a server for a document. It has to say with
   * whom, or about which file. The name of a protocol alone turns up in many texts.
   */
  static boolean choosesProtocol(String url, Part part) {
    int scheme = url.indexOf(':');
    if (scheme <= 1 || isOrdinary(url) || CONNECTIONS.contains(url.substring(0, scheme)) || !part.covers(0, scheme + 1)) return false;
    return host(url).isEmpty() ? Places.choosesFile(url, part) : choosesHost(url, part);
  }

  /** Where the connection goes: the address that the host resolved to, or the host itself while that is not known. */
  static String destination(String url, String resolved) {
    return resolved != null ? resolved : host(url);
  }

  /** Whether the location is fetched the way documents are. */
  static boolean isOrdinary(String url) {
    int scheme = url.indexOf(':');
    return scheme > 0 && EXPECTED.contains(url.substring(0, scheme).toLowerCase(Locale.ROOT));
  }

  /** Whether it is the place of a file on this machine. */
  static boolean isFile(String url) {
    return url.regionMatches(true, 0, "file:", 0, 5) && host(url).isEmpty();
  }

  /** Whether the location is on another machine. */
  static boolean isRemote(String location) {
    String clean = location.startsWith("jar:") ? location.substring(4) : location;
    String host = host(clean);
    return !host.isEmpty() && !(host.equals("localhost") && clean.regionMatches(true, 0, "file:", 0, 5));
  }

  /**
   * Whether the part decides which machine a URL leads to: it writes all of the host. A word may be a host's name by chance, but
   * not {@code 167772165}, which is an address, and a request that says {@code localhost:3000} did not ask for {@code localhost:9200}.
   * Nor does {@code 10.0.0.51} ask for {@code 10.0.0.5}.
   */
  static boolean choosesHost(String url, Part part) {
    String host = host(url);
    int from = hostStart(url);
    int to = from + host.length();
    if (host.isEmpty() || !part.covers(from, to) || part.isWordOf(url) && !isInside(host) && !isNumeric(host)) return false;
    return part.known() == null || part.isAnywhere(url, end -> isHostOf(url, part.known(), end + to - part.to()));
  }

  /** Whether the host that ends in {@code text} at {@code end} is the one of the URL, which goes to the same port then. */
  private static boolean isHostOf(String url, String text, int end) {
    int next = text.startsWith(".", end) ? end + 1 : end;
    if (next < text.length() && Character.isLetterOrDigit(text.charAt(next))) return false;
    String port = port(text, end);
    return port.isEmpty() || port.equals(port(url, hostStart(url) + host(url).length()));
  }

  /**
   * Whether the author of the part wrote more than the name of the server that the URL leads to: a protocol, or a path. The
   * address of a database has both, and what is said there is still up to the program.
   */
  static boolean isMoreThanHost(String url, Part part) {
    return isMoreThanHost(url, part, true);
  }

  /** Whether the author of the part wrote what to ask the server that the URL leads to. */
  static boolean hasPath(String url, Part part) {
    return isMoreThanHost(url, part, false);
  }

  private static boolean isMoreThanHost(String url, Part part, boolean orProtocol) {
    String known = part.known();
    if (known == null) return true;
    return part.isAnywhere(url, end -> {
      int from = end + hostStart(url) - part.to();
      int to = behindPort(known, from + host(url).length());
      if (!isHostOf(url, known, from + host(url).length()) || isOfDatabase(known, from)) return false;
      if (to + 1 < known.length() && (known.charAt(to) == '/' || known.charAt(to) == '?') && UseFile.inPath(known.charAt(to + 1))) return true;
      // A name and a password may stand between the protocol and the host.
      for (int least = from - FARTHEST; from > 0 && from > least && UseFile.inPath(known.charAt(from - 1)) && known.charAt(from - 1) != '/'; ) from--;
      return orProtocol && known.startsWith("://", from - 3) && !CONNECTIONS.contains(known.substring(Math.max(from - 6, 0), from - 3));
    });
  }

  /** Whether a URL for the driver of a database begins in {@code text} and goes on to {@code at}. */
  private static boolean isOfDatabase(String text, int at) {
    for (int i = at - 1; i >= 0 && i > at - FARTHEST && text.charAt(i) > ' ' && "\"'<>&".indexOf(text.charAt(i)) < 0; i--) if (text.regionMatches(true, i, "jdbc:", 0, 5)) return true;
    return false;
  }

  /** The port that follows a host which ends at {@code end}, without zeros in front, or nothing. */
  private static String port(String text, int end) {
    int to = behindPort(text, end);
    int from = Math.min(end + 1, to);
    while (from + 1 < to && text.charAt(from) == '0') from++;
    return text.substring(from, to);
  }

  private static int behindPort(String text, int end) {
    if (end >= text.length() || text.charAt(end) != ':') return end;
    int to = end + 1;
    while (to < text.length() && Character.isDigit(text.charAt(to))) to++;
    return to;
  }

  /** The port that the URL leads to, or -1 when it does not say. */
  static int port(String url) {
    String port = port(url, hostStart(url) + host(url).length());
    if (!port.isEmpty()) return port.length() > 5 ? -1 : Integer.parseInt(port);
    return url.regionMatches(true, 0, "http:", 0, 5) ? 80 : url.regionMatches(true, 0, "https:", 0, 6) ? 443 : -1;
  }

  public static String host(String url) {
    return hostAt(url, hostStart(url));
  }

  private static String hostAt(String url, int from) {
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
    String name = plain(host);
    if (name.equals("localhost") || name.endsWith(".localhost") || isHosters(name)) return true;
    int[] groups = groups(name);
    if (groups != null) return groups[0] >>> 6 == 0xFE80 >>> 6 || name.equals("0:0:0:0:0:0:0:1") || name.equals("0:0:0:0:0:0:0:0");
    long number = number(name);
    return number >= 0 && (number >>> 24 == 0 || number >>> 24 == 127);
  }

  /** Whether the host is an address and not a name. */
  public static boolean isNumeric(String host) {
    for (int i = 0; i < host.length() && host.charAt(i) != '%'; i++) if (host.charAt(i) < 128 && "0123456789abcdefABCDEFxX.:[]".indexOf(host.charAt(i)) < 0) return false;
    String name = plain(host);
    return number(name) >= 0 || groups(name) != null;
  }

  /** Whether hosters answer this address with what they keep for the machine. */
  static boolean isHosters(String host) {
    String name = plain(host);
    long number = number(name);
    return number >>> 16 == 0xA9FE || number == 0x646464C8L || name.equals("metadata.google.internal") || name.startsWith("fd00:ec2:");
  }

  /** Whether the address belongs to a private network. */
  public static boolean isPrivate(String host) {
    String name = plain(host);
    int[] groups = groups(name);
    if (groups != null) return groups[0] >>> 9 == 0xFC00 >>> 9;
    long number = number(name);
    return number >= 0 && (number >>> 24 == 10 || number >>> 20 == 0xAC1 || number >>> 16 == 0xC0A8 || number >>> 22 == 0x191);
  }

  /**
   * The host in the one way that Java writes it, however somebody else did. The same address has many spellings, such as
   * {@code 127.1}, {@code [::ffff:7f00:1]} and {@code ①②⑦.⓪.⓪.①}, and some libraries turn one into another.
   */
  public static String plain(String host) {
    if (host.isEmpty()) return host;
    String name = Normalizer.normalize(host, Normalizer.Form.NFKC).toLowerCase(Locale.ROOT).replace('\u3002', '.');
    if (name.startsWith("[")) name = name.substring(1, name.length() - (name.endsWith("]") ? 1 : 0));
    int zone = name.indexOf('%');
    if (zone > 0 && name.indexOf(':') >= 0) name = name.substring(0, zone);
    if (name.endsWith(".")) name = name.substring(0, name.length() - 1);
    int[] groups = groups(name);
    long number = groups == null ? number(name) : inside(groups);
    if (number >= 0) return (number >>> 24) + "." + (number >>> 16 & 255) + '.' + (number >>> 8 & 255) + '.' + (number & 255);
    if (groups == null) return name;
    var plain = new StringBuilder();
    for (int group : groups) plain.append(plain.length() == 0 ? "" : ":").append(Integer.toHexString(group));
    return plain.toString();
  }

  /**
   * {@code text} with its host written the plain way. When it is no URL, it may still be a host with a port and a path behind it,
   * and an address in numbers is one for certain. Java leaves out a host that is empty.
   */
  static String withPlainHost(String text) {
    boolean isUrl = text.indexOf("://") >= 0;
    int from = isUrl ? hostStart(text) : text.startsWith("//") ? 2 : 0;
    String host = !isUrl && isNumeric(text) ? text : hostAt(text, from);
    if (host.isEmpty()) return text.startsWith("file:///") ? "file:" + text.substring(7) : text;
    if (!isUrl && !isNumeric(host)) return text;
    String plain = plain(host);
    // Every number is an address, and small ones lead nowhere.
    if (!isUrl && plain.startsWith("0.") && !plain.equals("0.0.0.0")) return text;
    return text.substring(0, from) + (plain.indexOf(':') < 0 ? plain : '[' + plain + ']') + text.substring(from + host.length());
  }

  /** The IPv4 address that an IPv6 address stands for, or -1. */
  private static long inside(int[] groups) {
    boolean zeros = (groups[0] | groups[1] | groups[2] | groups[3] | groups[4]) == 0;
    boolean mapped = zeros && (groups[5] == 0xFFFF || groups[5] == 0 && groups[6] != 0);
    boolean translated = groups[0] == 0x64 && groups[1] == 0xFF9B && (groups[2] | groups[3] | groups[4] | groups[5]) == 0;
    return mapped || translated ? (long) groups[6] << 16 | groups[7] : -1;
  }

  /** The eight groups of an IPv6 address, or null. */
  private static int[] groups(String address) {
    if (address.indexOf(':') < 0) return null;
    int gap = address.indexOf("::");
    List<Integer> front = readGroups(gap < 0 ? address : address.substring(0, gap));
    List<Integer> back = readGroups(gap < 0 ? "" : address.substring(gap + 2));
    if (front == null || back == null) return null;
    int size = front.size() + back.size();
    if (gap < 0 ? size != 8 : size > 7) return null;
    int[] groups = new int[8];
    for (int i = 0; i < front.size(); i++) groups[i] = front.get(i);
    for (int i = 0; i < back.size(); i++) groups[8 - back.size() + i] = back.get(i);
    return groups;
  }

  private static List<Integer> readGroups(String text) {
    var groups = new ArrayList<Integer>();
    if (text.isEmpty()) return groups;
    for (String field : text.split(":", -1)) {
      if (field.indexOf('.') >= 0) {
        long last = number(field);
        if (last < 0) return null;
        groups.add((int) (last >>> 16));
        groups.add((int) (last & 0xFFFF));
        continue;
      }
      if (field.isEmpty() || field.length() > 4) return null;
      for (int i = 0; i < field.length(); i++) if (Character.digit(field.charAt(i), 16) < 0) return null;
      groups.add(Integer.parseInt(field, 16));
    }
    return groups;
  }

  /** An IPv4 address in any of the ways a resolver accepts, as a number, or -1. */
  private static long number(String host) {
    if (host.isEmpty() || Character.digit(host.charAt(0), 10) < 0) return -1;
    String[] fields = host.split("\\.", -1);
    if (fields.length > 4) return -1;
    long number = 0;
    for (int i = 0; i < fields.length; i++) {
      int bits = i == fields.length - 1 ? 8 * (5 - fields.length) : 8;
      long field = field(fields[i]);
      if (field < 0 || field >= 1L << bits) return -1;
      number = number << bits | field;
    }
    return number;
  }

  /** A number in decimal, octal or hexadecimal digits, or -1. */
  private static long field(String digits) {
    int radix = digits.startsWith("0x") ? 16 : digits.startsWith("0") ? 8 : 10;
    int from = radix == 16 ? 2 : 0;
    long value = from < digits.length() ? 0 : -1;
    for (int i = from; i < digits.length() && value >= 0; i++) {
      int digit = Character.digit(digits.charAt(i), radix);
      value = digit < 0 || value >> 32 != 0 ? -1 : value * radix + digit;
    }
    return value;
  }
}
