package io.ohmyrasp.core;

import java.util.List;
import java.util.Locale;

/** What a URL says about where it leads. */
final class Address {
  /** Schemes that ask a server for a document, which is what a program that fetches a URL expects. */
  private static final List<String> EXPECTED = List.of("http", "https", "ws", "wss");

  private Address() {}

  /** Whether {@code part} makes the connection lead to this machine or its network, or speak another protocol. */
  static boolean leadsInside(Operation.Connect connect, Part part) {
    String url = connect.url();
    int scheme = url.indexOf(':');
    if (scheme > 1 && part.from() < scheme && !EXPECTED.contains(url.substring(0, scheme).toLowerCase(Locale.ROOT))) return true;
    if (!choosesHost(url, part)) return false;
    String host = host(url);
    // A single word names a service that the program knows. An address says where to go.
    return isInside(host) || connect.address() != null && host.indexOf('.') > 0 && isInside(connect.address());
  }

  /** Whether the location is on another machine. */
  static boolean isRemote(String location) {
    String clean = location.startsWith("jar:") ? location.substring(4) : location;
    if (clean.startsWith("\\\\")) return true;
    int scheme = clean.indexOf("://");
    return scheme > 0 && !clean.regionMatches(true, 0, "file", 0, scheme) && !host(clean).isEmpty()
        || clean.regionMatches(true, 0, "file://", 0, 7) && !host(clean).isEmpty() && !host(clean).equals("localhost");
  }

  static boolean choosesHost(String url, Part part) {
    int from = hostStart(url);
    return part.from() < from + host(url).length() && from < part.to();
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
  static boolean isInside(String host) {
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
    return first == 0 || first == 127 || number >>> 16 == 0xA9FE || number == 0x646464C8L;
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
