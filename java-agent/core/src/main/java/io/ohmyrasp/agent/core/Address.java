package io.ohmyrasp.agent.core;

import java.text.Normalizer;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What a URL says about where it leads. */
public final class Address {
  /** Schemes that ask a server for a document, which is what a program that fetches a URL expects. */
  private static final List<String> EXPECTED = List.of("http", "https", "ws", "wss");
  /** Names for a connection. What the program says there is not decided by them, and every socket has the first one here. */
  private static final List<String> CONNECTIONS = List.of("tcp", "ssl");
  /** So much may stand between the beginning of a URL and its host. */
  private static final int FARTHEST = 1 << 8;
  /** How the URL for the driver of a database goes on to its host. */
  private static final Pattern DATABASE = Pattern.compile("(?i)jdbc:[^\\s\"'<>&]*+$");
  /** A name and a password in front of the host. */
  private static final Pattern USER = Pattern.compile("[^/?#\\\\]*@");
  private static final Pattern HOST = Pattern.compile("\\[[^\\]]*]?|[^/?#\\\\:]*");
  /** A word, a blank, and what may be the beginning of an address up to the end. */
  private static final Pattern BEHIND_A_WORD = Pattern.compile("[\\p{L}\\p{Nd}_] [^\\x00- <>`]*+$");
  private static final Pattern GAP = Pattern.compile("::");
  private static final Pattern OUTER_COLONS = Pattern.compile("^:|:$");
  private static final Pattern GROUPS = Pattern.compile("[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}");
  /** What may be an address, with digits of any language. The name of a network may stand behind it. */
  private static final Pattern NUMBERS = Pattern.compile("(?s)[0-9a-fA-FxX.:\\[\\]\\x80-\\uffff]*+(?:%.*)?");

  /** Where hosters answer besides 169.254.169 and 169.254.170. A printer that nobody told its address has one that begins like that, too. */
  private static final List<String> HOSTERS = List.of("169.254.0.23", "169.254.42.42", "100.100.100.200", "168.63.129.16", "192.0.0.192");

  private Address() {}

  /**
   * Whether {@code part} makes the program speak a protocol that does not ask a server for a document. It has to say with
   * whom, or about which file. The name of a protocol alone turns up in many texts.
   */
  static boolean choosesProtocol(String url, Part part) {
    if (isExpected(url) || !part.covers(0, url.indexOf(':') + 1)) return false;
    return host(url).isEmpty() ? Places.choosesFile(url, part) : choosesHost(url, part);
  }

  /** Whether the protocol is one that a program speaks for whatever address it gets, so that nobody decides anything by it. */
  static boolean isExpected(String url) {
    int scheme = url.indexOf(':');
    return scheme <= 1 || isOrdinary(url) || CONNECTIONS.contains(url.substring(0, scheme));
  }

  /** Where the connection goes: the address that the host resolved to, or the host itself while that is not known. */
  static String destination(String url, String resolved) {
    return resolved != null ? resolved : host(url);
  }

  /** Whether the location is fetched the way documents are. */
  static boolean isOrdinary(String url) {
    int scheme = url.indexOf(':');
    return scheme != -1 && EXPECTED.contains(url.substring(0, scheme).toLowerCase(Locale.ROOT));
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
    return part.known() == null || part.isAnywhere(url, end -> isHostOf(url, part.known(), end + to - part.to()) && !isAnother(url, behindPort(url, to), part, end));
  }

  /** Whether the author names the server only in sentences about another page. */
  static boolean isAboutAnother(String url, Part part) {
    int to = hostStart(url) + host(url).length();
    return part.covers(hostStart(url), to) && !part.isAnywhere(url, end -> !isAnother(url, behindPort(url, to), part, end));
  }

  /**
   * Whether the address that ends or goes on at {@code end} of the author's text is another one, about which he writes in a sentence:
   * he names a page, and the program asks for another one. When his text begins with an address, or names only a server, a program may
   * ask there for whatever it wants.
   *
   * @param page where in {@code url} it says what to ask for
   */
  private static boolean isAnother(String url, int page, Part part, int end) {
    if (Math.max(page, part.to()) == url.length()) return false;
    // Nobody writes a longer one into a sentence.
    String before = part.known().substring(Math.max(0, end - (part.to() - part.from()) - FARTHEST), end);
    String behind = part.known().substring(end, Math.min(end + FARTHEST, part.known().length()));
    if ("query".equals(part.place()) || "form".equals(part.place())) {
      // As it was sent, with the other fields beside it, and its blanks and signs encoded.
      before = Decoded.percent(before.substring(before.lastIndexOf('&') + 1).replace('+', ' '));
      behind = Decoded.percent(behind.substring(0, (behind + '&').indexOf('&')).replace('+', ' '));
    }
    int to = 0;
    while (to != behind.length() && isInUrl(behind.charAt(to))) to++;
    while (to != 0 && ".,:;!?)".indexOf(behind.charAt(to - 1)) >= 0) to--;
    boolean isServer = to == 0 && part.to() <= page + 1;
    boolean isSame = url.substring(part.to()).equalsIgnoreCase(behind.substring(0, to));
    return !isServer && !isSame && BEHIND_A_WORD.matcher(before).find();
  }

  private static boolean isInUrl(char c) {
    return c > ' ' && c != '<' && c != '>' && c != '`';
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
      if (!isHostOf(url, known, from + host(url).length()) || DATABASE.matcher(known).region(Math.max(0, from - FARTHEST), from).find()) return false;
      if (to + 1 < known.length() && (known.charAt(to) == '/' || known.charAt(to) == '?') && UseFile.inPath(known.charAt(to + 1))) return true;
      // A name and a password may stand between the protocol and the host.
      for (int least = from - FARTHEST; from > 0 && from > least && UseFile.inPath(known.charAt(from - 1)) && known.charAt(from - 1) != '/'; ) from--;
      return orProtocol && known.startsWith("://", from - 3) && !CONNECTIONS.contains(known.substring(Math.max(from - 6, 0), from - 3));
    });
  }

  /** The port that follows a host which ends at {@code end}, without zeros in front, or nothing. */
  private static String port(String text, int end) {
    int to = behindPort(text, end);
    int from = beginOfPort(text, end);
    while (from < to && text.charAt(from) == '0') from++;
    return text.substring(from, to);
  }

  private static int behindPort(String text, int end) {
    int to = beginOfPort(text, end);
    while (to != end && to < text.length() && Character.isDigit(text.charAt(to))) to++;
    return to;
  }

  /** What stands behind the colon at {@code end}, which may be encoded in the query of a request, or {@code end} when there is none. */
  private static int beginOfPort(String text, int end) {
    return text.startsWith(":", end) ? end + 1 : text.startsWith("%3a", end) ? end + 3 : end;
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
    Matcher host = HOST.matcher(url).region(from, url.length());
    return host.lookingAt() ? host.group() : "";
  }

  private static int hostStart(String url) {
    if (url.startsWith("\\\\")) return 2;
    int protocol = url.indexOf("://");
    if (protocol < 0) return url.length();
    Matcher user = USER.matcher(url).region(protocol + 3, url.length());
    return user.lookingAt() ? user.end() : protocol + 3;
  }

  /** Whether the host is this machine, or an address that only this machine or its hoster answers. */
  public static boolean isInside(String host) {
    String name = plain(host);
    if (name.equals("localhost") || name.endsWith(".localhost") || isHosters(name)) return true;
    int[] groups = groups(name);
    if (groups != null) return groups[0] >>> 6 == 0xFE80 >>> 6 || name.equals("0:0:0:0:0:0:0:1") || name.equals("0:0:0:0:0:0:0:0");
    long number = number(name);
    return number >>> 24 == 0 || number >>> 24 == 127;
  }

  /** Whether the host is an address and not a name. */
  public static boolean isNumeric(String host) {
    if (!NUMBERS.matcher(host).matches()) return false;
    String name = plain(host);
    return number(name) >= 0 || groups(name) != null;
  }

  /** Whether hosters answer this address with what they keep for the machine. */
  static boolean isHosters(String host) {
    String name = plain(host);
    long number = number(name);
    return number >= 0 && HOSTERS.contains(name) || number >>> 8 == 0xA9FEA9 || number >>> 8 == 0xA9FEAA || name.equals("metadata.google.internal") || name.startsWith("fd00:ec2:");
  }

  /** Whether the address belongs to a private network. */
  public static boolean isPrivate(String host) {
    String name = plain(host);
    int[] groups = groups(name);
    if (groups != null) return groups[0] >>> 9 == 0xFC00 >>> 9;
    long number = number(name);
    return number >>> 24 == 10 || number >>> 20 == 0xAC1 || number >>> 16 == 0xC0A8 || number >>> 22 == 0x191 || number >>> 16 == 0xA9FE;
  }

  /**
   * The host in the one way that Java writes it, however somebody else did. The same address has many spellings, such as
   * {@code 127.1}, {@code [::ffff:7f00:1]} and {@code ①②⑦.⓪.⓪.①}, and some libraries turn one into another.
   */
  public static String plain(String host) {
    if (host.isEmpty()) return host;
    String name = Normalizer.normalize(host, Normalizer.Form.NFKC).toLowerCase(Locale.ROOT).replace('\u3002', '.');
    if (name.startsWith("[")) name = name.substring(1, name.length() - (name.endsWith("]") ? 1 : 0));
    if (name.contains(":")) name = name.split("%", 2)[0];
    if (name.endsWith(".")) name = name.substring(0, name.length() - 1);
    int[] groups = groups(name);
    long number = groups == null ? number(name) : inside(groups);
    if (number >= 0) return inFields(number);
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
    if (host.isEmpty() || !isUrl && !isNumeric(host)) return text;
    String plain = plain(host);
    // Every number is an address, and small ones lead nowhere.
    if (!isUrl && plain.startsWith("0.") && !plain.equals("0.0.0.0")) return text;
    return text.substring(0, from) + (plain.contains(":") ? '[' + plain + ']' : plain) + text.substring(from + host.length());
  }

  /** The IPv4 address that an IPv6 address stands for, or -1. */
  private static long inside(int[] groups) {
    boolean zeros = (groups[0] | groups[1] | groups[2] | groups[3] | groups[4]) == 0;
    boolean mapped = zeros && (groups[5] == 0xFFFF || groups[5] == 0 && groups[6] != 0);
    boolean translated = groups[0] == 0x64 && groups[1] == 0xFF9B && (groups[2] | groups[3] | groups[4] | groups[5]) == 0;
    return mapped || translated ? (long) groups[6] << 16 | groups[7] : -1;
  }

  /**
   * The eight groups of an IPv6 address, or null. The last two may be written as an IPv4 address, and two colons stand for all
   * that are missing. A few spellings pass that nobody understands, and with those nobody gets anywhere.
   */
  private static int[] groups(String address) {
    int last = address.lastIndexOf(':') + 1;
    if (last == 0) return null;
    long number = address.indexOf('.', last) == -1 ? -1 : number(address.substring(last));
    String all = number < 0 ? address : address.substring(0, last) + Long.toHexString(number >>> 16) + ':' + Long.toHexString(number & 0xFFFF);
    long missing = 8 - Arrays.stream(all.split(":")).filter(group -> !group.isEmpty()).count();
    all = OUTER_COLONS.matcher(GAP.matcher(all).replaceFirst(":0".repeat((int) Math.max(0, missing)) + ':')).replaceAll("");
    return GROUPS.matcher(all).matches() ? Arrays.stream(all.split(":")).mapToInt(group -> Integer.parseInt(group, 16)).toArray() : null;
  }

  /** The address that {@code name}, which is in one case, is in numbers, or null when it is something else. */
  static String inNumbers(String name) {
    long number = number(name);
    return number < 0 ? null : inFields(number);
  }

  private static String inFields(long number) {
    return (number >>> 24) + "." + (number >>> 16 & 255) + '.' + (number >>> 8 & 255) + '.' + (number & 255);
  }

  /** An IPv4 address in any of the ways a resolver accepts, as a number, or -1. */
  private static long number(String host) {
    long number = 0;
    int fields = 0;
    for (int from = 0, to; from <= host.length(); from = to + 1) {
      int dot = host.indexOf('.', from);
      to = dot < 0 ? host.length() : dot;
      long field = ++fields > 4 ? -1 : field(host, from, to);
      int bits = dot < 0 ? 8 * (5 - fields) : 8;
      if (field < 0 || field >= 1L << bits) return -1;
      number = number << bits | field;
    }
    return number;
  }

  /** The number in decimal, octal or hexadecimal digits that stands there, or -1. */
  private static long field(String host, int from, int to) {
    boolean isHex = host.startsWith("0x", from);
    int base = isHex ? 16 : host.startsWith("0", from) ? 8 : 10;
    int first = isHex ? from + 2 : from;
    long number = first < to ? 0 : -1;
    for (int i = first; i < to && number >= 0; i++) {
      int digit = Character.digit(host.charAt(i), base);
      // Nothing that is longer is an address.
      number = digit < 0 || number >> Integer.SIZE != 0 ? -1 : number * base + digit;
    }
    return number;
  }
}
