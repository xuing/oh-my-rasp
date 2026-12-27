package io.ohmyrasp.agent.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/** Undoes, once, the ways in which people write a text so that it passes unchanged through something else. */
final class Decoded {
  /** A sign by its name or number. A browser needs no semicolon behind a number. */
  private static final Pattern ENTITY = Pattern.compile("(?i)&(?:([a-z]+);|#x0*([0-9a-f]{1,6});?|#0*([0-9]{1,7});?)");
  /** A sign by its number, as many languages write it. Java allows any number of letters u there. */
  private static final Pattern UNICODE = Pattern.compile("\\\\u+([0-9a-fA-F]{4})");
  private static final Pattern BLANKS = Pattern.compile("[\\x00- ]+");
  private static final List<String> ENTITIES = List.of("lt", "gt", "amp", "quot", "apos", "sol", "bsol", "semi", "colon", "tab", "newline");
  private static final int MOST_UNPACKED = 1 << 20;
  /** Nobody packs less, but many numbers and names of sessions are as long as that. */
  private static final int LEAST_PACKED = 64;

  private Decoded() {}

  /** {@code %2e} and the like. A byte that is no text in UTF-8 becomes a letter of its own. */
  static String percent(String text) {
    int escape = text.indexOf('%');
    if (escape < 0) return text;
    var decoded = new StringBuilder(text.length());
    int from = 0;
    for (; escape >= 0; escape = text.indexOf('%', from)) {
      decoded.append(text, from, escape);
      int first = octet(text, escape);
      int size = first < 0xC2 || first > 0xF4 ? 1 : first < 0xE0 ? 2 : first < 0xF0 ? 3 : 4;
      int point = size == 1 ? first : letter(text, escape, first, size);
      if (point == -1) {
        point = first;
        size = 1;
      }
      decoded.appendCodePoint(point < 0 ? '%' : point);
      from = escape + (point < 0 ? 1 : 3 * size);
    }
    return decoded.append(text, from, text.length()).toString();
  }

  /** The letter that takes {@code size} bytes from {@code at} on, or -1. */
  private static int letter(String text, int at, int first, int size) {
    int point = first & 0x7F >> size;
    for (int i = 1; i < size; i++) {
      int next = octet(text, at + 3 * i);
      if ((next & 0xC0) != 0x80) return -1;
      point = point << 6 | next & 0x3F;
    }
    boolean isTooLong = size == 3 && point < 0x800 || size == 4 && point < 0x10000;
    return isTooLong || !Character.isValidCodePoint(point) || point >= Character.MIN_SURROGATE && point <= Character.MAX_SURROGATE ? -1 : point;
  }

  /** The byte that is written at {@code at}, or -1. */
  static int octet(String text, int at) {
    if (at + 2 >= text.length() || text.charAt(at) != '%') return -1;
    int high = digit(text.charAt(at + 1));
    int low = digit(text.charAt(at + 2));
    return high < 0 || low < 0 ? -1 : high << 4 | low;
  }

  /** Some servers work out a digit without a look at whether it is one. Jetty took {@code %2>} for a dot for years. */
  private static int digit(char c) {
    int digit = (c & 31) + (c >> 6) * 25 - 16;
    return digit < 16 ? digit : -1;
  }

  /** {@code \}{@code u0027} and the like. */
  static String unicode(String text) {
    if (text.indexOf('\\') < 0) return text;
    var decoded = new StringBuilder(text.length());
    int from = 0;
    for (Matcher sign = UNICODE.matcher(text); sign.find(); from = sign.end()) {
      decoded.append(text, from, sign.start()).append((char) Integer.parseInt(sign.group(1), 16));
    }
    return decoded.append(text, from, text.length()).toString();
  }

  /** The number that so many {@code digits} at {@code at} are, or -1. */
  static int hex(String text, int at, int digits) {
    if (at + digits > text.length()) return -1;
    int number = 0;
    for (int i = at; i < at + digits; i++) {
      int digit = Character.digit(text.charAt(i), 16);
      if (digit < 0) return -1;
      number = number << 4 | digit;
    }
    return number;
  }

  /** {@code &#39;} and the like. */
  static String entities(String text) {
    if (text.indexOf(';') < 0 && !text.contains("&#")) return text;
    var decoded = new StringBuilder(text.length());
    int from = 0;
    Matcher entity = ENTITY.matcher(text);
    for (int at = text.indexOf('&'); at >= 0; at = text.indexOf('&', at + 1)) {
      if (!entity.region(at, text.length()).lookingAt()) continue;
      int known = entity.group(1) == null ? -1 : ENTITIES.indexOf(entity.group(1).toLowerCase(Locale.ROOT));
      int point = known >= 0 ? "<>&\"'/\\;:\t\n".charAt(known) : entity.group(2) != null ? Integer.parseInt(entity.group(2), 16) : entity.group(3) != null ? Integer.parseInt(entity.group(3)) : -1;
      if (!Character.isValidCodePoint(point)) continue;
      decoded.append(text, from, entity.start()).appendCodePoint(point);
      from = entity.end();
    }
    return decoded.append(text, from, text.length()).toString();
  }

  /** What {@code text} says when it is text in Base64, or null. The padding may be missing, as it is in addresses. */
  static String base64(String text) {
    String letters = BLANKS.matcher(text).replaceAll("").replace('-', '+').replace('_', '/');
    // One character alone says less than a byte, and a short word is a word.
    if (letters.length() % 4 == 1 || letters.length() < 8 && !letters.contains("=")) return null;
    byte[] bytes;
    try {
      bytes = Base64.getDecoder().decode(letters);
    } catch (IllegalArgumentException somethingElse) {
      return null;
    }
    String plainly = text(bytes);
    return plainly != null ? plainly : text(unpacked(bytes));
  }

  /**
   * What {@code bytes} hold when they are packed, as far as it can be read. A server that lets people in for others is sent
   * what it has to know in an address, packed and without the head that says so.
   */
  static byte[] unpacked(byte[] bytes) {
    if (bytes.length < 2 || !mayBePacked(bytes[0] & 0xFF, bytes[1] & 0xFF, bytes.length)) return new byte[0];
    boolean isGzip = isGzip(bytes[0] & 0xFF, bytes[1] & 0xFF);
    boolean isZlib = isZlib(bytes[0] & 0xFF, bytes[1] & 0xFF);
    var whole = new ByteArrayOutputStream();
    // No text gets as much shorter as nothing but zeros does.
    int most = Math.min(64 * Math.min(bytes.length, MOST_UNPACKED), MOST_UNPACKED);
    var packed = new ByteArrayInputStream(bytes);
    var inflater = new Inflater(!isZlib);
    try (InputStream in = isGzip ? new GZIPInputStream(packed) : new InflaterInputStream(packed, inflater)) {
      byte[] some = new byte[4096];
      for (int count; whole.size() < most && (count = in.read(some)) != -1; ) whole.write(some, 0, count);
    } catch (IOException somethingElse) {
      // It only looks like that, or the end is missing.
    } finally {
      inflater.end();
    }
    return whole.toByteArray();
  }

  private static boolean isGzip(int first, int second) {
    return first == 0x1F && second == 0x8B;
  }

  private static boolean isZlib(int first, int second) {
    return first == 0x78 && (first << 8 | second) % 31 == 0;
  }

  /** Whether {@code count} bytes that begin like this may be packed. Without a head the first bits say how, and two of the four ways are for text. */
  static boolean mayBePacked(int first, int second, int count) {
    return isGzip(first, second) || isZlib(first, second) || count >= LEAST_PACKED && (first >> 1 & 3) % 3 != 0;
  }

  /**
   * The text that {@code bytes} are, or null when they are something else. A few characters that no text has are no reason to
   * look away: somebody may have put them there for that.
   */
  static String text(byte[] bytes) {
    // Most of what is no text is an image or a key. Bytes that no text has say so before we make one of it.
    int strange = 0;
    for (byte b : bytes) if (isStrange(b)) strange++;
    if (bytes.length < 2 || 8 * strange > bytes.length) return null;
    String decoded = new String(bytes, StandardCharsets.UTF_8);
    strange = 0;
    for (int i = 0; i < decoded.length(); i++) if (decoded.charAt(i) == '\uFFFD' || isControl(decoded.charAt(i))) strange++;
    return decoded.length() < 2 || 8 * strange > decoded.length() ? null : decoded;
  }

  /** Whether no text has the byte. */
  static boolean isStrange(byte b) {
    return b >= 0 ? isControl((char) b) : b >= (byte) 0xF5 || b == (byte) 0xC0 || b == (byte) 0xC1;
  }

  /** Whether no text has the character. Those from the tabulator to the return are blanks. */
  private static boolean isControl(char c) {
    return c < ' ' && (c < '\t' || c > '\r');
  }
}
