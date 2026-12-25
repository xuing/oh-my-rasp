package io.ohmyrasp.agent.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/** Undoes, once, the ways in which people write a text so that it passes unchanged through something else. */
final class Decoded {
  private static final List<String> ENTITIES = List.of("lt", "gt", "amp", "quot", "apos", "sol", "bsol", "semi");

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
      if (point < 0) {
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
  private static int octet(String text, int at) {
    if (at + 2 >= text.length() || text.charAt(at) != '%') return -1;
    int high = digit(text.charAt(at + 1));
    int low = digit(text.charAt(at + 2));
    return high < 0 || low < 0 ? -1 : high << 4 | low;
  }

  /** Some servers work out a digit without a look at whether it is one, and take {@code %5g} for a letter, too. */
  private static int digit(char c) {
    int digit = c > 127 ? -1 : (c & 31) + (c >> 6) * 25 - 16;
    return digit < 16 ? digit : -1;
  }

  /** {@code \}{@code u0027} and the like. */
  static String unicode(String text) {
    var decoded = new StringBuilder(text.length());
    for (int at = 0; at < text.length(); at++) {
      boolean isEscape = text.charAt(at) == '\\' && at + 5 < text.length() && (text.charAt(at + 1) | 32) == 'u';
      int point = isEscape ? hex(text, at + 2) : -1;
      decoded.append(point > 0 ? (char) point : text.charAt(at));
      if (point > 0) at += 5;
    }
    return decoded.toString();
  }

  /** The number that the four digits at {@code at} are, or -1. */
  static int hex(String text, int at) {
    int number = 0;
    for (int i = at; i < at + 4; i++) {
      int digit = Character.digit(text.charAt(i), 16);
      if (digit < 0) return -1;
      number = number << 4 | digit;
    }
    return number;
  }

  /** {@code &#39;} and the like. */
  static String entities(String text) {
    var decoded = new StringBuilder(text.length());
    int from = 0;
    for (int at = text.indexOf('&'); at >= 0; at = text.indexOf('&', at + 1)) {
      int end = at + 1;
      while (end < text.length() && end < at + 11 && text.charAt(end) != ';') end++;
      int point = end < text.length() && text.charAt(end) == ';' ? entity(text.substring(at + 1, end).toLowerCase(Locale.ROOT)) : -1;
      if (point <= 0) continue;
      decoded.append(text, from, at).appendCodePoint(point);
      from = end + 1;
      at = end;
    }
    return decoded.append(text, from, text.length()).toString();
  }

  private static int entity(String name) {
    if (!name.startsWith("#")) return ENTITIES.contains(name) ? "<>&\"'/\\;".charAt(ENTITIES.indexOf(name)) : -1;
    try {
      int point = name.startsWith("#x") ? Integer.parseInt(name.substring(2), 16) : Integer.parseInt(name.substring(1));
      return Character.isValidCodePoint(point) ? point : -1;
    } catch (NumberFormatException somethingElse) {
      return -1;
    }
  }

  /**
   * What {@code text} says when it is text in Base64, or null. The padding may be missing, as it is in addresses. A few
   * characters that no text has are no reason to look away: somebody may have put them there for that.
   */
  static String base64(String text) {
    int letters = 0;
    int padding = 0;
    byte[] plain = new byte[text.length()];
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == '=') padding++;
      else if (c > ' ' && padding > 0) return null;
      else if (c > ' ') plain[letters++] = (byte) (c == '-' ? '+' : c == '_' ? '/' : c);
    }
    // One character alone says less than a byte, and a short word is a word.
    boolean isWhole = padding == 0 ? letters >= 8 && letters % 4 != 1 : (letters + padding) % 4 == 0 && padding < 3;
    if (!isWhole) return null;
    byte[] bytes;
    try {
      bytes = Base64.getDecoder().decode(Arrays.copyOf(plain, letters));
    } catch (IllegalArgumentException somethingElse) {
      return null;
    }
    // Most of it is an image or a key. Bytes that no text has say so before we make one of it.
    int strange = 0;
    for (byte b : bytes) if (b >= 0 ? isControl((char) b) : b >= (byte) 0xF5 || b == (byte) 0xC0 || b == (byte) 0xC1) strange++;
    if (bytes.length < 2 || 8 * strange > bytes.length) return null;
    String decoded = new String(bytes, StandardCharsets.UTF_8);
    strange = 0;
    for (int i = 0; i < decoded.length(); i++) if (decoded.charAt(i) == '\uFFFD' || isControl(decoded.charAt(i))) strange++;
    return decoded.length() < 2 || 8 * strange > decoded.length() ? null : decoded;
  }

  private static boolean isControl(char c) {
    return c < ' ' && c != '\t' && c != '\r' && c != '\n';
  }
}
