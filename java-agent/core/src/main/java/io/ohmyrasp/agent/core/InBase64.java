package io.ohmyrasp.agent.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * What the letters from one place in a text on say when they are Base64. Nobody knows where it ends, so it may do so in front of
 * each sign. Nearly every word looks like Base64, and says nothing.
 */
final class InBase64 {
  /** Nobody takes less for Base64, unless a sign shows that it is. */
  private static final int LEAST = 8;
  /** Where one end is no better than another, so much in front of it tells all that the longer text does not. */
  private static final int LAST = 1 << 8;
  /** So many ends may turn out to be none. */
  private static final int MOST_OTHERS = 1 << 3;
  /** The six bits that each character stands for, in one of the two alphabets, or -1. */
  private static final byte[] VALUES = new byte[128];

  static {
    for (char c = 0; c < VALUES.length; c++) {
      VALUES[c] = (byte) (c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' || c == '-' ? 62 : c == '/' || c == '_' ? 63 : -1);
    }
  }

  private final String text;
  private final int from;
  private int at;
  private int letters;
  private int bits;
  /** The bytes so far, those of them that no text has there, and how many are missing of the letter that has begun. */
  private int count;
  private int strange;
  private int missing;
  private byte last;

  InBase64(String text, int from) {
    this.text = text;
    this.from = from;
    at = from;
  }

  static boolean isLetter(char c) {
    return c < 128 && VALUES[c] >= 0 && VALUES[c] < 62;
  }

  /** Whether it goes on there. An equals sign stands only behind the last letter. */
  private boolean hasMore() {
    char c = at < text.length() ? text.charAt(at) : '=';
    return c <= ' ' || c < 128 && VALUES[c] >= 0;
  }

  /** Takes the next character. @return whether it was the last letter of a byte */
  private boolean read() {
    char c = text.charAt(at++);
    if (c <= ' ') return false;
    bits = bits << 6 | VALUES[c];
    int place = letters++ % 4;
    if (place == 0) return false;
    last = (byte) (bits >> 6 - 2 * place);
    count++;
    boolean goesOn = (last & 0xC0) == 0x80;
    if (goesOn ? missing == 0 : missing > 0 || Decoded.isStrange(last)) strange++;
    missing = goesOn ? Math.max(0, missing - 1) : last >= 0 ? 0 : last < (byte) 0xE0 ? 1 : last < (byte) 0xF0 ? 2 : 3;
    return true;
  }

  /** Whether a text may end behind the byte that was read last. */
  private boolean mayEnd() {
    char then = at < text.length() ? text.charAt(at) : '=';
    return 8 * strange <= count && count > 1 && !isLetter(then) && (letters >= LEAST || then == '=');
  }

  /** Reads on until it may be a text. Nearly all words never are. */
  boolean mayBeText() {
    int first = 0;
    while (hasMore()) {
      if (!read()) continue;
      if (count <= 2) first = first << 8 | last & 0xFF;
      if (mayEnd()) return true;
    }
    return Decoded.mayBePacked(first >> 8, first & 0xFF, count);
  }

  /** How many characters were read so far. */
  int size() {
    return at - from;
  }

  /** The texts that it may be: the longest one, the last letters of those that end before, and what is packed in it. Null when nobody can tell. */
  List<String> texts() {
    var all = new InBase64(text, from);
    byte[] bytes = new byte[1 << 5];
    var ends = new ArrayList<Integer>();
    while (all.hasMore()) {
      if (!all.read()) continue;
      if (all.count > bytes.length) bytes = Arrays.copyOf(bytes, 2 * bytes.length);
      bytes[all.count - 1] = all.last;
      if (all.mayEnd()) ends.add(all.count);
    }
    at = all.at;
    var texts = new ArrayList<String>();
    int others = 0;
    for (int i = ends.size() - 1; i >= 0; i--) {
      int end = ends.get(i);
      if (!texts.isEmpty()) texts.add(new String(bytes, Math.max(0, end - LAST), Math.min(end, LAST), StandardCharsets.UTF_8));
      else if (Decoded.text(Arrays.copyOf(bytes, end)) instanceof String plain) texts.add(plain);
      else if (++others > MOST_OTHERS) return null;
    }
    if (Decoded.text(Decoded.unpacked(Arrays.copyOf(bytes, all.count))) instanceof String plain) texts.add(plain);
    return texts;
  }
}
