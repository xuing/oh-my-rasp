package io.ohmyrasp.agent.observe;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Finds the texts in bytes that mean something else, as the Unix tool of this name does. */
final class Strings {
  /** Fewer letters in a row happen by chance. */
  private static final int SHORTEST = 6;

  private Strings() {}

  static List<String> in(byte[] bytes, int size) {
    var found = new ArrayList<String>();
    for (int from = 0, to; from < size; from = to + 1) {
      to = from;
      for (int letter; (letter = letterAt(bytes, to, size)) > 0; ) to += letter;
      if (to - from >= SHORTEST) add(found, bytes, from, to);
      // Some set the highest bit of the last letter instead.
      if (to - from >= SHORTEST - 1 && to < size && (bytes[to] & 127) > ' ') {
        byte[] marked = Arrays.copyOfRange(bytes, from, to + 1);
        marked[to - from] &= 127;
        add(found, marked, 0, marked.length);
      }
      // Most protocols write a text as its length and its letters. The length may look like letters, and so may what follows.
      for (int start = Math.max(1, from); start <= from + 2 && start < to; start++) {
        int length = bytes[start - 1] & 255;
        // Any byte may say 2 by chance, and any two letters are in most operations.
        if (length > 2) addCounted(found, bytes, start, to, length);
        if (start > 1) addCounted(found, bytes, start, to, (bytes[start - 2] & 255) << 8 | length);
      }
    }
    return found;
  }

  private static void addCounted(List<String> found, byte[] bytes, int from, int to, int length) {
    if (length >= 2 && from + length <= to) add(found, bytes, from, from + length);
  }

  private static void add(List<String> found, byte[] bytes, int from, int to) {
    found.add(new String(bytes, from, to - from, StandardCharsets.UTF_8));
  }

  /** How many bytes the letter at {@code at} takes in UTF-8, or 0 when there is none. */
  private static int letterAt(byte[] bytes, int at, int size) {
    if (at >= size) return 0;
    int first = bytes[at] & 255;
    if (first < 128) return first >= ' ' && first < 127 || first == '\t' || first == '\r' || first == '\n' ? 1 : 0;
    int length = first >= 0xC2 && first < 0xE0 ? 2 : first >= 0xE0 && first < 0xF0 ? 3 : first >= 0xF0 && first < 0xF5 ? 4 : 0;
    if (at + length > size) return 0;
    for (int i = 1; i < length; i++) if ((bytes[at + i] & 0xC0) != 0x80) return 0;
    return length;
  }

  /** Bytes that somebody made unreadable have no stretch as long as this in which each one is a letter. */
  private static final int STRETCH = 16;

  /** Whether there is text in bytes that ought to be unreadable. It looks at few of them. */
  static boolean holdsText(byte[] bytes) {
    for (int last = STRETCH - 1; last < bytes.length; ) {
      int at = last;
      while (at > last - STRETCH && bytes[at] >= ' ' && bytes[at] < 127) at--;
      if (at == last - STRETCH) return true;
      last = at + STRETCH;
    }
    return false;
  }
}
