package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Written;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * What the program decrypts. When the client sent it, the client also wrote what it says: where a browser encrypts what
 * somebody types, every client has the key. What this program encrypted itself and gets back is its own word.
 */
final class Sealed {
  /** The last bytes tell one encrypted text from another. Programs put something before it, or take something away there. */
  private static final int LAST = 24;
  /** No cipher works on less at a time. */
  private static final int LEAST = 8;
  private static final int KEPT = 1 << 14;
  /** Marks of what the program encrypted lately. */
  private static final AtomicLongArray OWN = new AtomicLongArray(KEPT);

  private Sealed() {}

  /**
   * A cipher made {@code after} of {@code count} bytes. It does not say in which direction it works, but what comes out of
   * it does.
   *
   * @param request what this thread is busy with, or null
   */
  static void turned(Sent request, byte[] before, int from, int count, byte[] after) {
    if (before == null || after == null || from < 0 || count < LEAST || count > before.length - from) return;
    byte[] sealed = last(before, from + count, count);
    long mark = mark(sealed);
    boolean isOwn = OWN.get(place(mark)) == mark;
    if (after.length >= LEAST) keep(mark(last(after, after.length, after.length)));
    if (isOwn || request == null) return;
    String text = Written.textIn(after);
    if (text != null && isIn(request, sealed)) request.opened(text);
  }

  private static byte[] last(byte[] bytes, int to, int count) {
    return Arrays.copyOfRange(bytes, to - Math.min(count, LAST), to);
  }

  private static long mark(byte[] bytes) {
    long mark = 1;
    for (byte each : bytes) mark = 0x5DEECE66DL * mark + each;
    return mark;
  }

  private static int place(long mark) {
    return (int) (mark >>> 40) & KEPT - 1;
  }

  private static void keep(long mark) {
    OWN.set(place(mark), mark);
  }

  /** Whether the client sent the bytes, as they are, in hexadecimal digits or in Base64. */
  private static boolean isIn(Sent request, byte[] bytes) {
    if (request.holds(bytes)) return true;
    var digits = new StringBuilder();
    for (byte each : bytes) digits.append(Character.forDigit(each >> 4 & 0xF, 16)).append(Character.forDigit(each & 0xF, 16));
    if (request.index().holds(digits.toString(), false)) return true;
    // Three bytes are four letters, and what stands before these bytes decides with which of them the letters begin.
    for (int before = 0; before < 3; before++) {
      byte[] shifted = new byte[(before + bytes.length) / 3 * 3];
      System.arraycopy(bytes, 0, shifted, before, shifted.length - before);
      String letters = new String(Base64.getEncoder().encode(shifted), StandardCharsets.ISO_8859_1).substring(before == 0 ? 0 : 4);
      if (letters.length() < LEAST) continue;
      if (request.index().holds(letters, false) || request.index().holds(letters.replace('+', '-').replace('/', '_'), false)) return true;
    }
    return false;
  }
}
