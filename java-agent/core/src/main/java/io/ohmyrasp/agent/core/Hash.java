package io.ohmyrasp.agent.core;

import java.util.Random;

/**
 * Hashes of stretches of a text. The one of a stretch is the difference between those of two beginnings, so all stretches of
 * a text cost no more than reading it once. The last few letters by themselves are a window, which costs even less.
 */
final class Hash {
  /** Nobody can know it, so nobody can send texts that all land in one place. */
  private static final long BASE = new Random().nextLong() | 1;
  private static final long[] POWERS = new long[64];
  private static final long PRIME = (1L << 31) - 1;
  private static final long[] BASES = new Random().longs(2, 1 << 16, PRIME).toArray();

  static {
    POWERS[0] = 1;
    for (int i = 1; i < POWERS.length; i++) POWERS[i] = POWERS[i - 1] * BASE;
  }

  private Hash() {}

  /** The hash of every beginning of {@code text}, the empty one first. */
  static long[] of(String text) {
    long[] hashes = new long[text.length() + 1];
    for (int i = 0; i < text.length(); i++) hashes[i + 1] = hashes[i] * BASE + text.charAt(i);
    return hashes;
  }

  /** The hash of a text that goes on with {@code c}. */
  static long next(long hash, char c) {
    return hash * BASE + c + 1;
  }

  /** The hash of what stands between {@code from} and {@code to}. */
  static long of(String text, int from, int to) {
    long hash = 0;
    int at = from;
    // A processor multiplies several numbers at the same time, unless each has to wait for the one before.
    for (; at + 4 <= to; at += 4) {
      hash = hash * POWERS[4] + text.charAt(at) * POWERS[3] + text.charAt(at + 1) * POWERS[2] + text.charAt(at + 2) * BASE + text.charAt(at + 3);
    }
    for (; at < to; at++) hash = hash * BASE + text.charAt(at);
    return hash;
  }

  /**
   * A number that tells a text from every other one. The hashes above are quicker, but they overflow, and somebody can write two
   * texts of a thousand letters that have the same one, whatever the base is. Of remainders by a prime nobody can without the bases.
   */
  static long certain(String text) {
    // What is missing of the last four letters counts as nothing, so the length has to count as well.
    char[] letters = new char[text.length() + 3 & ~3];
    text.getChars(0, text.length(), letters, 0);
    return certain(text.length(), letters, BASES[0]) << 32 | certain(text.length(), letters, BASES[1]);
  }

  /** Takes four letters at a time, because every request brings a dozen headers and Java counts each turn: see {@link Skim}. */
  private static long certain(int length, char[] letters, long base) {
    long square = remainder(base * base);
    long cube = remainder(square * base);
    long fourth = remainder(square * square);
    long hash = length;
    for (int at = 0; at < letters.length; at += 4) {
      hash = remainder(hash * fourth + letters[at] * cube + letters[at + 1] * square + letters[at + 2] * base + letters[at + 3]);
    }
    return hash;
  }

  /** What is left of it by the prime, or once more than that. As 2^31 leaves one, nobody has to divide. */
  private static long remainder(long number) {
    long once = (number & PRIME) + (number >>> 31);
    return (once & PRIME) + (once >>> 31);
  }

  /** Whether {@code piece} stands in {@code text}. It costs no more when that nearly holds it everywhere. */
  static boolean isIn(String text, String piece) {
    long hash = of(piece, 0, piece.length());
    long power = power(piece.length());
    long before = 0;
    long all = 0;
    for (int end = 1; end <= text.length(); end++) {
      all = all * BASE + text.charAt(end - 1);
      int from = end - piece.length();
      if (from > 0) before = before * BASE + text.charAt(from - 1);
      if (from >= 0 && all - before * power == hash) return true;
    }
    return false;
  }

  /** The last few letters of a text when {@code c} comes behind those in {@code window}. Two are the same when their letters are. */
  static long window(long window, char c) {
    return (window << 8 ^ c) & (1L << 8 * Operand.STRETCH) - 1;
  }

  static long power(int exponent) {
    if (exponent < POWERS.length) return POWERS[exponent];
    long power = 1;
    long square = BASE;
    for (int left = exponent; left > 0; left >>= 1, square *= square) if ((left & 1) != 0) power *= square;
    return power;
  }

  /** A place for the window among {@code size} many, which is a power of two. */
  static int spread(long window, int size) {
    return (int) (window * BASE >>> 1 + Long.numberOfLeadingZeros(size));
  }

  static int mark(long hash) {
    return (int) (hash * 0x9E3779B97F4A7C15L >>> 32);
  }
}
