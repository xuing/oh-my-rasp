package io.ohmyrasp.agent.core;

import java.util.Random;

/**
 * Hashes of stretches of a text. The one of a stretch is the difference between those of two beginnings, so all stretches of
 * a text cost no more than reading it once.
 */
final class Hash {
  /** Nobody can know it, so nobody can send texts that all land in one place. */
  private static final long BASE = new Random().nextLong() | 1;
  private static final long[] POWERS = new long[64];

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

  /** @param length less than 64 */
  static long between(long[] beginnings, int from, int length) {
    return beginnings[from + length] - beginnings[from] * POWERS[length];
  }

  /** The hash of what has {@code hash} with {@code c} behind it. */
  static long next(long hash, char c) {
    return hash * BASE + c;
  }

  /** The hash of the last few characters up to number {@code at}, after the one of those before. */
  static long nextStretch(long hash, String text, int at) {
    long next = hash * BASE + text.charAt(at);
    return at < Operand.STRETCH ? next : next - text.charAt(at - Operand.STRETCH) * POWERS[Operand.STRETCH];
  }

  static long power(int exponent) {
    long power = 1;
    long square = BASE;
    for (int left = exponent; left > 0; left >>= 1, square *= square) if ((left & 1) != 0) power *= square;
    return power;
  }

  /** A place for the hash among {@code size} many, which is a power of two. */
  static int spread(long hash, int size) {
    return (int) (hash * 0x9E3779B97F4A7C15L >>> 1 + Long.numberOfLeadingZeros(size));
  }

  static int mark(long hash) {
    return (int) (hash * 0x9E3779B97F4A7C15L >>> 32);
  }
}
