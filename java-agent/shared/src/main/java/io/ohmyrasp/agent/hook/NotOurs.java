package io.ohmyrasp.agent.hook;

/**
 * Failures inside our code that are not ours: the program has used up its stack or its memory, or it stops the thread.
 *
 * <p>When a hook of ours fails, the program goes on without that check. It must not when it has no stack left. A client can
 * bring that about with a document that has many thousand brackets inside each other, and what he does behind the last one
 * may need less stack than we do to look at it. So the program gets the error, as it would without us a little further down.
 */
public final class NotOurs {
  /** The levels that a lock needs, or a look at something. Each of them takes about a hundred bytes. */
  private static final int FOR_A_LOCK = 64;
  private static final int FOR_A_LOOK = 512;

  private NotOurs() {}

  /** Throws {@code failure} when it belongs to the program. */
  public static void passOn(Throwable failure) {
    boolean isUsedUp = failure instanceof StackOverflowError || failure instanceof OutOfMemoryError;
    // The class goes away in some later Java.
    if (isUsedUp || failure.getClass().getName().equals("java.lang.ThreadDeath")) {
      throw (Error) failure;
    }
    // Java itself may say something else when it had no room. A pattern calls itself wrong then. So whatever fails near the end of
    // the stack fails for that.
    take(FOR_A_LOOK, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
  }

  /**
   * The same for what a method of the program threw that only we have called. When there is room on the stack, the method went
   * round in circles, as objects do that show each other. The program did not ask for that and must not fail because of it.
   */
  public static void passOnFromAsked(Throwable failure) {
    if (failure instanceof StackOverflowError) {
      take(FOR_A_LOOK, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    } else {
      passOn(failure);
    }
  }

  /**
   * Ends with a {@code StackOverflowError} when there is no room for a few more calls. To be asked before a lock of
   * {@code java.util.concurrent} is taken: a thread that cannot make the call that gives it back keeps it for good.
   */
  public static void needRoom() {
    take(FOR_A_LOCK, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
  }

  /** Takes some of the stack and gives it back. Every value is needed after the call, so each level has to keep all of them. */
  private static long take(int levels, long a, long b, long c, long d, long e, long f, long g, long h, long i, long j) {
    if (levels == 0) {
      return a;
    }
    return take(levels - 1, b, c, d, e, f, g, h, i, j, a + 1) + (a ^ b ^ c ^ d ^ e ^ f ^ g ^ h ^ i ^ j);
  }
}
