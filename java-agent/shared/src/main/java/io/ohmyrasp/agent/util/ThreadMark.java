package io.ohmyrasp.agent.util;

/**
 * Marks a thread while it is at something that must not begin again inside itself. The mark is a field that the thread keeps,
 * because a thread that has used up its stack cannot call anything to take it back, and would carry the mark for good.
 */
public final class ThreadMark {
  public boolean isSet;

  private ThreadMark() {}

  /** The mark of this thread among {@code marks}. */
  public static ThreadMark of(ThreadLocal<ThreadMark> marks) {
    ThreadMark mine = marks.get();
    if (mine == null) {
      mine = new ThreadMark();
      marks.set(mine);
    }
    return mine;
  }

  /** Sets it. @return this mark, or null when it was set already, because only the outermost caller may take it back */
  public ThreadMark set() {
    if (isSet) {
      return null;
    }
    isSet = true;
    return this;
  }
}
