package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.hook.NotOurs;
import java.lang.ref.SoftReference;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * What all messages say that came in lately, put together. It is made when somebody asks, and grows with them. When as many have
 * come as are kept, a new part begins, and the last one stays beside it until that has as many. So each message is read once.
 *
 * <p>A message that says more tells nobody what. It only forgets in which part it is, and whoever asks next finds that out. So nothing is
 * lost for good, whatever fails in here and however many ask at the same time.
 *
 * <p>Whoever holds the lock of a message must not wait for the one in here.
 */
final class Together {
  /** For whoever only wants to know whether somebody said a word. That takes much less work, and few ask for more. */
  private static final Together WORDS = new Together(true);
  private static final Together TEXTS = new Together(false);
  private static final AtomicInteger NUMBERS = new AtomicInteger();
  private static final long SOON = TimeUnit.MILLISECONDS.toNanos(100);
  /** Some messages say more again and again, and then they are in here more than once. */
  private static final int MOST = 4 * Arrivals.KEPT;

  private final boolean isOfWords;
  private final ReadWriteLock lock = new ReentrantReadWriteLock();
  private volatile SoftReference<Part> last = new SoftReference<>(null);

  private Together(boolean isOfWords) {
    this.isOfWords = isOfWords;
  }

  /** Messages that came one after the other. Only who holds the lock for writing changes anything. */
  static final class Part implements Request {
    /** A message remembers by this number that it was added. */
    final int number = NUMBERS.incrementAndGet();
    /** How many messages had come when this one began. */
    private final long begun = Arrivals.count();
    /** The one with those that came before, or null. */
    private Part before;
    /** What they said: only the words, or all of it. The other one is null. */
    final Glance words;
    final Written texts;
    private final Index index;
    private int added;
    /** The messages before this one were read, and all that others had said more by then. */
    private volatile long next = Arrivals.oldest();
    private volatile long more = Arrivals.more();
    /** Those to which more may come. To read them again and again would be a waste, so they are asked one by one. */
    private volatile List<Arrival> growing = List.of();
    private volatile long updated;
    /** Set while something is added. When that fails, nobody can rely on what is in here. */
    private volatile boolean isBroken;

    private Part(boolean isOfWords, Part before) {
      words = isOfWords ? Glance.ofAll() : null;
      texts = isOfWords ? null : new Written();
      index = isOfWords ? null : texts.all();
      this.before = before;
      if (before == null) return;
      before.before = null;
      next = before.next;
      more = before.more;
      growing = before.growing;
    }

    private boolean isBehind(long now) {
      return isBroken || next < Arrivals.count() || more != Arrivals.more() || !growing.isEmpty() && now - updated > SOON;
    }

    private void update(long now) {
      isBroken = true;
      // Whoever says more forgets first where he is, and counts it then. So all that was counted by now is found here.
      long moreByNow = Arrivals.more();
      long count = Arrivals.count();
      var open = new LinkedHashSet<>(growing);
      for (long at = Math.max(more == moreByNow ? next : 0, Arrivals.oldest()); at < count; at++) {
        Arrival message = Arrivals.kept(at);
        if (!message.isIn(this) && !(before != null && message.isIn(before))) open.add(message);
      }
      int size = open.size();
      open.removeIf(message -> message.join(this, now));
      added += size - open.size();
      if (texts != null) texts.all();
      growing = List.copyOf(open);
      next = count;
      more = moreByNow;
      updated = now;
      isBroken = false;
    }

    private boolean names(Operation operation) {
      return isBroken || (words != null ? operation.mayBeDecidedBy(this) : Judge.asked(this, operation, false).choice() != null);
    }

    @Override
    public Index index() {
      return index;
    }

    @Override
    public Glance glance(Glance.For sought) {
      return words != null ? words : Request.super.glance(sought);
    }

    @Override
    public Caller caller() {
      return Caller.STRANGER;
    }

    @Override
    public From from() {
      return From.FAR;
    }

    @Override
    public Cause cause() {
      return Cause.NOT_KNOWN;
    }
  }

  /** Whether one of the messages says something that matters for {@code operation}. */
  static boolean names(Operation operation) {
    return (operation.showsAtAGlance() ? WORDS : TEXTS).isNamed(operation);
  }

  private boolean isNamed(Operation operation) {
    NotOurs.needRoom();
    long now = System.nanoTime();
    Part part = last.get();
    if (part == null || part.isBehind(now)) part = update(now);
    List<Arrival> beside;
    lock.readLock().lock();
    try {
      if (part.names(operation) || part.before != null && part.before.names(operation)) return true;
      beside = part.growing;
    } finally {
      lock.readLock().unlock();
    }
    for (Arrival message : beside) if (Judge.asked(message, operation, false).choice() != null) return true;
    return false;
  }

  /** Adds what is new. Many threads may find at the same time that there is something, and one of them does it for all. */
  private Part update(long now) {
    lock.writeLock().lock();
    try {
      Part part = last.get();
      if (part != null && !part.isBehind(now)) return part;
      boolean isUsable = part != null && !part.isBroken && part.added <= MOST;
      if (!isUsable || Arrivals.count() - part.begun >= Arrivals.KEPT) last = new SoftReference<>(part = new Part(isOfWords, isUsable ? part : null));
      part.update(now);
      return part;
    } finally {
      lock.writeLock().unlock();
    }
  }

  /** Whether all that {@code message} says is with what the others say. */
  static boolean isRead(Arrival message) {
    return TEXTS.last.get() instanceof Part part && message.isIn(part);
  }

  /** How many parts there were so far. */
  static int made() {
    return NUMBERS.get();
  }
}
