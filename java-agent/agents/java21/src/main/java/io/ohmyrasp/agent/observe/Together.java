package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.hook.NotOurs;
import java.lang.ref.SoftReference;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * What all messages say that came in lately, in one index. It is made when somebody asks, and grows with them. When as many have
 * come as are kept, the next one begins. This one stays beside it until that has as many. So each message is read once.
 *
 * <p>Whoever holds the lock of a message must not wait for the one in here.
 */
final class Together implements Request {
  private static final AtomicInteger NUMBERS = new AtomicInteger();
  private static final long SOON = TimeUnit.MILLISECONDS.toNanos(100);
  /** Some messages say more again and again, and then they are in here more than once. */
  private static final int MOST = 4 * Arrivals.KEPT;
  private static volatile SoftReference<Together> last = new SoftReference<>(null);

  /** A message remembers by this number that it was added. */
  final int number = NUMBERS.incrementAndGet();
  /** How many messages had come when this one began. */
  private final long begun = Arrivals.count();
  /** The one with those that came before, or null. */
  private volatile Together before;
  private final ReadWriteLock lock = new ReentrantReadWriteLock();
  private final Written written = new Written();
  private final Index index = written.all();
  private volatile int added;
  /** The messages before this one have been taken apart. */
  private volatile long next;
  /** The words of all of them, for whoever only wants to know whether somebody said one. That takes much less work, and few ask for more. */
  private final Glance glance = Glance.ofAll();
  private long nextToGlanceAt;
  private final Queue<SoftReference<Arrival>> glancedAt = new ConcurrentLinkedQueue<>();
  /** Those that said more after they had been added. */
  private final Queue<Arrival> changed = new ConcurrentLinkedQueue<>();
  /** Those to which more may come. To read them again and again would be a waste, so they are asked one by one. */
  private volatile List<Arrival> growing;
  private volatile long updated;
  /** Set when something could not be added. Then nobody can rely on what is in here. */
  private volatile boolean isBroken;

  private Together(Together before) {
    this.before = before;
    next = before == null ? Arrivals.oldest() : before.next;
    growing = before == null ? List.of() : before.growing;
    if (before != null) changed.addAll(before.changed);
    nextToGlanceAt = before == null ? Arrivals.oldest() : before.lookedUpTo();
    if (before != null) glancedAt.addAll(before.glancedAt);
  }

  private long lookedUpTo() {
    synchronized (glance) {
      return nextToGlanceAt;
    }
  }

  /** The one that everybody asks. Many threads may find at the same time that it is over, and one of them begins the next. */
  static Together inUse() {
    Together known = last.get();
    return known == null || known.isOver() ? next() : known;
  }

  private static synchronized Together next() {
    Together known = last.get();
    if (known != null && !known.isOver()) return known;
    Together next = known == null || known.isBroken || known.added > MOST ? new Together(null) : known.followed();
    last = new SoftReference<>(next);
    return next;
  }

  private Together followed() {
    NotOurs.needRoom();
    // Nobody may be adding something meanwhile, or it would get lost between the two.
    lock.writeLock().lock();
    try {
      before = null;
      return new Together(this);
    } finally {
      lock.writeLock().unlock();
    }
  }

  private boolean isOver() {
    return isBroken || Arrivals.count() - begun >= Arrivals.KEPT || added > MOST;
  }

  /** {@code message} said more after it had been added. */
  static void changed(Arrival message) {
    if (last.get() instanceof Together known) known.changed.add(message);
  }

  /** {@code message} said more after somebody had looked at it. */
  static void saysMore(Arrival message) {
    if (last.get() instanceof Together known) known.glancedAt.add(message.here);
  }

  /** Whether one of the messages says something that matters for {@code operation}. */
  boolean names(Operation operation) {
    NotOurs.needRoom();
    if (operation.showsAtAGlance()) return mayDecide(operation) || before instanceof Together known && known.mayDecide(operation);
    long now = System.nanoTime();
    if (next < Arrivals.count() || !changed.isEmpty() || !growing.isEmpty() && now - updated > SOON) update(now);
    // A message leaves these when it is added to the others. So they come first, or it might be in neither place.
    List<Arrival> beside = growing;
    if (holds(operation) || before instanceof Together known && known.holds(operation)) return true;
    for (Arrival message : beside) if (Judge.asked(message, operation, false).choice() != null) return true;
    return false;
  }

  private boolean mayDecide(Operation operation) {
    synchronized (glance) {
      if (last.get() == this) lookAtMore();
      return operation.mayBeDecidedBy(this);
    }
  }

  private void lookAtMore() {
    long count = Arrivals.count();
    for (long at = Math.max(nextToGlanceAt, Arrivals.oldest()); at < count; at++) lookAt(Arrivals.kept(at));
    nextToGlanceAt = count;
    for (SoftReference<Arrival> each = glancedAt.poll(); each != null; each = glancedAt.poll()) if (each.get() instanceof Arrival message) lookAt(message);
  }

  /** What hides one message from a glance must not hide all the others. */
  private void lookAt(Arrival message) {
    Glance words = message.glance(Glance.For.WORDS);
    glance.add(words.isHidden() ? Glance.of(message.index()) : words);
  }

  private boolean holds(Operation operation) {
    lock.readLock().lock();
    try {
      return isBroken || Judge.asked(this, operation, false).choice() != null;
    } finally {
      lock.readLock().unlock();
    }
  }

  private void update(long now) {
    boolean isDone = false;
    lock.writeLock().lock();
    try {
      var open = new ArrayList<Arrival>(growing);
      for (Arrival message = changed.poll(); message != null; message = changed.poll()) open.add(message);
      long count = Arrivals.count();
      for (long at = Math.max(next, Arrivals.oldest()); at < count; at++) open.add(Arrivals.kept(at));
      int size = open.size();
      open.removeIf(message -> message.join(number, written, now));
      added += size - open.size();
      written.all();
      growing = open;
      next = count;
      updated = now;
      isDone = true;
    } finally {
      isBroken |= !isDone;
      lock.writeLock().unlock();
    }
  }

  @Override
  public Index index() {
    return index;
  }

  @Override
  public Glance glance(Glance.For sought) {
    return glance;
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
