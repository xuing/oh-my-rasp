package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.hook.NotOurs;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * What all messages say that came in lately, in one index. It is made when somebody asks, and grows with them.
 *
 * <p>Whoever holds the lock of a message must not wait for the one in here.
 */
final class Together implements Request {
  private static final AtomicInteger NUMBERS = new AtomicInteger();
  private static final long SOON = TimeUnit.MILLISECONDS.toNanos(100);

  /** A message remembers by this number that it was added. */
  final int number = NUMBERS.incrementAndGet();
  private final ReadWriteLock lock = new ReentrantReadWriteLock();
  private final Written written = new Written();
  private Index index = written.all();
  private int added;
  /** The messages before this one have been looked at. */
  private volatile long next = Arrivals.oldest();
  /** Those that said more after they had been added. */
  private final Queue<Arrival> changed = new ConcurrentLinkedQueue<>();
  /** Those to which more may come. To read them again and again would be a waste, so they are asked one by one. */
  private volatile List<Arrival> growing = List.of();
  private volatile long updated;
  /** Set while something is added. When that fails, nobody can rely on what is in here. */
  private volatile boolean isBroken;

  /** Whether one of the messages says something that matters for {@code operation}. */
  boolean names(Operation operation) {
    long now = System.nanoTime();
    NotOurs.needRoom();
    if (next < Arrivals.count() || !changed.isEmpty() || !growing.isEmpty() && now - updated > SOON) update(now);
    lock.readLock().lock();
    try {
      if (isBroken || Judge.asked(this, operation, false).choice() != null) return true;
    } finally {
      lock.readLock().unlock();
    }
    for (Arrival message : growing) if (Judge.asked(message, operation, false).choice() != null) return true;
    return false;
  }

  private void update(long now) {
    lock.writeLock().lock();
    try {
      isBroken = true;
      var open = new ArrayList<Arrival>(growing);
      for (Arrival message = changed.poll(); message != null; message = changed.poll()) open.add(message);
      long count = Arrivals.count();
      for (long at = Math.max(next, Arrivals.oldest()); at < count; at++) open.add(Arrivals.kept(at));
      int before = open.size();
      open.removeIf(message -> message.join(number, written, now));
      added += before - open.size();
      index = written.all();
      growing = open;
      next = count;
      updated = now;
      isBroken = false;
    } finally {
      lock.writeLock().unlock();
    }
  }

  void changed(Arrival message) {
    changed.add(message);
  }

  /** Whether another one has to begin: most of what this one holds is not of lately any more, or something went wrong. */
  boolean isOver() {
    return added > 2 * Arrivals.KEPT || isBroken;
  }

  @Override
  public Index index() {
    return index;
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
