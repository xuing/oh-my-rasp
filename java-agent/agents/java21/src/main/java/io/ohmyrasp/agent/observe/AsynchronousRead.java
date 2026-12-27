package io.ohmyrasp.agent.observe;

import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Stands between an asynchronous channel and the program. The bytes come when nobody waits for them, and belong to the
 * thread that the program lets work with them, so they are noted there.
 */
final class AsynchronousRead {
  private AsynchronousRead() {}

  /** Is called in place of the {@code own} handler of the program. */
  record Handler<A>(Object channel, Object token, CompletionHandler<Number, A> own) implements CompletionHandler<Number, A> {
    @Override
    public void completed(Number count, A attachment) {
      Operations.received(channel, token);
      own.completed(count, attachment);
    }

    @Override
    public void failed(Throwable failure, A attachment) {
      own.failed(failure, attachment);
    }
  }

  /** What the program asks for the number of bytes in {@code buffer} when it gave no handler. */
  static final class Answer implements Future<Integer> {
    private final Object channel;
    private final ByteBuffer buffer;
    private final Future<Integer> own;
    private final AtomicBoolean isNoted = new AtomicBoolean();

    Answer(Object channel, ByteBuffer buffer, Future<Integer> own) {
      this.channel = channel;
      this.buffer = buffer;
      this.own = own;
    }

    /** This may ask sockets of the program, so nobody waits here for another thread that does. */
    private Integer note(Integer count) {
      if (isNoted.compareAndSet(false, true)) Operations.received(channel, buffer, count);
      return count;
    }

    @Override
    public Integer get() throws InterruptedException, ExecutionException {
      return note(own.get());
    }

    @Override
    public Integer get(long time, TimeUnit unit) throws InterruptedException, ExecutionException, TimeoutException {
      return note(own.get(time, unit));
    }

    @Override
    public boolean cancel(boolean interrupt) {
      return own.cancel(interrupt);
    }

    @Override
    public boolean isCancelled() {
      return own.isCancelled();
    }

    @Override
    public boolean isDone() {
      return own.isDone();
    }
  }
}
