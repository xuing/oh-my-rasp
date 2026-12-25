package io.ohmyrasp.agent.http;

import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;

/**
 * The request-body hooks: which thread serves a request, and what its body read calls
 * returned (see {@link RequestBody}). {@link RequestBodyVisitor} injects {@link #enter} at the start of each
 * read method of a servlet input stream (or container reader), an exit call with the read's result at each
 * return and {@link #abort} where the read throws; {@link #begin} and {@link #end} are called where the request
 * enters the program and where it leaves.
 *
 * <p>Costs on an application thread: a read on a thread that serves no request is one thread-local read and a
 * branch in {@link #enter} and in its exit; one past the cap or after the body completed adds a counter.
 * A read inside another recorded read (a wrapper's read calling the container's, or a stream's read(byte[])
 * calling its own read()) records nothing: only the outermost read on the thread does. A read of another
 * stream than the one whose read first returned data inside the request (a mock stream, a replay of cached
 * bytes, another request's stream) records nothing either.
 *
 * <p>Nothing here throws to the application, except {@link #enter} with the block latched by {@link #deny}, and
 * only for a read of the stream whose data the blocked request recorded: a failure while recording stops recording
 * for the request. The exit methods return true when the read completed a body that has a state no decision has
 * seen, and the engine then decides the rules that read the body.
 */
public final class RequestBodyCapture {
  private static final ThreadLocal<RequestBody> CURRENT = new ThreadLocal<RequestBody>();

  private RequestBodyCapture() {}

  /** This thread serves {@code servletRequest} from now on. What it reads of the body is recorded. */
  public static void begin(Object servletRequest) {
    RequestBody body = CURRENT.get();
    if (body == null) CURRENT.set(body = new RequestBody()); // once per thread; reused by every later request on it
    body.start(servletRequest);
  }

  /** The request is over, and nothing of its body stays. */
  public static void end() {
    RequestBody body = CURRENT.get();
    if (body != null) body.end();
  }

  /** The body of the request this thread serves, or null when it never served one. */
  public static RequestBody current() {
    return CURRENT.get();
  }

  /**
   * At the start of a read of {@code source}: the recorder when this read is the outermost one of a request and
   * {@code source} is the stream or reader the request reads its body from (or, before any read returned data,
   * may be), else null. After a block on the request's body, every read of that stream throws the block again.
   */
  public static Object enter(Object source) {
    RequestBody body = CURRENT.get();
    if (body == null) return null;
    RuntimeException denial = body.denial;
    if (denial != null && body.owns(source)) throw denial;
    return body.claim(source) ? body : null;
  }

  /** {@link #enter} for a read into an NIO buffer: notes where the buffer stood, where the read puts its data. */
  public static Object enter(Object source, Buffer buffer) {
    Object token = enter(source);
    if (token != null) ((RequestBody) token).bufferStart = buffer == null ? -1 : buffer.position();
    return token;
  }

  /** A read threw: when it held the claim, the recorder is free for the request's next read. */
  public static void abort() {
    try {
      RequestBody body = CURRENT.get();
      if (body != null) body.abort();
    } catch (Throwable ignored) {
      // The application's own throwable goes on.
    }
  }

  /**
   * The request was refused: from now until it ends, every read of the stream its body was recorded from
   * throws {@code block}.
   */
  public static void deny(RuntimeException block) {
    RequestBody body = CURRENT.get();
    if (body != null && body.active() && body.denial == null) body.denial = block;
  }

  /** A read that holds no claim returned. */
  private static boolean unclaimed() {
    try {
      RequestBody body = CURRENT.get();
      if (body != null) body.leave();
    } catch (Throwable ignored) {
      // The next request on the thread starts from a clean recorder.
    }
    return false;
  }

  private static void release(RequestBody body) {
    try {
      body.release();
    } catch (Throwable ignored) {
      // As above.
    }
  }

  public static boolean exitByte(int result, Object token) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordByte(result);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  public static boolean exitBytes(int result, Object token, byte[] buffer, int offset) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordBytes(buffer, offset, result);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  public static boolean exitBuffer(int result, Object token, ByteBuffer buffer) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordBuffer(buffer, result);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  public static boolean exitAll(byte[] result, Object token, boolean toEnd) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordAll(result, toEnd);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  public static boolean exitChar(int result, Object token) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordChar(result);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  public static boolean exitChars(int result, Object token, char[] buffer, int offset) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordChars(buffer, offset, result);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  public static boolean exitCharBuffer(int result, Object token, CharBuffer buffer) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordCharBuffer(buffer, result);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  public static boolean exitLine(String result, Object token) {
    if (token == null) return unclaimed();
    RequestBody body = (RequestBody) token;
    try {
      return body.recordLine(result);
    } catch (Throwable failure) {
      return stop(body);
    } finally {
      release(body);
    }
  }

  /** Recording failed: keep what was recorded and record nothing more; decide it if it was not. */
  private static boolean stop(RequestBody body) {
    try {
      return body.stop();
    } catch (Throwable ignored) {
      return false;
    }
  }
}
