package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.hook.NotOurs;
import io.ohmyrasp.agent.hookmiss.HookMisses;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;

/**
 * The request-body hooks: which thread serves a request, and what its body read calls
 * returned (see {@link RequestBody}). {@link RequestBodyVisitor} injects {@link #enter} at the start of each
 * read method of a servlet input stream (or container reader) and an exit call with the read's result at each
 * return; where the read throws, the injected code empties what {@link #enter} gave out. {@link #begin} and {@link #end} are
 * called where the request enters the program and where it leaves.
 *
 * <p>Costs on an application thread: a read on a thread that serves no request is one thread-local read and a
 * branch in {@link #enter} and a branch in its exit, and so is one past the cap or after the body completed.
 * A read inside another recorded read (a wrapper's read calling the container's, or a stream's read(byte[])
 * calling its own read()) records nothing: only the outermost read on the thread does. A read of another
 * stream than the one whose read first returned data inside the request (a mock stream, a replay of cached
 * bytes, another request's stream) records nothing either.
 *
 * <p>Nothing here throws to the application, except {@link #enter} with the block latched by {@link #deny}, only for
 * a read of the stream whose data the blocked request recorded, and what {@link NotOurs} passes on. A failure while
 * recording stops recording for the request, whose body counts as cut from then on. The exit methods return true when
 * the read completed a body that has a state no decision has seen, and the engine then decides the rules that read the
 * body.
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
   * At the start of a read of {@code source}: what the read hands in at its end when it is the outermost one of a request and
   * {@code source} is the stream or reader the request reads its body from (or, before any read returned data,
   * may be), else null. After a block on the request's body, every read of that stream throws the block again.
   */
  public static Object[] enter(Object source) {
    RequestBody body = CURRENT.get();
    if (body == null) return null;
    RuntimeException denial = body.denial;
    if (denial != null && body.owns(source)) throw denial;
    return body.claim(source);
  }

  /** {@link #enter} for a read into an NIO buffer: notes where the buffer stood, where the read puts its data. */
  public static Object[] enter(Object source, Buffer buffer) {
    int start = buffer == null ? -1 : buffer.position();
    Object[] token = enter(source);
    if (token != null) ((RequestBody) token[0]).bufferStart = start;
    return token;
  }

  /**
   * The request was refused: from now until it ends, every read of the stream its body was recorded from
   * throws {@code block}.
   */
  public static void deny(RuntimeException block) {
    RequestBody body = CURRENT.get();
    if (body != null && body.active() && body.denial == null) body.denial = block;
  }

  /** The recorder of the read that hands in {@code token}, which begins to record, or null when the read is not recorded. */
  private static RequestBody recorder(Object[] token) {
    RequestBody body = token == null ? null : (RequestBody) token[0];
    if (body != null) body.recording = true;
    return body;
  }

  /** What was recorded stays, and the body counts as cut. The request is looked at once more because of that. */
  private static boolean failed(RequestBody body, Throwable failure) {
    // The read ends with it then, and that a record broke off is seen later.
    NotOurs.passOn(failure);
    HookMisses.failed("requestBody", failure);
    body.breakOff();
    return true;
  }

  public static boolean exitByte(int result, Object[] token) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordByte(result));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }

  public static boolean exitBytes(int result, Object[] token, byte[] buffer, int offset) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordBytes(buffer, offset, result));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }

  public static boolean exitBuffer(int result, Object[] token, ByteBuffer buffer) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordBuffer(buffer, result));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }

  public static boolean exitAll(byte[] result, Object[] token, boolean toEnd) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordAll(result, toEnd));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }

  public static boolean exitChar(int result, Object[] token) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordChar(result));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }

  public static boolean exitChars(int result, Object[] token, char[] buffer, int offset) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordChars(buffer, offset, result));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }

  public static boolean exitCharBuffer(int result, Object[] token, CharBuffer buffer) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordCharBuffer(buffer, result));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }

  public static boolean exitLine(String result, Object[] token) {
    RequestBody body = recorder(token);
    if (body == null) return false;
    try {
      return body.release(body.recordLine(result));
    } catch (Throwable failure) {
      return failed(body, failure);
    }
  }
}
