package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.hook.NotOurs;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Records what one request's body read calls returned to the application, on the thread that serves the
 * request. The agent never reads the stream itself: it copies what the application's own read returned.
 *
 * <p>One object per thread, made the first time the thread serves a request and reused for each request after
 * it; nothing is recorded until the request's first body byte, and the buffers grow to the cap and no further.
 * Only one source is recorded per request: the stream or reader whose read was the first to return data inside
 * the request ({@link #claim}, then {@link #own}); a read that throws, returns nothing or returns end of stream
 * before that claims nothing, and reads of any other object on the thread are not recorded. When the request
 * ends, or the thread starts another request, the recorded bytes and characters are overwritten with zeros,
 * buffers larger than {@link #KEPT_CAPACITY} are dropped, and the snapshot, source and request references are
 * cleared.
 * Bytes (from the servlet input stream) or characters (from a container reader that does not read through the
 * stream) are kept up to {@link #MAX_UNITS}; past it nothing more is recorded and {@link #truncated} is set.
 * Of a large file in a multipart body only the beginning is kept ({@link PartsFilter}), and so it is with a body that is
 * not text, because a command or a path stands in it as it is. A packed body is unpacked when somebody looks at it.
 *
 * <p>The body is complete when the bytes recorded reach the request's Content-Length, when a read returns end
 * of stream, or when the cap is reached; recording stops then, so a wrapper that re-serves a body it already
 * read whole is not recorded twice. Each record makes a new state ({@link #version}), and so does the end of the
 * body (the decoding of a complete body can differ from that of its prefix). A program may work on a long body while it
 * reads it. Then {@link #next} hands out only what is new, so that the work grows with the body and not with its square.
 */
public final class RequestBody {
  /** The cap: bytes on the stream path, characters on the reader path. A client can hide what it sent only behind more than this. */
  public static final int MAX_UNITS = 4000000;
  /** How much is kept of a body that is not text. */
  static final int MAX_BINARY = 1 << 16;
  private static final int FIRST_CAPACITY = 1024;
  /** A buffer this size or smaller is kept, zeroed, for the thread's next request; a larger one is dropped. */
  static final int KEPT_CAPACITY = FIRST_CAPACITY;
  /** The memory that each request may take whatever the others do, so that a few large ones do not hide the others. */
  private static final int FREE = 1 << 14;
  /** The memory that all requests together may take beyond that. Without it a client could exhaust the program's. */
  private static final long BUDGET = Math.max(1L << 24, Runtime.getRuntime().maxMemory() >> 5);
  private static final AtomicLong TAKEN = new AtomicLong();

  static final int UNKNOWN = 0;
  static final int JSON = 2;
  public static final int FORM = 3;
  static final int TEXT = 4;
  static final int AUTO = 5;
  static final int MULTIPART = 6;
  static final int BINARY = 7;

  // Thread confinement: every field is read and written by the thread that serves the request.
  private boolean active;
  private boolean done;

  // Holds this object while the read goes on that is recorded. The read carries it along, and the code around the read empties
  // it when the read throws. That takes no call, because a thread that has used up its stack cannot make one.
  private final Object[] reading = new Object[1];
  // Whether a record has begun and not ended. When it has not and the read is over, it broke off.
  boolean recording;

  private Object servletRequest;
  // The stream or reader the request's body is read from: the first whose read returned data inside the request.
  private Object source;
  // The source of the read that holds the claim, which becomes the source when the read returns data.
  private Object candidate;
  // Where the NIO buffer of the current read stood when the read started; -1 when the read is not into one.
  int bufferStart = -1;
  // The block the engine threw on this request's body: every later read of the request throws it again.
  RuntimeException denial;
  // The last record was a line from readLine, whose terminator is recorded when another record follows.
  private boolean lineOpen;
  // How much of the body was handed out, and in which state it was then.
  private int given;
  private int givenVersion;
  // Where the value begins that was the last one then, and up to where everything was finished.
  private int begin;
  private int finished;
  // Whether something was handed out without what is before it.
  private boolean inPieces;
  private LastValue last;
  private int kind;
  // Whether the client says that it packed the body. The server may have unpacked it before the program reads it.
  private boolean packed;
  private String contentType;
  private String encoding;
  private long contentLength;
  private int bytesPerChar;

  private byte[] bytes;
  private int byteCount;
  // The bytes the program got, which are more than the bytes kept when the parts of a multipart body are cut.
  private long received;
  private PartsFilter parts;
  private final byte[] single = new byte[1];
  // What this recorder has taken of the budget.
  private long taken;
  private char[] chars;
  private int charCount;
  private boolean charMode;
  private long charBytes;
  private boolean truncated;

  private int version;
  private RequestBodySnapshot snapshot;

  RequestBody() {}

  // ---- the request's lifetime ---------------------------------------------------------------------------------

  void start(Object request) {
    reset();
    servletRequest = request;
    active = true;
  }

  void end() {
    reset();
    servletRequest = null;
  }

  private void reset() {
    wipe();
    source = null;
    candidate = null;
    reading[0] = null;
    recording = false;
    bufferStart = -1;
    denial = null;
    lineOpen = false;
    given = 0;
    givenVersion = 0;
    begin = 0;
    finished = 0;
    inPieces = false;
    last = null;
    active = false;
    done = false;
    kind = UNKNOWN;
    packed = false;
    contentType = null;
    encoding = null;
    contentLength = -1;
    bytesPerChar = -1;
    byteCount = 0;
    received = 0;
    parts = null;
    charCount = 0;
    charMode = false;
    charBytes = 0;
    truncated = false;
    version = 0;
    snapshot = null;
  }

  /** Overwrites what was recorded and drops a buffer too large to keep for the next request. */
  private void wipe() {
    if (bytes != null) {
      java.util.Arrays.fill(bytes, 0, Math.min(byteCount, bytes.length), (byte) 0);
      if (bytes.length > KEPT_CAPACITY) bytes = null;
    }
    if (chars != null) {
      java.util.Arrays.fill(chars, 0, Math.min(charCount, chars.length), '\0');
      if (chars.length > KEPT_CAPACITY) chars = null;
    }
    if (taken > 0) TAKEN.addAndGet(-taken);
    taken = 0;
  }

  /** Whether a request is being recorded. */
  boolean active() {
    return active;
  }

  /** Whether {@code from} is the stream or reader whose data this request recorded. */
  boolean owns(Object from) {
    return from != null && source == from;
  }

  /**
   * A rewritten read of {@code from} starts. It holds the claim when it is the outermost read of the request's source (or of a
   * candidate for it while no read returned data yet): reads it makes on this or a wrapped stream are not recorded again, and a
   * read of any other object than the source is not recorded.
   *
   * @return what the read carries to its end, or null when it does not hold the claim
   */
  Object[] claim(Object from) {
    if (hasBrokenOff()) breakOff();
    if (!active || done || reading[0] != null || from == null || (source != null && source != from)) return null;
    candidate = from;
    reading[0] = this;
    return reading;
  }

  /** The read that holds the claim returned, and all of it is recorded: the next read may claim. */
  boolean release(boolean isDue) {
    recording = false;
    candidate = null;
    reading[0] = null;
    return isDue;
  }

  private boolean hasBrokenOff() {
    return recording && reading[0] == null;
  }

  /** Nobody knows what is missing. What was recorded stays, and nothing more is. */
  void breakOff() {
    truncated = true;
    done = true;
    lineOpen = false;
    if (bytes == null) bytes = new byte[FIRST_CAPACITY];
    if (chars == null) chars = new char[FIRST_CAPACITY];
    version++;
    reading[0] = null;
    recording = false;
  }

  /**
   * The read that holds the claim returned data: its source is the request's from now on. False when another
   * source returned data first (the claim then records nothing).
   */
  private boolean own() {
    if (source == null) source = candidate;
    return source != null && source == candidate;
  }

  /** End of stream from the read that holds the claim: the body ends only when it is the source's. */
  private boolean ended() {
    return source != null && source == candidate && finish();
  }

  // ---- what a read returned -----------------------------------------------------------------------------------

  /** One byte (or end of stream when {@code value} is negative); true when the body is complete and undecided. */
  boolean recordByte(int value) {
    if (value < 0) return ended();
    if (!own() || !admit(false)) return false;
    single[0] = (byte) value;
    return keep(single, 0, 1);
  }

  boolean recordBytes(byte[] source, int offset, int count) {
    if (count < 0) return ended();
    if (count == 0 || source == null || offset < 0 || offset > source.length - count) return false;
    if (!own() || !admit(false)) return false;
    return keep(source, offset, count);
  }

  private boolean keep(byte[] source, int offset, int count) {
    int cap = kind == BINARY ? MAX_BINARY : MAX_UNITS;
    int end = offset + count;
    received += count;
    version++;
    for (int at = offset; at < end; ) {
      int take = Math.min(end - at, cap - byteCount);
      if (take <= 0) return cap();
      // A cut part takes less room than was asked for.
      if (parts != null) take = Math.min(take, FIRST_CAPACITY);
      take = makeRoomForBytes(take);
      if (take == 0) return cap();
      if (parts != null) {
        byteCount = parts.read(source, at, take, bytes, byteCount);
      } else {
        System.arraycopy(source, at, bytes, byteCount, take);
        byteCount += take;
      }
      at += take;
    }
    return contentLength >= 0 && received >= contentLength && finish();
  }

  /**
   * The {@code count} bytes a read just put into {@code buffer}, which start where the buffer's position stood
   * when the read started ({@link #bufferStart}). That holds for both contracts in use: a read that advances the
   * position past the bytes (the NIO convention), and Tomcat's, which restores the position and sets the limit
   * after the bytes. The buffer itself is not touched: the bytes are copied through a duplicate.
   */
  boolean recordBuffer(ByteBuffer buffer, int count) {
    int start = bufferStart;
    bufferStart = -1;
    if (count < 0) return ended();
    if (count == 0 || buffer == null || start < 0 || start > buffer.capacity() - count) return false;
    if (!own() || !admit(false)) return false;
    ByteBuffer view = buffer.duplicate();
    view.limit(view.capacity());
    view.position(start);
    byte[] read = new byte[count];
    view.get(read);
    return keep(read, 0, count);
  }

  boolean recordChar(int value) {
    if (value < 0) return ended();
    if (!own() || !admit(true)) return false;
    closeLine();
    if (charCount >= MAX_UNITS || makeRoomForChars(1) == 0) return cap();
    chars[charCount++] = (char) value;
    countCharBytes(chars, charCount - 1, 1);
    version++;
    return afterChars();
  }

  boolean recordChars(char[] source, int offset, int count) {
    if (count < 0) return ended();
    if (count == 0 || source == null || offset < 0 || offset > source.length - count) return false;
    if (!own() || !admit(true)) return false;
    closeLine();
    int take = makeRoomForChars(Math.min(count, MAX_UNITS - charCount));
    if (take > 0) {
      System.arraycopy(source, offset, chars, charCount, take);
      countCharBytes(chars, charCount, take);
      charCount += take;
      version++;
    }
    if (take < count) return cap();
    return afterChars();
  }

  /** The {@code count} characters a read just put into {@code buffer}: see {@link #recordBuffer}. */
  boolean recordCharBuffer(CharBuffer buffer, int count) {
    int start = bufferStart;
    bufferStart = -1;
    if (count < 0) return ended();
    if (count == 0 || buffer == null || start < 0 || start > buffer.capacity() - count) return false;
    if (!own() || !admit(true)) return false;
    closeLine();
    int take = makeRoomForChars(Math.min(count, MAX_UNITS - charCount));
    if (take > 0) {
      CharBuffer view = buffer.duplicate();
      view.limit(view.capacity());
      view.position(start);
      view.get(chars, charCount, take);
      countCharBytes(chars, charCount, take);
      charCount += take;
      version++;
    }
    if (take < count) return cap();
    return afterChars();
  }

  /**
   * A line from a reader's readLine (null at end of stream). readLine drops the line's terminator, and the last
   * line of a body may have none: the terminator is recorded as one newline only when another record follows
   * ({@link #closeLine}), and counted as one byte towards Content-Length (a CRLF body completes by end of stream).
   */
  boolean recordLine(String line) {
    if (line == null) return ended();
    if (!own() || !admit(true)) return false;
    closeLine();
    int count = line.length();
    int take = makeRoomForChars(Math.min(count, MAX_UNITS - charCount));
    if (take > 0) {
      line.getChars(0, take, chars, charCount);
      countCharBytes(chars, charCount, take);
      charCount += take;
      version++;
    }
    if (take < count) return cap();
    lineOpen = true;
    return afterChars();
  }

  /** The previous record was a line and another record follows: its terminator was there. */
  private void closeLine() {
    if (!lineOpen) return;
    lineOpen = false;
    if (charCount >= MAX_UNITS || makeRoomForChars(1) == 0) return;
    chars[charCount++] = '\n';
    countCharBytes(chars, charCount - 1, 1);
    version++;
  }

  /** A whole array a read returned: readAllBytes, which reads to end of stream ({@code toEnd}), or readNBytes. */
  boolean recordAll(byte[] all, boolean toEnd) {
    if (all == null) return false;
    boolean due = all.length > 0 && recordBytes(all, 0, all.length);
    return toEnd ? ended() || due : due;
  }

  // ---- state for the hooks and the engine ---------------------------------------------------------------------

  public int version() {
    return version;
  }

  /** Whether something is new since the last call of {@link #next}. */
  public boolean saysMore() {
    if (hasBrokenOff()) breakOff();
    return version != givenVersion;
  }

  public boolean truncated() {
    return truncated;
  }

  /** Whether recording has stopped: the body completed or reached the cap. */
  public boolean done() {
    return done;
  }

  /** All that was recorded so far, or null before the first body byte. Built once per state. */
  public RequestBodySnapshot snapshot() {
    if (version == 0) return null;
    if (snapshot == null || snapshot.version() != version) snapshot = from(0);
    return snapshot;
  }

  /**
   * What is new since the last call, or null when nothing is. The first call hands out all that is there. What comes later
   * begins with the value that was the last one then. When the body ends after several pieces, all of it is handed out once
   * more, because a program may take all of it for one value, and so it is when the end is missing here.
   */
  public RequestBodySnapshot next() {
    if (!saysMore()) return null;
    int size = charMode ? charCount : byteCount;
    if (size == given && !(done && (inPieces || truncated))) return null;
    int from = 0;
    int begin = 0;
    int finished = 0;
    if (!done) {
      if (last == null) last = new LastValue(kind);
      if (parts == null && goesOn(size)) last.read(bytes, charMode ? chars : null, size);
      int now = parts == null ? last.finished() : parts.begin();
      // A value is handed out from its beginning each time. So wait until it is finished or there is much more of it.
      if (now == this.finished && size - given < (given - this.begin) / 4) return null;
      from = this.begin;
      begin = parts == null ? last.begin() : parts.begin();
      finished = now;
    }
    RequestBodySnapshot next = from == 0 ? snapshot() : from(from);
    // It counts as handed out only now that nothing can go wrong any more.
    this.begin = begin;
    this.finished = finished;
    inPieces |= from > 0;
    given = size;
    givenVersion = version;
    return next;
  }

  /** Whether the end of the body tells something without its beginning. */
  private boolean goesOn(int size) {
    return kind != BINARY && kind != MULTIPART && (charMode || !packed && BodyText.isPlain(bytes, size, encoding));
  }

  private RequestBodySnapshot from(int start) {
    if (charMode) return new RequestBodySnapshot(new String(chars, start, charCount - start), kind, version, truncated, start > 0);
    if (packed) return RequestBodySnapshot.of(Packed.open(bytes, byteCount, MAX_UNITS), contentType, version, truncated);
    int size = byteCount - start;
    String text = kind == BINARY ? new String(bytes, start, size, StandardCharsets.ISO_8859_1)
        : kind == MULTIPART ? new String(bytes, start, size, BodyText.charset(encoding))
        : BodyText.decode(bytes, start, size, BodyText.charset(bytes, byteCount, encoding), done && !truncated);
    return new RequestBodySnapshot(text, kind, version, truncated, start > 0);
  }

  // ---- internals ----------------------------------------------------------------------------------------------

  /** Whether data of this mode is recorded: the first data reads the request's metadata and fixes the mode. */
  private boolean admit(boolean characters) {
    if (done) return false;
    if (kind == UNKNOWN) {
      readMetadata();
      charMode = characters;
      if (kind == MULTIPART && !characters && !packed) parts = new PartsFilter();
    }
    return charMode == characters;
  }

  private boolean afterChars() {
    if (charCount >= MAX_UNITS) return cap();
    // The characters' size in the request's encoding reached Content-Length: decide now, but keep recording,
    // since the estimate can be off when the container decodes with another charset than the one it reports.
    return contentLength >= 0 && bytesPerChar >= 0 && charBytes >= contentLength;
  }

  private boolean cap() {
    // Truncated, unless Content-Length says that the characters recorded are the whole body.
    truncated = !(charMode && contentLength >= 0 && charBytes >= contentLength);
    return finish();
  }

  /** The body is complete (or recording stopped): a new state, the complete one, when there is a body. */
  private boolean finish() {
    if (done) return false;
    done = true;
    lineOpen = false;
    if (version == 0) return false;
    version++;
    return true;
  }

  private void countCharBytes(char[] source, int from, int count) {
    if (bytesPerChar < 0) return;
    if (bytesPerChar == 1) {
      charBytes += count;
      return;
    }
    for (int i = from; i < from + count; i++) {
      char ch = source[i];
      charBytes += ch < 0x80 ? 1 : ch < 0x800 ? 2 : Character.isSurrogate(ch) ? 2 : 3;
    }
  }

  /** Makes room for {@code more} bytes. @return for how many there is some, for the requests together may have taken all there is */
  private int makeRoomForBytes(int more) {
    int size = bytes == null ? 0 : bytes.length;
    if (size - byteCount >= more) return more;
    int larger = grown(size, byteCount + more, 1);
    if (larger > size) {
      byte[] grown = new byte[larger];
      if (bytes != null) {
        System.arraycopy(bytes, 0, grown, 0, byteCount);
        java.util.Arrays.fill(bytes, 0, byteCount, (byte) 0); // the old copy is garbage now: leave nothing in it
      }
      bytes = grown;
    }
    return Math.min(more, bytes.length - byteCount);
  }

  /** How large a buffer of {@code size} units gets that has to hold {@code needed} of them. So much is free that every request has some. */
  private int grown(int size, int needed, int bytesOfUnit) {
    int larger = Math.min(MAX_UNITS, Math.max(needed, size == 0 ? FIRST_CAPACITY : size * 2));
    // Where not so much is left it takes half of that, and so on. With just enough each time, a program that reads letter by letter
    // would have all of it copied for each.
    for (int more = larger - needed; more > 0; more /= 2) if (takeOfBudget((long) bytesOfUnit * (needed + more))) return needed + more;
    return takeOfBudget((long) bytesOfUnit * needed) ? needed : FREE / bytesOfUnit;
  }

  private boolean takeOfBudget(long size) {
    long more = size - FREE - taken;
    if (more <= 0) return true;
    if (TAKEN.addAndGet(more) > BUDGET) {
      TAKEN.addAndGet(-more);
      return false;
    }
    taken += more;
    return true;
  }

  private int makeRoomForChars(int more) {
    int size = chars == null ? 0 : chars.length;
    if (size - charCount >= more) return more;
    int larger = grown(size, charCount + more, 2);
    if (larger > size) {
      char[] grown = new char[larger];
      if (chars != null) {
        System.arraycopy(chars, 0, grown, 0, charCount);
        java.util.Arrays.fill(chars, 0, charCount, '\0');
      }
      chars = grown;
    }
    return Math.min(more, chars.length - charCount);
  }

  /** Content type, encoding, length and content coding of the request, through its public servlet methods. */
  private void readMetadata() {
    kind = AUTO;
    Object request = servletRequest;
    if (request == null) return;
    try {
      Method[] methods = METHODS.get(ServletContracts.of(request));
      contentType = (String) call(methods[0], request);
      encoding = (String) call(methods[1], request);
      Object length = call(methods[2], request);
      if (length == null) length = call(methods[3], request);
      if (length instanceof Number) contentLength = ((Number) length).longValue();
      String coding = (String) call(methods[4], request, "Content-Encoding");
      packed = coding != null && !coding.trim().isEmpty() && !"identity".equalsIgnoreCase(coding.trim());
      // It says how long the packed body is, and the program may get more than that.
      if (packed) contentLength = -1;
      kind = kindOf(contentType);
      if (encoding == null) encoding = charsetParameter(contentType);
      bytesPerChar = BodyText.bytesPerCharKind(encoding);
    } catch (Throwable unreadable) {
      NotOurs.passOnFromAsked(unreadable instanceof InvocationTargetException ? unreadable.getCause() : unreadable);
      kind = AUTO;
    }
  }

  private static Object call(Method method, Object target, Object... arguments) throws Exception {
    return method == null ? null : method.invoke(target, arguments);
  }

  private static final ClassValue<Method[]> METHODS = new ClassValue<Method[]>() {
    @Override protected Method[] computeValue(Class<?> type) {
      return new Method[] {method(type, "getContentType"), method(type, "getCharacterEncoding"),
          method(type, "getContentLengthLong"), method(type, "getContentLength"), method(type, "getHeader", String.class)};
    }
  };

  private static Method method(Class<?> type, String name, Class<?>... parameters) {
    try {
      return type.getMethod(name, parameters);
    } catch (ReflectiveOperationException | RuntimeException | LinkageError missing) {
      return null;
    }
  }

  /**
   * How a body of this content type is recorded and read. A request that names no content type is read as JSON when it
   * looks like JSON.
   */
  static int kindOf(String contentType) {
    if (contentType == null) return AUTO;
    String type = contentType;
    int semicolon = type.indexOf(';');
    if (semicolon >= 0) type = type.substring(0, semicolon);
    type = type.trim().toLowerCase(Locale.ROOT);
    if (type.isEmpty()) return AUTO;
    if (type.contains("json")) return JSON;
    if (type.equals("application/x-www-form-urlencoded")) return FORM;
    if (type.startsWith("multipart/")) return MULTIPART;
    if (type.startsWith("text/") || type.contains("xml") || type.contains("javascript") || type.contains("yaml")
        || type.contains("graphql")) return TEXT;
    return BINARY;
  }

  static String charsetParameter(String contentType) {
    if (contentType == null) return null;
    String lower = contentType.toLowerCase(Locale.ROOT);
    int at = lower.indexOf("charset=");
    if (at < 0) return null;
    String value = contentType.substring(at + 8).trim();
    int end = value.indexOf(';');
    if (end >= 0) value = value.substring(0, end);
    value = value.trim();
    if (value.length() >= 2 && value.charAt(0) == '"' && value.charAt(value.length() - 1) == '"') {
      value = value.substring(1, value.length() - 1);
    }
    return value.isEmpty() ? null : value;
  }
}
