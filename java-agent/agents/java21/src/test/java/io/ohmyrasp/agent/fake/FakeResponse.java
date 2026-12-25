package io.ohmyrasp.agent.fake;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.util.Map;
import java.util.TreeMap;

/** The answer to a {@link FakeRequest}. */
public final class FakeResponse {
  private final Map<String, String> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
  private String type;
  /** Whether a part of it has left, so that the program cannot take it back. */
  public boolean hasLeft;
  /** Where the client was sent, or null. */
  public String redirectedTo;

  public FakeResponse(String type) {
    this.type = type;
  }

  public FakeResponse with(String name, String value) {
    headers.put(name, value);
    return this;
  }

  // What the program does.

  public void setContentType(String type) { this.type = type; }

  public void write(String text) {
    OhMyRaspHooks.observeResponseString(text, 0, text.length());
  }

  /** Writes {@code text} in pieces of {@code size} bytes. */
  public void write(String text, Charset encoding, int size) {
    byte[] bytes = text.getBytes(encoding);
    for (int from = 0; from < bytes.length; from += size) {
      int count = Math.min(size, bytes.length - from);
      if (count == 1) OhMyRaspHooks.observeResponseByte(bytes[from]);
      else if (from % 2 == 0) OhMyRaspHooks.observeResponseBytes(bytes, from, count);
      else OhMyRaspHooks.observeResponseByteBuffer(ByteBuffer.wrap(bytes, from, count));
    }
  }

  public void sendRedirect(String location) {
    if (hasLeft) throw new IllegalStateException("a part of the answer has left");
    OhMyRaspHooks.beforeResponseReset();
    redirectedTo = location;
  }

  // What the agent asks.

  public String getContentType() { return type; }
  public String getHeader(String name) { return headers.get(name); }

  public String getCharacterEncoding() {
    int at = type == null ? -1 : type.indexOf("charset=");
    return at < 0 ? "ISO-8859-1" : type.substring(at + 8);
  }
}
