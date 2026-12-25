package io.ohmyrasp.agent.http;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/** Bodies that a client packed before it sent them. */
public final class Packed {
  private Packed() {}

  /**
   * What the first {@code size} bytes hold, as far as they are there and up to {@code most} bytes of it. A client may say
   * that a body is packed when it is not, and few servers care. Then it is what it is.
   */
  public static byte[] open(byte[] bytes, int size, int most) {
    boolean isGzip = size > 2 && bytes[0] == 0x1F && bytes[1] == (byte) 0x8B;
    boolean isZlib = size > 2 && (bytes[0] & 0xF) == 8 && ((bytes[0] & 0xFF) << 8 | bytes[1] & 0xFF) % 31 == 0;
    if (!isGzip && !isZlib) return Arrays.copyOf(bytes, size);
    ByteArrayInputStream packed = new ByteArrayInputStream(bytes, 0, size);
    ByteArrayOutputStream whole = new ByteArrayOutputStream();
    try (InputStream in = isGzip ? new GZIPInputStream(packed) : new InflaterInputStream(packed)) {
      byte[] some = new byte[8192];
      for (int count; whole.size() < most && (count = in.read(some, 0, Math.min(some.length, most - whole.size()))) > 0; ) whole.write(some, 0, count);
    } catch (IOException notAllOfItIsThere) {
      // What could be read so far has to do.
    }
    return whole.toByteArray();
  }
}
