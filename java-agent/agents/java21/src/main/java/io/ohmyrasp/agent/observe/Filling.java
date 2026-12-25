package io.ohmyrasp.agent.observe;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.function.ObjIntConsumer;

/**
 * Buffers that somebody is about to read into.
 *
 * @param positions where each of them stood before
 */
record Filling(ByteBuffer[] buffers, int[] positions) {
  /**
   * Null when these are no buffers. Whoever reads may use his array and his numbers for something else before he is done,
   * so none of them is looked at again.
   */
  static Filling of(ByteBuffer[] buffers, int offset, int length) {
    if (buffers == null || offset < 0 || length < 0 || offset > buffers.length - length) return null;
    ByteBuffer[] filled = Arrays.copyOfRange(buffers, offset, offset + length);
    var positions = new int[length];
    for (int i = 0; i < length; i++) positions[i] = filled[i] == null ? 0 : filled[i].position();
    return new Filling(filled, positions);
  }

  /** Hands on every buffer that something came into, and where that begins. It goes up to the position of the buffer. */
  void each(ObjIntConsumer<ByteBuffer> came) {
    for (int i = 0; i < positions.length; i++) if (buffers[i] != null && buffers[i].position() > positions[i]) came.accept(buffers[i], positions[i]);
  }
}
