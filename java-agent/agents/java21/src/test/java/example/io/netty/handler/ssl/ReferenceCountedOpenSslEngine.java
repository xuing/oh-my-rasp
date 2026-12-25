package example.io.netty.handler.ssl;

import java.nio.ByteBuffer;
import javax.net.ssl.SSLEngineResult;

/** Fills one buffer after the other as the engine of Netty does, which counts up the argument that says where to begin. */
public final class ReferenceCountedOpenSslEngine {
  public SSLEngineResult unwrap(ByteBuffer[] from, int first, int many, ByteBuffer[] into, int offset, int length) {
    int end = offset + length;
    while (offset < end) {
      while (into[offset].hasRemaining()) {
        if (!from[first].hasRemaining()) return null;
        into[offset].put(from[first].get());
      }
      offset++;
    }
    return null;
  }
}
