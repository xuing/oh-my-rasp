package io.ohmyrasp.agent.asm;

import java.util.List;

/** What a server writes into an answer. Only policies that look at answers need it, and a hook returns at once without one. */
final class ResponseHookModule extends HookTable {
  ResponseHookModule() {
    before("org/apache/catalina/connector/OutputBuffer.doFlush(Z)V", "beforeResponseFlush()V");
    for (String buffer : List.of("org/apache/catalina/connector/OutputBuffer", "*/HttpOutput",
        // Its writer puts text into the buffer of the stream without calling the stream.
        "io/undertow/servlet/spec/ServletOutputStreamImpl", "io/undertow/servlet/spec/ServletPrintWriter")) {
      before(buffer + ".write([BII)V", "observeResponseBytes([BII)V", 0, 1, 2);
      before(buffer + ".write([CII)V", "observeResponseChars([CII)V", 0, 1, 2);
      before(buffer + ".write(Ljava/lang/String;II)V", "observeResponseString(Ljava/lang/String;II)V", 0, 1, 2);
      before(buffer + ".write(Ljava/nio/ByteBuffer;)V", "observeResponseByteBuffer(Ljava/nio/ByteBuffer;)V", 0);
    }
  }
}
