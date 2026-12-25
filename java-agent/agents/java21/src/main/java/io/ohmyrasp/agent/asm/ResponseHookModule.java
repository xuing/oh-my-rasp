package io.ohmyrasp.agent.asm;

import java.util.List;

/** What a server writes into an answer. None of these methods calls another one. */
final class ResponseHookModule extends HookTable {
  ResponseHookModule() {
    before("org/apache/catalina/connector/OutputBuffer.doFlush(Z)V", "beforeResponseFlush()V");
    after("org/apache/catalina/connector/OutputBuffer.reset(Z)V", "afterResponseReset()V");
    before("org/apache/catalina/connector/OutputBuffer.write(I)V", "observeResponseChar(I)V", 0);
    before("org/apache/catalina/connector/OutputBuffer.writeByte(I)V", "observeResponseByte(I)V", 0);
    before("*/HttpOutput.write(I)V", "observeResponseByte(I)V", 0);
    for (String buffer : List.of("org/apache/catalina/connector/OutputBuffer", "*/HttpOutput",
        // Its writer puts text into the buffer of the stream without calling the stream.
        "io/undertow/servlet/spec/ServletOutputStreamImpl", "io/undertow/servlet/spec/ServletPrintWriter")) {
      before(buffer + ".write([BII)V", "observeResponseBytes([BII)V", 0, 1, 2);
      before(buffer + ".write([CII)V", "observeResponseChars([CII)V", 0, 1, 2);
      before(buffer + ".write(Ljava/lang/String;II)V", "observeResponseString(Ljava/lang/String;II)V", 0, 1, 2);
      before(buffer + ".write(Ljava/nio/ByteBuffer;)V", "observeResponseByteBuffer(Ljava/nio/ByteBuffer;)V", 0);
      // When a part of the answer has left, some of these throw and keep the rest.
      after(buffer + ".resetBuffer()V", "afterResponseReset()V");
    }
  }
}
