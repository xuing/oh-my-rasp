package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.http.Packed;
import io.ohmyrasp.agent.observe.Arrivals.Connection;
import io.ohmyrasp.agent.observe.Arrivals.Envelope;
import io.ohmyrasp.agent.observe.Arrivals.Growing;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;

/**
 * The messages in a call of gRPC. Five bytes stand before each, which say whether it is packed and how long it is. A call
 * may last for days, so each message is written down as a request of its own, with the head of the call.
 */
final class Grpc implements Envelope {
  /** How the type of the content begins in a call. */
  static final String TYPE = "application/grpc";
  private static final int START = 5;

  private final Connection connection;
  private final byte[] opening;
  private Growing message;
  private final byte[] start = new byte[START];
  private int known;
  private long left;
  private boolean isFirst = true;

  /** @param call the request that began the call, to which the first message belongs */
  Grpc(Growing call, Connection connection, byte[] head) {
    this.message = call;
    this.connection = connection;
    this.opening = Growing.opening(head);
  }

  @Override
  public boolean receive(ByteBuffer piece) {
    while (piece.hasRemaining()) {
      if (left > 0) {
        ByteBuffer part = Arrivals.cut(piece, left);
        left -= part.remaining();
        message.now().add(part);
        if (left == 0) message.finish();
        continue;
      }
      start[known++] = piece.get();
      if (known < START) continue;
      known = 0;
      left = ByteBuffer.wrap(start).getInt(1) & 0xFFFFFFFFL;
      if (left == 0) continue;
      if (!isFirst) message = new Growing(connection, opening);
      isFirst = false;
      message.now().add(ByteBuffer.wrap(start));
    }
    return true;
  }

  /** What the messages in a body say, with a zero after each. */
  static byte[] unpacked(byte[] body) {
    var texts = new ByteArrayOutputStream();
    for (int at = START, length; at <= body.length; at += length + START) {
      length = (int) Math.min(ByteBuffer.wrap(body).getInt(at - 4) & 0xFFFFFFFFL, body.length - at);
      byte[] text = Packed.open(Arrays.copyOfRange(body, at, at + length), length, Arrival.MOST);
      texts.write(text, 0, text.length);
      texts.write(0);
    }
    return texts.toByteArray();
  }
}
