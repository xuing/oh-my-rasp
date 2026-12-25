package io.ohmyrasp.agent.observe;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;

/** Looks at what somebody is about to read, and leaves it there for him. */
final class Ahead {
  private static final int MOST = 1 << 16;

  private Ahead() {}

  /**
   * What {@code source} has to say, or "" when it cannot go back or would keep us waiting. We only ask the readers and the
   * streams of the platform, because we do not know what others do when somebody goes back.
   */
  static String of(Object source) {
    if (source.getClass().getClassLoader() != null) return "";
    try {
      if (source instanceof Reader reader && reader.markSupported() && reader.ready()) return text(reader);
      if (source instanceof InputStream stream && stream.markSupported() && stream.available() > 0) return text(stream);
    } catch (IOException closed) {
      // Whoever wanted to read it will find out.
    }
    return "";
  }

  private static String text(Reader reader) throws IOException {
    var text = new StringBuilder();
    char[] piece = new char[1 << 12];
    reader.mark(MOST + 1);
    try {
      for (int count; text.length() < MOST && reader.ready(); text.append(piece, 0, count)) {
        count = reader.read(piece, 0, Math.min(piece.length, MOST - text.length()));
        if (count <= 0) break;
      }
    } finally {
      reader.reset();
    }
    return text.toString();
  }

  private static String text(InputStream stream) throws IOException {
    stream.mark(MOST + 1);
    try {
      byte[] bytes = new byte[Math.min(MOST, stream.available())];
      int count = Math.max(stream.read(bytes, 0, bytes.length), 0);
      return new String(bytes, 0, count, StandardCharsets.UTF_8);
    } finally {
      stream.reset();
    }
  }
}
