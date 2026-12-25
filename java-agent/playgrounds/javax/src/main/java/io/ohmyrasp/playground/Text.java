package io.ohmyrasp.playground;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

final class Text {
  private Text() {}

  static String of(InputStream input) throws IOException {
    ByteArrayOutputStream text = new ByteArrayOutputStream();
    byte[] buffer = new byte[4096];
    for (int read; (read = input.read(buffer)) >= 0; ) text.write(buffer, 0, read);
    return new String(text.toByteArray(), StandardCharsets.UTF_8);
  }
}
