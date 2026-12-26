package io.ohmyrasp.agent.http;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Turns the recorded bytes of a request body into text: with the request's character encoding when it names
 * one the JVM knows, else UTF-8, and with ISO-8859-1 when the bytes are malformed in that encoding. Where the first bytes
 * show another one, that counts, because readers of XML and JSON go by them. An
 * incomplete sequence at the very end is left out while more can come (or the cap cut the body inside a
 * character); in a body known to be complete it is malformed input. A byte-order mark at the start is not part
 * of the text: a JSON body that starts with one reads as JSON.
 */
public final class BodyText {
  private BodyText() {}

  public static String decode(byte[] bytes, int length, String encoding, boolean complete) {
    if (bytes == null || length <= 0) return "";
    return decode(bytes, 0, length, charset(bytes, length, encoding), complete);
  }

  static String decode(byte[] bytes, int from, int length, Charset charset, boolean complete) {
    CharsetDecoder decoder = charset.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT);
    ByteBuffer in = ByteBuffer.wrap(bytes, from, length);
    CharBuffer out = CharBuffer.allocate(Math.max(16, (int) Math.ceil(length * (double) decoder.maxCharsPerByte())));
    CoderResult result = decoder.decode(in, out, false);
    if (result.isError() || result.isOverflow() || in.hasRemaining() && complete) {
      return new String(bytes, from, length, StandardCharsets.ISO_8859_1);
    }
    // UNDERFLOW with bytes left: the last character is not complete yet. Leave it out.
    out.flip();
    if (out.hasRemaining() && out.get(out.position()) == '\uFEFF') out.position(out.position() + 1);
    return out.toString();
  }

  /** The charset of a text that begins with {@code bytes}, of which the request says that it is {@code encoding}. */
  static Charset charset(byte[] bytes, int size, String encoding) {
    String shown = size < 4 ? null : shown((bytes[0] & 0xFF) << 8 | bytes[1] & 0xFF, (bytes[2] & 0xFF) << 8 | bytes[3] & 0xFF);
    return charset(shown == null ? encoding : shown);
  }

  /** Whether a byte below 128 is always a letter in a text that begins with {@code bytes}. */
  static boolean isPlain(byte[] bytes, int size, String encoding) {
    return bytesPerCharKind(charset(bytes, size, encoding).name()) >= 0;
  }

  /** The encoding that the first two pairs of bytes show, or null when it is one in which a letter is a byte. */
  private static String shown(int first, int second) {
    if (first == 0 && (second == 0xFEFF || second < 0x100)) return "UTF-32BE";
    if (second == 0 && (first == 0xFFFE || (first & 0xFF) == 0)) return "UTF-32LE";
    // Behind the first letter of XML and JSON comes another one of ASCII, or it is a quote. Many protocols begin with a length.
    if (first == 0xFEFF || first < 0x100 && (second < 0x100 || first == '"')) return "UTF-16BE";
    if (first == 0xFFFE || (first & 0xFF) == 0 && ((second & 0xFF) == 0 || first == '"' << 8)) return "UTF-16LE";
    // The first four letters of a document in one of the encodings of mainframes, which every reader of XML knows.
    return first == 0x4C6F && second == 0xA794 ? "IBM037" : null;
  }

  /** The charset named by {@code encoding}, or UTF-8 when it names none or one this JVM does not have. */
  static Charset charset(String encoding) {
    if (encoding == null) return StandardCharsets.UTF_8;
    String name = encoding.trim();
    if (name.isEmpty()) return StandardCharsets.UTF_8;
    try {
      return Charset.forName(name);
    } catch (RuntimeException unknown) {
      return StandardCharsets.UTF_8;
    }
  }

  /**
   * How many bytes {@code count} chars of text took in {@code encoding}, as far as can be told cheaply: exact for
   * UTF-8 and the single-byte charsets below, and -1 for any other, which has no estimate.
   */
  static int bytesPerCharKind(String encoding) {
    if (encoding == null) return 1; // the servlet default, ISO-8859-1
    String name = encoding.trim().toLowerCase(java.util.Locale.ROOT);
    if (name.equals("utf-8") || name.equals("utf8")) return 0;
    if (name.equals("iso-8859-1") || name.equals("iso8859_1") || name.equals("latin1") || name.equals("us-ascii")
        || name.equals("ascii") || name.equals("windows-1252") || name.equals("cp1252")) return 1;
    return -1;
  }
}
