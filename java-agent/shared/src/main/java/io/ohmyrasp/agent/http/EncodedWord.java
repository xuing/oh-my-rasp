package io.ohmyrasp.agent.http;

import java.io.ByteArrayOutputStream;
import java.util.Base64;

/** Words such as {@code =?UTF-8?B?c2hlbGwuanNw?=}, in which mail programs write letters beyond ASCII. Servers decode them in the name of an uploaded file. */
final class EncodedWord {
  private EncodedWord() {}

  /** {@code text} with its encoded words decoded, or null when it has none. */
  static String decode(String text) {
    StringBuilder out = null;
    int done = 0;
    for (int from = text.indexOf("=?"); from >= 0; from = text.indexOf("=?", from + 2)) {
      int charset = text.indexOf('?', from + 2);
      int coding = charset < 0 ? -1 : text.indexOf('?', charset + 1);
      int end = coding < 0 ? -1 : text.indexOf("?=", coding + 1);
      if (end < 0) break;
      byte[] bytes = bytes(text.substring(charset + 1, coding), text.substring(coding + 1, end));
      if (bytes == null) continue;
      if (out == null) out = new StringBuilder(text.length());
      out.append(text, done, from).append(new String(bytes, BodyText.charset(text.substring(from + 2, charset))));
      done = end + 2;
      from = end;
    }
    return out == null ? null : out.append(text, done, text.length()).toString();
  }

  private static byte[] bytes(String coding, String word) {
    if (coding.equalsIgnoreCase("B")) {
      try {
        return Base64.getMimeDecoder().decode(word);
      } catch (IllegalArgumentException damaged) {
        return null;
      }
    }
    if (!coding.equalsIgnoreCase("Q")) return null;
    ByteArrayOutputStream out = new ByteArrayOutputStream(word.length());
    for (int i = 0; i < word.length(); i++) {
      char c = word.charAt(i);
      int code = c == '=' && i + 2 < word.length() ? Character.digit(word.charAt(i + 1), 16) * 16 + Character.digit(word.charAt(i + 2), 16) : -1;
      if (code >= 0) i += 2;
      out.write(code >= 0 ? code : c == '_' ? ' ' : c);
    }
    return out.toByteArray();
  }
}
