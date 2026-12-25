package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.observe.Ask;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** What the server answers. A policy may ask to stop answers with the numbers of people in them. */
final class ResponseHooks {
  private static final int MOST = 1 << 16;
  /** Kinds of answers without a text. */
  private static final List<String> BINARY = List.of("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf", "application/zip", "application/gzip");
  private static final Pattern STRUCTURED = Pattern.compile("(?i)(?:text/html|(?:application|text)/(?:json|xml)|[a-z0-9!#$%&'*+.^_`|~-]+/[a-z0-9!#$%&'*+.^_`|~-]+\\+(?:json|xml))");

  private ResponseHooks() {}

  /** The beginning of an answer, until it is looked at. */
  static final class Answer {
    private final StringBuilder text = new StringBuilder(1024);
    private boolean finished;

    private void add(String more) {
      text.append(more, 0, Math.min(more.length(), MOST - text.length()));
    }
  }

  /** The answer that this thread is writing, or null when there is nothing more to see in it. */
  private static Answer open() {
    RequestScope scope = RequestScope.current();
    if (scope == null || scope.response == null) return null;
    if (scope.answer == null) {
      scope.answer = new Answer();
      String type = Ask.text(scope.response, "getContentType").toLowerCase(Locale.ROOT);
      for (String binary : BINARY) scope.answer.finished |= type.startsWith(binary);
    }
    return scope.answer.finished || scope.answer.text.length() >= MOST ? null : scope.answer;
  }

  static void bytes(byte[] bytes, int from, int count) {
    if (bytes == null || from < 0 || count <= 0 || count > bytes.length - from) return;
    Answer answer = open();
    if (answer != null) answer.add(new String(bytes, from, Math.min(count, MOST), StandardCharsets.UTF_8));
  }

  static void chars(char[] chars, int from, int count) {
    if (chars == null || from < 0 || count <= 0 || count > chars.length - from) return;
    Answer answer = open();
    if (answer != null) answer.add(new String(chars, from, Math.min(count, MOST)));
  }

  static void text(String text, int from, int count) {
    if (text == null || from < 0 || count <= 0 || count > text.length() - from) return;
    Answer answer = open();
    if (answer != null) answer.add(text.substring(from, from + Math.min(count, MOST)));
  }

  static void buffer(ByteBuffer buffer) {
    if (buffer == null || !buffer.hasRemaining()) return;
    byte[] bytes = new byte[Math.min(buffer.remaining(), MOST)];
    buffer.duplicate().get(bytes);
    bytes(bytes, 0, bytes.length);
  }

  /** The answer is about to go out. */
  static void inspect() {
    RequestScope scope = RequestScope.current();
    if (scope == null || scope.answer == null || scope.answer.finished || scope.answer.text.length() == 0) return;
    scope.answer.finished = true;
    if (HookEmission.detectionDisabled() || !HookEmission.policy().selectsAlgorithm("response_dataLeak")) return;
    try {
      String type = Ask.text(scope.response, "getContentType");
      if (!STRUCTURED.matcher(type.split(";", 2)[0].trim()).matches()) return;
      String kind = PersonalData.kindIn(scope.answer.text.toString());
      if (kind == null) return;
      HookEmission.emit(Detection.log("response", "response_dataLeak", 80, "PII leak detected: " + kind, scope.context, Map.of("kind", kind)), System.nanoTime());
    } catch (OhMyRaspBlockException refused) {
      throw refused;
    } catch (Throwable failure) {
      HookEmission.quiet("inspectAnswer", failure);
    }
  }
}
