package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.observe.Ask;
import io.ohmyrasp.agent.observe.Page;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.OwnRights;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.PrivilegedAction;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * What the server answers. A page may hold something that a client wrote and a browser runs. A policy may also ask to stop
 * answers with the numbers of people in them.
 */
final class ResponseHooks {
  /** Letters kept for that policy. */
  private static final int MOST = 1 << 16;
  /** Kinds of answers without a text. */
  private static final List<String> BINARY = List.of("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf", "application/zip", "application/gzip");
  private static final Pattern STRUCTURED = Pattern.compile("(?i)(?:text/html|(?:application|text)/(?:json|xml)|[a-z0-9!#$%&'*+.^_`|~-]+/[a-z0-9!#$%&'*+.^_`|~-]+\\+(?:json|xml))");

  private ResponseHooks() {}

  /** An answer, from the first piece that the program writes. */
  static final class Answer {
    private final Page page;
    /** The beginning, or null when no policy asks for it or when it has been looked at. */
    private StringBuilder text;
    /** Why no more of it goes out, or null. */
    private OhMyRaspBlockException refusal;
    /** Set while a piece is read. When the stack ends in there, the browser does not get the piece, and we have lost our place. */
    private boolean isReading;

    private Answer(Object response) {
      page = new Page(response);
      if (!AgentRuntime.get().isResponseInspectionEnabled()) return;
      String type = Ask.text(response, "getContentType").toLowerCase(Locale.ROOT);
      for (String binary : BINARY) if (type.startsWith(binary)) return;
      text = new StringBuilder(1024);
    }

    private boolean isOver() {
      return page.isOver() && refusal == null && (text == null || text.length() >= MOST);
    }
  }

  /** The answer that this thread is writing, or null when nobody has to look at more of it. */
  private static Answer open() {
    RequestScope scope = RequestScope.current();
    if (scope == null || scope.response == null || !scope.isWhole()) return null;
    try {
      if (scope.answer == null) scope.answer = OwnRights.run((PrivilegedAction<Answer>) () -> new Answer(scope.response));
    } catch (OhMyRaspBlockException refused) {
      throw refused;
    } catch (Throwable failure) {
      HookEmission.quiet("beginAnswer", failure);
    }
    return scope.answer == null || scope.answer.isOver() ? null : scope.answer;
  }

  static void bytes(byte[] bytes, int from, int count) {
    if (bytes == null || from < 0 || count <= 0 || count > bytes.length - from) return;
    Answer answer = open();
    if (answer != null) add(answer, decoded(bytes, from, count));
  }

  static void chars(char[] chars, int from, int count) {
    if (chars == null || from < 0 || count <= 0 || count > chars.length - from) return;
    Answer answer = open();
    if (answer != null) add(answer, new String(chars, from, count));
  }

  static void text(String text, int from, int count) {
    if (text == null || from < 0 || count <= 0 || count > text.length() - from) return;
    Answer answer = open();
    if (answer != null) add(answer, text.substring(from, from + count));
  }

  static void letter(char letter) {
    Answer answer = open();
    if (answer != null) add(answer, String.valueOf(letter));
  }

  static void buffer(ByteBuffer buffer) {
    if (buffer == null || !buffer.hasRemaining()) return;
    Answer answer = open();
    if (answer == null) return;
    byte[] bytes = new byte[buffer.remaining()];
    buffer.duplicate().get(bytes);
    add(answer, decoded(bytes, 0, bytes.length));
  }

  /** Text in UTF-8 is hardly ever something else by chance. For the rest the answer says how it is encoded. */
  private static String decoded(byte[] bytes, int from, int count) {
    String text = new String(bytes, from, count, StandardCharsets.UTF_8);
    if (text.indexOf('\uFFFD') < 0) return text;
    try {
      return new String(bytes, from, count, Charset.forName(Ask.text(RequestScope.current().response, "getCharacterEncoding")));
    } catch (IllegalArgumentException noSuchEncoding) {
      return text;
    }
  }

  private static void add(Answer answer, String piece) {
    // What a browser got of a refused page would go on with this.
    if (answer.refusal != null) throw answer.refusal;
    if (answer.isReading) throw new StackOverflowError("no room was left to check this page, so the rest of it does not go out");
    if (answer.text != null) answer.text.append(piece, 0, Math.min(piece.length(), MOST - answer.text.length()));
    answer.isReading = true;
    try {
      answer.page.read(piece);
    } catch (OhMyRaspBlockException refused) {
      throw answer.refusal = refused;
    } catch (Throwable failure) {
      HookEmission.quiet("readPage", failure);
    }
    answer.isReading = false;
  }

  /** What was written so far does not go out. */
  static void startAgain() {
    RequestScope scope = RequestScope.current();
    if (scope != null) scope.answer = null;
  }

  /** The answer is about to go out. */
  static void inspect() {
    RequestScope scope = RequestScope.current();
    if (scope == null || !scope.isWhole() || scope.answer == null || scope.answer.text == null || scope.answer.text.length() == 0) return;
    Answer answer = scope.answer;
    try {
      String kind = personalDataIn(answer.text.toString(), scope.response);
      if (kind != null) HookEmission.emit(Detection.log("response", "response_dataLeak", 80, "PII leak detected: " + kind, scope.context, Map.of("kind", kind)), System.nanoTime());
    } catch (OhMyRaspBlockException refused) {
      answer.text = null;
      throw refused;
    } catch (Throwable failure) {
      HookEmission.quiet("inspectAnswer", failure);
    }
    answer.text = null;
  }

  /** The kind of it, or null when there is none or nobody wants to know. */
  private static String personalDataIn(String text, Object response) {
    if (HookEmission.detectionDisabled() || !HookEmission.policy().selectsAlgorithm("response_dataLeak")) return null;
    String type = Ask.text(response, "getContentType").split(";", 2)[0].trim();
    return STRUCTURED.matcher(type).matches() ? PersonalData.kindIn(text.length() < MOST ? text : withoutEnd(text)) : null;
  }

  /** The text up to its last sign. Behind that it was cut, and what is left of a long number may look like another one. */
  private static String withoutEnd(String text) {
    int end = text.length();
    while (end > 0 && (Character.isLetterOrDigit(text.charAt(end - 1)) || " -+_".indexOf(text.charAt(end - 1)) >= 0)) end--;
    return text.substring(0, end);
  }
}
