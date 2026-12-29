package io.ohmyrasp.agent.http;

import java.nio.charset.StandardCharsets;

/**
 * What a request's body showed the agent at one moment: the text recorded so far (at most
 * {@link RequestBody#MAX_UNITS} characters) or a piece of it, the values extracted from it, and whether the cap cut it.
 * Immutable: a rule that reads it on another thread sees one consistent state.
 */
public final class RequestBodySnapshot {
  private static final byte[] NO_BYTES = new byte[0];
  private final String text;
  private final int kind;
  private final int version;
  private final boolean truncated;
  private final boolean goesOn;
  private volatile BodyValues values;
  /** Whether somebody has looked and found nothing but text. */
  private volatile boolean isOnlyText;

  RequestBodySnapshot(String text, int kind, int version, boolean truncated, boolean goesOn) {
    this.text = text == null ? "" : text;
    this.kind = kind;
    this.version = version;
    this.truncated = truncated;
    this.goesOn = goesOn;
  }

  /** A snapshot of a body handed over whole, with the content type the request names (null when it names none). */
  public static RequestBodySnapshot of(String text, String contentType) {
    return new RequestBodySnapshot(text, RequestBody.kindOf(contentType), 1, false, false);
  }

  /** A snapshot of a body that is there as bytes, or of as much of it as there is. */
  public static RequestBodySnapshot of(byte[] bytes, String contentType) {
    return of(bytes, contentType, 1, false);
  }

  static RequestBodySnapshot of(byte[] bytes, String contentType, int version, boolean truncated) {
    String encoding = RequestBody.charsetParameter(contentType);
    int kind = RequestBody.kindOf(contentType);
    if (kind == RequestBody.MULTIPART) {
      byte[] kept = new byte[bytes.length];
      int size = new PartsFilter().read(bytes, 0, bytes.length, kept, 0);
      return new RequestBodySnapshot(new String(kept, 0, size, BodyText.charset(encoding)), kind, version, truncated, false);
    }
    if (kind == RequestBody.BINARY) {
      return new RequestBodySnapshot(new String(bytes, 0, Math.min(bytes.length, RequestBody.MAX_BINARY), StandardCharsets.ISO_8859_1), kind, version, truncated, false);
    }
    return new RequestBodySnapshot(BodyText.decode(bytes, bytes.length, encoding, false), kind, version, truncated, false);
  }

  public String text() { return text; }

  /** How this body is read: JSON, a form, other text or automatic; see {@link RequestBody}. */
  public int kind() { return kind; }

  /** Whether the body is one text, and not a list of parts or bytes that mean something else. */
  public boolean isText() { return kind != RequestBody.MULTIPART && kind != RequestBody.BINARY; }

  /** Whether the request itself calls it a text. */
  public boolean isSaidToBeText() { return isText() && kind != RequestBody.AUTO; }

  /**
   * The body as bytes when something else than text stands between its texts, whatever the request calls it, and nothing
   * otherwise. We leave files that somebody uploads to others.
   */
  public byte[] bytes() {
    if (isOnlyText || kind == RequestBody.MULTIPART) return NO_BYTES;
    // Every request comes by here, and a branch or a call for each letter costs a server that has just started a lot: see Skim in core.
    int all = 0;
    int strange = 0;
    for (char c : text.toCharArray()) {
      all |= c;
      strange |= c - '\t';
    }
    isOnlyText = strange >= 0;
    if (isOnlyText) return NO_BYTES;
    // What is no UTF-8 was read with a letter for each byte: see BodyText.
    return text.getBytes(all > 0xFF ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1);
  }

  /** How many records into the request this state was taken; a later state has a larger number. */
  public int version() { return version; }

  /** Whether the body went on past the cap, so that the text is its beginning. */
  public boolean truncated() { return truncated; }

  /** Whether the client sent more text than this. Of a file only the beginning is kept, and few say anything behind that. */
  public boolean isCut() { return truncated && kind != RequestBody.BINARY; }

  /** Whether the text goes on where an earlier snapshot ended. Otherwise it begins where the body does. */
  public boolean goesOn() { return goesOn; }

  /** The values for matching against sink arguments: see {@link BodyValues}. Extracted once, on first use. */
  public BodyValues values() {
    BodyValues extracted = values;
    if (extracted == null) {
      extracted = extract(text, kind);
      values = extracted;
    }
    return extracted;
  }

  static BodyValues extract(String text, int kind) {
    if (text.isEmpty()) return BodyValues.EMPTY;
    switch (kind) {
      case RequestBody.JSON: return BodyValues.json(text);
      case RequestBody.FORM: return BodyValues.form(text);
      case RequestBody.MULTIPART: return BodyValues.multipart(text);
      case RequestBody.TEXT:
      case RequestBody.BINARY: return BodyValues.text(text);
      case RequestBody.AUTO: {
        String trimmed = text.trim();
        return trimmed.startsWith("{") || trimmed.startsWith("[") ? BodyValues.json(trimmed) : BodyValues.text(trimmed);
      }
      default: return BodyValues.EMPTY;
    }
  }
}
