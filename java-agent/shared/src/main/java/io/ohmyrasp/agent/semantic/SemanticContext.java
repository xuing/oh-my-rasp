package io.ohmyrasp.agent.semantic;

import io.ohmyrasp.agent.redact.EventRedactor;
import io.ohmyrasp.agent.util.Redaction;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.StringTokenizer;
import java.util.TreeMap;

/**
 * Redacted, bounded request + sink + stack JSON serializer for the frozen {@code schema_version=1}
 * local agent <-> daemon semantic evaluation contract.
 *
 * <p>Uses {@link EventRedactor} to scrub credentials before anything leaves the JVM and caps the
 * serialized UTF-8 byte length well below the daemon's 64 KiB body limit. Plain Java 8 with zero
 * {@code invokedynamic}.
 */
public final class SemanticContext {
  public static final int SCHEMA_VERSION = 1;
  private static final int MAX_SINK_CHARS = 2048;
  private static final int MAX_RAW_SCAN_CHARS = 8192;
  private static final int MAX_FIELD_CHARS = 256;
  private static final int MAX_MAP_ENTRIES = 12;
  private static final int MAX_STACK_FRAMES = 8;
  private static final int MAX_PAYLOAD_UTF8_BYTES = 48 * 1024;

  private SemanticContext() {}

  /**
   * What the decision model is told of the request, decoupled from primary/backport model classes. Not who sent it:
   * the model judges what a call does, and its provider is a third party.
   */
  public static final class RequestInfo {
    public final String method;
    public final String uri;
    public final String query;
    public final String contentType;
    public final Map<String, String> headers;
    public final Map<String, String> parameters;

    public RequestInfo(
        String method,
        String uri,
        String query,
        String contentType,
        Map<String, String> headers,
        Map<String, String> parameters) {
      this.method = method;
      this.uri = uri;
      this.query = query;
      this.contentType = contentType;
      this.headers = headers;
      this.parameters = parameters;
    }
  }

  /** Optional deterministic finding passed during {@code adjudicate_finding} phase. */
  public static final class FindingInfo {
    public final String algorithm;
    public final String message;
    public final String severity;
    /** The payload the model reviews: the details, each redacted by itself. The raw ones are not kept. */
    final String text;

    /** {@code details} are the ones an event shows of the finding. */
    public FindingInfo(
        int hookIndex, String algorithm, String message, String severity, Map<String, String> details) {
      this.algorithm = algorithm;
      this.message = message;
      this.severity = severity;
      this.text = findingText(hookIndex, details);
    }
  }

  /** Serializes a redacted, bounded {@code schema_version=1} evaluation payload. */
  public static String toJson(
      int hookIndex,
      String operation,
      String phase,
      String sinkPayload,
      List<String> suspiciousSignals,
      RequestInfo request,
      FindingInfo deterministicFinding) {
    return toJson(
        hookIndex,
        operation,
        phase,
        sinkPayload,
        suspiciousSignals,
        request,
        deterministicFinding,
        null,
        null,
        null,
        0,
        null);
  }

  /**
   * Serializes a redacted, bounded {@code schema_version=1} evaluation or async-observe payload
   * with optional preceding {@code request_chain} breadcrumbs and observe envelope metadata. The payload is
   * {@code sinkPayload}, or the text of {@code deterministicFinding} when there is one.
   *
   * <p>The last four describe an observation to the daemon, which writes its event: they are left out
   * without an {@code observationId}, and the model is not told them. {@code remoteAddr} is the peer of the
   * request, or empty when it is not known.
   */
  public static String toJson(
      int hookIndex,
      String operation,
      String phase,
      String sinkPayload,
      List<String> suspiciousSignals,
      RequestInfo request,
      FindingInfo deterministicFinding,
      SemanticRequestTrace.Breadcrumb[] requestChain,
      String observationId,
      String observedAt,
      int requestSeq,
      String remoteAddr) {
    String hookName = SemanticConfig.hookName(hookIndex);
    StringBuilder sb = new StringBuilder(1024);
    sb.append("{\"schema_version\":").append(SCHEMA_VERSION);
    appendEnvelope(sb, observationId, observedAt, requestSeq, remoteAddr);
    sb.append(",\"hook\":");
    appendJsonString(sb, hookName);
    sb.append(",\"operation\":");
    appendJsonString(sb, truncate(operation == null ? "" : operation, 160));
    sb.append(",\"phase\":");
    appendJsonString(sb, phase == null ? "suspicious_miss" : phase);

    String redactedSink =
        deterministicFinding == null
            ? redactSink(hookIndex, sinkPayload)
            : deterministicFinding.text;
    sb.append(",\"sink_payload\":");
    appendJsonString(sb, truncate(redactedSink, MAX_SINK_CHARS));

    sb.append(",\"suspicious_signals\":[");
    if (suspiciousSignals != null) {
      int limit = Math.min(suspiciousSignals.size(), 16);
      for (int i = 0; i < limit; i++) {
        if (i > 0) {
          sb.append(',');
        }
        appendJsonString(sb, truncate(suspiciousSignals.get(i), 64));
      }
    }
    sb.append(']');

    if (request != null) {
      sb.append(",\"request\":{");
      sb.append("\"method\":");
      appendJsonString(sb, truncate(nonNull(request.method), 32));
      sb.append(",\"uri\":");
      appendJsonString(
          sb,
          truncate(
              nonNull(EventRedactor.redactRequestUri(truncate(request.uri, MAX_RAW_SCAN_CHARS))),
              MAX_FIELD_CHARS));
      sb.append(",\"query\":");
      appendJsonString(
          sb,
          truncate(
              nonNull(EventRedactor.redactQuery(truncate(request.query, MAX_RAW_SCAN_CHARS))),
              MAX_FIELD_CHARS));
      sb.append(",\"content_type\":");
      appendJsonString(sb, truncate(nonNull(request.contentType), 128));
      sb.append(",\"headers\":");
      appendRedactedHeaders(sb, request.headers);
      sb.append(",\"parameters\":");
      appendRedactedParameters(sb, request.parameters);
      sb.append('}');
    }

    sb.append(",\"call_stack\":[");
    StackTraceElement[] frames = Thread.currentThread().getStackTrace();
    int written = 0;
    for (int i = 0; i < frames.length && written < MAX_STACK_FRAMES; i++) {
      String cls = frames[i].getClassName();
      if (cls.startsWith("io.ohmyrasp.agent.") || "java.lang.Thread".equals(cls)) {
        continue;
      }
      if (written > 0) {
        sb.append(',');
      }
      String frame = cls + "." + frames[i].getMethodName() + ":" + frames[i].getLineNumber();
      appendJsonString(sb, truncate(frame, 160));
      written++;
    }
    sb.append(']');

    if (deterministicFinding != null) {
      sb.append(",\"deterministic_finding\":{");
      sb.append("\"algorithm\":");
      appendJsonString(sb, truncate(nonNull(deterministicFinding.algorithm), 128));
      sb.append(",\"message\":");
      String redMsg = EventRedactor.redactMessage(nonNull(deterministicFinding.message));
      appendJsonString(sb, truncate(nonNull(redMsg), MAX_FIELD_CHARS));
      sb.append(",\"severity\":");
      appendJsonString(sb, truncate(nonNull(deterministicFinding.severity), 32));
      sb.append('}');
    }

    if (requestChain != null && requestChain.length > 0) {
      sb.append(",\"request_chain\":[");
      int limit = Math.min(requestChain.length, SemanticRequestTrace.CAPACITY);
      for (int i = 0; i < limit; i++) {
        SemanticRequestTrace.Breadcrumb b = requestChain[i];
        if (i > 0) {
          sb.append(',');
        }
        sb.append("{\"seq\":").append(b.seq);
        sb.append(",\"hook\":");
        appendJsonString(sb, SemanticConfig.hookName(b.hookIndex));
        sb.append(",\"operation\":");
        appendJsonString(sb, truncate(nonNull(b.operation), 64));
        sb.append(",\"verdict\":");
        appendJsonString(sb, b.verdictName());
        sb.append(",\"repeat_count\":").append(b.repeatCount);
        if (b.signalCsv != null && !b.signalCsv.isEmpty()) {
          sb.append(",\"signals\":[");
          int sigCount = 0;
          int start = 0;
          int len = b.signalCsv.length();
          while (start <= len && sigCount < 4) {
            int comma = b.signalCsv.indexOf(',', start);
            int end = comma < 0 ? len : comma;
            String tag = b.signalCsv.substring(start, end).trim();
            if (!tag.isEmpty()) {
              if (sigCount > 0) {
                sb.append(',');
              }
              appendJsonString(sb, truncate(tag, 40));
              sigCount++;
            }
            if (comma < 0) {
              break;
            }
            start = comma + 1;
          }
          sb.append(']');
        }
        sb.append('}');
      }
      sb.append(']');
    }

    sb.append('}');
    String result = sb.toString();
    if (result.getBytes(StandardCharsets.UTF_8).length <= MAX_PAYLOAD_UTF8_BYTES) {
      return result;
    }
    // Worst-case escaping or multibyte UTF-8 exceeded the 48 KiB budget: emit compact bounded
    // fallback guaranteed strictly below the daemon's 64 KiB body limit while PRESERVING
    // request.method + request.uri (for daemon-side URI authorization) and observe correlation.
    StringBuilder compact = new StringBuilder(768);
    compact.append("{\"schema_version\":").append(SCHEMA_VERSION);
    appendEnvelope(compact, observationId, observedAt, requestSeq, remoteAddr);
    compact.append(",\"hook\":");
    appendJsonString(compact, hookName);
    compact.append(",\"operation\":");
    appendJsonString(compact, truncate(operation == null ? "" : operation, 80));
    compact.append(",\"phase\":");
    appendJsonString(compact, phase == null ? "suspicious_miss" : phase);
    compact.append(",\"sink_payload\":");
    appendJsonString(compact, truncate(redactedSink, 512));
    compact.append(",\"suspicious_signals\":[],\"call_stack\":[]");
    if (request != null) {
      compact.append(",\"request\":{\"method\":");
      appendJsonString(compact, truncate(nonNull(request.method), 16));
      compact.append(",\"uri\":");
      String compactUri = EventRedactor.redactRequestUri(nonNull(request.uri));
      appendJsonString(compact, truncate(nonNull(compactUri), 512));
      compact.append('}');
    }
    compact.append('}');
    return compact.toString();
  }

  private static void appendEnvelope(
      StringBuilder sb, String observationId, String observedAt, int requestSeq, String remoteAddr) {
    if (observationId == null || observationId.isEmpty()) {
      return;
    }
    sb.append(",\"observation_id\":");
    appendJsonString(sb, truncate(observationId, 96));
    if (observedAt != null && !observedAt.isEmpty()) {
      sb.append(",\"observed_at\":");
      appendJsonString(sb, truncate(observedAt, 64));
    }
    if (requestSeq > 0) {
      sb.append(",\"request_seq\":").append(requestSeq);
    }
    if (remoteAddr != null && !remoteAddr.isEmpty()) {
      sb.append(",\"remote_addr\":");
      appendJsonString(sb, truncate(remoteAddr, 64));
    }
  }

  /**
   * {@code {key=value, ...}}, in the order of the keys, so that one finding is always one text. Each value is redacted
   * before the text is put together: read as one text, {@code operand=command,} would be a query with a secret.
   */
  private static String findingText(int hookIndex, Map<String, String> details) {
    if (details.isEmpty()) {
      return "";
    }
    StringBuilder text = new StringBuilder(128).append('{');
    for (Map.Entry<String, String> detail : new TreeMap<String, String>(details).entrySet()) {
      if (text.length() > 1) {
        text.append(", ");
      }
      StringBuilder value = new StringBuilder();
      StringTokenizer words = new StringTokenizer(nonNull(detail.getValue()), " \t\r\n", true);
      String name = ""; // of what the next word is the value: {"password": "x"}
      while (words.hasMoreTokens()) {
        String word = words.nextToken();
        if (word.trim().isEmpty()) {
          value.append(word);
          continue;
        }
        value.append(Redaction.givesCredential(name + word) ? Redaction.MARKER : word);
        name = word.endsWith(":") ? word : "";
      }
      text.append(detail.getKey())
          .append('=')
          .append(redactSink(hookIndex, EventRedactor.redactDetail(detail.getKey(), value.toString())));
    }
    return text.append('}').toString();
  }

  private static String redactSink(int hookIndex, String raw) {
    if (raw == null || raw.isEmpty()) {
      return "";
    }
    String bounded = truncate(raw, MAX_RAW_SCAN_CHARS);
    String step0 = scrubRequestTokens(bounded, true);
    String detailKey;
    if (hookIndex == SemanticConfig.HOOK_SQL) {
      detailKey = "sql";
    } else if (hookIndex == SemanticConfig.HOOK_COMMAND) {
      detailKey = "command";
    } else {
      detailKey = "payload";
    }
    String step1 = EventRedactor.redactDetail(detailKey, step0);
    String step2 = EventRedactor.redactMessage(step1);
    return step2 == null ? "" : step2;
  }

  /**
   * Scrubs sensitive query parameters in schemeless paths ({@code /login?token=secret}) and, on
   * request hooks, standalone query segments ({@code next=home&token=secret}) without regex.
   */
  private static String scrubRequestTokens(String raw, boolean scrubBareQuery) {
    if (raw.indexOf('?') < 0 && (!scrubBareQuery || raw.indexOf('=') < 0)) {
      return raw;
    }
    int len = raw.length();
    StringBuilder out = null;
    int copied = 0;
    int i = 0;
    while (i < len) {
      while (i < len && isAsciiWhitespace(raw.charAt(i))) {
        i++;
      }
      int start = i;
      while (i < len && !isAsciiWhitespace(raw.charAt(i))) {
        i++;
      }
      if (i > start) {
        String token = raw.substring(start, i);
        String scrubbed = token;
        if (token.indexOf('?') >= 0) {
          scrubbed = EventRedactor.redactRequestUri(token);
        } else if (scrubBareQuery && token.indexOf('=') >= 0) {
          scrubbed = EventRedactor.redactQuery(token);
        }
        if (scrubbed != null && !scrubbed.equals(token)) {
          if (out == null) {
            out = new StringBuilder(len + 16);
          }
          out.append(raw, copied, start).append(scrubbed);
          copied = i;
        }
      }
    }
    if (out == null) {
      return raw;
    }
    out.append(raw, copied, len);
    return out.toString();
  }

  private static boolean isAsciiWhitespace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
  }

  private static void appendRedactedHeaders(StringBuilder sb, Map<String, String> headers) {
    sb.append('{');
    if (headers != null && !headers.isEmpty()) {
      int count = 0;
      for (Map.Entry<String, String> e : headers.entrySet()) {
        if (count >= MAX_MAP_ENTRIES) {
          break;
        }
        String k = e.getKey();
        if (k == null || k.isEmpty()) {
          continue;
        }
        if (count > 0) {
          sb.append(',');
        }
        appendJsonString(sb, truncate(k, 80));
        sb.append(':');
        String v =
            EventRedactor.redactHeaderValue(k, truncate(nonNull(e.getValue()), MAX_RAW_SCAN_CHARS));
        v = scrubStructuredValue(v);
        appendJsonString(sb, truncate(nonNull(v), MAX_FIELD_CHARS));
        count++;
      }
    }
    sb.append('}');
  }

  private static void appendRedactedParameters(StringBuilder sb, Map<String, String> parameters) {
    sb.append('{');
    if (parameters != null && !parameters.isEmpty()) {
      int count = 0;
      for (Map.Entry<String, String> e : parameters.entrySet()) {
        if (count >= MAX_MAP_ENTRIES) {
          break;
        }
        String k = e.getKey();
        if (k == null || k.isEmpty()) {
          continue;
        }
        if (count > 0) {
          sb.append(',');
        }
        appendJsonString(sb, truncate(k, 80));
        sb.append(':');
        String v =
            EventRedactor.redactParameterValue(
                k, truncate(nonNull(e.getValue()), MAX_RAW_SCAN_CHARS));
        v = scrubStructuredValue(v);
        appendJsonString(sb, truncate(nonNull(v), MAX_FIELD_CHARS));
        count++;
      }
    }
    sb.append('}');
  }

  private static String scrubStructuredValue(String raw) {
    if (raw == null || raw.isEmpty()) {
      return "";
    }
    String step1 = scrubRequestTokens(raw, true);
    String step2 = EventRedactor.redactMessage(step1);
    return step2 == null ? "" : step2;
  }

  private static String nonNull(String s) {
    return s == null ? "" : s;
  }

  private static String truncate(String s, int maxChars) {
    if (s == null || s.length() <= maxChars) {
      return s == null ? "" : s;
    }
    return s.substring(0, maxChars);
  }

  /** Appends an RFC 8259 escaped JSON string literal. */
  static void appendJsonString(StringBuilder sb, String value) {
    sb.append('"');
    if (value != null) {
      for (int i = 0; i < value.length(); i++) {
        char c = value.charAt(i);
        switch (c) {
          case '"':
            sb.append("\\\"");
            break;
          case '\\':
            sb.append("\\\\");
            break;
          case '\b':
            sb.append("\\b");
            break;
          case '\f':
            sb.append("\\f");
            break;
          case '\n':
            sb.append("\\n");
            break;
          case '\r':
            sb.append("\\r");
            break;
          case '\t':
            sb.append("\\t");
            break;
          default:
            if (c < 0x20) {
              sb.append("\\u00");
              sb.append(hexDigit((c >> 4) & 0xF));
              sb.append(hexDigit(c & 0xF));
            } else {
              sb.append(c);
            }
            break;
        }
      }
    }
    sb.append('"');
  }

  private static char hexDigit(int nibble) {
    return (char) (nibble < 10 ? ('0' + nibble) : ('a' + nibble - 10));
  }
}
