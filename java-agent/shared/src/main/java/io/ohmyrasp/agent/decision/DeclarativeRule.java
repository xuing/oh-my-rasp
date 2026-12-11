package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.http.InputCorrelation;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Immutable hot-updatable declarative rule model evaluated on hook misses without rebuilding or
 * redeploying agent JARs.
 *
 * <p>Plain Java 8 with zero {@code invokedynamic}.
 */
public final class DeclarativeRule {
  public static final int ACTION_LOG = 0;
  public static final int ACTION_BLOCK = 1;

  public static final int FIELD_ARG = 1;
  public static final int FIELD_STACK = 2;
  public static final int FIELD_REQUEST_URI = 3;
  public static final int FIELD_REQUEST_METHOD = 4;
  public static final int FIELD_REQUEST_QUERY = 5;
  public static final int FIELD_REQUEST_HEADER = 6;
  public static final int FIELD_REQUEST_PARAM = 7;
  public static final int FIELD_REQUEST_CORRELATED = 8;

  public static final int OP_CONTAINS = 1;
  public static final int OP_NOT_CONTAINS = 2;
  public static final int OP_EQUALS = 3;
  public static final int OP_NOT_EQUALS = 4;
  public static final int OP_STARTS_WITH = 5;
  public static final int OP_ENDS_WITH = 6;
  public static final int OP_MATCHES = 7;
  public static final int OP_PREFIX = 8;

  public static final int MAX_CONDITIONS = 16;
  public static final int MAX_REGEX_LEN = 512;
  public static final int MAX_ID_LEN = 128;
  public static final int MAX_MESSAGE_LEN = 256;

  public final String id;
  public final int hookIndex;
  public final String hookName;
  public final int action;
  public final int confidence;
  public final String message;
  public final boolean outsideRequest;
  public final Condition[] conditions;
  public final boolean needsStack;
  public final boolean needsUri;
  public final boolean containerUri;
  private final java.util.concurrent.atomic.AtomicLong missingUri;

  public DeclarativeRule(
      String id,
      int hookIndex,
      String hookName,
      int action,
      int confidence,
      String message,
      boolean outsideRequest,
      Condition[] conditions) {
    this(id, hookIndex, hookName, action, confidence, message, outsideRequest, conditions, false);
  }

  DeclarativeRule(String id, int hookIndex, String hookName, int action, int confidence,
      String message, boolean outsideRequest, Condition[] conditions, boolean containerUri) {
    this.containerUri = containerUri;
    this.missingUri = new java.util.concurrent.atomic.AtomicLong();
    this.id = id;
    this.hookIndex = hookIndex;
    this.hookName = hookName;
    this.action = action;
    this.confidence = confidence;
    this.message = message;
    this.outsideRequest = outsideRequest;
    this.conditions = conditions;
    boolean stack = false;
    boolean uri = false;
    for (Condition condition : conditions) {
      stack |= condition.field == FIELD_STACK;
      uri |= condition.usesUri(hookIndex == SemanticConfig.HOOK_REQUEST);
    }
    this.needsStack = stack;
    this.needsUri = uri;
  }

  void missingUri(long captured, long current) {
    if (missingUri.incrementAndGet() == 1) {
      System.err.println("[OHMYRASP] rule " + id + " not evaluated: " + (containerUri ? "container" : "wrapper")
          + " URI unobserved, capture generation " + captured + ", policy generation " + current);
    }
  }

  public long unavailableUriEvaluations() {
    return missingUri.get();
  }

  public boolean blocksByRule() {
    return action == ACTION_BLOCK;
  }

  public boolean sameRule(DeclarativeRule other) {
    if (other == null) {
      return false;
    }
    if (this == other) {
      return true;
    }
    if (hookIndex != other.hookIndex
        || action != other.action
        || confidence != other.confidence
        || containerUri != other.containerUri
        || outsideRequest != other.outsideRequest
        || !id.equals(other.id)
        || !message.equals(other.message)
        || conditions.length != other.conditions.length) {
      return false;
    }
    for (int i = 0; i < conditions.length; i++) {
      if (!conditions[i].sameCondition(other.conditions[i])) {
        return false;
      }
    }
    return true;
  }

  /** One bounded predicate inside a {@link DeclarativeRule}. */
  public static final class Condition {
    public final int field;
    /** Lowercased header or parameter name for {@link #FIELD_REQUEST_HEADER}/{@link #FIELD_REQUEST_PARAM}. */
    public final String fieldKey;
    public final int op;
    public final String value;
    public final String lowerValue;
    public final Pattern pattern;

    public Condition(int field, String fieldKey, int op, String value, Pattern pattern) {
      this.field = field;
      this.fieldKey = fieldKey == null ? "" : fieldKey;
      this.op = op;
      this.value = value == null ? "" : value;
      this.lowerValue = this.value.toLowerCase(Locale.ROOT);
      this.pattern = pattern;
    }

    public static Condition compile(String rawField, String rawOp, String rawValue) {
      if (rawField == null || rawOp == null || rawValue == null) {
        return null;
      }
      String f = rawField.trim().toLowerCase(Locale.ROOT);
      String o = rawOp.trim().toLowerCase(Locale.ROOT);
      String v = rawValue;
      int field;
      String fieldKey = "";
      if ("arg".equals(f) || "argument".equals(f) || "payload".equals(f)) {
        field = FIELD_ARG;
      } else if ("stack".equals(f) || "stacktrace".equals(f)) {
        field = FIELD_STACK;
      } else if ("request.uri".equals(f) || "uri".equals(f)) {
        field = FIELD_REQUEST_URI;
      } else if ("request.method".equals(f) || "method".equals(f)) {
        field = FIELD_REQUEST_METHOD;
      } else if ("request.query".equals(f) || "query".equals(f)) {
        field = FIELD_REQUEST_QUERY;
      } else if (f.startsWith("request.header.") && f.length() > "request.header.".length()) {
        field = FIELD_REQUEST_HEADER;
        fieldKey = f.substring("request.header.".length());
      } else if (f.startsWith("request.param.") && f.length() > "request.param.".length()) {
        field = FIELD_REQUEST_PARAM;
        fieldKey = f.substring("request.param.".length());
      } else if ("request.correlated".equals(f)) {
        field = FIELD_REQUEST_CORRELATED;
      } else {
        return null;
      }

      int op = parseOperator(o);
      if (op < 0) {
        return null;
      }
      if (field == FIELD_STACK && op != OP_CONTAINS && op != OP_PREFIX && op != OP_STARTS_WITH) {
        return null;
      }
      if (field == FIELD_REQUEST_CORRELATED && op != OP_EQUALS && op != OP_NOT_EQUALS) {
        return null;
      }
      if (v.isEmpty()) {
        return null;
      }
      Pattern compiled = null;
      if (op == OP_MATCHES) {
        if (v.length() > MAX_REGEX_LEN) {
          return null;
        }
        try {
          compiled = Pattern.compile(v);
        } catch (PatternSyntaxException e) {
          return null;
        }
      }
      return new Condition(field, fieldKey, op, v, compiled);
    }

    private static int parseOperator(String o) {
      if ("contains".equals(o)) return OP_CONTAINS;
      if ("not_contains".equals(o) || "!contains".equals(o)) return OP_NOT_CONTAINS;
      if ("equals".equals(o) || "==".equals(o)) return OP_EQUALS;
      if ("not_equals".equals(o) || "!=".equals(o)) return OP_NOT_EQUALS;
      if ("starts_with".equals(o) || "startswith".equals(o)) return OP_STARTS_WITH;
      if ("ends_with".equals(o) || "endswith".equals(o)) return OP_ENDS_WITH;
      if ("matches".equals(o) || "regex".equals(o)) return OP_MATCHES;
      if ("prefix".equals(o)) return OP_PREFIX;
      return -1;
    }

    boolean matches(Context ctx) {
      switch (field) {
        case FIELD_ARG:
          return matchText(ctx.argument);
        case FIELD_STACK:
          return matchStack(ctx.stackFrames());
        case FIELD_REQUEST_URI:
          return ctx.inRequest && matchText(ctx.requestUri);
        case FIELD_REQUEST_METHOD:
          return ctx.inRequest && matchText(ctx.requestMethod);
        case FIELD_REQUEST_QUERY:
          return ctx.inRequest && matchText(ctx.requestQuery);
        case FIELD_REQUEST_HEADER:
          if (!ctx.inRequest) {
            return false;
          }
          String headerVal = ctx.headerValue(fieldKey);
          return headerVal != null && matchText(headerVal);
        case FIELD_REQUEST_PARAM:
          if (!ctx.inRequest) {
            return false;
          }
          List<String> paramVals = ctx.parameterValues(fieldKey);
          if (paramVals == null || paramVals.isEmpty()) {
            return false;
          }
          if (op == OP_NOT_CONTAINS || op == OP_NOT_EQUALS) {
            for (int i = 0; i < paramVals.size(); i++) {
              if (!matchText(paramVals.get(i))) {
                return false;
              }
            }
            return true;
          }
          for (int i = 0; i < paramVals.size(); i++) {
            if (matchText(paramVals.get(i))) {
              return true;
            }
          }
          return false;
        case FIELD_REQUEST_CORRELATED:
          boolean want = "true".equals(lowerValue);
          if (!want && !"false".equals(lowerValue)) {
            return false;
          }
          boolean actual = ctx.isRequestCorrelated();
          return op == OP_NOT_EQUALS ? actual != want : actual == want;
        default:
          return false;
      }
    }

    boolean usesUri(boolean requestLine) {
      return field == FIELD_REQUEST_URI || requestLine && (field == FIELD_ARG || field == FIELD_REQUEST_CORRELATED);
    }

    private boolean matchText(String candidate) {
      String safe = candidate == null ? "" : candidate;
      switch (op) {
        case OP_CONTAINS:
          return safe.toLowerCase(Locale.ROOT).indexOf(lowerValue) >= 0;
        case OP_NOT_CONTAINS:
          return safe.toLowerCase(Locale.ROOT).indexOf(lowerValue) < 0;
        case OP_EQUALS:
          return safe.equalsIgnoreCase(value);
        case OP_NOT_EQUALS:
          return !safe.equalsIgnoreCase(value);
        case OP_STARTS_WITH:
        case OP_PREFIX:
          return safe.toLowerCase(Locale.ROOT).startsWith(lowerValue);
        case OP_ENDS_WITH:
          return safe.toLowerCase(Locale.ROOT).endsWith(lowerValue);
        case OP_MATCHES:
          return pattern != null && pattern.matcher(safe).find();
        default:
          return false;
      }
    }

    private boolean matchStack(String[] frames) {
      if (frames == null || frames.length == 0) {
        return false;
      }
      for (int i = 0; i < frames.length; i++) {
        String frame = frames[i];
        if (frame == null) {
          continue;
        }
        String lower = frame.toLowerCase(Locale.ROOT);
        if (op == OP_PREFIX || op == OP_STARTS_WITH) {
          if (lower.startsWith(lowerValue)) {
            return true;
          }
        } else if (op == OP_CONTAINS) {
          if (lower.indexOf(lowerValue) >= 0) {
            return true;
          }
        }
      }
      return false;
    }

    boolean sameCondition(Condition other) {
      return other != null
          && field == other.field
          && op == other.op
          && fieldKey.equals(other.fieldKey)
          && value.equals(other.value);
    }
  }

  /** Evaluation context passed from a hook into {@link DeclarativeRuleEngine}. */
  public static final class Context {
    public final String argument;
    public final boolean inRequest;
    public final String requestMethod;
    public final String requestUri;
    public final boolean uriObserved;
    boolean requestLineArgument;
    long captureGeneration = -1;
    public final String requestQuery;
    private final Map<String, String> headers;
    private final Map<String, List<String>> parameters;
    private final String rawBody;
    private final List<String> flatInputValues;
    private String[] cachedStack;
    private Boolean cachedCorrelated;

    public Context(
        String argument,
        boolean inRequest,
        String requestMethod,
        String requestUri,
        String requestQuery,
        Map<String, String> headers,
        Map<String, List<String>> parameters,
        String rawBody,
        List<String> flatInputValues,
        String[] explicitStack) {
      this.argument = argument == null ? "" : argument;
      this.inRequest = inRequest;
      this.requestMethod = requestMethod == null ? "" : requestMethod;
      this.uriObserved = requestUri != null;
      this.requestUri = requestUri == null ? "" : requestUri;
      this.requestQuery = requestQuery == null ? "" : requestQuery;
      this.headers = headers;
      this.parameters = parameters;
      this.rawBody = rawBody == null ? "" : rawBody;
      this.flatInputValues = flatInputValues;
      this.cachedStack = explicitStack;
    }

    public Context withUri(String uri, boolean requestLine) {
      return withUri(uri, requestLine, captureGeneration);
    }

    public Context withUri(String uri, boolean requestLine, long generation) {
      String payload = requestLine
          ? io.ohmyrasp.agent.semantic.SemanticHookSupport.buildRequestPayload(requestMethod, uri, requestQuery)
          : argument;
      Context view = new Context(payload, inRequest, requestMethod, uri, requestQuery, headers, parameters,
          rawBody, flatInputValues, cachedStack);
      view.requestLineArgument = requestLine;
      view.captureGeneration = generation;
      return view;
    }

    String headerValue(String lowerName) {
      if (headers == null || headers.isEmpty()) {
        return null;
      }
      String direct = headers.get(lowerName);
      if (direct != null) {
        return direct;
      }
      for (Map.Entry<String, String> e : headers.entrySet()) {
        if (e.getKey() != null && e.getKey().equalsIgnoreCase(lowerName)) {
          return e.getValue();
        }
      }
      return null;
    }

    List<String> parameterValues(String lowerName) {
      if (parameters == null || parameters.isEmpty()) {
        return Collections.emptyList();
      }
      List<String> direct = parameters.get(lowerName);
      if (direct != null) {
        return direct;
      }
      for (Map.Entry<String, List<String>> e : parameters.entrySet()) {
        if (e.getKey() != null && e.getKey().equalsIgnoreCase(lowerName)) {
          return e.getValue() == null ? Collections.<String>emptyList() : e.getValue();
        }
      }
      return Collections.emptyList();
    }

    boolean isRequestCorrelated() {
      if (cachedCorrelated != null) {
        return cachedCorrelated.booleanValue();
      }
      boolean matched = false;
      if (inRequest && !argument.isEmpty()) {
        if (parameters != null && !parameters.isEmpty()) {
          matched = InputCorrelation.matchesAny(argument, parameters, rawBody);
        } else if (flatInputValues != null && !flatInputValues.isEmpty()) {
          matched =
              InputCorrelation.matchesValues(argument, flatInputValues)
                  || InputCorrelation.matchesAny(argument, null, rawBody);
        } else if (!rawBody.isEmpty()) {
          matched = InputCorrelation.matchesAny(argument, null, rawBody);
        }
      }
      cachedCorrelated = Boolean.valueOf(matched);
      return matched;
    }

    /** Lazily captures and normalizes caller stack frames (excluding agent internals). */
    String[] stackFrames() {
      if (cachedStack != null) {
        return cachedStack;
      }
      StackTraceElement[] raw = Thread.currentThread().getStackTrace();
      int count = 0;
      String[] tmp = new String[Math.min(raw.length, 64)];
      for (int i = 0; i < raw.length && count < tmp.length; i++) {
        String cls = raw[i].getClassName();
        if (cls == null
            || cls.startsWith("io.ohmyrasp.agent.")
            || "java.lang.Thread".equals(cls)) {
          continue;
        }
        tmp[count++] = cls + "." + raw[i].getMethodName();
      }
      String[] out = new String[count];
      System.arraycopy(tmp, 0, out, 0, count);
      cachedStack = out;
      return out;
    }
  }

  /** Result of a matched declarative rule. */
  public static final class Match {
    public final DeclarativeRule rule;
    public final String ruleId;
    public final String hookName;
    public final boolean blocksByRule;
    public final boolean outsideRequest;
    public final int confidence;
    public final String message;

    public Match(DeclarativeRule rule) {
      this.rule = rule;
      this.ruleId = rule.id;
      this.hookName = rule.hookName;
      this.blocksByRule = rule.blocksByRule();
      this.outsideRequest = rule.outsideRequest;
      this.confidence = rule.confidence;
      this.message = rule.message;
    }
  }

  /** Maps a hook name (or alias) to its canonical {@link SemanticConfig} hook index (0..10), or -1. */
  public static int parseHookIndex(String raw) {
    if (raw == null) {
      return -1;
    }
    String h = raw.trim().toLowerCase(Locale.ROOT);
    if ("command".equals(h) || "process".equals(h)) return SemanticConfig.HOOK_COMMAND;
    if ("deserialization".equals(h) || "deser".equals(h)) return SemanticConfig.HOOK_DESERIALIZATION;
    if ("expression".equals(h) || "ognl".equals(h) || "eval".equals(h) || "script".equals(h)) {
      return SemanticConfig.HOOK_EXPRESSION;
    }
    if ("fileupload".equals(h) || "file_upload".equals(h)) return SemanticConfig.HOOK_FILEUPLOAD;
    if ("jndi".equals(h)) return SemanticConfig.HOOK_JNDI;
    if ("readfile".equals(h) || "read_file".equals(h)) return SemanticConfig.HOOK_READFILE;
    if ("request".equals(h) || "http".equals(h)) return SemanticConfig.HOOK_REQUEST;
    if ("sql".equals(h) || "jdbc".equals(h)) return SemanticConfig.HOOK_SQL;
    if ("ssrf".equals(h) || "network".equals(h)) return SemanticConfig.HOOK_SSRF;
    if ("writefile".equals(h) || "write_file".equals(h)) return SemanticConfig.HOOK_WRITEFILE;
    if ("xxe".equals(h)) return SemanticConfig.HOOK_XXE;
    return -1;
  }

  public static String canonicalHookName(int hookIndex) {
    switch (hookIndex) {
      case SemanticConfig.HOOK_COMMAND: return "command";
      case SemanticConfig.HOOK_DESERIALIZATION: return "deserialization";
      case SemanticConfig.HOOK_EXPRESSION: return "expression";
      case SemanticConfig.HOOK_FILEUPLOAD: return "fileupload";
      case SemanticConfig.HOOK_JNDI: return "jndi";
      case SemanticConfig.HOOK_READFILE: return "readfile";
      case SemanticConfig.HOOK_REQUEST: return "request";
      case SemanticConfig.HOOK_SQL: return "sql";
      case SemanticConfig.HOOK_SSRF: return "ssrf";
      case SemanticConfig.HOOK_WRITEFILE: return "writefile";
      case SemanticConfig.HOOK_XXE: return "xxe";
      default: return "custom";
    }
  }
}
