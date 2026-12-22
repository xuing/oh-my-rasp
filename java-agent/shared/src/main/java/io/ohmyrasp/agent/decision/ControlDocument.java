package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Shared strict RFC 8259 parser for {@code control.json}, used by both the primary and backport
 * Java agents.
 *
 * <p>Reads top-level {@code mode}, {@code outside_request}, {@code algorithms} (normalized through
 * {@link RuleIds#canonical(String)}), {@code revision}, {@code policy} (raw JSON string), and
 * {@code agent_id} in a single bounded pass. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class ControlDocument {
  /** Deepest container nesting accepted, counting the top-level object. */
  public static final int MAX_DEPTH = io.ohmyrasp.agent.util.ControlDocument.MAX_DEPTH;

  /** Top-level {@code outside_request} absent or JSON {@code null}: restore startup value. */
  public static final int OUTSIDE_ABSENT = 0;
  /** Top-level {@code outside_request} explicitly set to {@code block}. */
  public static final int OUTSIDE_BLOCK = 1;
  /** Top-level {@code outside_request} explicitly set to {@code log}. */
  public static final int OUTSIDE_LOG = 2;
  /** Top-level {@code outside_request} present with an unrecognised value: keep previous value. */
  public static final int OUTSIDE_INVALID = 3;

  /** Top-level {@code policy} absent, JSON {@code null}, or blank string: withdraw control-file policy. */
  public static final int POLICY_ABSENT = 0;
  /** Top-level {@code policy} is a non-blank string carrying raw policy JSON. */
  public static final int POLICY_PRESENT = 1;
  /** Top-level {@code policy} is a non-string non-null JSON value: ignore without withdrawing. */
  public static final int POLICY_IGNORED = 2;

  private final String text;
  private int offset;

  private ControlDocument(String text) {
    this.text = text;
  }

  /** Parsed top-level fields of one strict RFC 8259 control JSON object. */
  public static final class Parsed {
    /** Parsed {@code mode}, or {@code null} when absent, non-string, or unrecognised. */
    public final StartupSettings.Mode mode;
    /** One of {@link #OUTSIDE_ABSENT}, {@link #OUTSIDE_BLOCK}, {@link #OUTSIDE_LOG}, {@link #OUTSIDE_INVALID}. */
    public final int outsideRequestState;
    /** Whether a top-level {@code algorithms} JSON object was present. */
    public final boolean hasAlgorithms;
    /** Canonicalized algorithm switch map when {@link #hasAlgorithms} is true, else {@code null}. */
    public final Map<String, Boolean> algorithms;
    /** Parsed integer {@code revision}, or {@code null} when absent or non-number. */
    public final Long revision;
    /** One of {@link #POLICY_ABSENT}, {@link #POLICY_PRESENT}, {@link #POLICY_IGNORED}. */
    public final int policyState;
    /** Raw policy JSON string when {@link #policyState} is {@link #POLICY_PRESENT}, else {@code null}. */
    public final String rawPolicyJson;
    /** Whether the policy (when present) permits blocking outside a request. */
    public final boolean policyPermitsOutsideBlock;
    /** Trimmed non-empty {@code agent_id}, or {@code null}. */
    public final String agentId;
    /** Optional non-secret {@code decision_model} projection from daemon, or {@code null}. */
    public final SemanticConfig decisionModel;
    /** Parsed declarative rules from top-level {@code custom_rules}, never null. */
    public final List<DeclarativeRule> customRules;

    Parsed(
        StartupSettings.Mode mode,
        int outsideRequestState,
        boolean hasAlgorithms,
        Map<String, Boolean> algorithms,
        Long revision,
        int policyState,
        String rawPolicyJson,
        boolean policyPermitsOutsideBlock,
        String agentId,
        SemanticConfig decisionModel,
        List<DeclarativeRule> customRules) {
      this.mode = mode;
      this.outsideRequestState = outsideRequestState;
      this.hasAlgorithms = hasAlgorithms;
      this.algorithms = algorithms;
      this.revision = revision;
      this.policyState = policyState;
      this.rawPolicyJson = rawPolicyJson;
      this.policyPermitsOutsideBlock = policyPermitsOutsideBlock;
      this.agentId = agentId;
      this.decisionModel = decisionModel;
      this.customRules =
          customRules == null ? Collections.<DeclarativeRule>emptyList() : customRules;
    }
  }

  /**
   * Reads a control file with bounded size and strict UTF-8 decoding.
   *
   * @throws IllegalArgumentException if larger than {@code maxBytes} or not valid UTF-8
   * @throws IOException if the file cannot be read
   */
  public static String read(Path path, int maxBytes) throws IOException {
    return io.ohmyrasp.agent.util.ControlDocument.read(path, maxBytes);
  }

  /**
   * Parses {@code text} as exactly one strict RFC 8259 JSON object and extracts the control fields.
   *
   * @throws IllegalArgumentException if {@code text} is not one well-formed JSON object
   */
  public static Parsed parse(String text) {
    if (text == null) {
      throw new IllegalArgumentException("no control document");
    }
    ControlDocument parser = new ControlDocument(text);
    parser.skipWhitespace();
    Parsed parsed = parser.parseRootObject();
    parser.skipWhitespace();
    if (parser.offset != text.length()) {
      throw new IllegalArgumentException("text after the control object");
    }
    return parsed;
  }

  private Parsed parseRootObject() {
    expect('{');
    StartupSettings.Mode mode = null;
    int outsideState = OUTSIDE_ABSENT;
    boolean hasAlgorithms = false;
    Map<String, Boolean> algorithms = null;
    Long revision = null;
    int policyState = POLICY_ABSENT;
    String rawPolicyJson = null;
    String agentId = null;
    SemanticConfig decisionModel = null;
    List<DeclarativeRule> customRules = Collections.emptyList();

    skipWhitespace();
    if (take('}')) {
      return new Parsed(
          null,
          OUTSIDE_ABSENT,
          false,
          null,
          null,
          POLICY_ABSENT,
          null,
          true,
          null,
          null,
          Collections.<DeclarativeRule>emptyList());
    }

    while (true) {
      skipWhitespace();
      String key = string();
      skipWhitespace();
      expect(':');
      skipWhitespace();

      if ("mode".equals(key)) {
        if (peek() == '"') {
          mode = StartupSettings.Mode.parse(string());
        } else {
          mode = null;
          skipValue(1);
        }
      } else if (OutsideRequest.CONTROL_KEY.equals(key)) {
        if (peek() == '"') {
          Boolean parsedOutside = OutsideRequest.parse(string());
          if (parsedOutside == null) {
            outsideState = OUTSIDE_INVALID;
          } else {
            outsideState = parsedOutside.booleanValue() ? OUTSIDE_BLOCK : OUTSIDE_LOG;
          }
        } else if (peek() == 'n') {
          literal("null");
          outsideState = OUTSIDE_ABSENT;
        } else {
          outsideState = OUTSIDE_INVALID;
          skipValue(1);
        }
      } else if ("algorithms".equals(key)) {
        if (peek() == '{') {
          hasAlgorithms = true;
          algorithms = parseAlgorithmsObject(2);
        } else {
          hasAlgorithms = false;
          algorithms = null;
          skipValue(1);
        }
      } else if ("revision".equals(key)) {
        char next = peek();
        if (next == '-' || (next >= '0' && next <= '9')) {
          revision = parseNumberAsLong();
        } else {
          revision = null;
          skipValue(1);
        }
      } else if ("policy".equals(key)) {
        if (peek() == '"') {
          String raw = string();
          if (raw.trim().isEmpty()) {
            policyState = POLICY_ABSENT;
            rawPolicyJson = null;
          } else {
            policyState = POLICY_PRESENT;
            rawPolicyJson = raw;
          }
        } else if (peek() == 'n') {
          literal("null");
          policyState = POLICY_ABSENT;
          rawPolicyJson = null;
        } else {
          policyState = POLICY_IGNORED;
          rawPolicyJson = null;
          skipValue(1);
        }
      } else if ("agent_id".equals(key)) {
        if (peek() == '"') {
          String raw = string().trim();
          agentId = raw.isEmpty() ? null : raw;
        } else {
          agentId = null;
          skipValue(1);
        }
      } else if ("decision_model".equals(key)) {
        if (peek() == '{') {
          decisionModel = parseDecisionModelObject(2);
        } else if (peek() == 'n') {
          literal("null");
          decisionModel = null;
        } else {
          decisionModel = null;
          skipValue(1);
        }
      } else if ("custom_rules".equals(key)) {
        if (peek() == '[') {
          customRules = parseDeclarativeRuleArray(2, false);
        } else if (peek() == 'n') {
          literal("null");
          customRules = Collections.emptyList();
        } else {
          customRules = Collections.emptyList();
          skipValue(1);
        }
      } else {
        skipValue(1);
      }

      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect('}');
      boolean policyPermitsOutside =
          policyState == POLICY_PRESENT ? OutsideRequest.policyPermitsBlocking(rawPolicyJson) : true;
      return new Parsed(
          mode,
          outsideState,
          hasAlgorithms,
          algorithms,
          revision,
          policyState,
          rawPolicyJson,
          policyPermitsOutside,
          agentId,
          decisionModel,
          customRules);
    }
  }

  /** Extracts declarative rules from a cloud policy JSON document ({@code {"rules":[...]}}). */
  static List<DeclarativeRule> parseDeclarativeRulesFromPolicy(String rawPolicyJson) {
    ControlDocument parser = new ControlDocument(rawPolicyJson);
    parser.skipWhitespace();
    parser.expect('{');
    parser.skipWhitespace();
    if (parser.take('}')) {
      return Collections.emptyList();
    }
    String status = "";
    List<DeclarativeRule> rules = Collections.emptyList();
    while (true) {
      parser.skipWhitespace();
      String key = parser.string();
      parser.skipWhitespace();
      parser.expect(':');
      parser.skipWhitespace();
      if ("status".equals(key) && parser.peek() == '"') {
        status = parser.string();
      } else if ("rules".equals(key) && parser.peek() == '[') {
        rules = parser.parseDeclarativeRuleArray(2, true);
      } else {
        parser.skipValue(1);
      }
      parser.skipWhitespace();
      if (parser.take(',')) {
        continue;
      }
      parser.expect('}');
      break;
    }
    if ("empty".equalsIgnoreCase(status.trim())) {
      return Collections.emptyList();
    }
    return rules;
  }

  private List<DeclarativeRule> parseDeclarativeRuleArray(int depth, boolean fromPolicy) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("control document nested too deeply");
    }
    expect('[');
    skipWhitespace();
    if (take(']')) {
      return Collections.emptyList();
    }
    List<DeclarativeRule> rules = new ArrayList<DeclarativeRule>();
    while (true) {
      skipWhitespace();
      if (peek() == '{') {
        DeclarativeRule rule = parseDeclarativeRuleObject(depth + 1, fromPolicy);
        if (rule != null && rules.size() < DeclarativeRuleEngine.MAX_RULES) {
          rules.add(rule);
        }
      } else {
        skipValue(depth);
      }
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect(']');
      return rules.isEmpty()
          ? Collections.<DeclarativeRule>emptyList()
          : Collections.unmodifiableList(rules);
    }
  }

  private DeclarativeRule parseDeclarativeRuleObject(int depth, boolean fromPolicy) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("control document nested too deeply");
    }
    expect('{');
    skipWhitespace();
    if (take('}')) {
      return null;
    }
    String id = null;
    String name = null;
    String hook = null;
    String action = null;
    Integer confidence = null;
    String message = null;
    Boolean enabled = null;
    Boolean outsideRequest = null;
    String uriSource = "wrapper";
    String type = null;
    String expression = null;
    List<DeclarativeRule.Condition> conditions = new ArrayList<DeclarativeRule.Condition>();
    while (true) {
      skipWhitespace();
      String key = string();
      skipWhitespace();
      expect(':');
      skipWhitespace();
      char next = peek();
      if ("id".equals(key) && next == '"') {
        id = string();
      } else if ("name".equals(key) && next == '"') {
        name = string();
      } else if ("hook".equals(key) && next == '"') {
        hook = string();
      } else if ("action".equals(key) && next == '"') {
        action = string();
      } else if ("uriSource".equals(key)) {
        if (next == '"') uriSource = string();
        else {
          skipValue(depth);
          uriSource = null;
        }
      } else if ("confidence".equals(key) && (next == '-' || (next >= '0' && next <= '9'))) {
        confidence = Integer.valueOf((int) parseNumberAsLong().longValue());
      } else if ("message".equals(key) && next == '"') {
        message = string();
      } else if ("enabled".equals(key) && (next == 't' || next == 'f')) {
        enabled = Boolean.valueOf(parseBoolLiteral());
      } else if ("outside_request".equals(key) && (next == 't' || next == 'f')) {
        outsideRequest = Boolean.valueOf(parseBoolLiteral());
      } else if ("type".equals(key) && next == '"') {
        type = string();
      } else if ("expression".equals(key) && next == '"') {
        expression = string();
      } else if ("when".equals(key) && next == '[') {
        parseDeclarativeConditionArray(depth + 1, conditions);
      } else if ("arg_contains".equals(key) && next == '"') {
        addCompiledCondition(conditions, "arg", "contains", string());
      } else if ("arg_regex".equals(key) && next == '"') {
        addCompiledCondition(conditions, "arg", "matches", string());
      } else if ("stack_contains".equals(key) && next == '"') {
        addCompiledCondition(conditions, "stack", "contains", string());
      } else if ("stack_prefix".equals(key) && next == '"') {
        addCompiledCondition(conditions, "stack", "prefix", string());
      } else if ("request_uri_prefix".equals(key) && next == '"') {
        addCompiledCondition(conditions, "request.uri", "starts_with", string());
      } else if ("request_correlated".equals(key) && (next == 't' || next == 'f')) {
        addCompiledCondition(
            conditions, "request.correlated", "equals", parseBoolLiteral() ? "true" : "false");
      } else {
        skipValue(depth);
      }
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect('}');
      String resolvedId = (id != null && !id.trim().isEmpty()) ? id : name;
      if (!"wrapper".equals(uriSource) && !"container".equals(uriSource)) return null;
      return DeclarativeRuleEngine.buildRule(
          resolvedId,
          hook,
          action,
          confidence,
          message,
          enabled,
          outsideRequest,
          conditions,
          expression,
          fromPolicy,
          type, "container".equals(uriSource));
    }
  }

  private void parseDeclarativeConditionArray(int depth, List<DeclarativeRule.Condition> out) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("control document nested too deeply");
    }
    expect('[');
    skipWhitespace();
    if (take(']')) {
      return;
    }
    while (true) {
      skipWhitespace();
      DeclarativeRule.Condition cond = null;
      if (peek() == '{') cond = parseDeclarativeConditionObject(depth + 1);
      else skipValue(depth);
      // Retain one invalid/overflow entry so a malformed rule never becomes a shorter conjunction.
      if (out.size() <= DeclarativeRule.MAX_CONDITIONS) out.add(cond);
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect(']');
      return;
    }
  }

  private DeclarativeRule.Condition parseDeclarativeConditionObject(int depth) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("control document nested too deeply");
    }
    expect('{');
    skipWhitespace();
    if (take('}')) {
      return null;
    }
    String field = null;
    String op = null;
    String value = null;
    while (true) {
      skipWhitespace();
      String key = string();
      skipWhitespace();
      expect(':');
      skipWhitespace();
      char next = peek();
      if ("field".equals(key) && next == '"') {
        field = string();
      } else if (("op".equals(key) || "operator".equals(key)) && next == '"') {
        op = string();
      } else if ("value".equals(key)) {
        if (next == '"') {
          value = string();
        } else if (next == 't' || next == 'f') {
          value = parseBoolLiteral() ? "true" : "false";
        } else {
          skipValue(depth);
        }
      } else {
        skipValue(depth);
      }
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect('}');
      return DeclarativeRuleEngine.compilePredicate(field, op, value);
    }
  }

  private static void addCompiledCondition(
      List<DeclarativeRule.Condition> out, String field, String op, String value) {
    if (out.size() <= DeclarativeRule.MAX_CONDITIONS) {
      out.add(DeclarativeRuleEngine.compilePredicate(field, op, value));
    }
  }

  private SemanticConfig parseDecisionModelObject(int depth) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("control document nested too deeply");
    }
    expect('{');
    skipWhitespace();
    if (take('}')) {
      return SemanticConfig.DISABLED;
    }
    boolean enabled = false;
    double blockThreshold = SemanticConfig.DEFAULT_BLOCK_THRESHOLD;
    double logThreshold = SemanticConfig.DEFAULT_LOG_THRESHOLD;
    int timeoutMs = SemanticConfig.DEFAULT_TIMEOUT_MS;
    boolean failClosed = false;
    int triggerMode = SemanticConfig.TRIGGER_SUSPICIOUS_MISS;
    boolean requireSuspicious = true;
    int hooksMask = SemanticConfig.ALL_HOOKS_MASK;
    String[] uriAllow = null;
    String[] uriExclude = null;

    while (true) {
      skipWhitespace();
      String k = string();
      skipWhitespace();
      expect(':');
      skipWhitespace();
      char next = peek();
      if ("enabled".equals(k) && (next == 't' || next == 'f')) {
        enabled = parseBoolLiteral();
      } else if ("block_threshold".equals(k) && (next == '-' || (next >= '0' && next <= '9'))) {
        blockThreshold = parseNumberAsDouble();
      } else if ("log_threshold".equals(k) && (next == '-' || (next >= '0' && next <= '9'))) {
        logThreshold = parseNumberAsDouble();
      } else if ("timeout_ms".equals(k) && (next == '-' || (next >= '0' && next <= '9'))) {
        timeoutMs = (int) parseNumberAsLong().longValue();
      } else if ("fail_mode".equals(k) && next == '"') {
        failClosed = "closed".equals(RuleIds.asciiLowerTrim(string()));
      } else if ("trigger_mode".equals(k) && next == '"') {
        triggerMode = SemanticConfig.parseTriggerMode(string());
      } else if ("require_suspicious".equals(k) && (next == 't' || next == 'f')) {
        requireSuspicious = parseBoolLiteral();
      } else if ("enabled_hooks".equals(k) && next == '[') {
        hooksMask = SemanticConfig.parseHooksMask(parseStringArray(depth + 1));
      } else if ("uri_allowlist".equals(k) && next == '[') {
        List<String> list = parseStringArray(depth + 1);
        uriAllow = list.toArray(new String[list.size()]);
      } else if ("uri_excludelist".equals(k) && next == '[') {
        List<String> list = parseStringArray(depth + 1);
        uriExclude = list.toArray(new String[list.size()]);
      } else {
        // Ignore unknown fields as well as any transport/token fields in mutable control.json
        // (local broker transport & credentials live exclusively in trusted decision-broker.json).
        skipValue(depth);
      }
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect('}');
      return new SemanticConfig(
          enabled,
          null,
          null,
          null,
          blockThreshold,
          logThreshold,
          timeoutMs,
          failClosed,
          triggerMode,
          requireSuspicious,
          hooksMask,
          uriAllow,
          uriExclude,
          null,
          false,
          null,
          false);
    }
  }

  private boolean parseBoolLiteral() {
    if (peek() == 't') {
      literal("true");
      return true;
    }
    literal("false");
    return false;
  }

  private double parseNumberAsDouble() {
    int start = offset;
    number();
    return Double.parseDouble(text.substring(start, offset));
  }

  private List<String> parseStringArray(int depth) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("control document nested too deeply");
    }
    expect('[');
    skipWhitespace();
    List<String> items = new ArrayList<String>();
    if (take(']')) {
      return items;
    }
    while (true) {
      skipWhitespace();
      if (peek() == '"') {
        items.add(string());
      } else {
        skipValue(depth);
      }
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect(']');
      return items;
    }
  }

  private Map<String, Boolean> parseAlgorithmsObject(int depth) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("control document nested too deeply");
    }
    expect('{');
    skipWhitespace();
    if (take('}')) {
      return Collections.emptyMap();
    }
    // Preserve raw key last-write semantics first, then fold distinct aliases into canonical keys
    // where an explicit disable (false) wins over true if two aliases disagree in the same object.
    LinkedHashMap<String, Boolean> rawEntries = new LinkedHashMap<String, Boolean>();
    while (true) {
      skipWhitespace();
      String rawKey = string();
      skipWhitespace();
      expect(':');
      skipWhitespace();
      char next = peek();
      if (next == 't') {
        literal("true");
        rawEntries.put(rawKey, Boolean.TRUE);
      } else if (next == 'f') {
        literal("false");
        rawEntries.put(rawKey, Boolean.FALSE);
      } else {
        rawEntries.remove(rawKey);
        skipValue(depth);
      }
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect('}');
      if (rawEntries.isEmpty()) {
        return Collections.emptyMap();
      }
      HashMap<String, Boolean> canonical = new HashMap<String, Boolean>(rawEntries.size() * 2);
      for (Map.Entry<String, Boolean> entry : rawEntries.entrySet()) {
        String key = RuleIds.canonical(entry.getKey());
        if (key.isEmpty()) {
          continue;
        }
        Boolean existing = canonical.get(key);
        Boolean incoming = entry.getValue();
        if (Boolean.FALSE.equals(existing) && Boolean.TRUE.equals(incoming)) {
          continue;
        }
        canonical.put(key, incoming);
      }
      return Collections.unmodifiableMap(canonical);
    }
  }

  private Long parseNumberAsLong() {
    int start = offset;
    boolean fractionalOrExp = number();
    String raw = text.substring(start, offset);
    if (fractionalOrExp) {
      double d = Double.parseDouble(raw);
      return Long.valueOf((long) d);
    }
    try {
      return Long.valueOf(Long.parseLong(raw));
    } catch (NumberFormatException overflow) {
      throw new IllegalArgumentException("revision integer outside long range");
    }
  }

  private void skipValue(int depth) {
    char next = peek();
    if (next == '{' || next == '[') {
      if (depth >= MAX_DEPTH) {
        throw new IllegalArgumentException("control document nested too deeply");
      }
      skipContainer(depth + 1);
    } else if (next == '"') {
      string();
    } else if (next == 't') {
      literal("true");
    } else if (next == 'f') {
      literal("false");
    } else if (next == 'n') {
      literal("null");
    } else {
      number();
    }
  }

  private void skipContainer(int depth) {
    boolean object = text.charAt(offset++) == '{';
    char close = object ? '}' : ']';
    skipWhitespace();
    if (take(close)) {
      return;
    }
    while (true) {
      skipWhitespace();
      if (object) {
        string();
        skipWhitespace();
        expect(':');
        skipWhitespace();
      }
      skipValue(depth);
      skipWhitespace();
      if (take(',')) {
        continue;
      }
      expect(close);
      return;
    }
  }

  private String string() {
    expect('"');
    StringBuilder builder = new StringBuilder();
    while (offset < text.length()) {
      char ch = text.charAt(offset++);
      if (ch == '"') {
        return builder.toString();
      }
      if (ch < 0x20) {
        throw new IllegalArgumentException("control character in a control document string");
      }
      if (ch != '\\') {
        builder.append(ch);
        continue;
      }
      if (offset >= text.length()) {
        break;
      }
      char escaped = text.charAt(offset++);
      switch (escaped) {
        case '"':
        case '\\':
        case '/':
          builder.append(escaped);
          break;
        case 'b':
          builder.append('\b');
          break;
        case 'f':
          builder.append('\f');
          break;
        case 'n':
          builder.append('\n');
          break;
        case 'r':
          builder.append('\r');
          break;
        case 't':
          builder.append('\t');
          break;
        case 'u':
          builder.append(unicodeEscape());
          break;
        default:
          throw new IllegalArgumentException("unknown escape in a control document string");
      }
    }
    throw new IllegalArgumentException("unterminated control document string");
  }

  private char unicodeEscape() {
    if (offset + 4 > text.length()) {
      throw new IllegalArgumentException("short unicode escape in a control document");
    }
    int value = 0;
    for (int i = 0; i < 4; i++) {
      value = value * 16 + hexDigit(text.charAt(offset++));
    }
    return (char) value;
  }

  private static int hexDigit(char ch) {
    if (ch >= '0' && ch <= '9') {
      return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
      return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
      return ch - 'A' + 10;
    }
    throw new IllegalArgumentException("bad unicode escape in a control document");
  }

  /** Consumes an RFC 8259 number; returns true when it has a fractional or exponent part. */
  private boolean number() {
    boolean fractionalOrExp = false;
    take('-');
    if (take('0')) {
      // A leading zero stands alone.
    } else if (!digits()) {
      throw new IllegalArgumentException("unexpected character in a control document");
    }
    if (take('.')) {
      fractionalOrExp = true;
      if (!digits()) {
        throw new IllegalArgumentException("bad fraction in a control document number");
      }
    }
    if (take('e') || take('E')) {
      fractionalOrExp = true;
      if (!take('+')) {
        take('-');
      }
      if (!digits()) {
        throw new IllegalArgumentException("bad exponent in a control document number");
      }
    }
    return fractionalOrExp;
  }

  private boolean digits() {
    int start = offset;
    while (offset < text.length() && text.charAt(offset) >= '0' && text.charAt(offset) <= '9') {
      offset++;
    }
    return offset > start;
  }

  private void literal(String word) {
    if (!text.startsWith(word, offset)) {
      throw new IllegalArgumentException("bad literal in a control document");
    }
    offset += word.length();
  }

  private void skipWhitespace() {
    while (offset < text.length()) {
      char ch = text.charAt(offset);
      if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') {
        return;
      }
      offset++;
    }
  }

  private char peek() {
    if (offset >= text.length()) {
      throw new IllegalArgumentException("control document ends early");
    }
    return text.charAt(offset);
  }

  private boolean take(char expected) {
    if (offset < text.length() && text.charAt(offset) == expected) {
      offset++;
      return true;
    }
    return false;
  }

  private void expect(char expected) {
    if (!take(expected)) {
      throw new IllegalArgumentException("malformed control document");
    }
  }
}
