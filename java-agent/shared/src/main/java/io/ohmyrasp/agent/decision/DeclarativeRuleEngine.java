package io.ohmyrasp.agent.decision;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Shared zero-allocation-when-inactive declarative rule engine loaded atomically inside
 * {@link ControlSnapshot}.
 *
 * <p>Hooks guard evaluation with {@link #hasHook(int)} (a single volatile read + bitwise AND).
 * When no declarative rules are configured for a hook, zero objects are allocated and no stack
 * trace is captured.
 *
 * <p>Plain Java 8 with zero {@code invokedynamic}.
 */
public final class DeclarativeRuleEngine {
  public static final int MAX_RULES = 128;
  private static final int HOOK_SLOTS = 16;

  public static final DeclarativeRuleEngine EMPTY =
      new DeclarativeRuleEngine(Collections.<DeclarativeRule>emptyList());

  private final List<DeclarativeRule> allRules;
  private final DeclarativeRule[][] byHook;
  public final int hookMask;
  private final int wrapperHooks;

  private DeclarativeRuleEngine(List<DeclarativeRule> rules) {
    if (rules == null || rules.isEmpty()) {
      this.allRules = Collections.emptyList();
      this.byHook = new DeclarativeRule[HOOK_SLOTS][];
      this.hookMask = 0;
      this.wrapperHooks = 0;
      return;
    }
    int capped = Math.min(rules.size(), MAX_RULES);
    List<DeclarativeRule> copy = new ArrayList<DeclarativeRule>(capped);
    @SuppressWarnings("unchecked")
    List<DeclarativeRule>[] buckets = new List[HOOK_SLOTS];
    int mask = 0;
    int wrapperMask = 0;
    for (int i = 0; i < capped; i++) {
      DeclarativeRule r = rules.get(i);
      if (r == null || r.hookIndex < 0 || r.hookIndex >= HOOK_SLOTS) {
        continue;
      }
      copy.add(r);
      mask |= (1 << r.hookIndex);
      if (!r.containerUri && r.needsUri) wrapperMask |= (1 << r.hookIndex);
      if (buckets[r.hookIndex] == null) {
        buckets[r.hookIndex] = new ArrayList<DeclarativeRule>(2);
      }
      buckets[r.hookIndex].add(r);
    }
    this.allRules = Collections.unmodifiableList(copy);
    this.byHook = new DeclarativeRule[HOOK_SLOTS][];
    for (int i = 0; i < HOOK_SLOTS; i++) {
      if (buckets[i] != null) {
        this.byHook[i] = buckets[i].toArray(new DeclarativeRule[buckets[i].size()]);
      }
    }
    this.hookMask = mask;
    this.wrapperHooks = wrapperMask;
  }

  public static DeclarativeRuleEngine of(List<DeclarativeRule> rules) {
    if (rules == null || rules.isEmpty()) {
      return EMPTY;
    }
    return new DeclarativeRuleEngine(rules);
  }

  /**
   * Merges explicit {@code custom_rules} from {@code control.json} with any declarative rules
   * carried inside a cloud {@code policy} JSON string. Explicit {@code custom_rules} take
   * precedence when the same rule ID appears in both.
   */
  public static DeclarativeRuleEngine fromControlAndPolicy(
      List<DeclarativeRule> controlRules, String rawPolicyJson) {
    return mergeLists(controlRules, parsePolicyDeclarativeRules(rawPolicyJson));
  }

  public static DeclarativeRuleEngine mergeControlRules(List<DeclarativeRule> controlRules, DeclarativeRuleEngine policy) {
    if (controlRules == null || controlRules.isEmpty()) return policy;
    return mergeLists(controlRules, policy.rules());
  }

  private static DeclarativeRuleEngine mergeLists(List<DeclarativeRule> controlRules, List<DeclarativeRule> policyRules) {
    if (controlRules == null) controlRules = Collections.emptyList();
    if (controlRules.isEmpty() && policyRules.isEmpty()) return EMPTY;
    List<DeclarativeRule> merged = new ArrayList<DeclarativeRule>();
    Set<String> seen = new HashSet<String>();
    for (int i = 0; i < controlRules.size() && merged.size() < MAX_RULES; i++) {
      DeclarativeRule r = controlRules.get(i);
      if (r != null && seen.add(r.id)) merged.add(r);
    }
    for (int i = 0; i < policyRules.size() && merged.size() < MAX_RULES; i++) {
      DeclarativeRule r = policyRules.get(i);
      if (r != null && seen.add(r.id)) merged.add(r);
    }
    return merged.isEmpty() ? EMPTY : new DeclarativeRuleEngine(merged);
  }

  public boolean isActive() {
    return hookMask != 0;
  }

  public boolean hasHook(int hookIndex) {
    return hookIndex >= 0 && hookIndex < HOOK_SLOTS && (hookMask & (1 << hookIndex)) != 0;
  }

  public int size() {
    return allRules.size();
  }

  public boolean needsWrapperUri(int hookIndex) {
    return hasHook(hookIndex) && (wrapperHooks & (1 << hookIndex)) != 0;
  }

  public boolean needsWrapperUri() {
    return wrapperHooks != 0;
  }

  public List<DeclarativeRule> rules() {
    return allRules;
  }

  /**
   * Evaluates declarative rules registered for {@code hookIndex} against {@code ctx}, respecting
   * {@code control.isAlgorithmEnabled(rule.id)}. Returns the first matching rule or {@code null}.
   */
  public DeclarativeRule.Match evaluate(
      int hookIndex, DeclarativeRule.Context ctx, ControlSnapshot control) {
    return evaluate(hookIndex, ctx, null, control);
  }

  public DeclarativeRule.Match evaluate(int hookIndex, DeclarativeRule.Context wrapper,
      DeclarativeRule.Context container, ControlSnapshot control) {
    if (!hasHook(hookIndex)) {
      return null;
    }
    DeclarativeRule[] candidates = byHook[hookIndex];
    if (candidates == null) {
      return null;
    }
    for (int i = 0; i < candidates.length; i++) {
      DeclarativeRule rule = candidates[i];
      if (control != null && !control.isAlgorithmEnabled(rule.id)) {
        continue;
      }
      DeclarativeRule.Context ctx = rule.containerUri ? container : wrapper;
      if (ctx == null) {
        if (rule.containerUri) rule.missingUri(wrapper == null ? -1 : wrapper.captureGeneration, control == null ? -1 : control.generation);
        continue;
      }
      boolean matched = true;
      for (int c = 0; c < rule.conditions.length; c++) {
        if (!ctx.uriObserved && rule.conditions[c].usesUri(ctx.requestLineArgument)) {
          rule.missingUri(ctx.captureGeneration, control == null ? -1 : control.generation);
          matched = false;
          break;
        }
        if (!rule.conditions[c].matches(ctx)) {
          matched = false;
          break;
        }
      }
      if (matched) {
        return new DeclarativeRule.Match(rule);
      }
    }
    return null;
  }

  public boolean sameRules(DeclarativeRuleEngine other) {
    if (other == null) {
      return false;
    }
    if (this == other) {
      return true;
    }
    if (this.hookMask != other.hookMask || this.allRules.size() != other.allRules.size()) {
      return false;
    }
    for (int i = 0; i < this.allRules.size(); i++) {
      if (!this.allRules.get(i).sameRule(other.allRules.get(i))) {
        return false;
      }
    }
    return true;
  }

  /**
   * Parses a {@code &&}-separated declarative expression string such as
   * {@code arg contains "ProcessBuilder" && stack.prefix == "com.acme.gadget." && request.correlated == "true"}.
   */
  public static List<DeclarativeRule.Condition> parseExpression(String expression) {
    if (expression == null || expression.trim().isEmpty()) {
      return Collections.emptyList();
    }
    List<String> clauses = splitConjunction(expression);
    List<DeclarativeRule.Condition> out = new ArrayList<DeclarativeRule.Condition>(clauses.size());
    for (int i = 0; i < clauses.size(); i++) {
      if (out.size() >= DeclarativeRule.MAX_CONDITIONS) {
        return Collections.emptyList();
      }
      DeclarativeRule.Condition cond = parseExpressionClause(clauses.get(i));
      if (cond == null) {
        return Collections.emptyList();
      }
      out.add(cond);
    }
    return out;
  }

  /** Builds a validated {@link DeclarativeRule} from parsed object fields, or {@code null} if invalid. */
  static DeclarativeRule buildRule(
      String rawId,
      String rawHook,
      String rawAction,
      Integer rawConfidence,
      String rawMessage,
      Boolean rawEnabled,
      Boolean rawOutsideRequest,
      List<DeclarativeRule.Condition> explicitConditions,
      String expression,
      boolean requireDeclarativeHint,
      String rawType, boolean containerUri) {
    if (rawEnabled != null && !rawEnabled.booleanValue()) {
      return null;
    }
    int hookIndex = DeclarativeRule.parseHookIndex(rawHook);
    if (hookIndex < 0) {
      return null;
    }
    List<DeclarativeRule.Condition> all = new ArrayList<DeclarativeRule.Condition>();
    if (explicitConditions != null) {
      for (int i = 0; i < explicitConditions.size(); i++) {
        if (explicitConditions.get(i) == null || all.size() >= DeclarativeRule.MAX_CONDITIONS) return null;
        all.add(explicitConditions.get(i));
      }
    }
    if (expression != null && !expression.trim().isEmpty()) {
      List<DeclarativeRule.Condition> fromExpr = parseExpression(expression);
      if (fromExpr.isEmpty() || fromExpr.size() + all.size() > DeclarativeRule.MAX_CONDITIONS) return null;
      for (int i = 0; i < fromExpr.size(); i++) {
        all.add(fromExpr.get(i));
      }
    }
    if (all.isEmpty()) {
      return null;
    }
    if (requireDeclarativeHint && "builtin".equalsIgnoreCase(rawType)) return null;
    String id = sanitizeId(rawId, hookIndex);
    if (id == null) {
      return null;
    }
    int action = DeclarativeRule.ACTION_LOG;
    if (rawAction != null && "block".equalsIgnoreCase(rawAction.trim())) {
      action = DeclarativeRule.ACTION_BLOCK;
    }
    int confidence = rawConfidence == null ? 90 : Math.max(1, Math.min(100, rawConfidence.intValue()));
    String message =
        rawMessage == null || rawMessage.trim().isEmpty()
            ? "Declarative rule " + id + " matched"
            : truncate(rawMessage.trim(), DeclarativeRule.MAX_MESSAGE_LEN);
    boolean outsideRequest = rawOutsideRequest != null && rawOutsideRequest.booleanValue();
    return new DeclarativeRule(
        id,
        hookIndex,
        DeclarativeRule.canonicalHookName(hookIndex),
        action,
        confidence,
        message,
        outsideRequest,
        all.toArray(new DeclarativeRule.Condition[all.size()]), containerUri);
  }

  private static String sanitizeId(String rawId, int hookIndex) {
    if (rawId == null || rawId.trim().isEmpty()) {
      return null;
    }
    String trimmed = rawId.trim();
    if (trimmed.length() > DeclarativeRule.MAX_ID_LEN) {
      trimmed = trimmed.substring(0, DeclarativeRule.MAX_ID_LEN);
    }
    StringBuilder clean = new StringBuilder(trimmed.length());
    for (int i = 0; i < trimmed.length(); i++) {
      char ch = trimmed.charAt(i);
      if ((ch >= 'a' && ch <= 'z')
          || (ch >= 'A' && ch <= 'Z')
          || (ch >= '0' && ch <= '9')
          || ch == '_'
          || ch == '-'
          || ch == '.') {
        clean.append(ch);
      } else {
        clean.append('_');
      }
    }
    String result = clean.toString();
    return result.isEmpty() ? "custom_" + DeclarativeRule.canonicalHookName(hookIndex) : result;
  }

  private static String truncate(String s, int max) {
    return s.length() <= max ? s : s.substring(0, max);
  }

  private static List<String> splitConjunction(String expr) {
    List<String> parts = new ArrayList<String>(4);
    int len = expr.length();
    int start = 0;
    char quote = 0;
    boolean escaped = false;
    for (int i = 0; i < len; i++) {
      char ch = expr.charAt(i);
      if (quote != 0) {
        if (escaped) {
          escaped = false;
        } else if (ch == '\\') {
          escaped = true;
        } else if (ch == quote) {
          quote = 0;
        }
        continue;
      }
      if (ch == '"' || ch == '\'') {
        quote = ch;
        continue;
      }
      if (ch == '&' && i + 1 < len && expr.charAt(i + 1) == '&') {
        parts.add(expr.substring(start, i));
        i++;
        start = i + 1;
      }
    }
    parts.add(expr.substring(start));
    return parts;
  }

  private static DeclarativeRule.Condition parseExpressionClause(String raw) {
    if (raw == null) {
      return null;
    }
    String s = raw.trim();
    if (s.isEmpty()) {
      return null;
    }
    // Extract leading field token ([A-Za-z0-9_.-]+)
    int idx = 0;
    while (idx < s.length()) {
      char ch = s.charAt(idx);
      if ((ch >= 'a' && ch <= 'z')
          || (ch >= 'A' && ch <= 'Z')
          || (ch >= '0' && ch <= '9')
          || ch == '_'
          || ch == '.'
          || ch == '-') {
        idx++;
      } else {
        break;
      }
    }
    if (idx == 0 || idx >= s.length()) {
      return null;
    }
    String fieldToken = s.substring(0, idx);
    String rest = s.substring(idx).trim();
    if (rest.isEmpty()) {
      return null;
    }
    // Support dotted field+op syntax like `arg.contains == "foo"` or `stack.prefix == "com.x"`
    String opToken;
    String valuePart;
    if (rest.startsWith("==")) {
      opToken = "==";
      valuePart = rest.substring(2).trim();
    } else if (rest.startsWith("!=")) {
      opToken = "!=";
      valuePart = rest.substring(2).trim();
    } else {
      int sp = 0;
      while (sp < rest.length() && !Character.isWhitespace(rest.charAt(sp))) {
        sp++;
      }
      opToken = rest.substring(0, sp);
      valuePart = rest.substring(sp).trim();
    }
    if (valuePart.isEmpty()) {
      return null;
    }
    return compilePredicate(fieldToken, opToken, unquoteValue(valuePart));
  }

  static DeclarativeRule.Condition compilePredicate(String fieldToken, String opToken, String unquoted) {
    if (fieldToken == null) return null;
    String lowerField = fieldToken.toLowerCase(Locale.ROOT);
    // Normalize dotted shorthand fields (arg.contains, arg.starts_with, arg.matches, stack.contains, stack.prefix)
    if (lowerField.startsWith("arg.")) {
      String suffix = lowerField.substring(4);
      if ("contains".equals(suffix)
          || "not_contains".equals(suffix)
          || "equals".equals(suffix)
          || "starts_with".equals(suffix)
          || "ends_with".equals(suffix)
          || "matches".equals(suffix)) {
        return DeclarativeRule.Condition.compile("arg", suffix, unquoted);
      }
    } else if (lowerField.startsWith("stack.")) {
      String suffix = lowerField.substring(6);
      if ("contains".equals(suffix) || "prefix".equals(suffix) || "starts_with".equals(suffix)) {
        return DeclarativeRule.Condition.compile("stack", suffix, unquoted);
      }
    }
    return DeclarativeRule.Condition.compile(fieldToken, opToken, unquoted);
  }

  private static String unquoteValue(String raw) {
    if (raw.length() >= 2) {
      char first = raw.charAt(0);
      char last = raw.charAt(raw.length() - 1);
      if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
        String inner = raw.substring(1, raw.length() - 1);
        if (inner.indexOf('\\') < 0) {
          return inner;
        }
        StringBuilder sb = new StringBuilder(inner.length());
        for (int i = 0; i < inner.length(); i++) {
          char ch = inner.charAt(i);
          if (ch == '\\' && i + 1 < inner.length()) {
            char next = inner.charAt(++i);
            if (next == 'n') sb.append('\n');
            else if (next == 'r') sb.append('\r');
            else if (next == 't') sb.append('\t');
            else sb.append(next);
          } else {
            sb.append(ch);
          }
        }
        return sb.toString();
      }
    }
    return raw;
  }

  /**
   * Extracts declarative rules from a cloud policy JSON document ({@code {"rules":[...]}}).
   * Tolerates non-declarative built-in rules and returns empty when policy is absent/invalid.
   */
  public static List<DeclarativeRule> parsePolicyDeclarativeRules(String rawPolicyJson) {
    if (rawPolicyJson == null || rawPolicyJson.trim().isEmpty()) {
      return Collections.emptyList();
    }
    // Fast-path reject when policy JSON cannot contain any declarative rule fields.
    if (rawPolicyJson.indexOf("\"rules\"") < 0) {
      return Collections.emptyList();
    }
    try {
      return ControlDocument.parseDeclarativeRulesFromPolicy(rawPolicyJson);
    } catch (RuntimeException e) {
      return Collections.emptyList();
    }
  }
}
