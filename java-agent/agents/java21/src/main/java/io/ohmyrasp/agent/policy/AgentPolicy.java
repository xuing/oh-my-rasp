package io.ohmyrasp.agent.policy;

import io.ohmyrasp.agent.decision.DeclarativeRuleEngine;
import io.ohmyrasp.agent.model.Detection;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

public final class AgentPolicy {
  private static final AgentPolicy ABSENT =
      new AgentPolicy(false, 0, "", 100, List.of(), PolicyConfig.empty(), null);
  private static final AgentPolicy EMPTY =
      new AgentPolicy(true, 0, "empty", 100, List.of(), PolicyConfig.empty(), null);

  private final DeclarativeRuleEngine declarativeRules;
  private final boolean loaded;
  private final int version;
  private final String status;
  private final int canaryPercent;
  private final List<PolicyRule> rules;
  private final PolicyConfig config;
  private final boolean responseInspectionEnabled;
  private final boolean sqlRegexSelected;
  private final boolean sqlExceptionSelected;
  private final boolean evalRegexSelected;
  private final Map<String, List<Pattern>> compiledPatterns;

  private AgentPolicy(
      boolean loaded,
      int version,
      String status,
      int canaryPercent,
      List<PolicyRule> rules,
      PolicyConfig config, String rawJson) {
    this.declarativeRules = DeclarativeRuleEngine.fromControlAndPolicy(null, rawJson);
    this.loaded = loaded;
    this.version = version;
    this.status = status == null ? "" : status;
    this.canaryPercent = Math.max(0, Math.min(100, canaryPercent));
    this.rules = List.copyOf(rules);
    this.config = config == null ? PolicyConfig.empty() : config;
    boolean active = !"empty".equalsIgnoreCase(this.status);
    this.responseInspectionEnabled =
        active && (matchesAnyRule(this.rules, "response_dataLeak") || matchesAnyRule(this.rules, "xss_echo"));
    this.sqlRegexSelected = active && matchesAnyRule(this.rules, "sql_regex");
    this.sqlExceptionSelected = active && matchesAnyRule(this.rules, "sql_exception");
    this.evalRegexSelected = active && matchesAnyRule(this.rules, "eval_regex");
    this.compiledPatterns = active ? indexCompiledPatterns(this.rules) : Map.of();
  }

  private static boolean matchesAnyRule(List<PolicyRule> rules, String algorithm) {
    for (PolicyRule rule : rules) {
      if (rule.selectsAlgorithm(algorithm)) {
        return true;
      }
    }
    return false;
  }

  private static Map<String, List<Pattern>> indexCompiledPatterns(List<PolicyRule> rules) {
    Map<String, List<Pattern>> indexed = new HashMap<>();
    for (String target : List.of("sql_regex", "eval_regex")) {
      List<Pattern> list = new ArrayList<>();
      for (PolicyRule rule : rules) {
        if (rule.selectsAlgorithm(target)) {
          list.addAll(rule.compiledPatterns());
        }
      }
      if (!list.isEmpty()) {
        indexed.put(target, List.copyOf(list));
      }
    }
    return Map.copyOf(indexed);
  }

  public static AgentPolicy absent() {
    return ABSENT;
  }

  public static AgentPolicy empty() {
    return EMPTY;
  }

  public static AgentPolicy parse(String json) {
    if (json == null || json.isBlank()) {
      return empty();
    }
    Object parsed = SimpleJson.parse(json);
    if (!(parsed instanceof Map<?, ?> object)) {
      throw new IllegalArgumentException("policy root must be an object");
    }
    int version = intField(object, "version", 0);
    String status = stringField(object, "status", "");
    int canaryPercent = intField(object, "canary_percent", 100);
    List<PolicyRule> rules = new ArrayList<>();
    Object rawRules = object.get("rules");
    if (rawRules instanceof List<?> items) {
      for (Object item : items) {
        if (item instanceof Map<?, ?> ruleObject) {
          PolicyRule.fromMap(ruleObject).ifPresent(rules::add);
        }
      }
    }
    return new AgentPolicy(true, version, status, canaryPercent, rules, PolicyConfig.from(object.get("config")), json);
  }

  public boolean selectsAlgorithm(String algorithm) {
    if ("empty".equalsIgnoreCase(status)) {
      return false;
    }
    return matchesAnyRule(rules, algorithm);
  }

  /** Fast precomputed guard for response-body hooks ({@code response_dataLeak} / {@code xss_echo}). */
  public boolean responseInspectionEnabled() {
    return responseInspectionEnabled;
  }

  public boolean sqlRegexSelected() {
    return sqlRegexSelected;
  }

  public boolean sqlExceptionSelected() {
    return sqlExceptionSelected;
  }

  public boolean evalRegexSelected() {
    return evalRegexSelected;
  }

  public List<Pattern> compiledPatternsFor(String algorithm) {
    return compiledPatterns.getOrDefault(algorithm, List.of());
  }

  public DeclarativeRuleEngine declarativeRules() {
    return declarativeRules;
  }

  public boolean loaded() {
    return loaded;
  }

  public int version() {
    return version;
  }

  public String status() {
    return status;
  }

  public int canaryPercent() {
    return canaryPercent;
  }

  public List<PolicyRule> rules() {
    return rules;
  }

  public PolicyConfig config() {
    return config;
  }

  /**
   * Whether this policy permits blocking a context-dependent finding outside a request: false when its
   * {@code config.hardening.outside_request} is {@code log}. An absent policy permits it; withdrawing the policy
   * withdraws the setting with it.
   */
  public boolean permitsOutsideRequestBlock() {
    return config.permitsOutsideRequestBlock();
  }

  public PolicyEvaluation evaluate(Detection detection, String stableAgentKey) {
    if (detection == null) {
      return PolicyEvaluation.ignore();
    }
    if (!loaded) {
      return detection.requiresExplicitRule()
          ? PolicyEvaluation.ignore() : PolicyEvaluation.notControlled(detection);
    }
    if (!activeStatus()) {
      return PolicyEvaluation.ignore();
    }
    boolean emptyStatus = "empty".equalsIgnoreCase(status);
    if (!emptyStatus && !inCanary(stableAgentKey)) {
      return detection.requiresExplicitRule()
          ? PolicyEvaluation.ignore() : PolicyEvaluation.notControlled(detection);
    }
    if (config.allowlisted(detection)) {
      return PolicyEvaluation.ignore();
    }

    if (!emptyStatus) {
      Detection logMatch = null;
      for (PolicyRule rule : rules) {
        if (!rule.matches(detection)) {
          continue;
        }
        String action = rule.action();
        if ("ignore".equals(action)) {
          return PolicyEvaluation.ignore();
        }
        if (detection.requiresExplicitRule() && !rule.selectsAlgorithm(detection.algorithm())) {
          continue;
        }
        Detection candidate = detection.withAction(action);
        if ("block".equals(action)) {
          return PolicyEvaluation.emit(candidate);
        }
        if (logMatch == null) {
          logMatch = candidate;
        }
      }
      if (logMatch != null) {
        return PolicyEvaluation.emit(logMatch);
      }
    }
    if (detection.requiresExplicitRule()) return PolicyEvaluation.ignore();
    Detection hardening = config.hardeningDetection(detection);
    if (hardening != null) {
      return PolicyEvaluation.emit(hardening);
    }
    return PolicyEvaluation.notControlled(detection);
  }

  private boolean activeStatus() {
    String normalized = status.toLowerCase(Locale.ROOT);
    return normalized.isBlank()
        || "active".equals(normalized)
        || "canary".equals(normalized)
        || "empty".equals(normalized);
  }

  private boolean inCanary(String stableAgentKey) {
    if (canaryPercent >= 100) {
      return true;
    }
    if (canaryPercent <= 0) {
      return false;
    }
    return canaryBucket(stableAgentKey) < canaryPercent;
  }

  public static int canaryBucket(String stableAgentKey) {
    String key =
        stableAgentKey == null || stableAgentKey.isBlank()
            ? defaultStableHostKey()
            : stableAgentKey.trim();
    return Math.floorMod(key.hashCode(), 100);
  }

  /**
   * Derives a stable per-host key for canary bucketing without invoking {@code InetAddress}, keeping
   * {@code Preload} free of DNS/network-cache initialisation.
   */
  public static String defaultStableHostKey() {
    return resolveStableHostKey(
        null,
        System.getProperty("ohmyrasp.agent.id"),
        System.getenv("OHMYRASP_AGENT_ID"),
        System.getenv("HOSTNAME"),
        System.getenv("COMPUTERNAME"),
        System.getProperty("user.name"),
        System.getProperty("user.dir"));
  }

  public static String resolveStableHostKey(
      String controlAgentId,
      String sysAgentId,
      String envAgentId,
      String hostname,
      String computerName,
      String userName,
      String userDir) {
    if (controlAgentId != null && !controlAgentId.isBlank()) {
      return controlAgentId.trim();
    }
    if (sysAgentId != null && !sysAgentId.isBlank()) {
      return sysAgentId.trim();
    }
    if (envAgentId != null && !envAgentId.isBlank()) {
      return envAgentId.trim();
    }
    if (hostname != null && !hostname.isBlank()) {
      return hostname.trim();
    }
    if (computerName != null && !computerName.isBlank()) {
      return computerName.trim();
    }
    String user = userName == null ? "" : userName.trim();
    String dir = userDir == null ? "" : userDir.trim();
    if (!user.isEmpty() || !dir.isEmpty()) {
      return user + "@" + dir;
    }
    return "unknown";
  }

  private static int intField(Map<?, ?> object, String name, int fallback) {
    Object value = object.get(name);
    if (value instanceof Number number) {
      return number.intValue();
    }
    if (value instanceof String string) {
      try {
        return Integer.parseInt(string.trim());
      } catch (NumberFormatException ignored) {
        return fallback;
      }
    }
    return fallback;
  }

  private static String stringField(Map<?, ?> object, String name, String fallback) {
    Object value = object.get(name);
    return value == null ? fallback : String.valueOf(value);
  }

  public record PolicyConfig(
      boolean allowlistEnabled,
      List<String> allowlistEntries,
      String hardeningMode,
      boolean blockReflectionAbuse,
      boolean blockProcessExecution,
      boolean permitsOutsideRequestBlock) {
    static PolicyConfig empty() {
      return new PolicyConfig(false, List.of(), "monitor", false, false, true);
    }

    static PolicyConfig from(Object value) {
      if (!(value instanceof Map<?, ?> config)) {
        return empty();
      }
      Map<?, ?> allowlist = objectField(config, "allowlist");
      Map<?, ?> hardening = objectField(config, "hardening");
      return new PolicyConfig(
          boolField(allowlist, "enabled", false),
          stringListField(allowlist, "entries"),
          stringField(hardening, "mode", "monitor"),
          boolField(hardening, "block_reflection_abuse", false),
          boolField(hardening, "block_process_execution", false),
          // The cloud's outside_request: only an accepted "log" restricts; anything else leaves the host's in force.
          !(hardening.get(io.ohmyrasp.agent.rules.OutsideRequest.CONTROL_KEY) instanceof String outside
              && Boolean.FALSE.equals(io.ohmyrasp.agent.rules.OutsideRequest.parse(outside))));
    }

    boolean allowlisted(Detection detection) {
      if (!allowlistEnabled || allowlistEntries.isEmpty() || detection == null) {
        return false;
      }
      String uri = detection.request() == null ? "" : detection.request().uri();
      String query = detection.request() == null ? "" : detection.request().query();
      String uriWithQuery = query.isBlank() ? uri : uri + "?" + query;
      for (String entry : allowlistEntries) {
        if (matches(entry, uri) || matches(entry, uriWithQuery) || detailsMatch(entry, detection.details())) {
          return true;
        }
      }
      return false;
    }

    Detection hardeningDetection(Detection detection) {
      if (detection == null || !"enforce".equalsIgnoreCase(hardeningMode)) {
        return null;
      }
      String hook = normalize(detection.hook());
      if (blockProcessExecution && ("command".equals(hook) || "process".equals(hook))) {
        return detection.withAction("block");
      }
      if (blockReflectionAbuse
          && ("eval".equals(hook)
              || "ognl".equals(hook)
              || "deserialization".equals(hook)
              || "jndi".equals(hook))) {
        return detection.withAction("block");
      }
      return null;
    }

    private static boolean detailsMatch(String entry, Map<String, String> details) {
      if (details == null || details.isEmpty()) {
        return false;
      }
      for (String value : details.values()) {
        if (matches(entry, value)) {
          return true;
        }
      }
      return false;
    }

    private static boolean matches(String entry, String value) {
      String pattern = normalize(entry);
      String candidate = normalize(value);
      if (pattern.isBlank() || candidate.isBlank()) {
        return false;
      }
      if (pattern.endsWith("*")) {
        return candidate.startsWith(pattern.substring(0, pattern.length() - 1));
      }
      return candidate.equals(pattern) || candidate.contains(pattern);
    }

    private static String normalize(String value) {
      return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }
  }

  private static Map<?, ?> objectField(Map<?, ?> object, String name) {
    Object value = object.get(name);
    return value instanceof Map<?, ?> map ? map : Map.of();
  }

  private static boolean boolField(Map<?, ?> object, String name, boolean fallback) {
    Object value = object.get(name);
    if (value instanceof Boolean bool) {
      return bool;
    }
    if (value instanceof String string) {
      return "true".equalsIgnoreCase(string.trim());
    }
    return fallback;
  }

  private static List<String> stringListField(Map<?, ?> object, String name) {
    Object value = object.get(name);
    if (!(value instanceof List<?> items)) {
      return List.of();
    }
    var strings = new ArrayList<String>();
    for (Object item : items) {
      if (item != null && !String.valueOf(item).isBlank()) {
        strings.add(String.valueOf(item));
      }
    }
    return List.copyOf(strings);
  }
}
