package io.ohmyrasp.agent.semantic;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.util.TrustedControlFiles;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * Immutable runtime configuration for optional semantic decision-model probing.
 *
 * <p>Security invariants enforced directly by the constructor:
 *
 * <ul>
 *   <li>Only loopback HTTP(S) endpoints ({@code 127.0.0.0/8}, {@code [::1]}, {@code localhost}, no
 *       credentials/query/fragment) or local Unix domain socket paths are accepted.
 *   <li>A non-empty evaluate-only {@code token} is mandatory whenever {@code enabled} is {@code
 *       true}, so the agent never transmits runtime context to an unauthenticated listener.
 *   <li>JVM broker startup configuration uses distinct {@code OHMYRASP_DECISION_BROKER_*} names so
 *       it never collides with the host daemon's upstream {@code OHMYRASP_DECISION_MODEL_ENDPOINT}.
 * </ul>
 *
 * <p>Disabled by default ({@link #DISABLED}) so hooks pay only a single volatile-read check when
 * semantic probing is off. Plain Java 8 with zero {@code invokedynamic} and preload-safe {@code
 * <clinit>}.
 */
public final class SemanticConfig {
  public static final int HOOK_COMMAND = 0;
  public static final int HOOK_DESERIALIZATION = 1;
  public static final int HOOK_EXPRESSION = 2;
  public static final int HOOK_FILEUPLOAD = 3;
  public static final int HOOK_JNDI = 4;
  public static final int HOOK_READFILE = 5;
  public static final int HOOK_REQUEST = 6;
  public static final int HOOK_SQL = 7;
  public static final int HOOK_SSRF = 8;
  public static final int HOOK_WRITEFILE = 9;
  public static final int HOOK_XXE = 10;
  public static final int HOOK_COUNT = 11;
  public static final int ALL_HOOKS_MASK = (1 << HOOK_COUNT) - 1;

  public static final int TRIGGER_SUSPICIOUS_MISS = 0;
  public static final int TRIGGER_ADJUDICATE_FINDINGS = 1;
  public static final int TRIGGER_BOTH = 2;

  public static final double DEFAULT_BLOCK_THRESHOLD = 0.85d;
  public static final double DEFAULT_LOG_THRESHOLD = 0.50d;
  public static final int DEFAULT_TIMEOUT_MS = 1500;
  public static final int MIN_TIMEOUT_MS = 100;
  public static final int MAX_TIMEOUT_MS = 15000;
  private static final int MAX_BOOTSTRAP_BYTES = 16 * 1024;

  private static final String[] EMPTY_STRINGS = new String[0];

  private static final String[] HOOK_NAMES = {
    "command",
    "deserialization",
    "expression",
    "fileupload",
    "jndi",
    "readfile",
    "request",
    "sql",
    "ssrf",
    "writefile",
    "xxe",
  };

  private static final String[] RULE_IDS = {
    "command_semantic_decision",
    "deserialization_semantic_decision",
    "expression_semantic_decision",
    "fileUpload_semantic_decision",
    "jndi_semantic_decision",
    "readFile_semantic_decision",
    "request_semantic_decision",
    "sql_semantic_decision",
    "ssrf_semantic_decision",
    "writeFile_semantic_decision",
    "xxe_semantic_decision",
  };

  /** Singleton disabled configuration (default). */
  public static final SemanticConfig DISABLED =
      new SemanticConfig(
          false,
          null,
          null,
          null,
          DEFAULT_BLOCK_THRESHOLD,
          DEFAULT_LOG_THRESHOLD,
          DEFAULT_TIMEOUT_MS,
          false,
          TRIGGER_SUSPICIOUS_MISS,
          true,
          0,
          EMPTY_STRINGS,
          EMPTY_STRINGS,
          null,
          false,
          null,
          false);

  /** Effective active flag: true iff policy enables probing AND valid local transport+token exist. */
  public final boolean enabled;
  /** Whether policy requests semantic probing (independent of whether transport is currently attached). */
  public final boolean policyEnabled;
  public final String endpoint;
  public final String unixSocket;
  public final String token;
  public final double blockThreshold;
  public final double logThreshold;
  public final int timeoutMs;
  public final boolean failClosed;
  public final int triggerMode;
  public final boolean requireSuspicious;
  public final int enabledHooksMask;
  public final String[] uriAllowlist;
  public final String[] uriExcludelist;
  /** Optional pinned daemon UID verified on control/bootstrap files and Unix domain sockets. */
  public final Integer expectedDaemonUid;
  /** True when transport/token came from an explicit startup pin or bootstrap path. */
  public final boolean transportPinned;
  /** Optional trusted {@code decision-broker.json} path hot-reloaded across daemon restarts. */
  public final String bootstrapPath;
  /** True when {@code decision_broker_bootstrap} was explicitly configured at startup. */
  public final boolean bootstrapExplicit;

  public SemanticConfig(
      boolean enabled,
      String endpoint,
      String token,
      double blockThreshold,
      double logThreshold,
      int timeoutMs,
      boolean failClosed,
      int triggerMode,
      boolean requireSuspicious,
      int enabledHooksMask,
      String[] uriAllowlist,
      String[] uriExcludelist) {
    this(
        enabled,
        endpoint,
        null,
        token,
        blockThreshold,
        logThreshold,
        timeoutMs,
        failClosed,
        triggerMode,
        requireSuspicious,
        enabledHooksMask,
        uriAllowlist,
        uriExcludelist,
        null,
        false,
        null,
        false);
  }

  public SemanticConfig(
      boolean enabled,
      String endpoint,
      String unixSocket,
      String token,
      double blockThreshold,
      double logThreshold,
      int timeoutMs,
      boolean failClosed,
      int triggerMode,
      boolean requireSuspicious,
      int enabledHooksMask,
      String[] uriAllowlist,
      String[] uriExcludelist,
      Integer expectedDaemonUid,
      boolean transportPinned) {
    this(
        enabled,
        endpoint,
        unixSocket,
        token,
        blockThreshold,
        logThreshold,
        timeoutMs,
        failClosed,
        triggerMode,
        requireSuspicious,
        enabledHooksMask,
        uriAllowlist,
        uriExcludelist,
        expectedDaemonUid,
        transportPinned,
        null,
        false);
  }

  public SemanticConfig(
      boolean enabled,
      String endpoint,
      String unixSocket,
      String token,
      double blockThreshold,
      double logThreshold,
      int timeoutMs,
      boolean failClosed,
      int triggerMode,
      boolean requireSuspicious,
      int enabledHooksMask,
      String[] uriAllowlist,
      String[] uriExcludelist,
      Integer expectedDaemonUid,
      boolean transportPinned,
      String bootstrapPath,
      boolean bootstrapExplicit) {
    String cleanEndpoint = trimToNull(endpoint);
    if (cleanEndpoint != null && !isLoopbackHttpUrl(cleanEndpoint)) {
      cleanEndpoint = null;
    }
    String cleanUnixSocket = sanitizeUnixSocketPath(unixSocket);
    String cleanToken = trimToNull(token);
    String cleanBootstrap = trimToNull(bootstrapPath);
    double clampedBlock =
        (!Double.isNaN(blockThreshold)
                && !Double.isInfinite(blockThreshold)
                && blockThreshold > 0.0d
                && blockThreshold <= 1.0d)
            ? blockThreshold
            : DEFAULT_BLOCK_THRESHOLD;
    double clampedLog =
        (!Double.isNaN(logThreshold)
                && !Double.isInfinite(logThreshold)
                && logThreshold >= 0.0d
                && logThreshold <= clampedBlock)
            ? logThreshold
            : Math.min(DEFAULT_LOG_THRESHOLD, clampedBlock);
    int clampedTimeout = timeoutMs;
    if (clampedTimeout < MIN_TIMEOUT_MS) {
      clampedTimeout = MIN_TIMEOUT_MS;
    } else if (clampedTimeout > MAX_TIMEOUT_MS) {
      clampedTimeout = MAX_TIMEOUT_MS;
    }
    int validTrigger =
        (triggerMode == TRIGGER_ADJUDICATE_FINDINGS || triggerMode == TRIGGER_BOTH)
            ? triggerMode
            : TRIGGER_SUSPICIOUS_MISS;
    int maskedHooks = enabledHooksMask & ALL_HOOKS_MASK;
    this.policyEnabled = enabled && maskedHooks != 0;
    this.endpoint = cleanEndpoint;
    this.unixSocket = cleanUnixSocket;
    this.token = cleanToken;
    this.blockThreshold = clampedBlock;
    this.logThreshold = clampedLog;
    this.timeoutMs = clampedTimeout;
    this.failClosed = failClosed;
    this.triggerMode = validTrigger;
    this.requireSuspicious = requireSuspicious;
    this.enabledHooksMask = maskedHooks;
    this.uriAllowlist = copyNonEmpty(uriAllowlist);
    this.uriExcludelist = copyNonEmpty(uriExcludelist);
    this.expectedDaemonUid = expectedDaemonUid;
    this.transportPinned = transportPinned;
    this.bootstrapPath = cleanBootstrap;
    this.bootstrapExplicit = bootstrapExplicit && cleanBootstrap != null;
    // Semantic evaluation strictly requires a local loopback HTTP or UDS transport, a non-empty
    // authentication token, and at least one enabled hook entry point.
    this.enabled =
        this.policyEnabled
            && (cleanEndpoint != null || cleanUnixSocket != null)
            && cleanToken != null;
  }

  /**
   * Merges mutable detection policy fields from {@code policySource} (e.g. {@code control.json})
   * while keeping this instance's transport ({@code endpoint}, {@code unixSocket}, {@code token},
   * {@code expectedDaemonUid}, {@code bootstrapPath}).
   */
  public SemanticConfig withPolicyFrom(SemanticConfig policySource) {
    if (policySource == null) {
      return this;
    }
    return new SemanticConfig(
        policySource.policyEnabled,
        this.endpoint,
        this.unixSocket,
        this.token,
        policySource.blockThreshold,
        policySource.logThreshold,
        policySource.timeoutMs,
        policySource.failClosed,
        policySource.triggerMode,
        policySource.requireSuspicious,
        policySource.enabledHooksMask,
        policySource.uriAllowlist,
        policySource.uriExcludelist,
        this.expectedDaemonUid,
        this.transportPinned,
        this.bootstrapPath,
        this.bootstrapExplicit);
  }

  /**
   * Applies freshly reloaded trusted bootstrap transport/credentials (or clears transport when
   * {@code bootstrap} is {@code null}) while preserving all policy fields.
   */
  public SemanticConfig withBootstrapTransport(BootstrapInfo bootstrap) {
    return new SemanticConfig(
        this.policyEnabled,
        bootstrap == null ? null : bootstrap.endpoint,
        bootstrap == null ? null : bootstrap.unixSocket,
        bootstrap == null ? null : bootstrap.token,
        this.blockThreshold,
        this.logThreshold,
        this.timeoutMs,
        this.failClosed,
        this.triggerMode,
        this.requireSuspicious,
        this.enabledHooksMask,
        this.uriAllowlist,
        this.uriExcludelist,
        this.expectedDaemonUid,
        this.transportPinned,
        this.bootstrapPath,
        this.bootstrapExplicit);
  }

  /** Returns a copy pinning {@code expectedDaemonUid} without altering other fields. */
  public SemanticConfig withExpectedDaemonUid(Integer uid) {
    if (uid == null && this.expectedDaemonUid == null) {
      return this;
    }
    if (uid != null && uid.equals(this.expectedDaemonUid)) {
      return this;
    }
    return new SemanticConfig(
        this.policyEnabled,
        this.endpoint,
        this.unixSocket,
        this.token,
        this.blockThreshold,
        this.logThreshold,
        this.timeoutMs,
        this.failClosed,
        this.triggerMode,
        this.requireSuspicious,
        this.enabledHooksMask,
        this.uriAllowlist,
        this.uriExcludelist,
        uid,
        this.transportPinned,
        this.bootstrapPath,
        this.bootstrapExplicit);
  }

  public boolean isHookEnabled(int hookIndex) {
    if (hookIndex < 0 || hookIndex >= HOOK_COUNT) {
      return false;
    }
    return (enabledHooksMask & (1 << hookIndex)) != 0;
  }

  public boolean runsOnSuspiciousMiss() {
    return triggerMode == TRIGGER_SUSPICIOUS_MISS || triggerMode == TRIGGER_BOTH;
  }

  public boolean runsOnAdjudicateFindings() {
    return triggerMode == TRIGGER_ADJUDICATE_FINDINGS || triggerMode == TRIGGER_BOTH;
  }

  /** Evaluates URI exclude/include allowlists with zero regex allocation. */
  public boolean uriPermitted(String uri) {
    if (uriExcludelist.length == 0 && uriAllowlist.length == 0) {
      return true;
    }
    String target = uri == null ? "" : uri;
    for (int i = 0; i < uriExcludelist.length; i++) {
      if (matchesUriPattern(uriExcludelist[i], target)) {
        return false;
      }
    }
    if (uriAllowlist.length == 0) {
      return true;
    }
    if (target.isEmpty()) {
      return false;
    }
    for (int i = 0; i < uriAllowlist.length; i++) {
      if (matchesUriPattern(uriAllowlist[i], target)) {
        return true;
      }
    }
    return false;
  }

  public static String hookName(int hookIndex) {
    if (hookIndex < 0 || hookIndex >= HOOK_COUNT) {
      return "request";
    }
    return HOOK_NAMES[hookIndex];
  }

  public static String ruleIdForHook(int hookIndex) {
    if (hookIndex < 0 || hookIndex >= HOOK_COUNT) {
      return "request_semantic_decision";
    }
    return RULE_IDS[hookIndex];
  }

  public static int hookIndex(String hookName) {
    if (hookName == null || hookName.isEmpty()) {
      return -1;
    }
    String lower = RuleIds.asciiLowerTrim(hookName);
    for (int i = 0; i < HOOK_NAMES.length; i++) {
      if (HOOK_NAMES[i].equals(lower)) {
        return i;
      }
    }
    return -1;
  }

  public static int parseHooksMask(List<String> hooks) {
    if (hooks == null) {
      return ALL_HOOKS_MASK;
    }
    if (hooks.isEmpty()) {
      return 0;
    }
    int mask = 0;
    for (int i = 0; i < hooks.size(); i++) {
      String raw = hooks.get(i);
      if (raw == null) {
        continue;
      }
      String norm = RuleIds.asciiLowerTrim(raw);
      if (norm.isEmpty()) {
        continue;
      }
      if ("*".equals(norm)) {
        return ALL_HOOKS_MASK;
      }
      int idx = hookIndex(norm);
      if (idx >= 0) {
        mask |= (1 << idx);
      }
    }
    return mask;
  }

  public static int parseTriggerMode(String raw) {
    if (raw == null) {
      return TRIGGER_SUSPICIOUS_MISS;
    }
    String norm = RuleIds.asciiLowerTrim(raw);
    if ("adjudicate_findings".equals(norm)) {
      return TRIGGER_ADJUDICATE_FINDINGS;
    }
    if ("both".equals(norm)) {
      return TRIGGER_BOTH;
    }
    return TRIGGER_SUSPICIOUS_MISS;
  }

  /**
   * Resolves startup semantic config from baked Shirudo properties, `-javaagent` args (reusing
   * {@link StartupSettings#argValue}), system properties ({@code ohmyrasp.decision_broker.*} /
   * {@code ohmyrasp.decision_model.*}), environment variables ({@code OHMYRASP_DECISION_BROKER_*}
   * for local broker transport and {@code OHMYRASP_DECISION_MODEL_*} for policy thresholds/hooks),
   * and an optional daemon-owned trusted bootstrap file ({@code decision-broker.json}).
   *
   * <p>When {@code lockConfig} is {@code true} (Shirudo standalone lockdown), external sources are
   * ignored so only baked values can take effect (staying disabled unless explicitly baked).
   */
  public static SemanticConfig resolveStartup(
      Properties bakedProps,
      String agentArgs,
      StartupSettings.Lookup sysProps,
      StartupSettings.Lookup env,
      boolean lockConfig) {
    StartupSettings.Lookup baked =
        bakedProps == null ? StartupSettings.emptyLookup() : StartupSettings.lookupOf(bakedProps);
    StartupSettings.Lookup effectiveSys =
        lockConfig || sysProps == null ? StartupSettings.emptyLookup() : sysProps;
    StartupSettings.Lookup effectiveEnv =
        lockConfig || env == null ? StartupSettings.emptyLookup() : env;
    String effectiveArgs = lockConfig ? null : agentArgs;

    Integer expectedUid =
        parseOptionalUid(
            pick(
                agentArg(effectiveArgs, "decision_broker_uid"),
                effectiveSys.get("ohmyrasp.decision_broker.uid"),
                effectiveEnv.get("OHMYRASP_DECISION_BROKER_UID"),
                baked.get("decision_broker.uid")));

    String bootstrapPathRaw =
        pick(
            agentArg(effectiveArgs, "decision_broker_bootstrap"),
            effectiveSys.get("ohmyrasp.decision_broker.bootstrap"),
            effectiveEnv.get("OHMYRASP_DECISION_BROKER_BOOTSTRAP"),
            baked.get("decision_broker.bootstrap"));

    String endpoint = null;
    String unixSocket = null;
    String token = null;
    String cleanBootstrap = trimToNull(bootstrapPathRaw);
    boolean bootstrapExplicit = cleanBootstrap != null;
    boolean pinned = bootstrapExplicit;
    if (bootstrapExplicit) {
      // Pin the configured bootstrap path even if the daemon has not written it yet so startup
      // never falls back to unpinned env vars or control.json while waiting for daemon start.
      BootstrapInfo info = loadTrustedBootstrap(cleanBootstrap, expectedUid);
      if (info != null) {
        endpoint = info.endpoint;
        unixSocket = info.unixSocket;
        token = info.token;
      }
    } else {
      // Distinct JVM broker endpoint names prevent collision with the daemon's upstream
      // OHMYRASP_DECISION_MODEL_ENDPOINT variable when running in a shared environment.
      endpoint =
          pick(
              agentArg(effectiveArgs, "decision_broker_endpoint"),
              effectiveSys.get("ohmyrasp.decision_broker.endpoint"),
              effectiveEnv.get("OHMYRASP_DECISION_BROKER_ENDPOINT"),
              baked.get("decision_broker.endpoint"));
      unixSocket =
          pick(
              agentArg(effectiveArgs, "decision_broker_unix_socket"),
              effectiveSys.get("ohmyrasp.decision_broker.unix_socket"),
              effectiveEnv.get("OHMYRASP_DECISION_BROKER_UNIX_SOCKET"),
              baked.get("decision_broker.unix_socket"));
      token =
          pick(
              agentArg(effectiveArgs, "decision_broker_token"),
              effectiveSys.get("ohmyrasp.decision_broker.token"),
              effectiveEnv.get("OHMYRASP_DECISION_BROKER_TOKEN"),
              baked.get("decision_broker.token"));
      if (token == null) {
        token =
            pick(
                agentArg(effectiveArgs, "decision_model_token"),
                effectiveSys.get("ohmyrasp.decision_model.token"),
                null,
                baked.get("decision_model.token"));
      }
      if ((endpoint != null || unixSocket != null) && token != null) {
        pinned = true;
      }
    }

    String enabledRaw =
        pick(
            agentArg(effectiveArgs, "decision_model_enabled"),
            effectiveSys.get("ohmyrasp.decision_model.enabled"),
            effectiveEnv.get("OHMYRASP_DECISION_MODEL_ENABLED"),
            baked.get("decision_model.enabled"));
    boolean enabled = parseBool(enabledRaw, false);

    if (!enabled && !pinned && expectedUid == null) {
      return DISABLED;
    }

    double blockThreshold =
        parseDouble(
            pick(
                agentArg(effectiveArgs, "decision_model_block_threshold"),
                effectiveSys.get("ohmyrasp.decision_model.block_threshold"),
                effectiveEnv.get("OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD"),
                baked.get("decision_model.block_threshold")),
            DEFAULT_BLOCK_THRESHOLD);
    double logThreshold =
        parseDouble(
            pick(
                agentArg(effectiveArgs, "decision_model_log_threshold"),
                effectiveSys.get("ohmyrasp.decision_model.log_threshold"),
                effectiveEnv.get("OHMYRASP_DECISION_MODEL_LOG_THRESHOLD"),
                baked.get("decision_model.log_threshold")),
            DEFAULT_LOG_THRESHOLD);
    int timeoutMs =
        parseInt(
            pick(
                agentArg(effectiveArgs, "decision_model_timeout_ms"),
                effectiveSys.get("ohmyrasp.decision_model.timeout_ms"),
                effectiveEnv.get("OHMYRASP_DECISION_MODEL_TIMEOUT_MS"),
                baked.get("decision_model.timeout_ms")),
            DEFAULT_TIMEOUT_MS);
    String failModeRaw =
        pick(
            agentArg(effectiveArgs, "decision_model_fail_mode"),
            effectiveSys.get("ohmyrasp.decision_model.fail_mode"),
            effectiveEnv.get("OHMYRASP_DECISION_MODEL_FAIL_MODE"),
            baked.get("decision_model.fail_mode"));
    boolean failClosed =
        failModeRaw != null && "closed".equals(RuleIds.asciiLowerTrim(failModeRaw));
    int triggerMode =
        parseTriggerMode(
            pick(
                agentArg(effectiveArgs, "decision_model_trigger_mode"),
                effectiveSys.get("ohmyrasp.decision_model.trigger_mode"),
                effectiveEnv.get("OHMYRASP_DECISION_MODEL_TRIGGER_MODE"),
                baked.get("decision_model.trigger_mode")));
    boolean requireSuspicious =
        parseBool(
            pick(
                agentArg(effectiveArgs, "decision_model_require_suspicious"),
                effectiveSys.get("ohmyrasp.decision_model.require_suspicious"),
                effectiveEnv.get("OHMYRASP_DECISION_MODEL_REQUIRE_SUSPICIOUS"),
                baked.get("decision_model.require_suspicious")),
            true);
    String hooksRaw =
        pick(
            agentArg(effectiveArgs, "decision_model_hooks"),
            effectiveSys.get("ohmyrasp.decision_model.hooks"),
            effectiveEnv.get("OHMYRASP_DECISION_MODEL_HOOKS"),
            baked.get("decision_model.hooks"));
    int hooksMask =
        hooksRaw == null ? ALL_HOOKS_MASK : parseHooksMask(splitCsvList(hooksRaw));
    String allowRaw =
        pick(
            agentArg(effectiveArgs, "decision_model_uri_allowlist"),
            effectiveSys.get("ohmyrasp.decision_model.uri_allowlist"),
            effectiveEnv.get("OHMYRASP_DECISION_MODEL_URI_ALLOWLIST"),
            baked.get("decision_model.uri_allowlist"));
    String excludeRaw =
        pick(
            agentArg(effectiveArgs, "decision_model_uri_excludelist"),
            effectiveSys.get("ohmyrasp.decision_model.uri_excludelist"),
            effectiveEnv.get("OHMYRASP_DECISION_MODEL_URI_EXCLUDELIST"),
            baked.get("decision_model.uri_excludelist"));

    return new SemanticConfig(
        enabled,
        endpoint,
        unixSocket,
        token,
        blockThreshold,
        logThreshold,
        timeoutMs,
        failClosed,
        triggerMode,
        requireSuspicious,
        hooksMask,
        splitCsvArray(allowRaw),
        splitCsvArray(excludeRaw),
        expectedUid,
        pinned,
        cleanBootstrap,
        bootstrapExplicit);
  }

  /** Trusted local broker transport and rotated authentication secret loaded from {@code decision-broker.json}. */
  public static final class BootstrapInfo {
    public final String endpoint;
    public final String unixSocket;
    public final String token;

    public BootstrapInfo(String endpoint, String unixSocket, String token) {
      this.endpoint = endpoint;
      this.unixSocket = unixSocket;
      this.token = token;
    }
  }

  /**
   * Resolves the {@code decision-broker.json} path to poll alongside {@code controlPath}: returns
   * the explicitly pinned {@code startup.bootstrapPath} when configured, {@code null} when startup
   * pinned explicit inline broker env/args, or the sibling {@code decision-broker.json} next to
   * {@code controlPath} in daemon-managed mode.
   */
  public static Path resolveBootstrapPath(SemanticConfig startup, Path controlPath) {
    if (startup != null && startup.bootstrapExplicit && startup.bootstrapPath != null) {
      return Paths.get(startup.bootstrapPath);
    }
    if (startup != null && startup.transportPinned) {
      return null;
    }
    if (controlPath == null) {
      return null;
    }
    Path parent = controlPath.toAbsolutePath().normalize().getParent();
    return parent == null ? null : parent.resolve("decision-broker.json");
  }

  /**
   * Loads and verifies a daemon-owned {@code decision-broker.json} file using strict secret-file
   * trust checks ({@code 0600} or {@code 0640}, non-symlink, trusted ancestor chain and owner).
   */
  public static BootstrapInfo loadTrustedBootstrap(Path path, Integer expectedUid) {
    if (path == null) {
      return null;
    }
    try {
      String json = TrustedControlFiles.readTrustedFile(path, MAX_BOOTSTRAP_BYTES, expectedUid, true);
      if (json == null || json.isEmpty()) {
        return null;
      }
      String ep = trimToNull(io.ohmyrasp.agent.util.ControlDocument.topLevelString(json, "endpoint"));
      String uds =
          trimToNull(io.ohmyrasp.agent.util.ControlDocument.topLevelString(json, "unix_socket"));
      String tok = trimToNull(io.ohmyrasp.agent.util.ControlDocument.topLevelString(json, "token"));
      if (tok == null || (ep == null && uds == null)) {
        return null;
      }
      if (ep != null && !isLoopbackHttpUrl(ep)) {
        ep = null;
      }
      uds = sanitizeUnixSocketPath(uds);
      if (ep == null && uds == null) {
        return null;
      }
      return new BootstrapInfo(ep, uds, tok);
    } catch (Throwable ignored) {
      return null;
    }
  }

  public static BootstrapInfo loadTrustedBootstrap(String rawPath, Integer expectedUid) {
    String clean = trimToNull(rawPath);
    return clean == null ? null : loadTrustedBootstrap(Paths.get(clean), expectedUid);
  }

  /** Matches exact, trailing-slash prefix, or `*` wildcard URI patterns without regex. */
  static boolean matchesUriPattern(String pattern, String uri) {
    if (pattern == null || pattern.isEmpty() || uri == null) {
      return false;
    }
    if (pattern.indexOf('*') < 0) {
      if (pattern.endsWith("/")) {
        return uri.startsWith(pattern);
      }
      return uri.equals(pattern) || uri.startsWith(pattern + "/");
    }
    return wildcardMatch(pattern, uri);
  }

  private static boolean wildcardMatch(String pattern, String text) {
    int p = 0;
    int t = 0;
    int starIdx = -1;
    int matchIdx = 0;
    while (t < text.length()) {
      if (p < pattern.length() && pattern.charAt(p) == text.charAt(t)) {
        p++;
        t++;
      } else if (p < pattern.length() && pattern.charAt(p) == '*') {
        starIdx = p++;
        matchIdx = t;
      } else if (starIdx != -1) {
        p = starIdx + 1;
        t = ++matchIdx;
      } else {
        return false;
      }
    }
    while (p < pattern.length() && pattern.charAt(p) == '*') {
      p++;
    }
    return p == pattern.length();
  }

  public boolean sameTransport(SemanticConfig other) {
    if (other == null) {
      return false;
    }
    if (this.enabled != other.enabled) {
      return false;
    }
    if (this.endpoint == null ? other.endpoint != null : !this.endpoint.equals(other.endpoint)) {
      return false;
    }
    if (this.unixSocket == null
        ? other.unixSocket != null
        : !this.unixSocket.equals(other.unixSocket)) {
      return false;
    }
    return this.token == null ? other.token == null : this.token.equals(other.token);
  }

  /** Returns {@code true} iff every transport and policy gating field matches {@code other}. */
  public boolean samePolicy(SemanticConfig other) {
    if (!sameTransport(other)) {
      return false;
    }
    if (this.policyEnabled != other.policyEnabled) {
      return false;
    }
    if (Double.compare(this.blockThreshold, other.blockThreshold) != 0
        || Double.compare(this.logThreshold, other.logThreshold) != 0
        || this.timeoutMs != other.timeoutMs
        || this.failClosed != other.failClosed
        || this.triggerMode != other.triggerMode
        || this.requireSuspicious != other.requireSuspicious
        || this.enabledHooksMask != other.enabledHooksMask) {
      return false;
    }
    return java.util.Arrays.equals(this.uriAllowlist, other.uriAllowlist)
        && java.util.Arrays.equals(this.uriExcludelist, other.uriExcludelist);
  }

  /**
   * Resolves the effective managed {@link SemanticConfig} from a polled {@code control.json}
   * projection and startup config:
   *
   * <ul>
   *   <li>If {@code control.json} fails trust verification ({@code !trustedControlFile}), the
   *       control projection is ignored completely so an untrusted local file cannot redirect
   *       evaluations or inject a broker token.
   *   <li>If startup pinned a trusted bootstrap transport ({@code startup.transportPinned}), only
   *       mutable detection policy fields are merged from {@code fromControl}; bootstrap transport
   *       and token stay immutable.
   *   <li>Otherwise, a trusted {@code fromControl} projection takes effect with {@code
   *       startup.expectedDaemonUid} preserved.
   * </ul>
   */
  public static SemanticConfig resolveManaged(
      SemanticConfig fromControl,
      SemanticConfig startup,
      boolean trustedControlFile,
      BootstrapInfo liveBootstrap) {
    SemanticConfig base = startup == null ? DISABLED : startup;
    if (!trustedControlFile) {
      return base;
    }
    SemanticConfig policySource = fromControl != null ? fromControl : base;
    SemanticConfig merged;
    if (base.bootstrapExplicit) {
      // Explicitly pinned bootstrap path: always bind live rotated transport from that file only.
      merged = base.withPolicyFrom(policySource).withBootstrapTransport(liveBootstrap);
    } else if (base.transportPinned) {
      // Explicit inline startup broker endpoint/token: keep startup transport, apply control policy.
      merged = base.withPolicyFrom(policySource);
    } else if (liveBootstrap != null) {
      // Daemon-managed mode: combine mutable control.json policy with trusted decision-broker.json.
      merged = base.withPolicyFrom(policySource).withBootstrapTransport(liveBootstrap);
    } else {
      // No trusted bootstrap available (daemon stopped or standalone): remain disabled/unattached.
      merged = base.withPolicyFrom(policySource).withBootstrapTransport(null);
    }
    return merged.withExpectedDaemonUid(base.expectedDaemonUid);
  }

  public static SemanticConfig resolveManaged(
      SemanticConfig fromControl, SemanticConfig startup, boolean trustedControlFile) {
    SemanticConfig base = startup == null ? DISABLED : startup;
    BootstrapInfo fallback =
        (base.endpoint != null || base.unixSocket != null) && base.token != null
            ? new BootstrapInfo(base.endpoint, base.unixSocket, base.token)
            : null;
    return resolveManaged(fromControl, base, trustedControlFile, fallback);
  }

  /**
   * Returns true iff {@code url} is an {@code http://} loopback URL ({@code 127.0.0.0/8}, {@code
   * [::1]}, or {@code localhost}) without embedded credentials, query parameters, or fragments.
   */
  public static boolean isLoopbackHttpUrl(String url) {
    String clean = trimToNull(url);
    if (clean == null || !isHttpUrl(clean)) {
      return false;
    }
    if (clean.indexOf('?') >= 0 || clean.indexOf('#') >= 0) {
      return false;
    }
    int schemeEnd = clean.indexOf("://");
    int hostStart = schemeEnd + 3;
    int pathStart = clean.indexOf('/', hostStart);
    int authorityEnd = pathStart >= 0 ? pathStart : clean.length();
    String authority = clean.substring(hostStart, authorityEnd);
    if (authority.isEmpty() || authority.indexOf('@') >= 0) {
      return false;
    }
    String host;
    String portStr = null;
    if (authority.charAt(0) == '[') {
      int close = authority.indexOf(']');
      if (close < 0) {
        return false;
      }
      host = authority.substring(1, close);
      if (close + 1 < authority.length()) {
        if (authority.charAt(close + 1) != ':') {
          return false;
        }
        portStr = authority.substring(close + 2);
      }
    } else {
      int colon = authority.indexOf(':');
      if (colon >= 0) {
        host = authority.substring(0, colon);
        portStr = authority.substring(colon + 1);
      } else {
        host = authority;
      }
    }
    if (portStr != null) {
      int port = parseValidPort(portStr);
      if (port <= 0) {
        return false;
      }
    }
    String lower = RuleIds.asciiLowerTrim(host);
    return "::1".equals(lower) || "localhost".equals(lower) || isLoopbackIpv4(lower);
  }

  /** Matches numeric dotted-quad IPv4 addresses in {@code 127.0.0.0/8} (matching Rust {@code IpAddr::is_loopback}). */
  private static boolean isLoopbackIpv4(String host) {
    if (host == null || !host.startsWith("127.")) {
      return false;
    }
    int dots = 0;
    int part = 0;
    int digits = 0;
    for (int i = 0; i < host.length(); i++) {
      char c = host.charAt(i);
      if (c == '.') {
        if (digits == 0 || part > 255) {
          return false;
        }
        dots++;
        if (dots > 3) {
          return false;
        }
        part = 0;
        digits = 0;
      } else if (c >= '0' && c <= '9') {
        part = part * 10 + (c - '0');
        digits++;
        if (digits > 3 || part > 255) {
          return false;
        }
      } else {
        return false;
      }
    }
    return dots == 3 && digits > 0 && part <= 255;
  }

  private static int parseValidPort(String portStr) {
    if (portStr.isEmpty() || portStr.length() > 5) {
      return -1;
    }
    int port = 0;
    for (int i = 0; i < portStr.length(); i++) {
      char c = portStr.charAt(i);
      if (c < '0' || c > '9') {
        return -1;
      }
      port = port * 10 + (c - '0');
    }
    return (port >= 1 && port <= 65535) ? port : -1;
  }

  private static String sanitizeUnixSocketPath(String raw) {
    String clean = trimToNull(raw);
    if (clean == null || clean.indexOf('\0') >= 0) {
      return null;
    }
    if (!clean.startsWith("/")) {
      return null;
    }
    return clean;
  }

  private static boolean isHttpUrl(String url) {
    return url.length() >= 8 && url.regionMatches(true, 0, "http://", 0, 7);
  }

  private static String trimToNull(String value) {
    if (value == null) {
      return null;
    }
    String trimmed = value.trim();
    return trimmed.isEmpty() ? null : trimmed;
  }

  private static String pick(String a, String b, String c, String d) {
    String v = trimToNull(a);
    if (v != null) {
      return v;
    }
    v = trimToNull(b);
    if (v != null) {
      return v;
    }
    v = trimToNull(c);
    if (v != null) {
      return v;
    }
    return trimToNull(d);
  }

  private static String agentArg(String agentArgs, String key) {
    return trimToNull(StartupSettings.argValue(agentArgs, key));
  }

  private static Integer parseOptionalUid(String raw) {
    String clean = trimToNull(raw);
    if (clean == null) {
      return null;
    }
    try {
      int uid = Integer.parseInt(clean);
      return uid >= 0 ? Integer.valueOf(uid) : null;
    } catch (NumberFormatException ignored) {
      return null;
    }
  }

  private static boolean parseBool(String raw, boolean fallback) {
    if (raw == null) {
      return fallback;
    }
    String norm = RuleIds.asciiLowerTrim(raw);
    if ("1".equals(norm) || "true".equals(norm) || "yes".equals(norm) || "on".equals(norm)) {
      return true;
    }
    if ("0".equals(norm) || "false".equals(norm) || "no".equals(norm) || "off".equals(norm)) {
      return false;
    }
    return fallback;
  }

  private static double parseDouble(String raw, double fallback) {
    if (raw == null) {
      return fallback;
    }
    try {
      return Double.parseDouble(raw.trim());
    } catch (NumberFormatException ignored) {
      return fallback;
    }
  }

  private static int parseInt(String raw, int fallback) {
    if (raw == null) {
      return fallback;
    }
    try {
      return Integer.parseInt(raw.trim());
    } catch (NumberFormatException ignored) {
      return fallback;
    }
  }

  private static List<String> splitCsvList(String raw) {
    List<String> out = new ArrayList<String>();
    if (raw == null || raw.trim().isEmpty()) {
      return out;
    }
    int start = 0;
    int len = raw.length();
    while (start <= len) {
      int comma = raw.indexOf(',', start);
      int end = comma < 0 ? len : comma;
      String item = raw.substring(start, end).trim();
      if (!item.isEmpty()) {
        out.add(item);
      }
      if (comma < 0) {
        break;
      }
      start = comma + 1;
    }
    return out;
  }

  private static String[] splitCsvArray(String raw) {
    List<String> list = splitCsvList(raw);
    return list.isEmpty() ? EMPTY_STRINGS : list.toArray(new String[list.size()]);
  }

  private static String[] copyNonEmpty(String[] input) {
    if (input == null || input.length == 0) {
      return EMPTY_STRINGS;
    }
    List<String> out = new ArrayList<String>(input.length);
    for (int i = 0; i < input.length; i++) {
      String trimmed = trimToNull(input[i]);
      if (trimmed != null) {
        out.add(trimmed);
      }
    }
    return out.isEmpty() ? EMPTY_STRINGS : out.toArray(new String[out.size()]);
  }
}
