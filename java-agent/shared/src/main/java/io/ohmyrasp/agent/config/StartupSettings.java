package io.ohmyrasp.agent.config;

import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.rules.RuleIds;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;
import java.util.Properties;

/**
 * Unified startup configuration resolver shared by the primary (JDK 21/25) and backport
 * (JDK 8/11/17) Java agents.
 *
 * <p>Precedence (each source parsed independently; invalid values fall through to the next source):
 *
 * <ol>
 *   <li>{@code -javaagent} {@code agentArgs} (primary line only; {@code null} on backports)
 *   <li>line-specific system property (backport {@code ohmyrasp.java<N>.log} for {@code log} only)
 *   <li>generic system property ({@code ohmyrasp.*})
 *   <li>environment variable ({@code OHMYRASP_*})
 *   <li>baked {@code META-INF/ohmyrasp-shirudo.properties}
 *   <li>line-specific fallback default
 * </ol>
 *
 * <p>When baked {@code lock_config=true}:
 * <ul>
 *   <li>{@code standalone}, {@code mode}, {@code outside_request}, and {@code control} honor only
 *       baked values (a missing baked {@code control} disables polling instead of falling back to
 *       world-writable {@code /tmp/ohmyrasp-control.json}).
 *   <li>external {@code log} overrides may redirect output (e.g. to a file or the {@code stdout} alias of standard error) but
 *       may never silence logging ({@code none}/{@code off}/{@code disabled}); a baked
 *       {@code log=none} remains respected.
 * </ul>
 *
 * <p>Plain Java 8 with zero {@code invokedynamic} call sites and no locale-dependent initializers.
 */
public final class StartupSettings {
  public static final String DEFAULT_CONTROL = "/tmp/ohmyrasp-control.json";
  public static final String PRIMARY_DEFAULT_LOG = "/tmp/ohmyrasp-events.jsonl";
  public static final String STANDALONE_DEFAULT_LOG = "stderr";
  public static final long DEFAULT_POLL_MILLIS = 2000L;
  public static final long MIN_POLL_MILLIS = 200L;
  public static final int DEFAULT_LATENCY_SAMPLE = 10;

  private StartupSettings() {}

  /** Master detection mode resolved at startup or from a control document. */
  public enum Mode {
    OFF,
    MONITOR,
    BLOCK;

    /** Parses a mode token (synonyms accepted, ASCII case-insensitive), or returns {@code null}. */
    public static Mode parse(String value) {
      if (value == null) {
        return null;
      }
      String normalized = RuleIds.asciiLowerTrim(value);
      if (normalized.equals("off") || normalized.equals("disabled") || normalized.equals("none")) {
        return OFF;
      }
      if (normalized.equals("monitor")
          || normalized.equals("record")
          || normalized.equals("observe")
          || normalized.equals("log")) {
        return MONITOR;
      }
      if (normalized.equals("block") || normalized.equals("blocking") || normalized.equals("protect")) {
        return BLOCK;
      }
      return null;
    }

    public String token() {
      if (this == OFF) {
        return "off";
      }
      if (this == MONITOR) {
        return "monitor";
      }
      return "block";
    }
  }

  /** Key-value source for system properties or environment variables. */
  public interface Lookup {
    String get(String key);
  }

  private static final Lookup EMPTY_LOOKUP =
      new Lookup() {
        @Override
        public String get(String key) {
          return null;
        }
      };

  private static final Lookup SYSTEM_PROPERTIES =
      new Lookup() {
        @Override
        public String get(String key) {
          return System.getProperty(key);
        }
      };

  private static final Lookup SYSTEM_ENV =
      new Lookup() {
        @Override
        public String get(String key) {
          return System.getenv(key);
        }
      };

  public static Lookup emptyLookup() {
    return EMPTY_LOOKUP;
  }

  public static Lookup systemProperties() {
    return SYSTEM_PROPERTIES;
  }

  public static Lookup systemEnv() {
    return SYSTEM_ENV;
  }

  public static Lookup lookupOf(final Properties props) {
    if (props == null) {
      return EMPTY_LOOKUP;
    }
    return new Lookup() {
      @Override
      public String get(String key) {
        return props.getProperty(key);
      }
    };
  }

  public static Lookup lookupOf(final Map<String, String> map) {
    if (map == null) {
      return EMPTY_LOOKUP;
    }
    return new Lookup() {
      @Override
      public String get(String key) {
        return map.get(key);
      }
    };
  }

  /** Baked Shirudo upatch properties (raw string values so each key parses independently). */
  public static final class Baked {
    private static final Baked ABSENT = new Baked(false, null, null, null, null, null, null, null);

    public final boolean present;
    public final String standalone;
    public final String lockConfig;
    public final String mode;
    public final String outsideRequest;
    public final String control;
    public final String log;
    public final String latencySample;

    public Baked(
        boolean present,
        String standalone,
        String lockConfig,
        String mode,
        String outsideRequest,
        String control,
        String log,
        String latencySample) {
      this.present = present;
      this.standalone = trimToNull(standalone);
      this.lockConfig = trimToNull(lockConfig);
      this.mode = trimToNull(mode);
      this.outsideRequest = trimToNull(outsideRequest);
      this.control = trimToNull(control);
      this.log = trimToNull(log);
      this.latencySample = trimToNull(latencySample);
    }

    public static Baked absent() {
      return ABSENT;
    }

    public static Baked fromProperties(Properties props) {
      if (props == null) {
        return ABSENT;
      }
      return new Baked(
          true,
          props.getProperty("standalone"),
          props.getProperty("lock_config"),
          props.getProperty("mode"),
          props.getProperty(OutsideRequest.CONTROL_KEY),
          props.getProperty("control"),
          props.getProperty("log"),
          props.getProperty("latency_sample"));
    }
  }

  /** Explicit input bundle for {@link StartupSettings#resolve(Request)}. */
  public static final class Request {
    public final String agentArgs;
    public final Baked baked;
    public final Lookup sysProps;
    public final Lookup env;
    public final String lineLogProperty;
    public final String defaultNonStandaloneLog;
    public final String defaultStandaloneLog;

    private Request(Builder builder) {
      this.agentArgs = builder.agentArgs;
      this.baked = builder.baked == null ? Baked.absent() : builder.baked;
      this.sysProps = builder.sysProps == null ? EMPTY_LOOKUP : builder.sysProps;
      this.env = builder.env == null ? EMPTY_LOOKUP : builder.env;
      this.lineLogProperty = trimToNull(builder.lineLogProperty);
      this.defaultNonStandaloneLog = builder.defaultNonStandaloneLog;
      this.defaultStandaloneLog =
          builder.defaultStandaloneLog == null ? STANDALONE_DEFAULT_LOG : builder.defaultStandaloneLog;
    }

    public static Builder builder() {
      return new Builder();
    }

    public static final class Builder {
      private String agentArgs;
      private Baked baked = Baked.absent();
      private Lookup sysProps = SYSTEM_PROPERTIES;
      private Lookup env = SYSTEM_ENV;
      private String lineLogProperty;
      private String defaultNonStandaloneLog;
      private String defaultStandaloneLog = STANDALONE_DEFAULT_LOG;

      private Builder() {}

      /** Primary-only {@code -javaagent} argument string (pass {@code null} on backports). */
      public Builder agentArgs(String agentArgs) {
        this.agentArgs = agentArgs;
        return this;
      }

      public Builder baked(Baked baked) {
        this.baked = baked;
        return this;
      }

      public Builder baked(Properties props) {
        this.baked = Baked.fromProperties(props);
        return this;
      }

      public Builder sysProps(Lookup sysProps) {
        this.sysProps = sysProps;
        return this;
      }

      public Builder env(Lookup env) {
        this.env = env;
        return this;
      }

      public Builder lineLogProperty(String lineLogProperty) {
        this.lineLogProperty = lineLogProperty;
        return this;
      }

      public Builder defaultNonStandaloneLog(String defaultNonStandaloneLog) {
        this.defaultNonStandaloneLog = defaultNonStandaloneLog;
        return this;
      }

      public Builder defaultStandaloneLog(String defaultStandaloneLog) {
        this.defaultStandaloneLog = defaultStandaloneLog;
        return this;
      }

      public Request build() {
        return new Request(this);
      }
    }
  }

  /** Immutable resolved startup configuration. */
  public static final class Spec {
    public final boolean standalone;
    public final boolean lockConfig;
    public final Mode mode;
    public final boolean outsideRequestBlocks;
    public final Path controlPath;
    public final boolean controlDisabled;
    public final long controlPollMillis;
    public final String logTarget;
    public final int latencySample;
    public final String agentArgLogTarget;
    public final Integer agentArgLatencySample;

    Spec(
        boolean standalone,
        boolean lockConfig,
        Mode mode,
        boolean outsideRequestBlocks,
        Path controlPath,
        boolean controlDisabled,
        long controlPollMillis,
        String logTarget,
        int latencySample,
        String agentArgLogTarget,
        Integer agentArgLatencySample) {
      this.standalone = standalone;
      this.lockConfig = lockConfig;
      this.mode = mode;
      this.outsideRequestBlocks = outsideRequestBlocks;
      this.controlPath = controlPath;
      this.controlDisabled = controlDisabled;
      this.controlPollMillis = controlPollMillis;
      this.logTarget = logTarget;
      this.latencySample = latencySample;
      this.agentArgLogTarget = agentArgLogTarget;
      this.agentArgLatencySample = agentArgLatencySample;
    }
  }

  /** Resolves all startup configuration settings in one deterministic pass. */
  public static Spec resolve(Request request) {
    Baked baked = request.baked;
    Lookup sys = request.sysProps;
    Lookup env = request.env;
    String args = request.agentArgs;

    boolean lockConfig = Boolean.TRUE.equals(parseBooleanObject(baked.lockConfig));

    Boolean bakedStandalone = parseBooleanObject(baked.standalone);
    Boolean chosenStandalone =
        lockConfig
            ? bakedStandalone
            : firstNonNull4(
                parseBooleanObject(argValue(args, "standalone")),
                parseBooleanObject(sys.get("ohmyrasp.standalone")),
                parseBooleanObject(env.get("OHMYRASP_STANDALONE")),
                bakedStandalone);
    boolean standalone = Boolean.TRUE.equals(chosenStandalone);

    Mode bakedMode = Mode.parse(baked.mode);
    Mode resolvedMode =
        lockConfig
            ? bakedMode
            : firstNonNull4(
                Mode.parse(argValue(args, "mode")),
                Mode.parse(sys.get("ohmyrasp.mode")),
                Mode.parse(env.get("OHMYRASP_MODE")),
                bakedMode);
    if (resolvedMode == null && standalone) {
      resolvedMode = Mode.BLOCK;
    }

    Boolean bakedOutside = OutsideRequest.parse(baked.outsideRequest);
    Boolean chosenOutside =
        lockConfig
            ? bakedOutside
            : firstNonNull4(
                OutsideRequest.parse(argValue(args, OutsideRequest.CONTROL_KEY)),
                OutsideRequest.parse(sys.get(OutsideRequest.PROPERTY)),
                OutsideRequest.parse(env.get(OutsideRequest.ENVIRONMENT)),
                bakedOutside);
    boolean outsideRequestBlocks =
        chosenOutside == null ? OutsideRequest.DEFAULT_BLOCKS : chosenOutside.booleanValue();

    String bakedControl = validControl(baked.control);
    String controlRaw;
    if (lockConfig) {
      // Only a baked control path counts. Without one nothing is polled: the default lives in
      // world-writable /tmp and must not steer a locked profile.
      controlRaw = bakedControl != null ? bakedControl : "none";
    } else {
      controlRaw =
          firstNonNull4(
              validControl(argValue(args, "control")),
              validControl(sys.get("ohmyrasp.control")),
              validControl(env.get("OHMYRASP_CONTROL")),
              bakedControl);
      if (controlRaw == null) {
        controlRaw = DEFAULT_CONTROL;
      }
    }
    boolean controlDisabled = standalone || isControlDisabledToken(controlRaw);
    Path controlPath = controlDisabled ? null : toPathOrNull(controlRaw);

    long controlPollMillis = resolvePollIntervalMillis(args, sys, env);

    String rawArgLog = trimToNull(argValue(args, "log"));
    String lineLog = request.lineLogProperty == null ? null : sys.get(request.lineLogProperty);
    String logTarget =
        resolveLogTarget(
            lockConfig,
            baked.log,
            rawArgLog,
            lineLog,
            sys.get("ohmyrasp.log"),
            env.get("OHMYRASP_LOG"),
            standalone,
            request.defaultNonStandaloneLog,
            request.defaultStandaloneLog);

    Integer rawArgLatency = parseInteger(argValue(args, "latency_sample"));
    Integer chosenSample =
        firstNonNull4(
            parseSampleRate(argValue(args, "latency_sample")),
            parseSampleRate(sys.get("ohmyrasp.latency_sample")),
            parseSampleRate(env.get("OHMYRASP_LATENCY_SAMPLE")),
            parseSampleRate(baked.latencySample));
    int latencySample =
        chosenSample != null
            ? chosenSample.intValue()
            : (standalone ? 0 : DEFAULT_LATENCY_SAMPLE);

    return new Spec(
        standalone,
        lockConfig,
        resolvedMode,
        outsideRequestBlocks,
        controlPath,
        controlDisabled,
        controlPollMillis,
        logTarget,
        latencySample,
        rawArgLog,
        rawArgLatency);
  }

  /** Resolves the log target, rejecting external silencing tokens when {@code lockConfig} is true. */
  public static String resolveLogTarget(
      boolean lockConfig,
      String bakedLog,
      String agentArgLog,
      String lineSysLog,
      String sysLog,
      String envLog,
      boolean standalone,
      String defaultNonStandaloneLog,
      String defaultStandaloneLog) {
    String configured = allowedLogOverride(agentArgLog, lockConfig);
    if (configured != null) {
      return configured;
    }
    configured = allowedLogOverride(lineSysLog, lockConfig);
    if (configured != null) {
      return configured;
    }
    configured = allowedLogOverride(sysLog, lockConfig);
    if (configured != null) {
      return configured;
    }
    configured = allowedLogOverride(envLog, lockConfig);
    if (configured != null) {
      return configured;
    }
    String baked = trimToNull(bakedLog);
    if (baked != null) {
      return baked;
    }
    return standalone ? defaultStandaloneLog : defaultNonStandaloneLog;
  }

  /** First valid poll interval (ms) across agentArgs, sysprop, env, floored at {@value #MIN_POLL_MILLIS} ms. */
  public static long resolvePollIntervalMillis(String agentArgs, Lookup sysProps, Lookup env) {
    Lookup sys = sysProps == null ? EMPTY_LOOKUP : sysProps;
    Lookup environment = env == null ? EMPTY_LOOKUP : env;
    Long configured = parseLong(argValue(agentArgs, "control_poll_ms"));
    if (configured == null) {
      configured = parseLong(sys.get("ohmyrasp.control.poll_ms"));
    }
    if (configured == null) {
      configured = parseLong(environment.get("OHMYRASP_CONTROL_POLL_MS"));
    }
    return configured == null ? DEFAULT_POLL_MILLIS : Math.max(MIN_POLL_MILLIS, configured.longValue());
  }

  /** Returns trimmed {@code value} unless blank or a silencing token rejected under {@code lockConfig}. */
  public static String allowedLogOverride(String value, boolean lockConfig) {
    String trimmed = trimToNull(value);
    if (trimmed == null) {
      return null;
    }
    if (lockConfig && isSilencingLogTarget(trimmed)) {
      return null;
    }
    return trimmed;
  }

  public static boolean isSilencingLogTarget(String value) {
    if (value == null) {
      return false;
    }
    String normalized = RuleIds.asciiLowerTrim(value);
    return normalized.equals("none")
        || normalized.equals("off")
        || normalized.equals("disabled");
  }

  public static boolean isControlDisabledToken(String value) {
    if (value == null) {
      return false;
    }
    String normalized = RuleIds.asciiLowerTrim(value);
    return normalized.equals("none")
        || normalized.equals("off")
        || normalized.equals("disabled");
  }

  /** Parses {@code key=value} items from a {@code ,}/{@code ;}-delimited primary {@code agentArgs} string. */
  public static String argValue(String agentArgs, String key) {
    String trimmedArgs = trimToNull(agentArgs);
    if (trimmedArgs == null || key == null) {
      return null;
    }
    String normalizedKey = normalizeArgKey(key);
    int len = agentArgs.length();
    int start = 0;
    for (int i = 0; i <= len; i++) {
      if (i < len && agentArgs.charAt(i) != ',' && agentArgs.charAt(i) != ';') {
        continue;
      }
      int sep = agentArgs.indexOf('=', start);
      if (sep > start && sep < i) {
        String itemKey = normalizeArgKey(agentArgs.substring(start, sep));
        if (itemKey.equals(normalizedKey)) {
          return agentArgs.substring(sep + 1, i);
        }
      }
      start = i + 1;
    }
    return null;
  }

  /** TRUE or FALSE for a recognised token, or {@code null} for blank or unrecognised input. */
  public static Boolean parseBooleanObject(String value) {
    if (value == null) {
      return null;
    }
    String normalized = RuleIds.asciiLowerTrim(value);
    if (normalized.equals("true")
        || normalized.equals("1")
        || normalized.equals("yes")
        || normalized.equals("on")) {
      return Boolean.TRUE;
    }
    if (normalized.equals("false")
        || normalized.equals("0")
        || normalized.equals("no")
        || normalized.equals("off")) {
      return Boolean.FALSE;
    }
    return null;
  }

  /** Non-negative sample rate, or {@code null} for blank or non-numeric input. */
  public static Integer parseSampleRate(String value) {
    Integer parsed = parseInteger(value);
    return parsed == null ? null : Integer.valueOf(Math.max(0, parsed.intValue()));
  }

  private static String validControl(String value) {
    String trimmed = trimToNull(value);
    if (trimmed == null) {
      return null;
    }
    if (isControlDisabledToken(trimmed) || toPathOrNull(trimmed) != null) {
      return trimmed;
    }
    return null;
  }

  private static Path toPathOrNull(String value) {
    try {
      return Paths.get(value);
    } catch (InvalidPathException ignored) {
      return null;
    }
  }

  private static Integer parseInteger(String value) {
    String trimmed = trimToNull(value);
    if (trimmed == null) {
      return null;
    }
    try {
      return Integer.valueOf(Integer.parseInt(trimmed));
    } catch (NumberFormatException ignored) {
      return null;
    }
  }

  private static Long parseLong(String value) {
    String trimmed = trimToNull(value);
    if (trimmed == null) {
      return null;
    }
    try {
      return Long.valueOf(Long.parseLong(trimmed));
    } catch (NumberFormatException ignored) {
      return null;
    }
  }

  private static String normalizeArgKey(String key) {
    String lower = RuleIds.asciiLowerTrim(key);
    int len = lower.length();
    char[] chars = null;
    for (int i = 0; i < len; i++) {
      char ch = lower.charAt(i);
      if (ch == '.' || ch == '-') {
        if (chars == null) {
          chars = lower.toCharArray();
        }
        chars[i] = '_';
      }
    }
    return chars == null ? lower : new String(chars);
  }

  private static String trimToNull(String value) {
    if (value == null) {
      return null;
    }
    int start = 0;
    int end = value.length();
    while (start < end && value.charAt(start) <= ' ') {
      start++;
    }
    while (end > start && value.charAt(end - 1) <= ' ') {
      end--;
    }
    if (start == end) {
      return null;
    }
    return (start == 0 && end == value.length()) ? value : value.substring(start, end);
  }

  private static <T> T firstNonNull4(T a, T b, T c, T d) {
    if (a != null) {
      return a;
    }
    if (b != null) {
      return b;
    }
    if (c != null) {
      return c;
    }
    return d;
  }
}
