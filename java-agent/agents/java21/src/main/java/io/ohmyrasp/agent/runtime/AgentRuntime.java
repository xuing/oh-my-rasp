package io.ohmyrasp.agent.runtime;

import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.decision.ControlDocument;
import io.ohmyrasp.agent.decision.ControlSnapshot;
import io.ohmyrasp.agent.decision.DeclarativeRuleEngine;
import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hookmiss.HookMisses;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.policy.AgentPolicy;
import io.ohmyrasp.agent.rules.OutsideRequest;
import io.ohmyrasp.agent.semantic.SemanticConfig;
import io.ohmyrasp.agent.semantic.SemanticDecisionEngine;
import io.ohmyrasp.agent.util.ThreadMark;
import io.ohmyrasp.agent.util.TrustedControlFiles;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Live, hot-reloadable agent control state: the detection mode, per-algorithm
 * enable switches and the installed policy, published together as one
 * {@link ControlState}.
 *
 * <p>This is the agent side of the one-way control channel
 * {@code console/operator → daemon → control file → agent}. The daemon (or a
 * human, when standalone) owns a small JSON control file; the agent polls it on
 * a background daemon thread and applies changes without a restart. Polling
 * (rather than a filesystem watch) is deliberate — control latency is irrelevant
 * and polling avoids platform-specific watch quirks.
 *
 * <p>The agent never talks to the daemon directly: it reads this file and writes
 * its events to the spool file. When running standalone (or with baked-in
 * {@link ShirudoDefaults}), control-file polling can be disabled altogether.
 */
public final class AgentRuntime {
  static {
    // Hooks call AgentOwnIo on every file operation. BootstrapAgent initialises this class before
    // it installs the transformer, so no hook loads or initialises AgentOwnIo for the first time.
    AgentOwnIo.active();
  }

  private static volatile AgentRuntime INSTANCE = new AgentRuntime(ShirudoDefaults.load());

  /** A new runtime for a start, whatever became of the one before. That of an agent that runs stays. */
  public static AgentRuntime forStart() {
    if (!HookActivation.active()) INSTANCE = new AgentRuntime(ShirudoDefaults.absent());
    return INSTANCE;
  }

  /** A control file larger than this many bytes is unparseable; only this many + 1 are read. */
  static final int MAX_CONTROL_BYTES = 1 << 20;

  /** Which source installed the policy in the current {@link ControlState}. */
  public enum PolicySource {
    /** No policy was installed: the start-up state. */
    NONE,
    /** The {@code policy} member of the control file. */
    CONTROL_FILE,
    /** Programmatically installed in-process via {@link #installPolicy}. */
    DIRECT
  }

  /**
   * Everything the control file and the policy sources set, as one immutable value. It is
   * published through a single volatile reference, so a hook that reads it once never sees a
   * restored mode next to a stale switch or policy.
   */
  public static final class ControlState {
    private final DetectionMode mode; // null = unset → legacy behavior
    // Whether a finding outside an HTTP request blocks; see OutsideRequest.
    private final boolean outsideRequestBlocks;
    private final Map<String, Boolean> algorithms;
    private final long revision;
    private final AgentPolicy policy;
    private final String policyAgentKey;
    private final PolicySource policySource;
    // Poller bookkeeping: the control file content last applied, and the policy text the control
    // file last carried, so an unchanged policy is not parsed and installed again.
    private final String appliedContent;
    private final String controlPolicyJson;
    private final SemanticConfig decisionModel;
    private final DeclarativeRuleEngine declarativeRules;
    private final ControlSnapshot snapshot;

    private ControlState(
        DetectionMode mode,
        boolean outsideRequestBlocks,
        Map<String, Boolean> algorithms,
        long revision,
        AgentPolicy policy,
        String policyAgentKey,
        PolicySource policySource,
        String appliedContent,
        String controlPolicyJson,
        SemanticConfig decisionModel,
        DeclarativeRuleEngine declarativeRules,
        long generation) {
      this.mode = mode;
      this.outsideRequestBlocks = outsideRequestBlocks;
      this.algorithms = algorithms;
      this.revision = revision;
      this.policy = policy;
      this.policyAgentKey = policyAgentKey;
      this.policySource = policySource;
      this.appliedContent = appliedContent;
      this.controlPolicyJson = controlPolicyJson;
      this.decisionModel = decisionModel == null ? SemanticConfig.DISABLED : decisionModel;
      this.declarativeRules =
          declarativeRules == null ? DeclarativeRuleEngine.EMPTY : declarativeRules;
      this.snapshot =
          new ControlSnapshot(
              fromDetectionMode(mode),
              outsideRequestBlocks && policy.permitsOutsideRequestBlock(),
              algorithms,
              controlPolicyJson,
              this.decisionModel,
              this.declarativeRules,
              generation);
    }

    static ControlState startUp(DetectionMode mode) {
      return new ControlState(
          mode,
          OutsideRequest.DEFAULT_BLOCKS,
          Map.of(),
          0,
          AgentPolicy.absent(),
          "",
          PolicySource.NONE,
          null,
          null,
          SemanticConfig.DISABLED,
          DeclarativeRuleEngine.EMPTY,
          1L);
    }

    public long generation() {
      return snapshot.generation;
    }

    public SemanticConfig decisionModel() {
      return decisionModel;
    }

    public DeclarativeRuleEngine declarativeRules() {
      return declarativeRules;
    }

    public ControlSnapshot snapshot() {
      return snapshot;
    }

    public DetectionMode mode() {
      return mode;
    }

    /** False only when detection is explicitly turned OFF. */
    public boolean detectionEnabled() {
      return snapshot.detectionEnabled();
    }

    /** Whether blocking is permitted. Unset (legacy) and BLOCK permit it; MONITOR/OFF do not. */
    public boolean blockingAllowed() {
      return mode == null || mode == DetectionMode.BLOCK;
    }

    /**
     * Whether a context-dependent finding with no request evidence blocks (when blocking is permitted and the finding
     * asks for it): both the host's {@code outside_request} ({@link #hostOutsideRequestBlocks}) and the installed
     * policy's {@code config.hardening.outside_request} allow it. Either one set to {@code log} makes it log, as either
     * the top-level mode or the policy's hardening mode stops a hardening finding from blocking.
     */
    public boolean outsideRequestBlocks() {
      return snapshot.outsideRequestBlocks;
    }

    /** The host's {@code outside_request}: the control document's top-level member, or the start-up value. */
    public boolean hostOutsideRequestBlocks() {
      return outsideRequestBlocks;
    }

    /** An algorithm (canonical ID or alias) is enabled unless the control file explicitly disables it. */
    public boolean isAlgorithmEnabled(String algorithm) {
      return snapshot.isAlgorithmEnabled(algorithm);
    }

    public long revision() {
      return revision;
    }

    public AgentPolicy policy() {
      return policy;
    }

    public String policyAgentKey() {
      return policyAgentKey;
    }

    public PolicySource policySource() {
      return policySource;
    }
  }

  private volatile ControlState state = ControlState.startUp(null);
  // The mode resolved by start, before any control file. Written once, before polling starts.
  private volatile DetectionMode startUpMode;
  // The outside_request setting resolved by start, before any control file. Written once, before polling starts.
  private volatile boolean startUpOutsideRequestBlocks = OutsideRequest.DEFAULT_BLOCKS;
  // Semantic decision-model config resolved at startup, before any control file override.
  private volatile SemanticConfig startUpDecisionModel = SemanticConfig.DISABLED;
  // Last applied bootstrap transport signature (so rotated decision-broker.json reloads cleanly).
  private volatile String appliedBootstrapSignature = "";
  // Serialises the writers of {@link #state}: the poller, start-up and programmatic policy updates.
  private final Object stateLock = new Object();

  private volatile ShirudoDefaults defaults;
  private volatile boolean standalone;
  private volatile boolean controlPollingDisabled;
  private volatile String argLogTarget;
  private volatile Integer argLatencySample;

  private Path controlPath;
  private final ControlRefusal refusal = new ControlRefusal();
  // Guards poller and stopped against each other: a stop that runs while start is about to start the poller
  // either sees the poller or keeps it from starting.
  private final Object lifecycle = new Object();
  // The control-file poller, while one runs. Guarded by lifecycle.
  private Thread poller;
  // Set by stop, under lifecycle and stateLock: no poller starts and no poll publishes state from then on.
  private volatile boolean stopped;
  private final AtomicBoolean started = new AtomicBoolean();
  // stop waits this long for the poller to end; a poll stuck in file-system I/O is left to finish without effect.
  private static final long STOP_JOIN_MILLIS = 1000;

  private AgentRuntime(ShirudoDefaults defaults) {
    ShirudoDefaults active = defaults == null ? ShirudoDefaults.absent() : defaults;
    this.defaults = active;
    this.standalone = active.standalone();
    this.controlPollingDisabled =
        active.standalone() || StartupSettings.isControlDisabledToken(active.control());
  }

  public static AgentRuntime get() {
    return INSTANCE;
  }

  /** Fast single-volatile-read gate for opt-in servlet response hooks ({@code response_dataLeak}). */
  public boolean isResponseInspectionEnabled() {
    ControlState current = state;
    return current.detectionEnabled() && current.policy().responseInspectionEnabled();
  }

  /** Creates an isolated instance for tests, leaving the shared singleton untouched. */
  static AgentRuntime newForTesting() {
    return new AgentRuntime(ShirudoDefaults.absent());
  }

  /** Creates an isolated instance seeded with baked-in defaults for tests. */
  static AgentRuntime newForTesting(ShirudoDefaults defaults) {
    return new AgentRuntime(defaults);
  }

  /**
   * Installs a policy for a test. The last source to install a policy owns it:
   * a later control-file policy replaces this one, and removing the control file leaves it in
   * place, because the control file did not install it. A stopped runtime installs nothing: the start that owned
   * it failed and was undone.
   */
  void installPolicy(AgentPolicy policy, String agentKey) {
    synchronized (stateLock) {
      if (stopped) {
        return;
      }
      ControlState current = state;
      AgentPolicy installed = policy == null ? AgentPolicy.empty() : policy;
      DeclarativeRuleEngine rules = DeclarativeRuleEngine.mergeControlRules(
          current.appliedContent == null ? null : ControlDocument.parse(current.appliedContent).customRules,
          installed.declarativeRules());
      state =
          new ControlState(
              current.mode,
              current.outsideRequestBlocks,
              current.algorithms,
              current.revision,
              installed,
              agentKey == null ? "" : agentKey,
              PolicySource.DIRECT,
              current.appliedContent,
              current.controlPolicyJson,
              current.decisionModel,
              rules,
              current.generation() + 1L);
    }
  }

  /** Installs a {@link SemanticConfig} for a test (honors Shirudo {@code lock_config=true}). */
  void installDecisionModel(SemanticConfig decisionModel) {
    synchronized (stateLock) {
      if (stopped || (defaults != null && defaults.lockConfig())) {
        return;
      }
      ControlState current = state;
      SemanticConfig resolved = decisionModel == null ? SemanticConfig.DISABLED : decisionModel;
      boolean policyChanged = !current.decisionModel.samePolicy(resolved);
      boolean transportChanged = !current.decisionModel.sameTransport(resolved);
      startUpDecisionModel = resolved;
      state =
          new ControlState(
              current.mode,
              current.outsideRequestBlocks,
              current.algorithms,
              current.revision,
              current.policy,
              current.policyAgentKey,
              current.policySource,
              current.appliedContent,
              current.controlPolicyJson,
              resolved,
              current.declarativeRules,
              policyChanged ? current.generation() + 1L : current.generation());
      if (transportChanged) {
        SemanticDecisionEngine.sharedClient().resetCircuitBreaker();
      }
    }
  }

  /** Active hot-updatable declarative rule engine. */
  public DeclarativeRuleEngine declarativeRules() {
    return state.declarativeRules();
  }

  /** Monotonic generation embedded atomically in the active immutable {@link ControlState}. */
  public long decisionModelGeneration() {
    return state.generation();
  }

  /**
   * Initialise from configuration and start the control-file poller (idempotent).
   *
   * @return true when this call started the runtime, false when it had been started before
   */
  public boolean start(String agentArgs) {
    return start(agentArgs, this.defaults);
  }

  /** As {@link #start(String)}, with the settings that are baked into {@code agentJar}. */
  public boolean start(String agentArgs, File agentJar) {
    return start(agentArgs, ShirudoDefaults.of(agentJar));
  }

  /** Initialise from configuration and explicit {@link ShirudoDefaults} (idempotent). */
  boolean start(String agentArgs, ShirudoDefaults defaults) {
    if (!started.compareAndSet(false, true)) {
      return false;
    }
    ShirudoDefaults activeDefaults = defaults == null ? ShirudoDefaults.absent() : defaults;
    this.defaults = activeDefaults;

    StartupSettings.Spec spec =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .agentArgs(agentArgs)
                .baked(activeDefaults.toBaked())
                .sysProps(StartupSettings.systemProperties())
                .env(StartupSettings.systemEnv())
                .build());
    this.standalone = spec.standalone;
    if (spec.agentArgLogTarget != null) {
      this.argLogTarget = spec.agentArgLogTarget;
    }
    if (spec.agentArgLatencySample != null) {
      this.argLatencySample = spec.agentArgLatencySample;
    }
    this.controlPollingDisabled = spec.controlDisabled;

    DetectionMode resolvedMode = toDetectionMode(spec.mode);
    boolean outsideBlocks = spec.outsideRequestBlocks;
    SemanticConfig resolvedDecision =
        SemanticConfig.resolveStartup(
            activeDefaults.rawProperties(),
            agentArgs,
            StartupSettings.systemProperties(),
            StartupSettings.systemEnv(),
            spec.lockConfig);
    synchronized (stateLock) {
      startUpMode = resolvedMode;
      startUpOutsideRequestBlocks = outsideBlocks;
      startUpDecisionModel = resolvedDecision;
      ControlState current = state;
      state =
          new ControlState(
              resolvedMode,
              outsideBlocks,
              current.algorithms,
              current.revision,
              current.policy,
              current.policyAgentKey,
              current.policySource,
              current.appliedContent,
              current.controlPolicyJson,
              resolvedDecision,
              current.declarativeRules,
              current.generation() + 1L);
    }

    if (spec.controlDisabled) {
      controlPath = null;
      return true;
    }

    controlPath = spec.controlPath;
    reloadIfChanged();
    startPoller(spec.controlPollMillis);
    return true;
  }

  private static DetectionMode toDetectionMode(StartupSettings.Mode mode) {
    if (mode == null) {
      return null;
    }
    return switch (mode) {
      case OFF -> DetectionMode.OFF;
      case MONITOR -> DetectionMode.MONITOR;
      case BLOCK -> DetectionMode.BLOCK;
    };
  }

  private static StartupSettings.Mode fromDetectionMode(DetectionMode mode) {
    if (mode == null) {
      return null;
    }
    return switch (mode) {
      case OFF -> StartupSettings.Mode.OFF;
      case MONITOR -> StartupSettings.Mode.MONITOR;
      case BLOCK -> StartupSettings.Mode.BLOCK;
    };
  }

  public boolean isStandalone() {
    return standalone;
  }

  public boolean isControlPollingDisabled() {
    return controlPollingDisabled;
  }

  public ShirudoDefaults shirudoDefaults() {
    return defaults;
  }

  public String defaultLogTarget() {
    return defaults.log();
  }

  public Integer defaultLatencySample() {
    return defaults.latencySample();
  }

  public String agentArgLogTarget() {
    return argLogTarget;
  }

  public Integer agentArgLatencySample() {
    return argLatencySample;
  }

  /**
   * The current control state. A caller that needs several of its values reads it once and uses
   * that one snapshot.
   */
  public ControlState state() {
    return state;
  }

  /** False only when detection is explicitly turned OFF. */
  public boolean detectionEnabled() {
    return state.detectionEnabled();
  }

  /** Says to the host whether the agent checks anything now, once the start has committed. */
  public void showWhetherItChecks() {
    synchronized (stateLock) {
      HookMisses.show(state.detectionEnabled());
    }
  }

  /** Whether blocking is permitted. Unset (legacy) and BLOCK permit it; MONITOR/OFF do not. */
  public boolean blockingAllowed() {
    return state.blockingAllowed();
  }

  /** Whether the old switch {@code ohmyrasp.block} is on, which makes an agent without a mode block. */
  public static boolean legacyBlockEnabled() {
    return Boolean.getBoolean("ohmyrasp.block") || "true".equalsIgnoreCase(System.getenv("OHMYRASP_BLOCK"));
  }

  /** What the agent does now, as one of the three modes: without a mode it blocks only with {@link #legacyBlockEnabled}. */
  String modeInEffect() {
    DetectionMode mode = state.mode();
    if (mode == null) mode = legacyBlockEnabled() ? DetectionMode.BLOCK : DetectionMode.MONITOR;
    return mode.token();
  }

  /** The start has committed: from now on a control file that is not followed is reported there and on standard error. */
  public void reportTo(JsonEventLogger logger) {
    refusal.reportTo(logger);
  }

  /** An algorithm is enabled unless the control file explicitly disables it. */
  public boolean isAlgorithmEnabled(String algorithm) {
    return state.isAlgorithmEnabled(algorithm);
  }

  public DetectionMode mode() {
    return state.mode();
  }

  /**
   * The detection mode resolved at startup before any control-file override: {@code block},
   * {@code monitor}, {@code off}, or {@code legacy}.
   */
  public String startupModeToken() {
    DetectionMode resolved = startUpMode;
    return resolved == null ? "legacy" : resolved.token();
  }

  /**
   * The outside-request policy resolved at startup before any control-file override: {@code block}
   * or {@code log}.
   */
  public String startupOutsideRequestToken() {
    return startUpOutsideRequestBlocks ? "block" : "log";
  }

  public long revision() {
    return state.revision();
  }

  public AgentPolicy policy() {
    return state.policy();
  }

  public SemanticConfig decisionModel() {
    return state.decisionModel();
  }

  /**
   * Stops the control-file poller this runtime started, if any, for a start that fails after the runtime started
   * or that is ended: the JVM goes on without a thread of ours. From the moment it returns no poll changes the control state (a poll
   * in progress finishes without publishing), a poller that start had not yet started never starts, and the poller
   * has ended or, stuck in file-system I/O, is waited for at most {@value #STOP_JOIN_MILLIS} ms. The mode and the
   * policy stay as the last read left them. The runtime of an agent that runs goes on, whoever calls this: the hooks are
   * turned off first.
   */
  public void stop() {
    if (this == INSTANCE && HookActivation.active()) return;
    Thread running;
    synchronized (lifecycle) {
      synchronized (stateLock) {
        stopped = true;
      }
      running = poller;
      poller = null;
    }
    refusal.end();
    if (running == null || running == Thread.currentThread()) {
      return;
    }
    boolean interrupted = Thread.interrupted();
    try {
      running.interrupt();
      running.join(STOP_JOIN_MILLIS);
    } catch (InterruptedException e) {
      interrupted = true;
    } finally {
      if (interrupted) {
        Thread.currentThread().interrupt();
      }
    }
  }

  /** The control-file poller while one runs. Tests only. */
  Thread pollerThread() {
    synchronized (lifecycle) {
      return poller;
    }
  }

  private void startPoller(long intervalMillis) {
    Thread poller =
        new Thread(
            () -> {
              while (!stopped) {
                try {
                  Thread.sleep(intervalMillis);
                  reloadIfChanged();
                } catch (InterruptedException e) {
                  Thread.currentThread().interrupt();
                  return;
                } catch (RuntimeException | Error e) {
                  // Never let control polling disturb the protected application or stop polling.
                }
              }
            },
            "ohmyrasp-control-poller");
    poller.setDaemon(true);
    synchronized (lifecycle) {
      if (stopped) {
        return;
      }
      this.poller = poller;
      poller.start();
    }
  }

  /**
   * One polling step; the poller thread calls it, and so can a test. The control file overrides
   * the start-up settings only while it exists: when it is gone they return. When it exists but
   * cannot be read or parsed, the last good settings stay; the daemon replaces the file
   * atomically, so such a read is transient.
   */
  void reloadIfChanged() {
    reloadIfChanged(controlPath);
  }

  /** One polling step against {@code path}; a test passes a path whose file system fails. */
  void reloadIfChanged(Path path) {
    if (path == null) {
      return;
    }
    try {
      reload(path);
    } catch (Throwable e) {
      // Nothing the poll step throws escapes it, an Error from a file system provider included:
      // the last good state stays, and the first poll, made during start, cannot abort the JVM's
      // start-up.
    }
  }

  private void reload(Path path) {
    String text;
    SemanticConfig.BootstrapInfo liveBootstrap;
    String bootSig;
    String[] why = new String[1];
    ThreadMark ownIo = AgentOwnIo.enter();
    try {
      Path bootstrapPath = SemanticConfig.resolveBootstrapPath(startUpDecisionModel, path);
      liveBootstrap =
          bootstrapPath != null
              ? SemanticConfig.loadTrustedBootstrap(
                  bootstrapPath, startUpDecisionModel.expectedDaemonUid)
              : null;
      bootSig = bootstrapSignature(liveBootstrap);
      // Bounded, strict UTF-8 anchored through ancestor + owner + mode verification.
      text =
          TrustedControlFiles.readTrustedFile(
              path, MAX_CONTROL_BYTES, startUpDecisionModel.expectedDaemonUid, false, why);
      if (text == null) {
        // Control file exists on disk but failed POSIX trust checks (symlink, foreign owner,
        // untrusted ancestor, group/world-writable, or path swap): reject the ENTIRE update and
        // retain the last trusted state.
        refusal.refused(path, why[0], modeInEffect());
        return;
      }
    } catch (java.nio.file.NoSuchFileException gone) {
      refusal.forget();
      restoreStartUpSettings();
      return;
    } catch (RuntimeException | java.io.IOException e) {
      refusal.refused(path, "it cannot be read (" + e.getClass().getSimpleName() + ")", modeInEffect());
      return;
    } finally {
      AgentOwnIo.exit(ownIo);
    }
    // Read on every poll and applied when either control.json OR decision-broker.json differs from
    // what was last applied (so a daemon restart rotating the broker token reloads cleanly).
    if (text.equals(state.appliedContent) && bootSig.equals(appliedBootstrapSignature)) {
      refusal.followed(path);
      return;
    }
    if (apply(text, true, liveBootstrap)) {
      appliedBootstrapSignature = bootSig;
      refusal.followed(path);
    } else if (!stopped) {
      refusal.refused(path, "it is not a well-formed control document", modeInEffect());
    }
  }

  private static String bootstrapSignature(SemanticConfig.BootstrapInfo info) {
    if (info == null) {
      return "";
    }
    return (info.endpoint == null ? "" : info.endpoint)
        + "\n"
        + (info.unixSocket == null ? "" : info.unixSocket)
        + "\n"
        + (info.token == null ? "" : info.token);
  }

  /**
   * Returns everything the control file set to its start-up value in one step: the mode, the
   * per-algorithm switches, the revision and, when the control file installed the current policy,
   * the policy (start-up has none). A programmatically installed policy stays: the control
   * file did not install it.
   */
  private void restoreStartUpSettings() {
    synchronized (stateLock) {
      if (stopped) {
        return;
      }
      ControlState current = state;
      boolean ownsPolicy = current.policySource == PolicySource.CONTROL_FILE;
      boolean transportChanged = !current.decisionModel.sameTransport(startUpDecisionModel);
      DeclarativeRuleEngine restored = ownsPolicy ? DeclarativeRuleEngine.EMPTY
          : current.policy.declarativeRules();
      boolean changed =
          current.mode != startUpMode
              || current.outsideRequestBlocks != startUpOutsideRequestBlocks
              || !current.algorithms.isEmpty()
              || ownsPolicy
              || !current.decisionModel.samePolicy(startUpDecisionModel)
              || !current.declarativeRules.sameRules(restored);
      long nextGen = changed ? current.generation() + 1L : current.generation();
      appliedBootstrapSignature = "";
      state =
          new ControlState(
              startUpMode,
              startUpOutsideRequestBlocks,
              Map.of(),
              0,
              ownsPolicy ? AgentPolicy.absent() : current.policy,
              ownsPolicy ? "" : current.policyAgentKey,
              ownsPolicy ? PolicySource.NONE : current.policySource,
              null,
              null,
              startUpDecisionModel,
              restored,
              nextGen);
      showWhetherItChecks();
      if (transportChanged) {
        SemanticDecisionEngine.sharedClient().resetCircuitBreaker();
      }
    }
  }

  /**
   * Applies a control document parsed via the shared strict {@link ControlDocument}; false,
   * changing nothing, when it is not exactly one well-formed JSON object or has an invalid
   * revision number.
   */
  boolean apply(String json) {
    return apply(json, true);
  }

  boolean apply(String json, boolean trustedControlFile) {
    SemanticConfig.BootstrapInfo fallback =
        (startUpDecisionModel.endpoint != null || startUpDecisionModel.unixSocket != null)
                && startUpDecisionModel.token != null
            ? new SemanticConfig.BootstrapInfo(
                startUpDecisionModel.endpoint,
                startUpDecisionModel.unixSocket,
                startUpDecisionModel.token)
            : null;
    return apply(json, trustedControlFile, fallback);
  }

  boolean apply(
      String json, boolean trustedControlFile, SemanticConfig.BootstrapInfo liveBootstrap) {
    if (!trustedControlFile) {
      return false;
    }
    ControlDocument.Parsed parsed;
    try {
      parsed = ControlDocument.parse(json);
    } catch (IllegalArgumentException e) {
      return false; // ignore malformed control documents
    }
    synchronized (stateLock) {
      if (stopped) {
        return false;
      }
      ControlState current = state;
      DetectionMode nextMode = parsed.mode != null ? toDetectionMode(parsed.mode) : current.mode;
      // outside_request: absent or null returns the start-up value; a value nobody accepts changes
      // nothing, as an unrecognised mode does.
      boolean nextOutside;
      if (parsed.outsideRequestState == ControlDocument.OUTSIDE_ABSENT) {
        nextOutside = startUpOutsideRequestBlocks;
      } else if (parsed.outsideRequestState == ControlDocument.OUTSIDE_BLOCK) {
        nextOutside = true;
      } else if (parsed.outsideRequestState == ControlDocument.OUTSIDE_LOG) {
        nextOutside = false;
      } else {
        nextOutside = current.outsideRequestBlocks;
      }
      Map<String, Boolean> nextAlgorithms = parsed.hasAlgorithms ? parsed.algorithms : current.algorithms;
      long nextRevision = parsed.revision != null ? parsed.revision.longValue() : current.revision;
      AgentPolicy nextPolicy = current.policy;
      String nextKey = current.policyAgentKey;
      PolicySource nextSource = current.policySource;
      String nextPolicyJson = current.controlPolicyJson;
      String controlAgentId = parsed.agentId;
      // A cloud policy distributed through the control file, installed once per change. The daemon
      // withdraws it by writing the file without one: a document with no policy (absent, null or
      // blank) drops the policy the control file installed. A programmatically installed policy stays.
      if (parsed.policyState == ControlDocument.POLICY_ABSENT) {
        if (current.policySource == PolicySource.CONTROL_FILE) {
          nextPolicy = AgentPolicy.absent();
          nextKey = "";
          nextSource = PolicySource.NONE;
        }
        nextPolicyJson = null;
      } else if (parsed.policyState == ControlDocument.POLICY_PRESENT
          && !parsed.rawPolicyJson.equals(current.controlPolicyJson)) {
        // Recorded only once it parses: text that fails changes nothing, so it cannot make the
        // policy text last applied look new and reinstall it over a later programmatic policy.
        AgentPolicy installed = parsePolicy(parsed.rawPolicyJson);
        if (installed != null) {
          nextPolicyJson = parsed.rawPolicyJson;
          nextPolicy = installed;
          nextKey = controlAgentId != null ? controlAgentId : AgentPolicy.defaultStableHostKey();
          nextSource = PolicySource.CONTROL_FILE;
        }
      } else if (current.policySource == PolicySource.CONTROL_FILE && controlAgentId != null) {
        nextKey = controlAgentId;
      }
      SemanticConfig nextDecision =
          SemanticConfig.resolveManaged(parsed.decisionModel, startUpDecisionModel, liveBootstrap);
      DeclarativeRuleEngine nextDeclarative =
          DeclarativeRuleEngine.mergeControlRules(parsed.customRules, nextPolicy.declarativeRules());
      boolean stateChanged =
          nextMode != current.mode
              || nextOutside != current.outsideRequestBlocks
              || !nextAlgorithms.equals(current.algorithms)
              || nextPolicy != current.policy
              || !current.decisionModel.samePolicy(nextDecision)
              || !current.declarativeRules.sameRules(nextDeclarative);
      boolean transportChanged = !current.decisionModel.sameTransport(nextDecision);
      long nextGen = stateChanged ? current.generation() + 1L : current.generation();
      state =
          new ControlState(
              nextMode,
              nextOutside,
              nextAlgorithms,
              nextRevision,
              nextPolicy,
              nextKey,
              nextSource,
              json,
              nextPolicyJson,
              nextDecision,
              nextDeclarative,
              nextGen);
      showWhetherItChecks();
      if (transportChanged) {
        SemanticDecisionEngine.sharedClient().resetCircuitBreaker();
      }
    }
    return true;
  }

  /** The policy in {@code json}, or null when it does not parse; a bad policy changes nothing. */
  private static AgentPolicy parsePolicy(String json) {
    try {
      return AgentPolicy.parse(json);
    } catch (RuntimeException | StackOverflowError e) {
      // SimpleJson recurses per nesting level; a deeply nested policy overflows the stack.
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        System.err.println("[OHMYRASP] distributed policy parse failed: " + e);
      }
      return null;
    }
  }

  /** The control file this runtime polls, or null when polling is disabled. */
  Path controlPath() {
    return controlPath;
  }

  /** The first source that holds a number, floored at 200 ms; else 2000 ms. */
  static long pollIntervalMillis(String agentArgs) {
    return StartupSettings.resolvePollIntervalMillis(
        agentArgs, StartupSettings.systemProperties(), StartupSettings.systemEnv());
  }
}
