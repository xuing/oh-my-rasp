package io.ohmyrasp.agent;

import io.ohmyrasp.agent.asm.HookRegistry;
import io.ohmyrasp.agent.asm.OhMyRaspTransformer;
import io.ohmyrasp.agent.config.StartupSettings;
import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.hook.KnownVulnerabilities;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.hook.Warmup;
import io.ohmyrasp.agent.hookmiss.HookMisses;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Login;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.runtime.AgentRuntime;
import io.ohmyrasp.agent.runtime.DetectionMode;
import io.ohmyrasp.agent.runtime.OwnRights;
import io.ohmyrasp.agent.telemetry.RuleTimer;
import io.ohmyrasp.agent.util.Preload;
import java.lang.instrument.Instrumentation;
import java.security.PrivilegedAction;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiConsumer;

public final class BootstrapAgent {
  /** Names the agent's preload list (META-INF/ohmyrasp/preload/java21.txt, written by the build) and its start event. */
  static final String MODULE = "java21";

  // The one start at a time, whichever entry calls start: NONE until one claims it, then STARTING,
  // then STARTED once committed. It returns to NONE when a start fails and has fully rolled back, and
  // when whoever made it ends it. Guarded by LIFECYCLE. This class is defined once, by the bootstrap
  // loader, so the claim holds for every entry, the launcher's and one that bypasses it.
  private static final Object LIFECYCLE = new Object();
  private static final int NONE = 0;
  private static final int STARTING = 1;
  private static final int STARTED = 2;
  private static int state = NONE;

  /** What turns the hooks on and off. No method gives it out. */
  private static final Object KEY = new Object();

  private BootstrapAgent() {}

  /**
   * Starts the agent. {@code agentJar} is the JAR the entry class appended to the bootstrap search.
   *
   * <p>One start at a time: a second call, concurrent or later, from any entry, throws and touches nothing.
   *
   * <p>Every class of ours its preload list names is loaded and initialised before the transformer is registered,
   * so no hook or transformer loads one for the first time inside an instrumented call, where loading can re-enter
   * the hook. The hooks the transformer injects stay inert ({@link HookActivation}) until the start commits, its
   * last step; the hook-miss report's worker starts only after that.
   * A failure before the commit (a missing list or JAR, a class that is not there or fails to initialise, the JVM
   * shutting down, anything after the transformer was registered) undoes the start: the hooks stay off, the
   * transformer is removed, the classes it retransformed are retransformed again without it, and what this call
   * started (the control-file poller, the event writer and its shutdown hook) is stopped without writing anything,
   * so the launcher's start-failed report holds and the JVM goes on with no active hook and no thread of ours.
   * Injected code that the JVM does not take out again does nothing.
   *
   * @param strict whether the start fails when a class of the platform cannot be watched. shirudo counts a JVM as protected or
   *     not, so there it must. Elsewhere the agent does what it can, and says what is missing.
   * @return ends the start when it is closed ({@link Started#end}). It is the only way to do that, and only the caller
   *     gets it: no method of ours gives it out, so code of the program cannot end a start by calling what it finds.
   */
  public static AutoCloseable start(String agentArgs, Instrumentation instrumentation, java.io.File agentJar, boolean strict) {
    return OwnRights.run(new PrivilegedAction<AutoCloseable>() {
      @Override
      public AutoCloseable run() {
        return startWithOwnRights(agentArgs, instrumentation, agentJar, strict);
      }
    });
  }

  /** A start that committed, in the hands of whoever made it. */
  private static final class Running implements AutoCloseable {
    private final Instrumentation instrumentation;
    /** Null once it is ended. */
    private Started started;

    Running(Instrumentation instrumentation, Started started) {
      this.instrumentation = instrumentation;
      this.started = started;
    }

    @Override
    public synchronized void close() {
      Started ending = started;
      started = null;
      if (ending == null) return;
      try {
        OwnRights.run(new PrivilegedAction<Void>() {
          @Override
          public Void run() {
            ending.end(instrumentation);
            return null;
          }
        });
      } finally {
        synchronized (LIFECYCLE) {
          state = NONE;
        }
      }
    }
  }

  private static AutoCloseable startWithOwnRights(String agentArgs, Instrumentation instrumentation, java.io.File agentJar, boolean strict) {
    claim();
    boolean committed = false;
    try {
      if (agentJar == null) {
        throw new IllegalStateException("the agent JAR is not on the bootstrap search: no hook is installed");
      }
      requireNotShuttingDown();
      // What can fail without a trace comes first, while there is nothing to undo.
      List<String> preload;
      try {
        preload = Preload.verified(agentJar, MODULE);
      } catch (java.io.IOException e) {
        throw new IllegalStateException("cannot read the preload list of " + agentJar, e);
      }
      Started started = new Started();
      // Made first: once the hooks are on, nothing may fail that turns them off again.
      Running running = new Running(instrumentation, started);
      try {
        begin(agentArgs, instrumentation, agentJar, preload, strict, started);
      } catch (RuntimeException | Error failure) {
        started.undo(instrumentation, failure);
        throw failure;
      }
      committed = true;
      started.commit();
      return running;
    } finally {
      synchronized (LIFECYCLE) {
        state = committed ? STARTED : NONE;
      }
    }
  }

  /** Claims the JVM's one start; throws when a start is running or has committed, from this entry or another. */
  private static void claim() {
    synchronized (LIFECYCLE) {
      if (state != NONE) {
        throw new IllegalStateException("the agent was already "
            + (state == STARTING ? "being started" : "started")
            + " in this JVM: this start does nothing");
      }
      state = STARTING;
    }
  }

  /** Throws when the JVM has begun to shut down: the JVM refuses a shutdown hook then, and a start has no use. */
  private static void requireNotShuttingDown() {
    Thread probe = new Thread("ohmyrasp-shutdown-probe");
    try {
      Runtime.getRuntime().addShutdownHook(probe);
    } catch (IllegalStateException shuttingDown) {
      throw new IllegalStateException("the JVM is shutting down: the agent does not start", shuttingDown);
    }
    Runtime.getRuntime().removeShutdownHook(probe);
  }

  /** What one start did that a failed start must undo, recorded before each step can fail. */
  static final class Started {
    AgentRuntime runtime;
    JsonEventLogger logger;
    boolean hookMisses;
    OhMyRaspTransformer transformer;
    /** Whether the start says on standard error that it is one, and the end that it is over. */
    boolean saysSo;

    /** The last step that can fail. The hooks act from now on. */
    void activate() {
      if (!HookActivation.activate(KEY)) {
        throw new IllegalStateException("somebody else has turned the hooks on: the agent does not start");
      }
    }

    /**
     * The start committed, and the hooks are on: nothing here may throw out of start, which the launcher would report as
     * a failed start with hooks active. The hook-miss worker starts.
     */
    void commit() {
      try {
        if (logger != null && runtime != null) {
          runtime.reportTo(logger);
          logger.recordLifecycleStart(
              MODULE, runtime.startupModeToken(), runtime.startupOutsideRequestToken());
        }
      } catch (Throwable ignored) {
        // An additive lifecycle record never fails a committed start.
      }
      try {
        if (runtime != null) {
          runtime.showWhetherItChecks();
        }
        if (hookMisses) HookMisses.release();
      } catch (Throwable ignored) {
        // Whatever failed here is not the start's.
      }
    }

    /**
     * Undoes what the start did, each step on its own: a failing step is added to {@code failure} as suppressed
     * and the next still runs. The hooks were never turned on. The workers are stopped before the compensating
     * retransformations, which can wait on other agents' transformers; nothing here writes an event or waits on
     * output.
     */
    void undo(Instrumentation instrumentation, Throwable failure) {
      List<Throwable> failures = new ArrayList<>();
      if (hookMisses) attempt(failures, HookMisses::stop);
      if (transformer != null) attempt(failures, () -> instrumentation.removeTransformer(transformer));
      if (logger != null) attempt(failures, logger::cancel);
      if (runtime != null) attempt(failures, runtime::stop);
      // Last, because it can run other agents' transformers and stall: by now no worker of ours is left running
      // for it to hold up.
      if (transformer != null) attempt(failures, () -> restore(instrumentation, transformer.rewritten()));
      failures.forEach(failure::addSuppressed);
    }

    /**
     * Takes the agent out while the program goes on. The hooks do nothing from the first step on, so all that follows is
     * tidying up: the transformer goes, the classes that it changed get the bytes back that they have without it, what was
     * found so far is written, and our threads end. What a call of the program began with us it can still finish. A method
     * that runs in its changed form keeps that form until it returns, and what it calls does nothing. A class
     * that another thread is loading at this moment may keep such calls until the agent comes back.
     *
     * <p>Every step runs, whatever became of the one before.
     *
     * @throws IllegalStateException when something is left, with the reasons as suppressed exceptions
     */
    void end(Instrumentation instrumentation) {
      HookActivation.deactivate(KEY);
      List<Throwable> failures = new ArrayList<>();
      attempt(failures, () -> instrumentation.removeTransformer(transformer));
      Set<String> left = new TreeSet<>();
      attempt(failures, () -> left.addAll(restore(instrumentation, transformer.rewritten())));
      if (hookMisses) {
        attempt(failures, () -> HookMisses.awaitIdle(LAST_LINES_MILLIS));
        attempt(failures, HookMisses::stop);
      }
      attempt(failures, logger::stop);
      attempt(failures, runtime::stop);
      attempt(failures, Operations::forgetAll);
      if (saysSo) {
        System.err.println("[OHMYRASP] agent taken out" + (left.isEmpty() ? "" : ". These classes keep calls to it that do nothing, because the JVM cannot restore them: " + left));
      }
      if (failures.isEmpty()) return;
      var failed = new IllegalStateException("OhMyRASP does nothing any more, but not all of it is gone: " + failures);
      for (Throwable failure : failures) failed.addSuppressed(failure);
      throw failed;
    }

    private static void attempt(List<Throwable> failures, Runnable step) {
      try {
        step.run();
      } catch (Throwable failure) {
        failures.add(failure);
      }
    }

    /**
     * Has the JVM make the classes with these names anew, now that our transformer is gone.
     *
     * @return the names of those that keep our calls, which do nothing. The JVM cannot make a class anew whose loader is
     *     closed and does not find what the class needs. Such a class may have been loaded and never used.
     */
    private static Set<String> restore(Instrumentation instrumentation, Set<String> rewritten) {
      List<Class<?>> loaders = new ArrayList<>();
      List<Class<?>> others = new ArrayList<>();
      for (Class<?> loaded : instrumentation.getAllLoadedClasses()) {
        if (!rewritten.contains(loaded.getName().replace('.', '/')) || !instrumentation.isModifiableClass(loaded)) continue;
        (ClassLoader.class.isAssignableFrom(loaded) ? loaders : others).add(loaded);
      }
      // The loaders come last. Some find our classes for others only as long as they are changed themselves.
      others.addAll(loaders);
      Set<String> left = new TreeSet<>();
      retransform(instrumentation, others, (each, refused) -> left.add(each.getName()));
      return left;
    }
  }

  /** How long the hook-miss report may take for the line that it is writing when the agent is taken out. */
  private static final long LAST_LINES_MILLIS = 500;

  private static void begin(
      String agentArgs, Instrumentation instrumentation, java.io.File agentJar, List<String> preload, boolean strict, Started started) {
    HookRegistry hookRegistry = HookRegistry.defaults();

    // Local runtime control: detection mode, algorithm switches and the cloud policy the daemon
    // distributes, hot-reloaded from the daemon/operator control file. This is the only
    // coordination the agent needs to run standalone.
    AgentRuntime runtime = AgentRuntime.forStart();
    started.runtime = runtime;
    if (!runtime.start(agentArgs, agentJar)) {
      throw new IllegalStateException("the agent runtime was started before this start: nothing is installed");
    }

    // The agent reports events asynchronously to its local spool (tailed by the daemon). Its writer thread and
    // shutdown hook start here; when the JVM is already shutting down this throws and nothing of it started.
    JsonEventLogger logger = JsonEventLogger.forStart();
    started.logger = logger;
    logger.start();

    io.ohmyrasp.agent.log.HookMissLines.start(agentJar);
    started.hookMisses = true;
    // Hooks run, on any thread, once the start commits. Initialise what they use first, so that no hook does: the
    // hooks' static state (DetectorEngine and the request scopes, whose initial value is an empty RequestContext)
    // and the DetectionMode every hook compares against. AgentRuntime and the logger were started above.
    initialize(HookActivation.class);
    initialize(RuleIds.class);
    initialize(RuleTimer.class);
    initialize(OhMyRaspHooks.class);
    initialize(RequestContext.class);
    initialize(DetectionMode.class);
    io.ohmyrasp.agent.hook.DeserializationGuard.install();
    // Then every other class of ours that a hook or the transformer can use, from the JAR's list. The classes
    // above came first because they read the settings AgentRuntime resolved from the agent arguments.
    Preload.load(preload, agentJar, BootstrapAgent.class.getClassLoader());
    // And one pass of the hooks every request runs, so what only running code does (linking lambdas, the JDK's
    // stream classes) happens here and not on the first request's thread.
    Warmup.run();
    OhMyRaspTransformer transformer = new OhMyRaspTransformer(hookRegistry);
    started.transformer = transformer;
    instrumentation.addTransformer(transformer, true);
    loadPlatformClasses(hookRegistry);
    Set<Class<?>> refused = retransformAlreadyLoadedTargets(instrumentation, hookRegistry);
    Set<String> unwatched = new TreeSet<>(transformer.failed());
    Set<String> ofJava = new TreeSet<>(unwatched);
    ofJava.retainAll(hookRegistry.ofThePlatform());
    for (Class<?> each : refused) {
      unwatched.add(each.getName());
      // An application may have a class that is called like one of Java.
      if (Platform.get().platformClass(each)) ofJava.add(each.getName());
    }
    if (strict && !ofJava.isEmpty()) {
      throw new IllegalStateException("OhMyRASP cannot watch these classes of this Java: " + ofJava);
    }
    if (!unwatched.isEmpty()) {
      System.err.println("[OHMYRASP] These classes are not watched, because they could not be changed: " + unwatched);
    }
    started.saysSo = !"none".equals(logger.logTarget())
        && bannerEnabled(agentArgs, System.getProperty("ohmyrasp.banner"), System.getenv("OHMYRASP_BANNER"));
    if (started.saysSo) {
      System.err.println("[OHMYRASP] agent started with ASM transformer, standalone="
          + runtime.isStandalone() + ", mode=" + describeMode());
    }
    started.activate();
  }

  /** Only the informational line on stderr. A committed start always records its file event. */
  static boolean bannerEnabled(String agentArgs, String property, String environment) {
    Boolean enabled = StartupSettings.parseBooleanObject(StartupSettings.argValue(agentArgs, "banner"));
    if (enabled == null) {
      enabled = StartupSettings.parseBooleanObject(property);
    }
    if (enabled == null) {
      enabled = StartupSettings.parseBooleanObject(environment);
    }
    return !Boolean.FALSE.equals(enabled);
  }

  private static void initialize(Class<?> type) {
    try {
      Class.forName(type.getName(), true, type.getClassLoader());
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException("Unable to initialise " + type.getName(), e);
    }
  }

  private static String describeMode() {
    DetectionMode mode = AgentRuntime.get().mode();
    return mode == null ? "legacy" : mode.token();
  }

  /**
   * Loads the classes of the platform with hooks in them. The JVM ignores a transformer that fails and takes the class as it
   * is, and the transformer needs more of the stack than what loads a class. So a client could bring it about that one of
   * them is never watched, when the program used it for the first time with hardly any of the stack left.
   */
  private static void loadPlatformClasses(HookRegistry hookRegistry) {
    ClassLoader platform = ClassLoader.getSystemClassLoader().getParent();
    for (String name : hookRegistry.ofThePlatform()) {
      try {
        Class.forName(name, false, platform);
      } catch (ClassNotFoundException | LinkageError otherVersion) {
        // This Java has no class of that name, or leaves out the module it is in.
      }
    }
  }

  /** @return the classes that the JVM left as they are */
  private static Set<Class<?>> retransformAlreadyLoadedTargets(Instrumentation instrumentation, HookRegistry hookRegistry) {
    Set<Class<?>> refused = new HashSet<>();
    if (!instrumentation.isRetransformClassesSupported()) {
      return refused;
    }
    Class<?>[] classes = instrumentation.getAllLoadedClasses();
    // The loaders come first. The classes of some can only be rewritten when their loader finds the agent.
    List<Class<?>> loaders = new ArrayList<>();
    for (Class<?> loaded : classes) {
      if (ClassLoader.class.isAssignableFrom(loaded) && loaded.getClassLoader() != null && instrumentation.isModifiableClass(loaded)) {
        loaders.add(loaded);
      }
    }
    List<Class<?>> targets = new ArrayList<>();
    for (Class<?> loaded : classes) {
      String name = loaded.getName().replace('.', '/');
      Login.defined(loaded.getClassLoader(), name);
      KnownVulnerabilities.defined(name);
      if (hookRegistry.mayConcern(loaded) && instrumentation.isModifiableClass(loaded)) targets.add(loaded);
    }
    BiConsumer<Class<?>, Throwable> onRefusal = (loaded, failure) -> {
      refused.add(loaded);
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        System.err.println("[OHMYRASP] unable to retransform " + loaded.getName() + ": " + failure);
      }
    };
    retransform(instrumentation, loaders, onRefusal);
    retransform(instrumentation, targets, onRefusal);
    return refused;
  }

  /**
   * Has the JVM make classes anew, some at a time. The program stands still each time, and on Java 8 the longer the more
   * classes there are. But one by one takes ten times as long in all.
   *
   * @param refused gets each class that the JVM leaves as it is, and why
   */
  private static void retransform(Instrumentation instrumentation, List<Class<?>> classes, BiConsumer<Class<?>, Throwable> refused) {
    for (int from = 0; from < classes.size(); from += AT_ONCE) {
      List<Class<?>> some = classes.subList(from, Math.min(from + AT_ONCE, classes.size()));
      try {
        instrumentation.retransformClasses(some.toArray(new Class<?>[0]));
      } catch (Throwable one) {
        // The JVM took none of them because of one.
        for (Class<?> each : some) {
          try {
            instrumentation.retransformClasses(each);
          } catch (Throwable failure) {
            refused.accept(each, failure);
          }
        }
      }
    }
  }

  private static final int AT_ONCE = 16;
}
