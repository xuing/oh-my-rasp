package io.ohmyrasp.agent.runtime;

import io.ohmyrasp.agent.log.JsonEventLogger;
import java.nio.file.Path;

/**
 * Says that the agent does not do what its control file says, which nobody would notice otherwise: the daemon wrote
 * "block", the console shows it, and the agent only records. The application's standard error gets a line when that begins,
 * when the reason changes and when it is over. The event log gets one at the beginning and then every
 * {@value #REPEAT_SECONDS} seconds, so the daemon knows that it still is so, also after a restart, and forgets a JVM that
 * has ended.
 *
 * <p>Only the control poller calls it, and the start before that thread runs.
 */
final class ControlRefusal {
  /** One failed read may be the daemon just replacing the file. */
  private static final int READS = 2;
  static final int REPEAT_SECONDS = 60;

  /** Set when the start has committed; until then nothing is said. */
  private volatile JsonEventLogger events;
  private int failedReads;
  private String said;
  private long saidAt;

  /** The first one stays: the program can call what is public here, and must not silence this. */
  synchronized void reportTo(JsonEventLogger logger) {
    if (events == null) events = logger;
  }

  /** The agent is taken out. */
  synchronized void end() {
    events = null;
  }

  /** @param mode what the agent does meanwhile */
  void refused(Path file, String why, String mode) {
    JsonEventLogger log = events;
    if (++failedReads < READS || log == null) return;
    long now = System.nanoTime();
    boolean news = !why.equals(said);
    if (!news && now - saidAt < REPEAT_SECONDS * 1_000_000_000L) return;
    said = why;
    saidAt = now;
    log.recordControlRefused(file.toString(), why, mode);
    if (news) {
      System.err.println("[OHMYRASP] The control file " + file + " is not followed: " + why + ". The agent keeps mode=" + mode
          + (mode.equals("block") ? "." : ", so it blocks nothing."));
    }
  }

  void followed(Path file) {
    if (said != null) System.err.println("[OHMYRASP] The control file " + file + " is followed again.");
    forget();
  }

  /** There is no control file, which is no refusal. */
  void forget() {
    failedReads = 0;
    said = null;
  }
}
