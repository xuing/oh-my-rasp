package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.Detection;

/**
 * What a program gets in place of the operation. The JDK says that connecting, opening files, starting programs and defining
 * classes may throw this kind, so programs are ready for it. A thread that connects for everybody would end with another one.
 */
public final class OhMyRaspBlockException extends SecurityException {
  private final Detection detection;

  private final boolean redirected;

  public OhMyRaspBlockException(Detection detection) {
    this(detection, false);
  }

  OhMyRaspBlockException(Detection detection, boolean redirected) {
    super(detection == null ? "OhMyRasp blocked request" : detection.message());
    this.detection = detection;
    this.redirected = redirected;
  }

  boolean redirected() { return redirected; }

  public Detection detection() {
    return detection;
  }

  /**
   * What an application sends to another JVM in place of this, as Jenkins does with whatever stopped a call from a build
   * agent. That JVM may not know this class, and the detection is about a request that is none of its business. When
   * nothing could be sent, the caller there would wait for an answer that never comes.
   */
  private Object writeReplace() {
    var plain = new SecurityException(getMessage());
    plain.setStackTrace(getStackTrace());
    return plain;
  }
}
