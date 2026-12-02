package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.java8.Java8RaspLine;
import org.junit.platform.launcher.LauncherSession;
import org.junit.platform.launcher.LauncherSessionListener;

/**
 * Starts the line under test before any test class loads, as the line's entry class starts it before any hook is
 * installed, and turns the hooks on, as the entry class does once its start has committed: the tests call hook
 * entries directly, and an entry does nothing while the hooks are off. The runtime refuses to run until a line has
 * started, so a test never runs it for a default line. Registered in META-INF/services; a test that needs a runtime
 * that has not started, or hooks that are off, uses its own class loader.
 */
public final class LineStartListener implements LauncherSessionListener {
  @Override
  public void launcherSessionOpened(LauncherSession session) {
    // Disable background polling of /tmp/ohmyrasp-control.json during unit tests so the daemon
    // poller thread cannot race with tests that apply temporary control files via ControlAccess.
    // Restore ohmyrasp.control afterwards so configuration tests still see the real defaults.
    String previousControl = System.getProperty("ohmyrasp.control");
    System.setProperty("ohmyrasp.control", "none");
    try {
      Java8RaspLine.start();
    } finally {
      if (previousControl == null) {
        System.clearProperty("ohmyrasp.control");
      } else {
        System.setProperty("ohmyrasp.control", previousControl);
      }
    }
    HookActivation.activate();
  }
}
