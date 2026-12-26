package io.ohmyrasp.agent.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;

final class StartupSettingsTest {

  @Test
  void precedenceAcrossAgentArgsSysPropsEnvAndBaked() {
    Properties baked = new Properties();
    baked.setProperty("standalone", "false");
    baked.setProperty("mode", "off");
    baked.setProperty("outside_request", "log");
    baked.setProperty("control", "/tmp/baked.json");

    Map<String, String> env = new HashMap<String, String>();
    env.put("OHMYRASP_MODE", "monitor");
    env.put("OHMYRASP_OUTSIDE_REQUEST", "block");
    env.put("OHMYRASP_CONTROL", "/tmp/env.json");

    Properties sys = new Properties();
    sys.setProperty("ohmyrasp.mode", "invalid_mode"); // invalid falls through to env

    StartupSettings.Spec withArguments =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .agentArgs("mode=block,outside_request=log,control=/tmp/arg.json,log=stdout,latency_sample=3")
                .baked(StartupSettings.Baked.fromProperties(baked))
                .sysProps(StartupSettings.lookupOf(sys))
                .env(env::get)
                .build());

    assertEquals(StartupSettings.Mode.BLOCK, withArguments.mode);
    assertFalse(withArguments.outsideRequestBlocks);
    assertEquals(Paths.get("/tmp/arg.json"), withArguments.controlPath);
    assertFalse(withArguments.controlDisabled);
    assertEquals("stdout", withArguments.agentArgLogTarget);
    assertEquals(Integer.valueOf(3), withArguments.agentArgLatencySample);

    StartupSettings.Spec withoutArguments =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .baked(StartupSettings.Baked.fromProperties(baked))
                .sysProps(StartupSettings.lookupOf(sys))
                .env(env::get)
                .build());

    assertEquals(StartupSettings.Mode.MONITOR, withoutArguments.mode);
    assertTrue(withoutArguments.outsideRequestBlocks);
    assertEquals(Paths.get("/tmp/env.json"), withoutArguments.controlPath);
    assertNull(withoutArguments.agentArgLogTarget);
    assertNull(withoutArguments.agentArgLatencySample);
  }

  @Test
  void lockConfigPinsPolicyFields() {
    Properties baked = new Properties();
    baked.setProperty("lock_config", "true");
    baked.setProperty("standalone", "true");
    baked.setProperty("mode", "block");
    baked.setProperty("outside_request", "block");

    Properties sys = new Properties();
    sys.setProperty("ohmyrasp.standalone", "false");
    sys.setProperty("ohmyrasp.mode", "off");
    sys.setProperty("ohmyrasp.outside_request", "log");
    sys.setProperty("ohmyrasp.control", "/tmp/evil.json");

    StartupSettings.Spec locked =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .agentArgs("mode=off,standalone=false,outside_request=log,control=/tmp/a.json")
                .baked(StartupSettings.Baked.fromProperties(baked))
                .sysProps(StartupSettings.lookupOf(sys))
                .env(StartupSettings.emptyLookup())
                .build());

    assertTrue(locked.lockConfig);
    assertTrue(locked.standalone);
    assertEquals(StartupSettings.Mode.BLOCK, locked.mode);
    assertTrue(locked.outsideRequestBlocks);
    assertTrue(locked.controlDisabled);
    assertNull(locked.controlPath);
  }

  @Test
  void theLogTargetIsTheFirstSourceThatNamesOne() {
    assertEquals("arg", StartupSettings.resolveLogTarget(false, "baked", "arg", "sys", "env", false));
    assertEquals("sys", StartupSettings.resolveLogTarget(false, "baked", " ", "sys", "env", false));
    assertEquals("env", StartupSettings.resolveLogTarget(false, "baked", null, null, "env", false));
    assertEquals("baked", StartupSettings.resolveLogTarget(false, "baked", null, null, null, false));
    assertEquals(
        StartupSettings.DEFAULT_LOG,
        StartupSettings.resolveLogTarget(false, null, null, null, null, false));
    assertEquals(
        StartupSettings.STANDALONE_DEFAULT_LOG,
        StartupSettings.resolveLogTarget(false, null, null, null, null, true));
  }

  @Test
  void aLockedProfileMayBeRedirectedButNotSilenced() {
    assertEquals(
        "stderr", StartupSettings.resolveLogTarget(true, "stderr", "off", "none", "disabled", true));
    assertEquals(
        "/var/log/rasp.jsonl",
        StartupSettings.resolveLogTarget(true, "stderr", "none", "/var/log/rasp.jsonl", null, true));
    assertEquals("none", StartupSettings.resolveLogTarget(true, "none", null, null, null, true));
  }
}
