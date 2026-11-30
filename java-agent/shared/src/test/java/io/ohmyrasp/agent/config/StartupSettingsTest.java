package io.ohmyrasp.agent.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Paths;
import java.util.Collections;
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
    baked.setProperty("log", "/tmp/baked.jsonl");
    baked.setProperty("latency_sample", "20");

    Map<String, String> env = new HashMap<String, String>();
    env.put("OHMYRASP_MODE", "monitor");
    env.put("OHMYRASP_OUTSIDE_REQUEST", "block");
    env.put("OHMYRASP_CONTROL", "/tmp/env.json");
    env.put("OHMYRASP_LOG", "/tmp/env.jsonl");
    env.put("OHMYRASP_LATENCY_SAMPLE", "15");

    Properties sys = new Properties();
    sys.setProperty("ohmyrasp.mode", "invalid_mode"); // invalid falls through to env
    sys.setProperty("ohmyrasp.log", "/tmp/sys.jsonl");
    sys.setProperty("ohmyrasp.latency_sample", "7");

    StartupSettings.Spec primary =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .agentArgs("mode=block,outside_request=log,control=/tmp/arg.json,log=stdout,latency_sample=3")
                .baked(baked)
                .sysProps(StartupSettings.lookupOf(sys))
                .env(StartupSettings.lookupOf(env))
                .defaultNonStandaloneLog(StartupSettings.PRIMARY_DEFAULT_LOG)
                .build());

    assertEquals(StartupSettings.Mode.BLOCK, primary.mode);
    assertFalse(primary.outsideRequestBlocks);
    assertEquals(Paths.get("/tmp/arg.json"), primary.controlPath);
    assertFalse(primary.controlDisabled);
    assertEquals("stdout", primary.logTarget);
    assertEquals(3, primary.latencySample);
    assertEquals("stdout", primary.agentArgLogTarget);
    assertEquals(Integer.valueOf(3), primary.agentArgLatencySample);

    // Backports pass null agentArgs and honor per-line log property before generic ohmyrasp.log.
    sys.setProperty("ohmyrasp.java8.log", "/tmp/java8.jsonl");
    StartupSettings.Spec backport =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .agentArgs(null)
                .baked(baked)
                .sysProps(StartupSettings.lookupOf(sys))
                .env(StartupSettings.lookupOf(env))
                .lineLogProperty("ohmyrasp.java8.log")
                .defaultNonStandaloneLog(null)
                .build());

    assertEquals(StartupSettings.Mode.MONITOR, backport.mode);
    assertTrue(backport.outsideRequestBlocks);
    assertEquals(Paths.get("/tmp/env.json"), backport.controlPath);
    assertEquals("/tmp/java8.jsonl", backport.logTarget);
    assertEquals(7, backport.latencySample);
  }

  @Test
  void lockConfigPinsPolicyFieldsAndBlocksSilencingLogOverrides() {
    Properties baked = new Properties();
    baked.setProperty("lock_config", "true");
    baked.setProperty("standalone", "true");
    baked.setProperty("mode", "block");
    baked.setProperty("outside_request", "block");
    baked.setProperty("log", "stderr");
    baked.setProperty("latency_sample", "0");

    Properties sys = new Properties();
    sys.setProperty("ohmyrasp.standalone", "false");
    sys.setProperty("ohmyrasp.mode", "off");
    sys.setProperty("ohmyrasp.outside_request", "log");
    sys.setProperty("ohmyrasp.control", "/tmp/evil.json");
    sys.setProperty("ohmyrasp.log", "none");

    Map<String, String> env = new HashMap<String, String>();
    env.put("OHMYRASP_LOG", "disabled");

    StartupSettings.Spec locked =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .agentArgs("mode=off,standalone=false,outside_request=log,control=/tmp/a.json,log=off")
                .baked(baked)
                .sysProps(StartupSettings.lookupOf(sys))
                .env(StartupSettings.lookupOf(env))
                .defaultNonStandaloneLog(StartupSettings.PRIMARY_DEFAULT_LOG)
                .build());

    assertTrue(locked.lockConfig);
    assertTrue(locked.standalone);
    assertEquals(StartupSettings.Mode.BLOCK, locked.mode);
    assertTrue(locked.outsideRequestBlocks);
    assertTrue(locked.controlDisabled);
    assertNull(locked.controlPath);
    assertEquals("stderr", locked.logTarget);
    assertEquals(0, locked.latencySample);

    // Non-silencing redirect remains permitted under lock_config=true.
    sys.setProperty("ohmyrasp.log", "/var/log/rasp.jsonl");
    StartupSettings.Spec redirected =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .agentArgs("log=none")
                .baked(baked)
                .sysProps(StartupSettings.lookupOf(sys))
                .env(StartupSettings.lookupOf(Collections.<String, String>emptyMap()))
                .defaultNonStandaloneLog(StartupSettings.PRIMARY_DEFAULT_LOG)
                .build());
    assertEquals("/var/log/rasp.jsonl", redirected.logTarget);
  }

  @Test
  void defaultLogTargetsPreservePrimaryVsBackportContract() {
    StartupSettings.Spec primaryDefault =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .sysProps(StartupSettings.emptyLookup())
                .env(StartupSettings.emptyLookup())
                .defaultNonStandaloneLog(StartupSettings.PRIMARY_DEFAULT_LOG)
                .build());
    assertEquals(StartupSettings.PRIMARY_DEFAULT_LOG, primaryDefault.logTarget);
    assertEquals(10, primaryDefault.latencySample);

    StartupSettings.Spec backportDefault =
        StartupSettings.resolve(
            StartupSettings.Request.builder()
                .sysProps(StartupSettings.emptyLookup())
                .env(StartupSettings.emptyLookup())
                .defaultNonStandaloneLog(null)
                .build());
    assertNull(backportDefault.logTarget);
    assertEquals(10, backportDefault.latencySample);
  }
}
