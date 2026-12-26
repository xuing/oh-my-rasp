package io.ohmyrasp.agent.runtime;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.fake.FakeResponse;
import io.ohmyrasp.agent.hook.OhMyRaspBlockException;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * What block mode stops while no request is served. The setting {@code outside_request} decides it, except for what is an
 * attack wherever it turns up.
 */
final class OutsideRequestTest {
  @AfterEach
  void restoreTheSharedRuntime() {
    Installation.isNew();
  }

  /** A document that is being read brings in a private file. */
  private static void entity() throws Exception {
    OhMyRaspHooks.beforeEntity(URI.create("file:/etc/passwd").toURL(), "a", null);
  }

  private static void isStopped() {
    assertThrows(OhMyRaspBlockException.class, OutsideRequestTest::entity);
  }

  private static void passes() {
    assertDoesNotThrow(OutsideRequestTest::entity);
  }

  @Test
  void theSettingDecidesOutsideARequestAndNotInsideOne() {
    Installation.is("{\"mode\":\"block\"}");
    isStopped();
    Installation.is("{\"mode\":\"block\",\"outside_request\":\"log\"}");
    passes();
    Object entered = OhMyRaspHooks.enterRequest(FakeRequest.get("/reports"), new FakeResponse("text/html"));
    try {
      isStopped();
    } finally {
      OhMyRaspHooks.exitRequest(entered);
    }
    passes();
  }

  @Test
  void aKnownAttackIsStoppedWhateverTheSettingSays() {
    Installation.is("{\"mode\":\"block\",\"outside_request\":\"log\"}");
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeDnsLookup("a1.dnslog.cn"));
    byte[] text = ("A".repeat(64) + "AA=").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    assertThrows(OhMyRaspBlockException.class, () -> OhMyRaspHooks.beforeBase64Decode(text, 0, text.length, false, false));
  }

  /** The cloud says it in its policy, and it leaves with the policy. Nothing is stopped unless both sides want that. */
  @Test
  void theCloudsSettingTravelsInThePolicyAndLeavesWithIt() {
    String log = "{\"version\":7,\"status\":\"active\",\"rules\":[{\"algorithm\":\"read_private\",\"action\":\"block\"}],"
        + "\"config\":{\"hardening\":{\"outside_request\":\"log\"}}}";
    Installation.is("{\"mode\":\"block\",\"policy\":" + quoted(log) + "}");
    passes();
    Installation.is("{\"mode\":\"block\",\"outside_request\":\"block\",\"policy\":" + quoted(log) + "}");
    passes();
    Installation.is("{\"mode\":\"block\",\"revision\":9}");
    isStopped();
  }

  /** These are the switches of older installations. */
  @Test
  void theOldSwitchesDoNotOverrideTheSetting() {
    Installation.is("{\"mode\":\"block\",\"outside_request\":\"log\"}");
    System.setProperty("ohmyrasp.block", "true");
    System.setProperty("ohmyrasp.force_block", "true");
    try {
      passes();
    } finally {
      System.clearProperty("ohmyrasp.block");
      System.clearProperty("ohmyrasp.force_block");
    }
  }

  private static String quoted(String json) {
    return "\"" + json.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
  }

  @Test
  void anAbsentOrNullMemberMeansTheStartUpValueAndAValueNobodyAcceptsChangesNothing() {
    AgentRuntime runtime = AgentRuntime.newForTesting();
    assertTrue(runtime.state().outsideRequestBlocks(), "block before any setting");

    for (String unknown : new String[] {"\"sometimes\"", "\"monitor\"", "7", "true", "{}"}) {
      assertTrue(runtime.apply("{\"mode\":\"block\",\"outside_request\":\" LOG \"}"));
      assertFalse(runtime.state().outsideRequestBlocks(), "any case, padded");
      assertTrue(runtime.apply("{\"mode\":\"monitor\",\"outside_request\":" + unknown + "}"));
      assertFalse(runtime.state().outsideRequestBlocks(), unknown + " keeps log");
      assertEquals(DetectionMode.MONITOR, runtime.mode(), unknown + ": the rest of the document applies");
    }
    assertTrue(runtime.apply("{\"mode\":\"block\"}"));
    assertTrue(runtime.state().outsideRequestBlocks(), "absent: the start-up value");
    assertTrue(runtime.apply("{\"mode\":\"block\",\"outside_request\":\"log\"}"));
    assertTrue(runtime.apply("{\"mode\":\"block\",\"outside_request\":null}"));
    assertTrue(runtime.state().outsideRequestBlocks(), "null: the start-up value");
  }

  @Test
  void theStartUpValueComesFromTheAgentArgumentAndARemovedFileReturnsToIt(@TempDir Path dir) throws Exception {
    Path file = dir.resolve("control.json");
    AgentRuntime runtime = AgentRuntime.newForTesting();
    runtime.start("control=" + file + ",control_poll_ms=86400000,mode=block,outside_request=log");
    assertFalse(runtime.state().outsideRequestBlocks(), "the agent argument");

    Files.writeString(file, "{\"mode\":\"block\",\"outside_request\":\"block\"}");
    runtime.reloadIfChanged();
    assertTrue(runtime.state().outsideRequestBlocks(), "the control file overrides it");
    Files.writeString(file, "{\"mode\":\"block\"}");
    runtime.reloadIfChanged();
    assertFalse(runtime.state().outsideRequestBlocks(), "a document without it: the start-up value");
    Files.writeString(file, "{\"mode\":\"block\",\"outside_request\":\"block\"}");
    runtime.reloadIfChanged();
    Files.delete(file);
    runtime.reloadIfChanged();
    assertFalse(runtime.state().outsideRequestBlocks(), "a removed file: the start-up value");
  }

  @Test
  void anUnusableAgentArgumentLeavesTheNextSourceInCharge() {
    AgentRuntime runtime = AgentRuntime.newForTesting();
    runtime.start("control=none,mode=block,outside_request=sometimes");
    assertTrue(runtime.state().outsideRequestBlocks());
  }

  /** Under lock_config only the baked value counts, as for mode. */
  @Test
  void aLockedProfileTakesOnlyTheBakedValue() {
    Properties baked = new Properties();
    baked.setProperty("standalone", "true");
    baked.setProperty("lock_config", "true");
    baked.setProperty("mode", "block");
    baked.setProperty("outside_request", "log");
    AgentRuntime locked = AgentRuntime.newForTesting(ShirudoDefaults.fromProperties(baked));
    locked.start("outside_request=block", ShirudoDefaults.fromProperties(baked));
    assertFalse(locked.state().outsideRequestBlocks());

    baked.remove("outside_request");
    AgentRuntime lockedDefault = AgentRuntime.newForTesting(ShirudoDefaults.fromProperties(baked));
    lockedDefault.start("outside_request=log", ShirudoDefaults.fromProperties(baked));
    assertTrue(lockedDefault.state().outsideRequestBlocks(), "nothing baked: the default, not the argument");
  }
}
