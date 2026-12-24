package io.ohmyrasp.agent.decision;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.config.StartupSettings;
import java.util.Collections;
import org.junit.jupiter.api.Test;

final class BackgroundObservationTest {
  private static final ControlSnapshot DEFAULT = ControlSnapshot.startup(StartupSettings.Mode.BLOCK);

  private static boolean eligible(String rule, String basis, String value, int argc) {
    return BackgroundObservation.eligible(DEFAULT, "log", rule, basis, value, argc);
  }

  @Test
  void requiresDefaultPolicyAndNoEnforcement() {
    String rule = "writeFile_script";
    String basis = "deployment_artifact";
    assertTrue(eligible(rule, basis, null, -1));
    assertTrue(eligible(rule, "source_webroot", null, -1));
    assertFalse(eligible(rule, "webroot_script", null, -1));
    assertFalse(eligible(rule, "path_traversal", null, -1));
    assertFalse(eligible("unknown", basis, null, -1));
    assertFalse(BackgroundObservation.eligible(DEFAULT, "block", rule, basis, null, -1));
    assertFalse(BackgroundObservation.eligible(DEFAULT, "monitor", rule, basis, null, -1));
    ControlSnapshot policy =
        new ControlSnapshot(StartupSettings.Mode.BLOCK, true, null, "{}", null, null, 1L);
    ControlSnapshot configured = new ControlSnapshot(
        StartupSettings.Mode.BLOCK, true, Collections.singletonMap(rule, true), null, null, null, 1L);
    assertFalse(BackgroundObservation.eligible(policy, "log", rule, basis, null, -1));
    assertFalse(BackgroundObservation.eligible(configured, "log", rule, basis, null, -1));
  }

  @Test
  void restrictsXmlToLocalSchemaReferences() {
    assertTrue(eligible("xxe_protocol", "local_entity", "file:/schemas/report.xsd", -1));
    assertTrue(eligible("xxe_protocol", "local_entity", "file:/a.dtd", -1));
    for (String id : new String[] {"file://server/schema.dtd", "file:/a/../b.dtd", "file:/a%20b.dtd",
        "http://localhost/a.xsd", "file:/data.txt", "file:/a.dtd?q=.xsd", null}) {
      assertFalse(eligible("xxe_protocol", "local_entity", id, -1));
    }
    assertFalse(eligible("xxe_protocol", "protected_host_entity", "file:/a.dtd", -1));
    assertFalse(eligible("xxe_protocol", "parser_url_open", "file:/a.dtd", -1));
  }

  @Test
  void restrictsManagementLookupsToLocalConnectorRegistries() {
    String basis = "jmx_connector_lookup";
    assertTrue(eligible("jndi_disable_all", basis, "rmi://127.0.0.1:1234/jmxrmi", -1));
    assertTrue(eligible("jndi_disable_all", basis, "rmi://[::1]/jmxrmi", -1));
    for (String url : new String[] {"rmi://example.org/jmxrmi", "rmi://localhost/other",
        "rmi://localhost//jmxrmi", "rmi://user@localhost/jmxrmi", "rmi://localhost/a/jmxrmi",
        "rmi://localhost:0/jmxrmi", "rmi://localhost:65536/jmxrmi", "rmi://localhost:/jmxrmi"}) {
      assertFalse(eligible("jndi_disable_all", basis, url, -1));
    }
  }

  @Test
  void onlySpecificMetadataCommandsAndTheUnqualifiedCompilerMatch() {
    String basis = "script_evaluation";
    String rule = "script_runtime";
    assertTrue(eligible(rule, basis, "git --version", 2));
    assertTrue(eligible(rule, basis, "/usr/bin/git config --system --show-origin --list -z", 6));
    assertTrue(eligible(rule, basis, "git branch --show-current", 3));
    assertFalse(eligible(rule, basis, "git branch --show-current", 2));
    assertFalse(eligible(rule, basis, "/other/git --version", 2));
    assertFalse(eligible(rule, basis, "git push", 2));
    assertFalse(eligible(rule, "script_service", "git --version", 2));
    assertTrue(eligible("java_compile_runtime", null, null, -1));
    assertFalse(eligible("java_compile_runtime", "unknown", null, -1));
  }
}
