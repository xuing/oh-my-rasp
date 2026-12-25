"""Unit tests for check-agent-rules.py, plus a live check of this repository tree."""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_agent_rules", HERE / "check-agent-rules.py")
rules = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rules
spec.loader.exec_module(rules)

LAUNCHER = "shared/src/main/java/io/ohmyrasp/agent/launch/AgentLauncher.java"
ENGINE = "agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorEngine.java"
HOOKS = "agents/java21/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java"


def valid_launcher() -> str:
    return """package io.ohmyrasp.agent.launch;

import java.io.File;

/** io.ohmyrasp.agent.X in a comment does not count, nor does a -> or a ::. */
public final class AgentLauncher {
  static final String EXAMPLE = "io.ohmyrasp.agent.Example -> x::y";
  public static void start() {
    File file = null;
  }
}
"""


def valid_engine() -> str:
    return """package io.ohmyrasp.agent.detect;
public final class DetectorEngine {
  public Object detectRequest(Object request) { return null; }
  public Object requestChainFindings(Object request) { return null; }
  public Object detectScannerUserAgent(Object request) { return null; }
  final class Inner {
    public Object detectFileAccess(Object request) { return null; }
  }
}
"""


def valid_hooks() -> str:
    return """package io.ohmyrasp.agent.hook;
public final class OhMyRaspHooks {
  public static void installPolicy(Object policy, String agentKey) {
    AgentRuntime.get().installPolicy(policy, agentKey);
  }
  public static Object currentRequest() {
    return RequestHooks.currentRequestRaw();
  }
  public static boolean isDangerousDeserialization(String className) {
    return DeserializationHooks.isDangerousDeserialization(className);
  }
  public static boolean blockingEnabled() {
    return HookEmission.blockingEnabled();
  }
  public static void legacyNoop(Object value) {}
  public static void beforeSql(Object receiver, String query) {
    if (inactive()) return;
    SqlHooks.beforeSqlWithReceiver(receiver, query);
  }
  public static void observeResponseString(String text, int off, int len) {
    if (inactive() || respOff()) return;
    RequestHooks.observeResponseString(text, off, len);
  }
  public static java.util.Map<String, Object> enterBodyRead(Object source) {
    if (HookActivation.inactive()) { return null; }
    return BodyHooks.enterBodyRead(source);
  }
  public static void afterParameterAccess(Object token) {
    if (token == null) return;
    RequestHooks.afterParameterAccess(token);
  }
}
"""


class Tree:
    def __init__(self, root: Path):
        self.root = root

    def write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def valid(self) -> None:
        self.write(LAUNCHER, valid_launcher())
        self.write(ENGINE, valid_engine())
        self.write(HOOKS, valid_hooks())
        self.write("shared/src/main/java/io/ohmyrasp/agent/net/NetworkHost.java", """package io.ohmyrasp.agent.net;
final class NetworkHost {
  static final byte[] LOCALHOST = {127, 0, 0, 1};
  static String lookup(String host) {
    return java.net.InetAddress.getLoopbackAddress().getHostAddress();
  }
}
""")
        self.write("acceptance/runtime/java8.sh", "#!/bin/sh\n")


class AgentRulesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.tree = Tree(self.root)
        self.tree.valid()

    def messages(self, found):
        return "\n".join(v.message for v in found)

    def test_valid_minimal_tree_passes_every_rule(self):
        self.assertEqual([], rules.check_tree(self.root))

    def test_launcher_rejects_non_java_import_own_class_lambda_and_method_reference(self):
        self.tree.write(LAUNCHER, """package io.ohmyrasp.agent.launch;
import java.io.File;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
public final class AgentLauncher {
  Object entry = io.ohmyrasp.agent.OhMyRaspAgent.class;
  Runnable r = () -> start();
  Runnable s = this::start;
  static void start() {}
}
""")
        found = rules.check_launcher(self.root)
        text = self.messages(found)
        self.assertIn("may import only java.*", text)
        self.assertIn("names io.ohmyrasp", text)
        self.assertIn("uses a lambda", text)
        self.assertIn("uses a method reference", text)

    def test_launcher_import_scan_is_not_line_layout_dependent(self):
        self.tree.write(LAUNCHER, "package io.ohmyrasp.agent.launch; import io.ohmyrasp.agent.X; final class AgentLauncher {}\n")
        self.assertIn("may import only java.*", self.messages(rules.check_launcher(self.root)))

    def test_launcher_ignores_examples_inside_comments_and_strings(self):
        self.assertEqual([], rules.check_launcher(self.root))
        self.tree.write(LAUNCHER, '''package io.ohmyrasp.agent.launch;
public final class AgentLauncher {
  static final String EXAMPLE = """
    io.ohmyrasp.agent.Example -> x::y
    """;
}
''')
        self.assertEqual([], rules.check_launcher(self.root))

    def test_static_block_and_static_field_reject_setting_freezing_jdk_apis(self):
        self.tree.write("shared/src/main/java/io/ohmyrasp/agent/x/Preloaded.java", """package io.ohmyrasp.agent.x;
import java.security.SecureRandom;
import java.util.Locale;
final class Preloaded {
  static final Object ZONE = java.util.TimeZone.getDefault();
  static final Object LOCALE =
      Locale.getDefault();
  static {
    new SecureRandom();
    java.util.logging.Logger.getLogger("x");
  }
  void runtime() {
    java.security.Security.getProvider("x");
  }
}
""")
        found = rules.check_static_initializers(self.root)
        text = self.messages(found)
        self.assertIn("TimeZone.getDefault", text)
        self.assertIn("Locale.getDefault", text)
        self.assertIn("new SecureRandom", text)
        self.assertIn("Logger.getLogger", text)
        self.assertNotIn("Security.getProvider", text)

    def test_static_field_detection_is_not_line_layout_dependent(self):
        self.tree.write("shared/src/main/java/io/ohmyrasp/agent/x/Preloaded.java",
                        "package io.ohmyrasp.agent.x; final class Preloaded { static final Object ZONE = java.util.TimeZone.getDefault(); }\n")
        found = rules.check_static_initializers(self.root)
        self.assertIn("TimeZone.getDefault", self.messages(found))
        self.tree.write("shared/src/main/java/io/ohmyrasp/agent/x/Preloaded.java", """package io.ohmyrasp.agent.x;
import java.security.SecureRandom;
final class Preloaded {
  static final SecureRandom[] RANDOMS = {new SecureRandom()};
}
""")
        self.assertIn("new SecureRandom", self.messages(rules.check_static_initializers(self.root)))

    def test_static_check_ignores_method_bodies_instance_fields_comments_and_strings(self):
        self.tree.write("shared/src/main/java/io/ohmyrasp/agent/x/Preloaded.java", """package io.ohmyrasp.agent.x;
final class Preloaded {
  final Object instance = java.util.Locale.getDefault();
  // static { java.util.TimeZone.getDefault(); }
  static final String TEXT = "new SecureRandom()";
  void runtime() {
    java.net.InetAddress.getByName("localhost");
  }
}
""")
        self.assertEqual([], rules.check_static_initializers(self.root))

    def test_newer_platform_classes_are_scanned_too(self):
        self.tree.write("shared/src/jdk9/java/io/ohmyrasp/agent/platform/Jdk9Platform.java",
                        "package io.ohmyrasp.agent.platform; final class Jdk9Platform { static final Object L = java.util.Locale.getDefault(); }\n")
        self.assertIn("Locale.getDefault", self.messages(rules.check_static_initializers(self.root)))

    def test_hook_without_the_inactive_guard_fails_with_its_name(self):
        self.tree.write(HOOKS, """package io.ohmyrasp.agent.hook;
public final class OhMyRaspHooks {
  public static void beforeSql(String query) {
    SqlHooks.beforeSql(null, query);
  }
  public static java.util.Map<String, Object> enterBodyRead(Object source) {
    return BodyHooks.enterBodyRead(source);
  }
}
""")
        found = rules.check_hooks_facade(self.root)
        self.assertEqual(2, len(found))
        self.assertIn("OhMyRaspHooks.beforeSql must start", found[0].message)
        self.assertIn("OhMyRaspHooks.enterBodyRead must start", found[1].message)

    def test_hook_with_logic_after_the_guard_fails_with_its_name(self):
        self.tree.write(HOOKS, """package io.ohmyrasp.agent.hook;
public final class OhMyRaspHooks {
  public static void beforeFileRead(Object path) {
    if (inactive()) return;
    if (path != null) FileHooks.beforeFileRead(path);
  }
  public static void beforeFileWrite(Object path) {
    if (inactive()) return;
    Object copy = path;
    FileHooks.beforeFileWrite(copy);
  }
}
""")
        found = rules.check_hooks_facade(self.root)
        text = self.messages(found)
        self.assertEqual(2, len(found))
        self.assertIn("OhMyRaspHooks.beforeFileRead", text)
        self.assertIn("OhMyRaspHooks.beforeFileWrite", text)
        self.assertIn("thin dispatch facade", text)

    def test_detector_engine_rejects_non_request_public_methods_only_at_top_level(self):
        self.tree.write(ENGINE, """package io.ohmyrasp.agent.detect;
public final class DetectorEngine {
  public Object detectRequest(Object request) { return null; }
  public Object detectFileAccess(Object request) { return null; }
  final class Inner {
    public Object detectEvenHere(Object request) { return null; }
  }
}
""")
        found = rules.check_detector_engine(self.root)
        self.assertEqual(1, len(found))
        self.assertIn("<Family>Detector", found[0].message)
        self.assertIn("detectFileAccess", found[0].message)

    def test_detector_engine_method_scan_is_not_line_layout_dependent(self):
        self.tree.write(ENGINE, "package io.ohmyrasp.agent.detect; public final class DetectorEngine { public Object detectFileAccess(Object request) { return null; } }\n")
        found = rules.check_detector_engine(self.root)
        self.assertEqual(1, len(found))
        self.assertIn("detectFileAccess", found[0].message)

    def test_acceptance_layout_accepts_the_scan_directories_and_rejects_strays(self):
        for rel in ("runtime/x.sh", "vulhub/component/x.sh", "benign/x.sh", "lib/x.sh", "corpus/deep/x.sh"):
            self.tree.write("acceptance/" + rel, "#!/bin/sh\n")
        self.assertEqual([], rules.check_acceptance_layout(self.root))
        self.tree.write("acceptance/stray.sh", "#!/bin/sh\n")
        self.tree.write("acceptance/vulhub/x.sh", "#!/bin/sh\n")
        found = rules.check_acceptance_layout(self.root)
        self.assertEqual(2, len(found))

    def test_live_repository_tree_passes(self):
        self.assertEqual([], rules.check_tree(rules.ROOT))


if __name__ == "__main__":
    unittest.main()
