"""Unit tests for check-agent-rules.py, plus a live check of this repository tree."""
import importlib.util
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_agent_rules", HERE / "check-agent-rules.py")
rules = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rules
spec.loader.exec_module(rules)

LAUNCHER = "shared/src/main/java/io/ohmyrasp/agent/launch/AgentLauncher.java"
HOOKS = "agents/java21/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java"

TABLE = "agents/java21/src/main/java/io/ohmyrasp/agent/asm/QueryHookModule.java"
CORE = "core/src/main/java/io/ohmyrasp/agent/core/"


def table(*lines: str) -> str:
    return "\n".join(["package io.ohmyrasp.agent.asm;", "final class QueryHookModule extends HookTable {", *lines, "}", ""])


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


def hooks(*methods: str) -> str:
    return "\n".join(["package io.ohmyrasp.agent.hook;", "public final class OhMyRaspHooks {", *methods, "}", ""])


VALID_HOOKS = hooks(
    "public static Object currentRequest() { return RequestHooks.current(); }",
    "public static void nothing(Object value) {}",
    "public static void beforeSql(Object receiver, String query) { if (!inactive()) Operations.sql(receiver, query); }",
    "public static void exitBodyRead(int result, Object token) {",
    "  if (!inactive() && Capture.exitByte(result, token)) RequestHooks.bodyRead();",
    "}",
    "private static boolean ignoresAnswers() { return inactive() || !AgentRuntime.get().isResponseInspectionEnabled(); }",
    "public static void beforeResponseFlush() { if (!ignoresAnswers()) ResponseHooks.inspect(); }",
    "public static java.util.Map<String, Object> enterBodyRead(Object source) { return inactive() ? null : Capture.enter(source); }",
    "public static boolean enforceBounds() { return !inactive() && HookEmission.runtimeRepairEnabled(); }",
    "public static boolean isRefused(Object entered) { return entered == RequestHooks.REFUSED; }",
    "public static void exitRequest(Object entered) { if (entered != null) RequestHooks.exit(entered); }",
)


class Tree:
    def __init__(self, root: Path):
        self.root = root

    def write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def valid(self) -> None:
        self.write(LAUNCHER, valid_launcher())
        self.write(HOOKS, VALID_HOOKS)
        self.write("shared/src/main/java/io/ohmyrasp/agent/net/Addresses.java", """package io.ohmyrasp.agent.net;
final class Addresses {
  static final byte[] LOCALHOST = {127, 0, 0, 1};
  static String lookup(String host) {
    return java.net.InetAddress.getLoopbackAddress().getHostAddress();
  }
}
""")
        self.write(TABLE, table(
            'private static final String SQL = "beforeSql(Ljava/lang/Object;Ljava/lang/String;)V";',
            'QueryHookModule() { before("a/B.query(Ljava/lang/String;)V", SQL, THIS, 0); }'))
        self.write(CORE + "Judge.java", "package io.ohmyrasp.agent.core;\nimport java.util.List;\nfinal class Judge {}\n")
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

    def test_a_hook_that_does_more_than_ask_and_pass_on_fails_with_its_name(self):
        for body in ("Operations.sql(null, query);",
                     "if (query != null) Operations.sql(null, query);",
                     "if (query != null && !inactive()) Operations.sql(null, query);",
                     "if (!inactive()) { String copy = query; Operations.sql(null, copy); }",
                     "if (!inactive()) Operations.sql(null, query); Operations.done();",
                     "if (inactive()) return; for (String part : query.split(x)) Operations.sql(null, part);",
                     "return query == Operations.KNOWN;"):
            with self.subTest(body=body):
                self.tree.write(HOOKS, hooks(f"public static void beforeSql(String query) {{ {body} }}"))
                [found] = rules.check_hooks_facade(self.root)
                self.assertIn("OhMyRaspHooks.beforeSql must be one statement", found.message)

    def test_the_question_of_the_answer_hooks_has_to_ask_whether_the_agent_is_active(self):
        self.tree.write(HOOKS, VALID_HOOKS.replace("return inactive() || ", "return "))
        self.assertIn("ignoresAnswers", self.messages(rules.check_hooks_facade(self.root)))

    def test_a_table_may_only_name_a_hook_that_exists_with_these_types(self):
        for line, missing in (
                ('after("a/B.c", "afterSql(I)V", RESULT);', "afterSql(I)V"),
                ('before("a/B.c", "beforeSql(Ljava/lang/String;)V", 0);', "beforeSql(Ljava/lang/String;)V"),
                ('given("beforeGone(Ljava/lang/String;)V", """\n a/B FIRST c\n""");', "beforeGone(Ljava/lang/String;)V"),
                ('invokeHook(last ? "beforeSql(Ljava/lang/Object;Ljava/lang/String;)V" : "beforeGone()V");', "beforeGone()V"),
                ('invokeStatic(HOOKS, new Method("isGone", "(Ljava/lang/Object;)Z"));', "isGone(Ljava/lang/Object;)Z")):
            with self.subTest(line=line):
                self.tree.write(TABLE, table("QueryHookModule() {", line, "}"))
                [found] = rules.check_table_hooks(self.root)
                self.assertIn(f"calls OhMyRaspHooks.{missing}, which does not exist", found.message)
                self.assertEqual(4, found.line)

    def test_a_hook_that_the_check_cannot_read_is_a_problem_of_its_own(self):
        self.tree.write(TABLE, table('QueryHookModule() { before("a/B.c", name(), 0); }'))
        self.assertIn("cannot read", self.messages(rules.check_table_hooks(self.root)))

    def test_only_a_few_classes_ask_the_program(self):
        observe = "agents/java21/src/main/java/io/ohmyrasp/agent/observe/"
        source = "package io.ohmyrasp.agent.observe;\n/** loader.loadClass(name) in a comment. */\nfinal class %s {\n  Object a(ClassLoader loader) { return %s; }\n}\n"
        self.tree.write(observe + "Ask.java", source % ("Ask", "method.invoke(loader)"))
        self.tree.write(observe + "Answers.java", source % ("Answers", '"loader.loadClass(name)"'))
        self.assertEqual([], rules.check_questions(self.root))
        for question in ("loader.loadClass(name)", "loader . getResource(name)", "Class.forName(name, false, loader)", "method.invoke(loader)"):
            self.tree.write(observe + "Answers.java", source % ("Answers", question))
            self.assertEqual(["Answers.java:4"], [f"{each.path.name}:{each.line}" for each in rules.check_questions(self.root)], question)

    def test_nothing_stays_wrong_when_the_stack_is_used_up(self):
        observe = "agents/java21/src/main/java/io/ohmyrasp/agent/observe/"
        source = "package io.ohmyrasp.agent.observe;\nimport java.util.concurrent.%s;\n/** ThreadLocal<Boolean> in a comment. */\nfinal class A {\n  void a() { %s }\n}\n"
        for imported, code, line in (
                ("locks.ReentrantLock", "lock.lock();", 2),
                ("ArrayBlockingQueue", "queue.offer(it);", 2),
                ("ConcurrentHashMap", "known.computeIfAbsent(it, each -> it);", 5),
                ("ConcurrentHashMap", "ThreadLocal<Boolean> busy = null;", 5),
                ("ConcurrentHashMap", "try { b(); } catch (Throwable ignored) { c(); }", 5),
                ("ConcurrentHashMap", "try { b(); } catch (RuntimeException | Error ignored) { }", 5)):
            with self.subTest(code=code):
                self.tree.write(observe + "A.java", source % (imported, code))
                self.assertEqual(["A.java:%d" % line], [f"{each.path.name}:{each.line}" for each in rules.check_used_up(self.root)])
        for imported, code in (
                ("locks.ReentrantLock", "NotOurs.needRoom(); lock.lock();"),
                ("ConcurrentHashMap", "known.putIfAbsent(it, made);"),
                ("ConcurrentHashMap", "try { b(); } catch (Throwable failure) { NotOurs.passOn(failure); }"),
                ("ConcurrentHashMap", "try { b(); } catch (RuntimeException ignored) { }")):
            with self.subTest(code=code):
                self.tree.write(observe + "A.java", source % (imported, code))
                self.assertEqual([], rules.check_used_up(self.root))

    def test_no_pattern_is_made_while_the_program_waits(self):
        source = 'package io.ohmyrasp.agent.core;\nfinal class A {\n  static final Pattern WORD = Pattern.compile("a+");\n  void a(String b) {\n    %s\n  }\n}\n'
        for code in ('b.matches("a+");', 'b.replaceAll("a+", "");', 'b.replaceFirst("a+", c(1, 2));', 'b.split("a+");', 'b.split(".");', 'Pattern.compile(b);', 'Pattern.matches("a", b);'):
            with self.subTest(code=code):
                self.tree.write(CORE + "A.java", source % code)
                self.assertEqual(["A.java:5"], [f"{each.path.name}:{each.line}" for each in rules.check_patterns(self.root)])
        for code in ('WORD.matcher(b).matches();', 'WORD.matcher(b).replaceAll("");', 'b.split(",");', 'b.split("\\\\.", 2);', 'WORD.split(b);', 'b.replace("a", "");'):
            with self.subTest(code=code):
                self.tree.write(CORE + "A.java", source % code)
                self.assertEqual([], rules.check_patterns(self.root))

    def test_no_task_fails_without_a_word(self):
        source = "final class A {\n  void a(ExecutorService all) throws Exception {\n    %s\n  }\n}\n"
        # The first is Clients.java of the load test until 2026-12-30: a server that answered nobody looked like a slow one.
        for code in ("browsers.submit(() -> {\n      visit();\n      return null;\n    });", "all.submit(this::a);", "this.all.submit(() -> a(all));"):
            with self.subTest(code=code):
                self.tree.write("acceptance/load/A.java", source % code)
                self.assertEqual(["A.java:3"], [f"{each.path.name}:{each.line}" for each in rules.check_futures(self.root)])
        for code in ("all.submit(this::a).get();", "Future<?> one = all.submit(this::a);", "waiting.add(all.submit(this::a));", "all.execute(this::a);", "return all.submit(this::a);"):
            with self.subTest(code=code):
                self.tree.write("acceptance/load/A.java", source % code)
                self.assertEqual([], rules.check_futures(self.root))

    def test_a_file_was_read_at_once_before_java_9(self):
        source = "package io.ohmyrasp.agent.observe;\nfinal class A {\n  Object a() { return %s; }\n}\n"
        self.tree.write("agents/java21/src/main/java/io/ohmyrasp/agent/observe/A.java", source % "in.readAllBytes()")
        self.assertIn("Java 8 has no readAllBytes()", self.messages(rules.check_library(self.root)))
        self.tree.write("agents/java21/src/main/java/io/ohmyrasp/agent/observe/A.java", source % "Files.readAllBytes(path)")
        self.assertEqual([], rules.check_library(self.root))

    def test_every_check_runs(self):
        # check_library stood here from 2026-12-26 to 2026-12-30 and nobody called it.
        self.assertIn(rules.check_library, rules.checks())
        self.assertGreater(len(rules.checks()), 10)
        self.tree.write("agents/java21/src/main/java/io/ohmyrasp/agent/observe/A.java", "package io.ohmyrasp.agent.observe;\nfinal class A {\n  Object a() { return in.readAllBytes(); }\n}\n")
        with unittest.mock.patch.object(rules, "checks", lambda: [rules.check_library]):
            self.assertEqual(1, len(rules.check_tree(self.root)))

    def test_core_names_products_only_where_that_belongs(self):
        self.tree.write(CORE + "Judge.java", """package io.ohmyrasp.agent.core;
/** Tomcat does "org.apache.catalina" in a comment. */
final class Judge {
  static final String ONE = "org/apache/catalina/Host";
  static final String TWO = \"\"\"
      gnuplot -e
      \"\"\";
}
""")
        found = rules.check_core(self.root)
        self.assertEqual([4, 6], sorted({each.line for each in found}))
        self.tree.write(CORE + "CommandLine.java", (self.root / CORE / "Judge.java").read_text(encoding="utf-8"))
        self.assertEqual({"Judge.java"}, {each.path.name for each in rules.check_core(self.root)})

    def test_core_needs_nothing_but_java_and_stays_small(self):
        self.tree.write(CORE + "Judge.java", "package io.ohmyrasp.agent.core;\nimport org.objectweb.asm.Type;\nfinal class Judge {}\n")
        self.assertIn("core imports org.objectweb.asm.Type", self.messages(rules.check_core(self.root)))
        full = "\n".join(["package io.ohmyrasp.agent.core;", "", "import java.util.List;", ""] + ["class A {}"] * rules.CORE_MAX_LINES)
        self.tree.write(CORE + "Judge.java", full + "\n// a comment is no code, and an import says nothing about how much there is to understand\n\n")
        self.assertEqual([], rules.check_core(self.root))
        self.tree.write(CORE + "Judge.java", full + "\nclass B {}\n")
        self.assertIn("make it simpler", self.messages(rules.check_core(self.root)))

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
