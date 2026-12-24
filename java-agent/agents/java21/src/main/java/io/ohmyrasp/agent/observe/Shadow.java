package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Assign;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Create;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Language;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.util.List;

/** Judges an operation beside the old rules while the two are compared. Only a test's witness hears of it. */
public final class Shadow {
  private Shadow() {}

  private static void judge(Operation operation) {
    try {
      Checkpoint.judge(operation, OhMyRaspHooks.currentRequest());
    } catch (Throwable failure) {
      failure.printStackTrace();
    }
  }

  private static boolean off() {
    return Checkpoint.witness == null;
  }

  public static void start(String[] argv) {
    if (!off()) judge(new Start(List.of(argv)));
  }

  public static void sql(String text) {
    if (!off() && text != null) judge(new Query(text, Language.SQL));
  }

  public static void read(Object path) {
    file(path, UseFile.Use.READ);
  }

  public static void write(Object path) {
    file(path, UseFile.Use.WRITE);
  }

  public static void delete(Object path) {
    file(path, UseFile.Use.DELETE);
  }

  public static void list(Object path) {
    file(path, UseFile.Use.LIST);
  }

  private static void file(Object path, UseFile.Use use) {
    if (!off() && path != null) judge(new UseFile(path.toString(), use));
  }

  public static void connect(Object url) {
    if (!off() && url != null) judge(new Connect(url.toString(), null));
  }

  public static void load(Object from) {
    if (!off() && from != null) judge(new Load(from.toString()));
  }

  /** Engines that are there to run code. Any other engine only computes values. */
  private static final java.util.Set<String> SCRIPTS = java.util.Set.of("groovy", "javascript", "python", "jython", "ruby", "jruby", "beanshell", "bsh", "scala", "jshell");

  public static void evaluate(String engine, Object text) {
    if (off() || text == null) return;
    if (text instanceof String expression) judge(new Evaluate(expression, Language.EXPRESSION));
    Contents.begin(SCRIPTS.contains(engine) ? io.ohmyrasp.agent.core.Content.Kind.SCRIPT : io.ohmyrasp.agent.core.Content.Kind.EXPRESSION, text);
  }

  public static void create(String type) {
    if (!off() && type != null) judge(new Create(type));
  }

  public static void assign(String path) {
    if (!off() && path != null) judge(new Assign(path));
  }
}
