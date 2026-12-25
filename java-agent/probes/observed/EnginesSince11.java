/** The same for what is not in Java 8. */
final class EnginesSince11 {
  private EnginesSince11() {}

  static final class JShell extends Use {
    @Override
    protected void run() {
      try (jdk.jshell.JShell shell = jdk.jshell.JShell.builder().executionEngine(new jdk.jshell.execution.LocalExecutionControlProvider(), null).build()) {
        same("5", shell.eval("2 + 3").get(0).value());
      }
      seen("Evaluate", "SCRIPT", "2 + 3", null, null);
    }
  }

  static final class Graal extends Engine {
    @Override
    protected void run() throws Exception {
      try (org.graalvm.polyglot.Context context = org.graalvm.polyglot.Context.newBuilder("js")
          .allowHostAccess(org.graalvm.polyglot.HostAccess.ALL).option("engine.WarnInterpreterOnly", "false").build()) {
        context.getBindings("js").putMember("shelf", shelf());
        same(SAYS, context.eval("js", "shelf.getNote()").asString());
      }
      script("shelf.getNote()");
    }
  }
}
