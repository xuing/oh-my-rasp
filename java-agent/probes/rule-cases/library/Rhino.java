import org.mozilla.javascript.Context;

public final class Rhino implements Library {
  @Override public String run(String text) {
    Context context = Context.enter();
    try {
      return "got " + Context.toString(context.evaluateString(context.initStandardObjects(), text, "script", 1, null));
    } finally {
      Context.exit();
    }
  }
}
