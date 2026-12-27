import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;

/** Engines that read their text from somewhere. The string beside it is only its name. */
final class Readers {
  private Readers() {}

  static final class Velocity extends Engine {
    @Override
    protected void run() throws Exception {
      org.apache.velocity.app.VelocityEngine engine = new org.apache.velocity.app.VelocityEngine();
      engine.init();
      StringWriter out = new StringWriter();
      engine.evaluate(new org.apache.velocity.VelocityContext(model()), out, "letter", new StringReader("On the shelf: $shelf.note"));
      same("On the shelf: green tea", out.toString());
      template("On the shelf: $shelf.note");
    }
  }

  static final class Mvel extends Engine {
    @Override
    protected void run() throws Exception {
      same(SAYS, org.mvel2.MVEL.evalFile(file("shop.mvel", "shelf.note"), "UTF-8", (Object) model()));
      evaluates("EXPRESSION", "shelf.note");
      reads("EXPRESSION", "shelf.note");
    }
  }

  static final class Groovy extends Engine {
    @Override
    protected void run() throws Exception {
      same(SAYS, new groovy.lang.GroovyShell(new groovy.lang.Binding(model())).evaluate(new StringReader("shelf.note"), "shop.groovy"));
      evaluates("SCRIPT", "shelf.note");
      // The script is a class by now.
      reads("SCRIPT", null);
    }
  }

  static final class Rhino extends Engine {
    @Override
    protected void run() throws Exception {
      org.mozilla.javascript.Context context = org.mozilla.javascript.Context.enter();
      org.mozilla.javascript.Scriptable scope = context.initStandardObjects();
      scope.put("shelf", scope, org.mozilla.javascript.Context.javaToJS(shelf(), scope));
      same(SAYS, org.mozilla.javascript.Context.toString(context.evaluateReader(scope, new StringReader("shelf.getNote()"), "shop.js", 1, null)));
      evaluates("JAVASCRIPT", "shelf.getNote()");
      reads("SCRIPT", "shelf.getNote()");
    }
  }

  static final class BeanShell extends Engine {
    @Override
    protected void run() throws Exception {
      bsh.Interpreter interpreter = new bsh.Interpreter();
      interpreter.set("shelf", shelf());
      same(SAYS, interpreter.eval(new StringReader("shelf.getNote();")));
      evaluatesItself("shelf.getNote();");
      reads("SCRIPT", "shelf.getNote();");
    }
  }

  static final class Jython extends Engine {
    @Override
    protected void run() throws Exception {
      try (org.python.util.PythonInterpreter interpreter = new org.python.util.PythonInterpreter()) {
        interpreter.set("shelf", shelf());
        interpreter.execfile(new ByteArrayInputStream("said = shelf.note".getBytes(StandardCharsets.UTF_8)), "shop.py");
        same(SAYS, interpreter.get("said").toString());
        script("said = shelf.note");
        same(SAYS, interpreter.eval(interpreter.compile(new StringReader("shelf.note"), "shop.py")).toString());
        evaluates("SCRIPT", "shelf.note");
      }
    }
  }

  static final class JRuby extends Engine {
    @Override
    protected void run() throws Exception {
      org.jruby.embed.ScriptingContainer ruby = new org.jruby.embed.ScriptingContainer(org.jruby.embed.LocalContextScope.SINGLETHREAD);
      ruby.put("shelf", shelf());
      same(SAYS, ruby.runScriptlet(new StringReader("shelf.note"), "shop.rb"));
      evaluatesItself("shelf.note");
      reads("SCRIPT", "shelf.note");
    }
  }

  static final class OfTheStandard extends Engine {
    @Override
    protected void run() throws Exception {
      javax.script.ScriptEngine engine = new javax.script.ScriptEngineManager().getEngineByName("nashorn");
      engine.put("shelf", shelf());
      same(SAYS, engine.eval(new StringReader("shelf.note")));
      script("shelf.note");
    }
  }
}
