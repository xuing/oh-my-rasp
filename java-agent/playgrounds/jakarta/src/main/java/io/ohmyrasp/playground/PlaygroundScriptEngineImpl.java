package io.ohmyrasp.playground;

import java.io.Reader;
import javax.script.AbstractScriptEngine;
import javax.script.Bindings;
import javax.script.ScriptContext;
import javax.script.ScriptEngineFactory;
import javax.script.ScriptException;
import javax.script.SimpleBindings;

public final class PlaygroundScriptEngineImpl extends AbstractScriptEngine {
  @Override
  public Object eval(String script, ScriptContext context) {
    return script;
  }

  @Override
  public Object eval(Reader reader, ScriptContext context) throws ScriptException {
    throw new ScriptException("reader scripts are not used by the playground");
  }

  @Override
  public Bindings createBindings() {
    return new SimpleBindings();
  }

  @Override
  public ScriptEngineFactory getFactory() {
    return null;
  }
}
