import java.io.StringWriter;
import java.util.Collections;
import java.util.HashMap;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.VelocityEngine;
import org.apache.velocity.runtime.resource.loader.StringResourceLoader;

/** Reads the template first and runs it later, as every program does that knows its templates by name. */
public final class VelocityTemplate implements Library {
  @Override public String run(String text) {
    VelocityEngine engine = new VelocityEngine();
    engine.setProperty("resource.loaders", "string");
    engine.setProperty("resource.loader.string.class", StringResourceLoader.class.getName());
    engine.init();
    StringResourceLoader.getRepository().putStringResource("page", text);
    StringWriter page = new StringWriter();
    engine.getTemplate("page").merge(new VelocityContext(new HashMap<String, Object>(Collections.singletonMap("person", new Person()))), page);
    return "wrote " + page;
  }
}
