import java.io.StringWriter;
import java.util.Collections;
import java.util.HashMap;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.VelocityEngine;

public final class Velocity implements Library {
  @Override public String run(String text) {
    StringWriter page = new StringWriter();
    new VelocityEngine().evaluate(new VelocityContext(new HashMap<String, Object>(Collections.singletonMap("person", new Person()))), page, "page", text);
    return "wrote " + page;
  }
}
